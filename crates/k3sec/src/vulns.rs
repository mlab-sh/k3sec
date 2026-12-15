//! `k3sec inventory` and `k3sec vulns`: one-shot, runtime-aware inventory and
//! vulnerability matching of the containers running on this node.

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Args;

use k3sec_core::docker::Engine;
use k3sec_core::{NodeVersions, OutputFormat, PodContainer};
use k3sec_inventory::render::{self, Filter};
use k3sec_inventory::vex::{is_hardened_image, Vex};
use k3sec_inventory::{
    check_root_access, group_by_image, match_images, node_inventory, pids_by_container, scan_image,
    Cache, ImageInventory, LangLimits, MlabClient, VulnSeverity,
};
use k3sec_k8s::{build_client, list_node_containers, node_versions, preflight, Perm};

/// What to inventory (shared by `inventory` and `vulns`).
#[derive(Debug, Args)]
pub struct ScopeArgs {
    /// Only one namespace (defaults to all namespaces).
    #[arg(short = 'n', long, value_name = "NS")]
    pub namespace: Option<String>,

    /// This node's name (defaults to $NODE_NAME; else every pod is listed and
    /// those without a process on this host are skipped).
    #[arg(long, value_name = "NAME")]
    pub node: Option<String>,

    /// Also match the node kernel by CPE against NVD. Off by default: NVD
    /// ignores distro backports, so this yields thousands of hits.
    #[arg(long)]
    pub match_kernel: bool,

    /// Output format.
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::default())]
    pub output: OutputFormat,
}

#[derive(Debug, Args)]
pub struct InventoryArgs {
    #[command(flatten)]
    pub scope: ScopeArgs,

    /// Write one CycloneDX JSON SBOM per image digest into this directory.
    #[arg(long, value_name = "DIR")]
    pub sbom: Option<PathBuf>,
}

/// vuln.mlab.sh connection + cache (shared by `vulns` and `watch --vulns`).
#[derive(Debug, Args)]
pub struct MlabArgs {
    /// vuln.mlab.sh base URL (or an on-prem mlab). API key: $MLAB_API_KEY.
    #[arg(long, value_name = "URL", default_value = MlabClient::DEFAULT_URL)]
    pub mlab_url: String,

    /// Ignore cached results (fresh results still refresh the cache).
    #[arg(long)]
    pub no_cache: bool,

    /// How long cached results per image digest stay valid, in seconds.
    #[arg(long, value_name = "SECS", default_value_t = Cache::DEFAULT_TTL.as_secs())]
    pub cache_ttl: u64,
}

impl MlabArgs {
    pub fn client(&self) -> Result<MlabClient> {
        MlabClient::new(&self.mlab_url, std::env::var("MLAB_API_KEY").ok())
    }

    pub fn cache(&self) -> Cache {
        Cache::new(
            Cache::default_dir(),
            Duration::from_secs(self.cache_ttl),
            !self.no_cache,
        )
    }
}

#[derive(Debug, Args)]
pub struct VulnsArgs {
    #[command(flatten)]
    pub scope: ScopeArgs,

    #[command(flatten)]
    pub mlab: MlabArgs,

    /// Hide findings below this severity.
    #[arg(long, value_enum, value_name = "SEVERITY")]
    pub min_severity: Option<VulnSeverity>,

    /// Only vulns in code that is loaded in memory.
    #[arg(long)]
    pub only_loaded: bool,

    /// Only vulns in CISA / EU KEV (known exploited).
    #[arg(long)]
    pub kev_only: bool,

    /// OpenVEX statements to apply: a file or a directory of them (e.g. a
    /// clone of github.com/docker-hardened-images/advisories, `vex/`).
    /// Findings stated `not_affected` or `fixed` are dropped.
    #[arg(long, value_name = "PATH")]
    pub vex: Option<PathBuf>,
}

pub async fn inventory(
    kubeconfig: Option<PathBuf>,
    engine: Option<Engine>,
    args: InventoryArgs,
) -> Result<()> {
    let (node, images) = collect(kubeconfig, engine.as_ref(), &args.scope).await?;
    if let Some(dir) = &args.sbom {
        for inv in images.iter().filter(|i| !i.containers.is_empty()) {
            let path = k3sec_inventory::sbom::write(dir, inv)?;
            tracing::info!(image = %inv.image, path = %path.display(), "wrote SBOM");
        }
    }
    let out = match args.scope.output {
        OutputFormat::Pretty => render::inventory_pretty(node.as_ref(), &images, color()),
        OutputFormat::Json => {
            serde_json::to_string_pretty(&render::inventory_json(node.as_ref(), &images))? + "\n"
        }
    };
    print(&out)
}

pub async fn vulns(
    kubeconfig: Option<PathBuf>,
    engine: Option<Engine>,
    args: VulnsArgs,
) -> Result<()> {
    let client = args.mlab.client()?;
    let vex = args.vex.as_deref().map(Vex::load).transpose()?;
    let progress = Progress::start(
        args.scope.output == OutputFormat::Pretty,
        "inventorying running containers (packages, loaded files)…",
    );
    let (node, mut images) = collect(kubeconfig, engine.as_ref(), &args.scope).await?;
    if let Some(n) = &node {
        images.push(node_inventory(n, args.scope.match_kernel));
    }
    progress.set(&format!(
        "matching {} images against vuln.mlab.sh…",
        images.len()
    ));
    let mut vulns = match_images(&client, &args.mlab.cache(), &images).await;
    progress.done().await;
    for (inv, v) in images.iter_mut().zip(vulns.iter_mut()) {
        match &vex {
            Some(vex) => {
                let n = vex.apply(inv, v);
                if n > 0 {
                    inv.warnings.push(format!(
                        "{n} findings dropped by VEX (not_affected / fixed)"
                    ));
                }
            }
            None if is_hardened_image(inv) => inv.warnings.push(
                "Docker Hardened Image: its VEX is not applied (--vex <advisories/vex>)".into(),
            ),
            None => {}
        }
    }
    let results: Vec<_> = images.iter().zip(vulns.iter()).collect();
    let filter = Filter {
        min_severity: args.min_severity,
        only_loaded: args.only_loaded,
        kev_only: args.kev_only,
    };
    let out = match args.scope.output {
        OutputFormat::Pretty => render::vulns_pretty(node.as_ref(), &results, &filter, color()),
        OutputFormat::Json => {
            serde_json::to_string_pretty(&render::vulns_json(node.as_ref(), &results, &filter))?
                + "\n"
        }
    };
    print(&out)
}

/// List this node's containers, then inventory each image once.
async fn collect(
    kubeconfig: Option<PathBuf>,
    engine: Option<&Engine>,
    scope: &ScopeArgs,
) -> Result<(Option<NodeVersions>, Vec<ImageInventory>)> {
    // Local and cheap: fail on missing privileges before touching the cluster.
    check_root_access()?;
    // A Docker / Podman host has no node stack to match (kubelet, containerd version).
    let (node, containers) = if let Some(engine) = engine {
        (None, engine.list()?)
    } else {
        cluster_containers(kubeconfig, scope).await?
    };

    let total = containers.len();
    let images = tokio::task::spawn_blocking(move || {
        let pids = pids_by_container();
        tracing::debug!(containers_with_pids = pids.len(), "scanned /proc");
        group_by_image(containers)
            .into_iter()
            .filter_map(|group| scan_image(group, &pids, &LangLimits::default()))
            .map(|s| s.inventory)
            .collect::<Vec<_>>()
    })
    .await
    .context("inventory task failed")?;
    let local: usize = images.iter().map(|i| i.containers.len()).sum();
    tracing::info!(
        images = images.len(),
        containers = local,
        skipped = total - local.min(total),
        "inventoried running containers (skipped = no process on this host)"
    );
    Ok((node, images))
}

/// This node's pod containers and node stack, from the Kubernetes API.
async fn cluster_containers(
    kubeconfig: Option<PathBuf>,
    scope: &ScopeArgs,
) -> Result<(Option<NodeVersions>, Vec<PodContainer>)> {
    let client = build_client(kubeconfig.as_deref()).await?;
    let required = [Perm::new("list", "pods", scope.namespace.as_deref())];
    let optional = [
        Perm::new("get", "nodes", None),
        Perm::new("list", "nodes", None),
    ];
    preflight(&client, &required, &optional).await?;

    let node_name = scope
        .node
        .clone()
        .or_else(|| std::env::var("NODE_NAME").ok());
    let containers =
        list_node_containers(&client, node_name.as_deref(), scope.namespace.as_deref()).await?;
    let node = match node_versions(&client, node_name.as_deref()).await {
        Ok(n) => Some(n),
        Err(e) => {
            tracing::warn!("node versions unavailable, node stack not matched: {e:#}");
            None
        }
    };
    Ok((node, containers))
}

fn color() -> bool {
    k3sec_core::tui::rich_stdout()
}

/// A one-line spinner on stderr while `vulns` works (stderr TTY only), so a
/// report redirected to a file stays clean. Cleared before the report prints.
struct Progress {
    msg: std::sync::Arc<std::sync::Mutex<Option<String>>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Progress {
    fn start(on: bool, msg: &str) -> Self {
        let msg = std::sync::Arc::new(std::sync::Mutex::new(Some(msg.to_string())));
        let shared = msg.clone();
        let task = (on
            && std::io::stderr().is_terminal()
            && std::env::var_os("NO_COLOR").is_none())
        .then(|| {
            tokio::spawn(async move {
                let started = std::time::Instant::now();
                let mut every = tokio::time::interval(Duration::from_millis(80));
                for frame in 0usize.. {
                    every.tick().await;
                    let Some(m) = shared.lock().unwrap_or_else(|e| e.into_inner()).clone() else {
                        break;
                    };
                    let spin = k3sec_core::tui::SPINNER[frame % 10];
                    eprint!(
                        "\r\x1b[2K \x1b[32m{spin}\x1b[0m {m} \x1b[2m{:.1}s\x1b[0m",
                        started.elapsed().as_secs_f32()
                    );
                }
                eprint!("\r\x1b[2K");
            })
        });
        Self { msg, task }
    }

    fn set(&self, msg: &str) {
        *self.msg.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg.to_string());
    }

    async fn done(mut self) {
        *self.msg.lock().unwrap_or_else(|e| e.into_inner()) = None;
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
    }
}

fn print(s: &str) -> Result<()> {
    match std::io::stdout().lock().write_all(s.as_bytes()) {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => Err(e.into()),
        _ => Ok(()),
    }
}
