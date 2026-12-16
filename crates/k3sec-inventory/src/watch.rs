//! `watch --vulns`: inventory + match each new image in the background and
//! stream the results as `source: "vuln"` events.
//!
//! ```text
//! pod watch ──PodContainer──▶ VulnWatcher ──spawn──▶ scan + match (bounded) ──▶ sink
//! probe exec ──ExecObservation──▶ VulnWatcher: dormant → loaded ──────────────▶ sink
//! ```
//!
//! Each digest is inventoried once. With `--ebpf`, every exec of a binary
//! owned by a dormant package flips it to loaded and emits its vulns then:
//! the "it's running now" moment is the one worth alerting on.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::sync::{mpsc, Semaphore};
use tokio_util::sync::CancellationToken;

use k3sec_core::{EventSink, PodContainer};

use crate::cache::Cache;
use crate::events::{finding_event, summary_event};
use crate::inventory::{scan_image, ImageScan};
use crate::lang::LangLimits;
use crate::model::{ImageInventory, Reachability};
use crate::procfs::pids_by_container;
use crate::reach::mark_loaded;
use crate::rootfs::Rootfs;
use crate::vuln::{match_images, ImageVulns, VulnSource};

/// Let a just-started container map its libraries before the snapshot.
const SETTLE: Duration = Duration::from_secs(3);
const SCAN_ATTEMPTS: u32 = 3;
/// Images inventoried at once (each one reads a whole rootfs).
const MAX_PARALLEL_SCANS: usize = 2;
/// Images whose match failed (rate limit, API down) are matched again, all
/// in one batch.
const RETRY_EVERY: Duration = Duration::from_secs(5 * 60);

/// A process exec seen by the eBPF probe.
#[derive(Debug, Clone)]
pub struct ExecObservation {
    /// Full container runtime id.
    pub container_id: String,
    pub pid: u32,
    /// The exec'd path, as passed to `execve`.
    pub path: String,
}

impl ExecObservation {
    /// From an eBPF `exec` event of the stream, if it is one.
    pub fn from_event(ev: &k3sec_core::SecEvent) -> Option<Self> {
        if ev.source != k3sec_core::Source::Ebpf || ev.kind != "exec" {
            return None;
        }
        Some(Self {
            container_id: ev.payload["container_id"].as_str()?.to_string(),
            pid: ev.payload["pid"].as_u64()? as u32,
            path: ev.payload["path"].as_str()?.to_string(),
        })
    }
}

pub struct VulnWatcher {
    /// `None`: inventory only (mlab-agent mode, where matching happens in mlab).
    source: Option<Arc<dyn VulnSource>>,
    cache: Cache,
    limits: LangLimits,
    /// Receives every (re)inventoried image: first scan and loaded promotions.
    inventories: Option<mpsc::Sender<ImageInventory>>,
}

struct Tracked {
    scan: ImageScan,
    vulns: ImageVulns,
}

type Done = (String, Option<(ImageScan, ImageVulns)>);
type Retried = Vec<(String, ImageVulns)>;

impl VulnWatcher {
    pub fn new(source: Option<Arc<dyn VulnSource>>, cache: Cache, limits: LangLimits) -> Self {
        Self {
            source,
            cache,
            limits,
            inventories: None,
        }
    }

    /// Also publish each image inventory (best effort, never blocks).
    pub fn with_inventory_sink(mut self, tx: mpsc::Sender<ImageInventory>) -> Self {
        self.inventories = Some(tx);
        self
    }

    pub async fn run(
        self,
        mut containers: mpsc::Receiver<PodContainer>,
        mut execs: mpsc::Receiver<ExecObservation>,
        sink: EventSink,
        cancel: CancellationToken,
    ) -> Result<()> {
        let mut images: HashMap<String, Tracked> = HashMap::new();
        let mut by_container: HashMap<String, String> = HashMap::new();
        // Containers waiting on an in-flight scan of their image.
        let mut pending: HashMap<String, Vec<PodContainer>> = HashMap::new();
        let (done_tx, mut done_rx) = mpsc::channel::<Done>(16);
        let permits = Arc::new(Semaphore::new(MAX_PARALLEL_SCANS));
        let (retry_tx, mut retry_rx) = mpsc::channel::<Retried>(1);
        let mut retry_tick =
            tokio::time::interval_at(tokio::time::Instant::now() + RETRY_EVERY, RETRY_EVERY);
        let mut retrying = false;

        loop {
            tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                Some(c) = containers.recv() => {
                    let key = c.image_key().to_string();
                    if let Some(t) = images.get_mut(&key) {
                        by_container.insert(c.container_id.clone(), key);
                        t.scan.inventory.containers.push(c);
                    } else if let Some(waiting) = pending.get_mut(&key) {
                        waiting.push(c);
                    } else {
                        pending.insert(key.clone(), Vec::new());
                        tokio::spawn(scan_task(
                            key,
                            c,
                            self.source.clone(),
                            self.cache.clone(),
                            self.limits.clone(),
                            permits.clone(),
                            done_tx.clone(),
                        ));
                    }
                }
                Some((key, result)) = done_rx.recv() => {
                    let waiting = pending.remove(&key).unwrap_or_default();
                    let Some((mut scan, vulns)) = result else { continue };
                    scan.inventory.containers.extend(waiting);
                    for c in &scan.inventory.containers {
                        by_container.insert(c.container_id.clone(), key.clone());
                    }
                    let inv = &scan.inventory;
                    self.publish(inv);
                    let mut events = Vec::new();
                    if self.source.is_some() {
                        events.push(summary_event(inv, &vulns, Some(RETRY_EVERY)));
                        events.extend(
                            vulns.findings.iter()
                                .filter(|f| f.reachability == Reachability::Loaded)
                                .map(|f| finding_event(inv, f)),
                        );
                    }
                    for ev in events {
                        if sink.send(ev).await.is_err() {
                            return Ok(()); // printer gone
                        }
                    }
                    images.insert(key, Tracked { scan, vulns });
                }
                _ = retry_tick.tick(), if !retrying => {
                    let Some(src) = self.source.clone() else { continue };
                    let (keys, invs): (Vec<String>, Vec<ImageInventory>) = images
                        .iter()
                        .filter(|(_, t)| t.vulns.error.is_some())
                        .map(|(k, t)| (k.clone(), t.scan.inventory.clone()))
                        .unzip();
                    if keys.is_empty() {
                        continue;
                    }
                    retrying = true;
                    let (cache, tx) = (self.cache.clone(), retry_tx.clone());
                    tokio::spawn(async move {
                        let res = match_images(src.as_ref(), &cache, &invs).await;
                        let _ = tx.send(keys.into_iter().zip(res).collect()).await;
                    });
                }
                Some(results) = retry_rx.recv() => {
                    retrying = false;
                    for (key, mut vulns) in results {
                        let Some(t) = images.get_mut(&key) else { continue };
                        if vulns.error.is_some() {
                            continue; // still failing: said once already
                        }
                        // Packages execs promoted while the batch was out.
                        let inv = &t.scan.inventory;
                        for f in &mut vulns.findings {
                            if inv.packages.iter().any(|p| p.purl == f.purl && p.reachability == Reachability::Loaded) {
                                f.reachability = Reachability::Loaded;
                            }
                        }
                        let mut events = vec![summary_event(inv, &vulns, None)];
                        events.extend(
                            vulns.findings.iter()
                                .filter(|f| f.reachability == Reachability::Loaded)
                                .map(|f| finding_event(inv, f)),
                        );
                        t.vulns = vulns;
                        for ev in events {
                            if sink.send(ev).await.is_err() {
                                return Ok(());
                            }
                        }
                    }
                }
                Some(e) = execs.recv() => {
                    let Some(t) = by_container.get(&e.container_id).and_then(|k| images.get_mut(k)) else {
                        continue;
                    };
                    let (events, changed) = on_exec(t, &e);
                    if changed {
                        self.publish(&t.scan.inventory);
                    }
                    for ev in events {
                        if sink.send(ev).await.is_err() {
                            return Ok(());
                        }
                    }
                }
                else => return Ok(()),
            }
        }
    }
}

impl VulnWatcher {
    fn publish(&self, inv: &ImageInventory) {
        if let Some(tx) = &self.inventories {
            if tx.try_send(inv.clone()).is_err() {
                tracing::debug!("inventory sink full or closed; dropping update");
            }
        }
    }
}

/// Promote the packages owning the exec'd binary; events for their vulns,
/// and whether any package changed.
fn on_exec(t: &mut Tracked, e: &ExecObservation) -> (Vec<k3sec_core::SecEvent>, bool) {
    // The kernel's view of the binary (already canonical), else the argv path.
    let path = std::fs::read_link(format!("/proc/{}/exe", e.pid))
        .map(|p| {
            p.to_string_lossy()
                .trim_end_matches(" (deleted)")
                .to_string()
        })
        .unwrap_or_else(|_| e.path.clone());
    if !path.starts_with('/') {
        return (Vec::new(), false);
    }
    // A short exec is gone already: the image's root as inventoried resolves
    // the path the same way.
    let own = Rootfs::of_pid(e.pid);
    let fs = if std::fs::read_dir(own.root()).is_ok() {
        &own
    } else {
        &t.scan.rootfs
    };
    let inv = &mut t.scan.inventory;
    let changed = mark_loaded(&mut inv.packages, &t.scan.index, fs, [path.as_str()]);
    let mut events = Vec::new();
    for &i in &changed {
        let purl = &inv.packages[i].purl;
        for f in t.vulns.findings.iter_mut().filter(|f| &f.purl == purl) {
            f.reachability = Reachability::Loaded;
            events.push(finding_event(inv, f));
        }
    }
    let changed = !changed.is_empty();
    (events, changed)
}

async fn scan_task(
    key: String,
    first: PodContainer,
    source: Option<Arc<dyn VulnSource>>,
    cache: Cache,
    limits: LangLimits,
    permits: Arc<Semaphore>,
    done: mpsc::Sender<Done>,
) {
    let Ok(_permit) = permits.acquire_owned().await else {
        return;
    };
    tokio::time::sleep(SETTLE).await;
    let mut scan = None;
    for attempt in 1..=SCAN_ATTEMPTS {
        let c = first.clone();
        let limits = limits.clone();
        scan =
            tokio::task::spawn_blocking(move || scan_image(vec![c], &pids_by_container(), &limits))
                .await
                .ok()
                .flatten();
        if scan.is_some() || attempt == SCAN_ATTEMPTS {
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let result = match scan {
        Some(scan) => {
            let vulns = match &source {
                Some(src) => {
                    match_images(src.as_ref(), &cache, std::slice::from_ref(&scan.inventory))
                        .await
                        .pop()
                        .unwrap_or_default()
                }
                None => ImageVulns::default(),
            };
            Some((scan, vulns))
        }
        None => {
            tracing::debug!(image = %key, pod = %first.pod, "no local process for container; not inventoried");
            None
        }
    };
    let _ = done.send((key, result)).await;
}
