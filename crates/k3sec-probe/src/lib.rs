//! k3sec-probe, the eBPF runtime [`EventSource`].
//!
//! Observes what processes actually do inside containers, `execve`, outbound
//! `connect`, and writes to sensitive paths, straight from the kernel, then
//! enriches each event with the pod/namespace it came from and emits a
//! [`SecEvent`](k3sec_core::SecEvent).
//!
//! The real probe (aya + a BPF ring buffer) is Linux-only and gated behind the
//! `ebpf` cargo feature. This crate always *compiles*, on macOS, or without the
//! feature, [`EbpfSource::run`] returns a clear error instead of failing to
//! build, so the rest of the workspace stays buildable everywhere.

use std::sync::Arc;

use anyhow::Result;
use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

use k3sec_core::{ContainerResolver, EventSink, EventSource, ScanRequestSink};

#[cfg(all(target_os = "linux", feature = "ebpf"))]
mod linux;

/// A kind of kernel event the probe can emit.
///
/// The string forms (`exec`, `connect`, `file_write`) are exactly the
/// [`SecEvent::kind`](k3sec_core::SecEvent) values the probe produces, so
/// `--kind` filtering lines up 1:1 with what appears in the output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, clap::ValueEnum)]
#[clap(rename_all = "snake_case")]
pub enum ProbeKind {
    /// Process execution (`execve` / `execveat`).
    Exec,
    /// Outbound TCP connect (v4/v6).
    Connect,
    /// Write-open of a file under a sensitive path.
    FileWrite,
    /// A process ends. Only when asked for (`--kind exit`): it doubles the
    /// volume of exec.
    Exit,
    /// Read-open of a credential (service account token, SSH or cloud keys).
    SecretRead,
    /// A container-escape primitive: a cgroup `release_agent` or
    /// `core_pattern` write, a connect to the container runtime's socket, a
    /// host device or cgroup mount.
    Escape,
    /// A non-root process becomes root (setuid binary, setuid call).
    Privesc,
    /// A TCP socket starts listening.
    Listen,
    /// An inbound TCP connection accepted. Only when asked for: a server
    /// accepts all day.
    Accept,
    /// A DNS query, with its name.
    Dns,
    /// A UDP datagram sent, DNS aside. Only when asked for.
    Udp,
}

/// Kinds reported only when `--kind` names them: too frequent otherwise.
const OPT_IN: [ProbeKind; 3] = [ProbeKind::Exit, ProbeKind::Accept, ProbeKind::Udp];

impl ProbeKind {
    /// The canonical `SecEvent.kind` string for this event kind.
    pub fn as_str(self) -> &'static str {
        match self {
            ProbeKind::Exec => "exec",
            ProbeKind::Connect => "connect",
            ProbeKind::FileWrite => "file_write",
            ProbeKind::Exit => "exit",
            ProbeKind::SecretRead => "secret_read",
            ProbeKind::Escape => "escape",
            ProbeKind::Privesc => "privesc",
            ProbeKind::Listen => "listen",
            ProbeKind::Accept => "accept",
            ProbeKind::Dns => "dns",
            ProbeKind::Udp => "udp",
        }
    }
}

/// Which [`ProbeKind`]s to emit. An empty filter means "all kinds".
#[derive(Debug, Clone, Default)]
pub struct KindFilter {
    kinds: Vec<ProbeKind>,
}

impl KindFilter {
    /// Build a filter from an explicit list. Empty ⇒ all kinds allowed.
    pub fn new(kinds: Vec<ProbeKind>) -> Self {
        Self { kinds }
    }

    /// Whether `kind` should be emitted. `exit`, `accept`, `udp` only when listed.
    pub fn allows(&self, kind: ProbeKind) -> bool {
        self.kinds.contains(&kind) || (self.kinds.is_empty() && !OPT_IN.contains(&kind))
    }

    /// True when no kind is filtered out.
    pub fn allows_all(&self) -> bool {
        self.kinds.is_empty()
    }
}

/// Event kinds this node's kernel refused when the probe loaded (verifier,
/// an inlined function), with why: they are not monitored here.
static UNAVAILABLE: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// The kinds the loaded probe runs without, e.g. `dns/udp (…)`; empty when
/// complete, or not loaded.
pub fn unavailable() -> Vec<String> {
    UNAVAILABLE.lock().map(|v| v.clone()).unwrap_or_default()
}

#[cfg_attr(not(all(target_os = "linux", feature = "ebpf")), allow(dead_code))]
fn set_unavailable(kinds: Vec<String>) {
    if let Ok(mut v) = UNAVAILABLE.lock() {
        *v = kinds;
    }
}

/// A load error's telling line, for a status: the verifier's refusal ("program
/// of this type cannot use helper …"), not its whole log.
#[cfg_attr(not(all(target_os = "linux", feature = "ebpf")), allow(dead_code))]
fn short_reason(err: &str) -> String {
    let line = err
        .lines()
        .rev()
        .find(|l| {
            l.contains("cannot use helper") || l.contains("not found") || l.contains("invalid")
        })
        .or_else(|| err.lines().next())
        .unwrap_or_default();
    line.chars().take(120).collect()
}

/// Runtime configuration for the eBPF probe.
#[derive(Debug, Clone, Default)]
pub struct ProbeConfig {
    /// Which kinds of kernel events to surface.
    pub kinds: KindFilter,
}

/// A connect that never leaves the pod: to `0.0.0.0`, `::` or loopback (health
/// checks, such as CoreDNS probing itself every second). Not reported.
pub fn is_local_destination(ip: std::net::IpAddr) -> bool {
    let ip = match ip {
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, std::net::IpAddr::V4),
        v4 => v4,
    };
    ip.is_unspecified() || ip.is_loopback()
}

/// Container ids that stayed unknown to the pod watch after a wait: not pods
/// (the node's own containers, a runtime's sandbox). Their next events go out
/// at once instead of waiting again, until the entry is `ttl` old.
#[derive(Debug)]
pub struct NotPods {
    ttl: std::time::Duration,
    seen: std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>,
}

impl NotPods {
    pub fn new(ttl: std::time::Duration) -> Self {
        Self {
            ttl,
            seen: Default::default(),
        }
    }

    pub fn contains(&self, id: &str) -> bool {
        let seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        seen.get(id).is_some_and(|at| at.elapsed() < self.ttl)
    }

    pub fn insert(&self, id: &str) {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        // shortcut: wholesale reset instead of expiry, bounded by containers per node
        if seen.len() >= 4096 {
            seen.clear();
        }
        seen.insert(id.to_string(), std::time::Instant::now());
    }
}

/// The eBPF [`EventSource`]. See the module docs for platform/feature gating.
pub struct EbpfSource {
    config: ProbeConfig,
    resolver: Arc<dyn ContainerResolver>,
    scan_tx: Option<ScanRequestSink>,
}

impl EbpfSource {
    /// `resolver` attaches pod/namespace context to each kernel event.
    /// `scan_tx`, if set, receives scan requests for exec/file_write events
    /// (wired to the YARA engine); `None` disables scanning.
    pub fn new(
        config: ProbeConfig,
        resolver: Arc<dyn ContainerResolver>,
        scan_tx: Option<ScanRequestSink>,
    ) -> Self {
        Self {
            config,
            resolver,
            scan_tx,
        }
    }
}

#[async_trait]
impl EventSource for EbpfSource {
    fn name(&self) -> &'static str {
        "ebpf"
    }

    async fn run(self: Box<Self>, sink: EventSink, cancel: CancellationToken) -> Result<()> {
        run_probe(self.config, self.resolver, self.scan_tx, sink, cancel).await
    }
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
async fn run_probe(
    config: ProbeConfig,
    resolver: Arc<dyn ContainerResolver>,
    scan_tx: Option<ScanRequestSink>,
    sink: EventSink,
    cancel: CancellationToken,
) -> Result<()> {
    linux::run(config, resolver, scan_tx, sink, cancel).await
}

#[cfg(not(all(target_os = "linux", feature = "ebpf")))]
async fn run_probe(
    _config: ProbeConfig,
    _resolver: Arc<dyn ContainerResolver>,
    _scan_tx: Option<ScanRequestSink>,
    _sink: EventSink,
    _cancel: CancellationToken,
) -> Result<()> {
    anyhow::bail!(
        "eBPF probe unavailable: this binary was built without eBPF support. \
         Build on Linux with `--features ebpf`, and run as root (or with CAP_BPF+CAP_PERFMON)."
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn short_reason_keeps_the_verifier_line() {
        let log = "0: (bf) r6 = r1\n1: (85) call bpf_get_current_pid_tgid#14\nprogram of this type cannot use helper bpf_get_current_pid_tgid#14\nverification time 12 usec";
        assert_eq!(
            super::short_reason(log),
            "program of this type cannot use helper bpf_get_current_pid_tgid#14"
        );
        assert_eq!(super::short_reason("symbol not found"), "symbol not found");
    }

    use super::*;

    #[test]
    fn empty_filter_allows_everything() {
        let f = KindFilter::default();
        assert!(f.allows_all());
        assert!(f.allows(ProbeKind::Exec));
        assert!(f.allows(ProbeKind::Connect));
        assert!(f.allows(ProbeKind::FileWrite));
        assert!(!f.allows(ProbeKind::Exit), "exit only when asked for");
        assert!(KindFilter::new(vec![ProbeKind::Exit]).allows(ProbeKind::Exit));
        assert!(f.allows(ProbeKind::Dns) && f.allows(ProbeKind::Listen));
        assert!(!f.allows(ProbeKind::Accept) && !f.allows(ProbeKind::Udp));
    }

    #[test]
    fn explicit_filter_restricts() {
        let f = KindFilter::new(vec![ProbeKind::Exec, ProbeKind::Connect]);
        assert!(!f.allows_all());
        assert!(f.allows(ProbeKind::Exec));
        assert!(f.allows(ProbeKind::Connect));
        assert!(!f.allows(ProbeKind::FileWrite));
    }

    #[test]
    fn local_destinations() {
        for ip in [
            "0.0.0.0",
            "127.0.0.1",
            "127.8.9.10",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:0.0.0.0",
        ] {
            assert!(is_local_destination(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "10.43.208.249",
            "1.1.1.1",
            "2606:4700::1111",
            "::ffff:10.0.0.1",
        ] {
            assert!(!is_local_destination(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn not_pods_expire() {
        let n = NotPods::new(std::time::Duration::from_secs(60));
        assert!(!n.contains("abc"));
        n.insert("abc");
        assert!(n.contains("abc"));
        let short = NotPods::new(std::time::Duration::ZERO);
        short.insert("abc");
        assert!(!short.contains("abc"), "expired");
    }

    #[test]
    fn kind_strings_match_secevent_contract() {
        assert_eq!(ProbeKind::Exec.as_str(), "exec");
        assert_eq!(ProbeKind::Connect.as_str(), "connect");
        assert_eq!(ProbeKind::FileWrite.as_str(), "file_write");
    }
}
