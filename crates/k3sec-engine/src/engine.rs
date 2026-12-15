//! The detection engine: async dispatch + a bounded pool of scan workers.
//!
//! Scanning must never sit on the probe's critical path, so the flow is:
//!
//! ```text
//! probe ──ScanRequest──▶ dispatcher ──▶ [bounded queue] ──▶ worker threads ──▶ sink
//! ```
//!
//! * The dispatcher (async) forwards `exec` scans immediately and debounces
//!   `file_write` scans (coalescing rapid writes to the same file).
//! * Workers are OS threads (scanning is CPU-bound and `yara_x::Scanner` is not
//!   `Send`), each owning one `Scanner` over the shared compiled rules.
//! * Reading the artifact is best-effort: too-big → skip, vanished pid → skip,
//!   any error → skip. A worker never panics on artifact data.

use std::collections::HashMap;
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::sync::mpsc;
use tokio::time::{interval, Instant};
use tokio_util::sync::CancellationToken;
use yara_x::{Rules, Scanner};

use k3sec_core::{EventSink, ScanRequest, ScanTrigger};

use crate::detection::{detection_event, scan_bytes};
use crate::rules::RuleSet;
use crate::EngineConfig;

/// Scan outcome counters, logged on shutdown.
#[derive(Default)]
struct ScanStats {
    /// Already found clean, not read again.
    cached: AtomicU64,
    scanned: AtomicU64,
    hits: AtomicU64,
    clean: AtomicU64,
    too_big: AtomicU64,
    gone: AtomicU64,
    errors: AtomicU64,
}

/// Identity of a file: device, inode, size, mtime.
type FileKey = (u64, u64, u64, i64);

/// Files a scan found clean, by identity: an exec storm of one binary is read
/// and scanned once. A changed file has another identity; a file that matched
/// is never remembered, so every exec of it is reported.
#[derive(Default)]
struct CleanFiles(std::sync::Mutex<std::collections::HashSet<FileKey>>);

impl CleanFiles {
    fn key(meta: &std::fs::Metadata) -> FileKey {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino(), meta.len(), meta.mtime())
    }

    fn contains(&self, key: &FileKey) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(key)
    }

    fn insert(&self, key: FileKey) {
        let mut set = self.0.lock().unwrap_or_else(|e| e.into_inner());
        // shortcut: wholesale reset instead of LRU, fine for a node's binaries
        if set.len() >= 16_384 {
            set.clear();
        }
        set.insert(key);
    }
}

/// The compiled ruleset plus scan configuration.
pub struct DetectionEngine {
    ruleset: RuleSet,
    config: EngineConfig,
}

impl DetectionEngine {
    /// Compile the ruleset (fail-fast) and prepare the engine.
    pub fn compile(rules_path: &Path, config: EngineConfig) -> Result<Self> {
        let ruleset = RuleSet::compile(rules_path)?;
        tracing::info!(
            rules = ruleset.rule_count(),
            files = ruleset.file_count(),
            workers = config.workers,
            "compiled YARA ruleset",
        );
        Ok(Self { ruleset, config })
    }

    pub fn rule_count(&self) -> usize {
        self.ruleset.rule_count()
    }

    /// Drain scan requests until `cancel`, scanning on the worker pool and
    /// emitting detection events into `sink`.
    pub async fn run(
        self,
        mut scan_rx: mpsc::Receiver<ScanRequest>,
        sink: EventSink,
        cancel: CancellationToken,
    ) -> Result<()> {
        let stats = Arc::new(ScanStats::default());
        let clean_files = Arc::new(CleanFiles::default());
        let (work_tx, work_rx) = flume::bounded::<ScanRequest>(self.config.workers * 4);

        // Worker threads, each with its own Scanner over the shared rules.
        let mut workers = Vec::with_capacity(self.config.workers);
        for _ in 0..self.config.workers {
            let rules = self.ruleset.rules();
            let rx = work_rx.clone();
            let sink = sink.clone();
            let stats = stats.clone();
            let clean_files = clean_files.clone();
            let max = self.config.max_scan_size;
            workers.push(std::thread::spawn(move || {
                worker_loop(rules, rx, sink, stats, &clean_files, max)
            }));
        }
        drop(work_rx);

        // Dispatch: exec immediately, file_write debounced.
        let debounce = self.config.debounce;
        let mut pending: HashMap<String, (Instant, ScanRequest)> = HashMap::new();
        let mut ticker = interval((debounce / 2).max(Duration::from_millis(50)));

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                maybe = scan_rx.recv() => match maybe {
                    Some(req) => match req.trigger {
                        ScanTrigger::Exec => {
                            if work_tx.send_async(req).await.is_err() {
                                break;
                            }
                        }
                        ScanTrigger::FileWrite | ScanTrigger::Memory => {
                            pending.insert(debounce_key(&req), (Instant::now(), req));
                        }
                    },
                    None => break, // probe gone
                },
                _ = ticker.tick() => {
                    let now = Instant::now();
                    let due: Vec<String> = pending
                        .iter()
                        .filter(|(_, (t, _))| now.duration_since(*t) >= debounce)
                        .map(|(k, _)| k.clone())
                        .collect();
                    for k in due {
                        if let Some((_, req)) = pending.remove(&k) {
                            if work_tx.send_async(req).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }

        // Flush whatever is still pending, then let workers finish and join.
        for (_, (_, req)) in pending.drain() {
            let _ = work_tx.send_async(req).await;
        }
        drop(work_tx);
        for w in workers {
            let _ = w.join();
        }
        report_stats(&stats);
        Ok(())
    }
}

fn worker_loop(
    rules: Arc<Rules>,
    rx: flume::Receiver<ScanRequest>,
    sink: EventSink,
    stats: Arc<ScanStats>,
    clean_files: &CleanFiles,
    max_scan_size: u64,
) {
    let siblings = Siblings::default();
    // Reused across every job on this thread, rules are never recompiled.
    let mut scanner = Scanner::new(&rules);

    while let Ok(req) = rx.recv() {
        if req.trigger == ScanTrigger::Memory {
            match read_memory(req.pid, max_scan_size) {
                Ok((bytes, regions)) if !bytes.is_empty() => {
                    stats.scanned.fetch_add(1, Ordering::Relaxed);
                    let hits = scan_bytes(&mut scanner, &bytes);
                    if hits.is_empty() {
                        stats.clean.fetch_add(1, Ordering::Relaxed);
                    } else {
                        stats.hits.fetch_add(1, Ordering::Relaxed);
                        let shown = format!("the memory of pid {} ({regions} regions)", req.pid);
                        if sink
                            .blocking_send(detection_event(&hits, &req, &shown))
                            .is_err()
                        {
                            break;
                        }
                    }
                }
                Ok(_) => {}
                Err(_) => {
                    stats.gone.fetch_add(1, Ordering::Relaxed);
                }
            }
            continue;
        }
        let Some(mut artifact) = artifact_path(&req) else {
            continue;
        };
        let mut shown = artifact.to_string_lossy().into_owned();
        let mut meta = std::fs::metadata(&artifact);
        if matches!(&meta, Err(e) if e.kind() == ErrorKind::NotFound) {
            // The process is gone (a short exec): the same file through the
            // root of a live process of its container.
            if let Some(path) = sibling_path(&req, &siblings) {
                meta = std::fs::metadata(&path);
                artifact = path;
                shown = req.path.clone().unwrap_or_default();
            }
        }
        let key = match meta {
            Ok(meta) => Some(CleanFiles::key(&meta)),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                tracing::debug!(artifact = %artifact.display(), path = ?req.path, container = ?req.container_id, "artifact gone");
                stats.gone.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            Err(_) => None,
        };
        if key.as_ref().is_some_and(|k| clean_files.contains(k)) {
            stats.cached.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        match read_capped(&artifact, max_scan_size) {
            Ok(Some(bytes)) => {
                stats.scanned.fetch_add(1, Ordering::Relaxed);
                let hits = scan_bytes(&mut scanner, &bytes);
                if hits.is_empty() {
                    stats.clean.fetch_add(1, Ordering::Relaxed);
                    if let Some(key) = key {
                        clean_files.insert(key);
                    }
                } else {
                    stats.hits.fetch_add(1, Ordering::Relaxed);
                    let ev = detection_event(&hits, &req, &shown);
                    if sink.blocking_send(ev).is_err() {
                        break; // printer gone
                    }
                }
            }
            Ok(None) => {
                stats.too_big.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                // Process/file vanished before we could read it, expected race.
                tracing::debug!(artifact = %artifact.display(), "artifact gone before it was read");
                stats.gone.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                stats.errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// A live process per container, to reach a gone process's files.
type Siblings = std::sync::Mutex<HashMap<String, u32>>;

/// `req.path` (absolute) through the root of a live process of its container.
fn sibling_path(req: &ScanRequest, siblings: &Siblings) -> Option<PathBuf> {
    let id = req.container_id.as_deref()?;
    sibling_path_by(req, siblings, |pid| {
        k3sec_core::container_id_of_pid(pid).as_deref() == Some(id)
    })
}

/// [`sibling_path`], `alive(pid)` saying a pid is a live process of the container.
fn sibling_path_by(
    req: &ScanRequest,
    siblings: &Siblings,
    alive: impl Fn(u32) -> bool,
) -> Option<PathBuf> {
    let path = req.path.as_deref().filter(|p| p.starts_with('/'))?;
    let id = req.container_id.as_deref()?;
    let mut known = siblings.lock().unwrap_or_else(|e| e.into_inner());
    let pid = match known.get(id).copied().filter(|&p| alive(p)) {
        Some(pid) => pid,
        None => {
            let pid = std::fs::read_dir("/proc")
                .ok()?
                .flatten()
                .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
                .find(|&p| alive(p))?;
            known.insert(id.to_string(), pid);
            pid
        }
    };
    Some(PathBuf::from(format!("/proc/{pid}/root{path}")))
}

/// Host-visible path of the artifact to scan, inside the container's mount ns.
fn artifact_path(req: &ScanRequest) -> Option<PathBuf> {
    match req.trigger {
        // The executed binary, readable even if unlinked, while the pid lives.
        ScanTrigger::Exec => Some(PathBuf::from(format!("/proc/{}/exe", req.pid))),
        // The written file, resolved within the container's root.
        ScanTrigger::FileWrite => {
            let path = req.path.as_ref()?;
            let rel = path.trim_start_matches('/');
            Some(PathBuf::from(format!("/proc/{}/root/{rel}", req.pid)))
        }
        ScanTrigger::Memory => None,
    }
}

/// The regions of `maps` worth a memory scan: executable anonymous memory
/// (JIT, injected or unpacked code) and anything a memfd or a deleted file
/// backs (a fileless binary's code and data). `(start, end)`.
fn memory_regions(maps: &str) -> Vec<(u64, u64)> {
    maps.lines()
        .filter_map(|line| {
            let mut f = line.splitn(6, ' ');
            let (range, perms) = (f.next()?, f.next()?);
            let path = f.nth(3).map(str::trim_start).unwrap_or("");
            let fileless = path.starts_with("/memfd:") || path.ends_with(" (deleted)");
            let anon_exec = perms.contains('x')
                && (path.is_empty()
                    || (path.starts_with('[')
                        && !matches!(path, "[vdso]" | "[vsyscall]" | "[vvar]")));
            if !(fileless || anon_exec) || !perms.starts_with('r') {
                return None;
            }
            let (a, b) = range.split_once('-')?;
            Some((
                u64::from_str_radix(a, 16).ok()?,
                u64::from_str_radix(b, 16).ok()?,
            ))
        })
        .collect()
}

/// Those regions' bytes, `max` in all, and how many regions were read.
fn read_memory(pid: u32, max: u64) -> std::io::Result<(Vec<u8>, usize)> {
    use std::os::unix::fs::FileExt;
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps"))?;
    let mem = File::open(format!("/proc/{pid}/mem"))?;
    let (mut out, mut read) = (Vec::new(), 0);
    for (start, end) in memory_regions(&maps) {
        let room = max.saturating_sub(out.len() as u64);
        let len = (end - start).min(room) as usize;
        if len == 0 {
            break;
        }
        let mut buf = vec![0u8; len];
        // A region unmapped meanwhile, or a guard page: skipped.
        if let Ok(n) = mem.read_at(&mut buf, start) {
            buf.truncate(n);
            out.extend_from_slice(&buf);
            read += 1;
        }
    }
    Ok((out, read))
}

/// Read up to `max` bytes; `Ok(None)` if the artifact exceeds the cap.
fn read_capped(path: &Path, max: u64) -> std::io::Result<Option<Vec<u8>>> {
    let mut file = File::open(path)?;
    if let Ok(meta) = file.metadata() {
        if meta.len() > max {
            return Ok(None);
        }
    }
    let mut buf = Vec::new();
    file.by_ref().take(max + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        return Ok(None);
    }
    Ok(Some(buf))
}

/// Debounce key: coalesce rapid writes to the same file within one container.
fn debounce_key(req: &ScanRequest) -> String {
    let scope = req
        .container
        .as_ref()
        .map(|c| format!("{}/{}", c.namespace, c.pod))
        .unwrap_or_else(|| format!("pid{}", req.pid));
    let what = match req.trigger {
        ScanTrigger::Memory => format!("mem:{}", req.pid),
        _ => req.path.clone().unwrap_or_default(),
    };
    format!("{scope}:{what}")
}

fn report_stats(stats: &ScanStats) {
    tracing::info!(
        cached = stats.cached.load(Ordering::Relaxed),
        scanned = stats.scanned.load(Ordering::Relaxed),
        hits = stats.hits.load(Ordering::Relaxed),
        clean = stats.clean.load(Ordering::Relaxed),
        too_big = stats.too_big.load(Ordering::Relaxed),
        gone = stats.gone.load(Ordering::Relaxed),
        errors = stats.errors.load(Ordering::Relaxed),
        "YARA engine scan counters",
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use k3sec_core::ScanTrigger;

    fn req(trigger: ScanTrigger, pid: u32, path: Option<&str>) -> ScanRequest {
        ScanRequest {
            trigger,
            pid,
            path: path.map(String::from),
            container_id: None,
            container: None,
            comm: "x".into(),
        }
    }

    // Reads /proc/<pid>/root (Linux only).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_gone_process_is_read_through_a_live_one_of_its_container() {
        // This test process stands for the container's live process.
        let me = std::process::id();
        let mut r = req(ScanTrigger::Exec, u32::MAX, Some("/bin/sh"));
        r.container_id = Some("c1".into());
        let siblings = Siblings::default();
        let path = sibling_path_by(&r, &siblings, |p| p == me).expect("a live process");
        assert_eq!(path, PathBuf::from(format!("/proc/{me}/root/bin/sh")));
        assert_eq!(siblings.lock().unwrap().get("c1"), Some(&me), "remembered");
        assert!(sibling_path_by(&r, &Siblings::default(), |_| false).is_none());
        r.path = Some("relative/bin".into());
        assert!(
            sibling_path_by(&r, &siblings, |p| p == me).is_none(),
            "relative: no guess"
        );
    }

    #[test]
    fn exec_artifact_is_proc_exe() {
        let p = artifact_path(&req(ScanTrigger::Exec, 42, None)).unwrap();
        assert_eq!(p, PathBuf::from("/proc/42/exe"));
    }

    #[test]
    fn file_write_artifact_is_under_proc_root() {
        let p = artifact_path(&req(ScanTrigger::FileWrite, 42, Some("/etc/passwd"))).unwrap();
        assert_eq!(p, PathBuf::from("/proc/42/root/etc/passwd"));
    }

    #[test]
    fn a_changed_file_is_not_the_cached_one() {
        let p = std::env::temp_dir().join(format!("k3sec-clean-{}", std::process::id()));
        std::fs::write(&p, b"clean").unwrap();
        let cache = CleanFiles::default();
        let before = CleanFiles::key(&std::fs::metadata(&p).unwrap());
        cache.insert(before);
        assert!(cache.contains(&CleanFiles::key(&std::fs::metadata(&p).unwrap())));
        std::fs::write(&p, b"now with a payload").unwrap();
        let after = CleanFiles::key(&std::fs::metadata(&p).unwrap());
        assert_ne!(before, after);
        assert!(!cache.contains(&after), "rewritten: scanned again");
        std::fs::remove_file(&p).unwrap();
    }

    #[test]
    fn read_capped_rejects_oversized() {
        let dir = std::env::temp_dir().join(format!("k3sec-cap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("big.bin");
        std::fs::write(&f, vec![0u8; 100]).unwrap();
        assert!(read_capped(&f, 10).unwrap().is_none());
        assert_eq!(read_capped(&f, 1000).unwrap().unwrap().len(), 100);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn read_capped_missing_file_is_not_found() {
        let err = read_capped(Path::new("/proc/nonexistent-pid-999999/exe"), 1024).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn memory_regions_are_fileless_or_anonymous_code() {
        let maps = "\
55d0c0000000-55d0c0021000 r-xp 00000000 08:01 123 /usr/bin/python3.12
7f0000000000-7f0000001000 r-xp 00000000 00:01 9 /memfd:payload (deleted)
7f0000001000-7f0000002000 r--p 00001000 00:01 9 /memfd:payload (deleted)
7f0000100000-7f0000110000 rwxp 00000000 00:00 0
7f0000200000-7f0000210000 rw-p 00000000 00:00 0
7ffd00000000-7ffd00002000 r-xp 00000000 00:00 0                          [vdso]
7f0000300000-7f0000301000 ---p 00000000 00:00 0
";
        assert_eq!(
            memory_regions(maps),
            [
                (0x7f0000000000, 0x7f0000001000),
                (0x7f0000001000, 0x7f0000002000),
                (0x7f0000100000, 0x7f0000110000)
            ]
        );
    }

    // Reads /proc/<pid>/maps and mem (Linux only).
    #[cfg(target_os = "linux")]
    #[test]
    fn own_memory_is_readable() {
        let (bytes, regions) = read_memory(std::process::id(), 1 << 20).unwrap();
        assert!(bytes.len() <= 1 << 20);
        let _ = regions; // a test binary may map no anonymous code at all
    }
}
