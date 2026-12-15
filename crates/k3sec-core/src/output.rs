//! Rendering of [`SecEvent`]s to the terminal.
//!
//! Two formats:
//! * [`OutputFormat::Pretty`], human-readable, colored, one line per event.
//! * [`OutputFormat::Json`]  , NDJSON, one event per line, stable schema.
//!
//! A single [`Printer`] owns stdout so that concurrent producers (the events
//! watch and each pod-log task) never interleave a half-written line. All
//! writes go through one `emit` call holding the stdout lock for its duration.

use std::collections::VecDeque;
use std::io::Write;
use std::sync::Mutex;
use std::time::Instant;

use chrono::{DateTime, Utc};
use owo_colors::OwoColorize;

use crate::event::{SecEvent, Severity, Source};
use crate::tui::{self, Tone};

/// Output format selected on the CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum, Default)]
#[clap(rename_all = "lowercase")]
pub enum OutputFormat {
    /// Colored, human-readable single-line output.
    #[default]
    Pretty,
    /// JSON: one event per line (NDJSON) for streams, one document for reports.
    Json,
}

/// Serializes events to stdout in the chosen [`OutputFormat`].
pub struct Printer {
    format: OutputFormat,
    color: bool,
    /// Live TTY renderer (aligned columns, grouping, status line). `None` for
    /// JSON and for plain output (pipe, `NO_COLOR`), which stay unchanged.
    live: Option<Mutex<Live>>,
}

/// State of a watched source, shown in the live status line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceState {
    Starting,
    Running,
    Failed,
    Stopped,
}

impl Printer {
    /// Build a printer. Color is enabled only for pretty output on a real TTY
    /// and when `NO_COLOR` is unset (see <https://no-color.org>).
    pub fn new(format: OutputFormat) -> Self {
        let color = matches!(format, OutputFormat::Pretty) && tui::rich_stdout();
        let live =
            (color && std::env::var_os("K3SEC_CLASSIC").is_none()).then(|| Mutex::new(Live::new()));
        Self {
            format,
            color,
            live,
        }
    }

    /// Whether the live renderer (and so [`Printer::tick`]) is active.
    pub fn is_live(&self) -> bool {
        self.live.is_some()
    }

    /// Advance the spinner and redraw the status line (call every ~100 ms).
    pub fn tick(&self) {
        if let Some(live) = &self.live {
            let mut l = live.lock().unwrap_or_else(|e| e.into_inner());
            l.frame = l.frame.wrapping_add(1);
            let out = l.redraw_status();
            write_out(&out);
        }
    }

    /// Record a source's state for the status line.
    pub fn source_state(&self, name: &str, state: SourceState) {
        if let Some(live) = &self.live {
            let mut l = live.lock().unwrap_or_else(|e| e.into_inner());
            match l.sources.iter_mut().find(|(n, _)| n == name) {
                Some((_, s)) => *s = state,
                None => l.sources.push((name.to_string(), state)),
            }
            let out = l.redraw_status();
            write_out(&out);
        }
    }

    /// Replace the status line with a one-line summary (on shutdown).
    pub fn finish(&self) {
        if let Some(live) = &self.live {
            let l = live.lock().unwrap_or_else(|e| e.into_inner());
            write_out(&format!("\r\x1b[2K{}\n", l.summary()));
        }
    }

    /// Render `event` to stdout followed by a newline.
    ///
    /// A broken pipe (e.g. `k3sec watch | head`) is swallowed so the process
    /// exits cleanly instead of panicking on a closed downstream reader.
    pub fn emit(&self, event: &SecEvent) {
        if let Some(live) = &self.live {
            let mut l = live.lock().unwrap_or_else(|e| e.into_inner());
            let out = l.emit(event);
            write_out(&out);
            return;
        }
        let line = match self.format {
            OutputFormat::Pretty => self.render_pretty(event),
            OutputFormat::Json => match event.to_ndjson() {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(error = %e, "failed to serialize event to JSON");
                    return;
                }
            },
        };

        let stdout = std::io::stdout();
        let mut lock = stdout.lock();
        if let Err(e) = writeln!(lock, "{line}") {
            if e.kind() != std::io::ErrorKind::BrokenPipe {
                tracing::warn!(error = %e, "failed to write to stdout");
            }
        }
    }

    fn render_pretty(&self, ev: &SecEvent) -> String {
        let time = ev.timestamp.format("%H:%M:%S").to_string();
        // Pad the label *before* colorizing so ANSI codes don't skew alignment.
        let badge = format!("{:<6}", ev.severity.label());
        let location = ev.location();

        if !self.color {
            return format!("{time}  {badge}  {location}  {}", ev.message);
        }

        let time = time.dimmed().to_string();
        let badge = colorize_severity(&badge, ev.severity);
        let location = location.bold().to_string();
        // Make high-severity lines (e.g. YARA detections) pop: red message too.
        let message = if ev.severity >= Severity::Error {
            ev.message.red().bold().to_string()
        } else {
            ev.message.clone()
        };
        format!("{time}  {badge}  {location}  {message}")
    }
}

/// Write a pre-rendered chunk to stdout in one locked write, ignoring EPIPE.
fn write_out(s: &str) {
    if s.is_empty() {
        return;
    }
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    if let Err(e) = lock.write_all(s.as_bytes()).and_then(|_| lock.flush()) {
        if e.kind() != std::io::ErrorKind::BrokenPipe {
            tracing::warn!(error = %e, "failed to write to stdout");
        }
    }
}

/// Seconds of history in the status-line sparkline.
const SPARK_SECS: usize = 30;

/// The previous event, for grouping (same object) and repeat collapsing.
struct Last {
    source: Source,
    kind: String,
    location: String,
    message: String,
    timestamp: DateTime<Utc>,
    /// Rendered as a group continuation (rail) rather than a full line.
    cont: bool,
    repeat: u32,
    /// Physical terminal lines the last render took.
    lines: usize,
}

/// Live TTY renderer: one event = one logical line in the scrollback, plus a
/// status line pinned under the stream and redrawn in place.
struct Live {
    start: Instant,
    frame: usize,
    last: Option<Last>,
    last_at: Option<Instant>,
    counts: [u64; 5],
    /// (second since start, events, max severity) ring for the sparkline.
    buckets: VecDeque<(u64, u64, Severity)>,
    sources: Vec<(String, SourceState)>,
    status_drawn: bool,
}

fn sev_index(s: Severity) -> usize {
    match s {
        Severity::Info => 0,
        Severity::Normal => 1,
        Severity::Warning => 2,
        Severity::Error => 3,
        Severity::Critical => 4,
    }
}

fn source_tag(s: Source) -> String {
    match s {
        Source::K8sEvent => "k8s  ".blue().to_string(),
        Source::K8sLog => "log  ".cyan().to_string(),
        Source::Ebpf => "ebpf ".magenta().to_string(),
        Source::Yara => "yara ".red().to_string(),
        Source::Vuln => "vuln ".yellow().to_string(),
        Source::K8sAudit => "audit".bright_magenta().to_string(),
    }
}

/// Severity column: 6 cells, a pill for warning and above.
fn sev_cell(s: Severity) -> String {
    match s {
        Severity::Critical => tui::pill("CRIT", Tone::Crit),
        Severity::Error => tui::pill("ERR ", Tone::Bad),
        Severity::Warning => tui::pill("WARN", Tone::Warn),
        Severity::Info => " INFO ".blue().to_string(),
        Severity::Normal => " NORM ".dimmed().to_string(),
    }
}

/// Light highlighting inside a message: CVE ids bold, `→ fixed` green,
/// MITRE technique ids dim-cyan.
fn style_message(text: &str, sev: Severity) -> String {
    let mut out = Vec::new();
    let mut arrow = false;
    for word in text.split(' ') {
        let styled = if arrow {
            arrow = false;
            word.green().to_string()
        } else if word == "→" {
            arrow = true;
            word.green().to_string()
        } else if word.starts_with("CVE-") || word.starts_with("GHSA-") {
            word.bold().to_string()
        } else if word.len() >= 5
            && word.starts_with('T')
            && word[1..].chars().all(|c| c.is_ascii_digit() || c == '.')
        {
            word.cyan().to_string()
        } else if sev == Severity::Normal {
            word.dimmed().to_string()
        } else if sev == Severity::Critical {
            word.bright_red().to_string()
        } else {
            word.to_string()
        };
        out.push(styled);
    }
    out.join(" ")
}

impl Live {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            frame: 0,
            last: None,
            last_at: None,
            counts: [0; 5],
            buckets: VecDeque::with_capacity(SPARK_SECS + 1),
            sources: Vec::new(),
            status_drawn: false,
        }
    }

    fn emit(&mut self, ev: &SecEvent) -> String {
        let location = ev.location();
        let mut out = String::new();
        if self.status_drawn {
            out.push_str("\r\x1b[2K");
        }

        let same = self.last.as_ref().is_some_and(|l| {
            l.source == ev.source
                && l.kind == ev.kind
                && l.location == location
                && l.message == ev.message
        });
        let (cont, repeat) = if same {
            let l = self.last.as_mut().expect("same implies last");
            l.repeat += 1;
            // Rewrite the previous event in place with its new count.
            out.push_str(&format!("\x1b[{}A\r\x1b[J", l.lines));
            (l.cont, l.repeat)
        } else {
            let cont = self.last.as_ref().is_some_and(|l| {
                l.source == ev.source
                    && l.location == location
                    && (ev.timestamp - l.timestamp).num_seconds().abs() <= 2
            });
            (cont, 1)
        };

        let (text, lines) = render_live(ev, &location, cont, repeat, tui::term_width());
        out.push_str(&text);

        self.last = Some(Last {
            source: ev.source,
            kind: ev.kind.clone(),
            location,
            message: ev.message.clone(),
            timestamp: ev.timestamp,
            cont,
            repeat,
            lines,
        });
        self.last_at = Some(Instant::now());
        self.counts[sev_index(ev.severity)] += 1;
        let sec = self.start.elapsed().as_secs();
        match self.buckets.back_mut() {
            Some(b) if b.0 == sec => {
                b.1 += 1;
                b.2 = b.2.max(ev.severity);
            }
            _ => self.buckets.push_back((sec, 1, ev.severity)),
        }
        while self
            .buckets
            .front()
            .is_some_and(|b| b.0 + (SPARK_SECS as u64) <= sec)
        {
            self.buckets.pop_front();
        }

        self.status_drawn = false;
        out.push_str(&self.redraw_status());
        out
    }

    fn redraw_status(&mut self) -> String {
        let w = tui::term_width();
        let line = self.status(w.saturating_sub(1));
        self.status_drawn = true;
        format!("\r\x1b[2K{line}")
    }

    fn total(&self) -> u64 {
        self.counts.iter().sum()
    }

    fn counters(&self) -> Vec<(String, String)> {
        let c = &self.counts;
        let mut v = Vec::new();
        for (n, label, tone) in [
            (c[4], "crit", Tone::Crit),
            (c[3], "err", Tone::Bad),
            (c[2], "warn", Tone::Warn),
        ] {
            if n > 0 {
                let t = format!("{label} {n}");
                v.push((t.clone(), tui::fg(&t, tone)));
            }
        }
        let t = format!("{} events", self.total());
        v.push((t.clone(), t.dimmed().to_string()));
        v
    }

    fn elapsed(&self) -> String {
        let s = self.start.elapsed().as_secs();
        format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
    }

    /// The status line, fitted to `w` cells: segments drop from the right.
    fn status(&self, w: usize) -> String {
        let spin = tui::SPINNER[self.frame % tui::SPINNER.len()];
        let mut segs: Vec<(String, String)> = Vec::new();
        segs.push((
            format!(" {spin} k3sec"),
            format!(" {} {}", spin.green(), "k3sec".bold()),
        ));

        let mut src_plain = String::new();
        let mut src_styled = String::new();
        for (name, state) in &self.sources {
            let short = name.trim_start_matches("k8s-").trim_end_matches('s');
            let short = if short == "event" { "k8s" } else { short };
            let (g, styled) = match state {
                SourceState::Running => ("●", "●".green().to_string()),
                SourceState::Starting => (spin, spin.yellow().to_string()),
                SourceState::Failed => ("✕", "✕".red().bold().to_string()),
                SourceState::Stopped => ("○", "○".dimmed().to_string()),
            };
            src_plain.push_str(&format!(" {short} {g}"));
            src_styled.push_str(&format!(" {} {styled}", short.dimmed()));
        }
        if !src_plain.is_empty() {
            segs.push((src_plain, src_styled));
        }

        // Sparkline: events per second, coloured by the worst severity.
        let sec = self.start.elapsed().as_secs();
        let max = self.buckets.iter().map(|b| b.1).max().unwrap_or(0);
        let mut spark = String::new();
        for i in (0..SPARK_SECS as u64).rev() {
            let Some(t) = sec.checked_sub(i) else {
                spark.push_str(&'▁'.dimmed().to_string());
                continue;
            };
            match self.buckets.iter().find(|b| b.0 == t) {
                Some(&(_, n, s)) => {
                    let g = tui::spark(n, max).to_string();
                    spark.push_str(&match s {
                        Severity::Critical | Severity::Error => g.red().to_string(),
                        Severity::Warning => g.yellow().to_string(),
                        _ => g.green().to_string(),
                    });
                }
                None => spark.push_str(&'▁'.dimmed().to_string()),
            }
        }
        let recent: u64 = self
            .buckets
            .iter()
            .filter(|b| b.0 + 10 > sec)
            .map(|b| b.1)
            .sum();
        let rate = format!(" {:.1}/s", recent as f64 / 10.0);
        segs.push((
            format!("  {}{rate}", "▁".repeat(SPARK_SECS)),
            format!("  {spark}{}", rate.dimmed()),
        ));

        let (cp, cs): (Vec<_>, Vec<_>) = self.counters().into_iter().unzip();
        segs.push((
            format!("  {}", cp.join(" · ")),
            format!("  {}", cs.join(" · ")),
        ));

        if let Some(at) = self.last_at {
            let idle = at.elapsed().as_secs();
            if idle >= 5 {
                let t = format!("  quiet {idle}s");
                segs.push((t.clone(), t.dimmed().to_string()));
            }
        } else {
            let t = "  waiting for events".to_string();
            segs.push((t.clone(), t.dimmed().to_string()));
        }
        let t = format!("  {}", self.elapsed());
        segs.push((t.clone(), t.dimmed().to_string()));

        let mut used = 0;
        let mut out = String::new();
        for (plain, styled) in segs {
            let pw = tui::width(&plain);
            if used + pw > w {
                continue;
            }
            used += pw;
            out.push_str(&styled);
        }
        out
    }

    fn summary(&self) -> String {
        let (_, cs): (Vec<_>, Vec<_>) = self.counters().into_iter().unzip();
        format!(
            "{} {} {}  {}",
            "──".dimmed(),
            "stopped after".dimmed(),
            self.elapsed().bold(),
            cs.join(" · ")
        )
    }
}

/// Drop a leading timestamp a log line repeats (`2026/12/15 22:08:58 `,
/// `2026-12-15T22:08:58.123Z `, `[2026-12-15 22:08:58] `): the time column has it.
fn strip_log_timestamp(msg: &str) -> &str {
    let b = msg.as_bytes();
    let start = usize::from(b.first() == Some(&b'['));
    let date = |i: usize| {
        b.len() >= i + 10
            && b[i..i + 4].iter().all(u8::is_ascii_digit)
            && matches!(b[i + 4], b'/' | b'-')
            && b[i + 5..i + 7].iter().all(u8::is_ascii_digit)
            && b[i + 8..i + 10].iter().all(u8::is_ascii_digit)
    };
    if !date(start) {
        return msg;
    }
    let mut i = start + 10;
    if matches!(b.get(i), Some(b' ' | b'T')) && b.len() >= i + 9 && b[i + 3] == b':' {
        i += 9;
        while i < b.len() && !matches!(b[i], b' ' | b']') {
            i += 1; // fractional seconds, zone
        }
    }
    if b.get(i) == Some(&b']') {
        i += 1;
    }
    msg[i..].trim_start()
}

/// One event in the live layout:
/// `time  SEV  src  location…  message`, wrapped with a hanging indent;
/// a continuation of the same object shows a rail instead of time/location.
/// Returns the text (newline-terminated) and its physical line count.
fn render_live(
    ev: &SecEvent,
    location: &str,
    cont: bool,
    repeat: u32,
    w: usize,
) -> (String, usize) {
    let narrow = w < 80;
    let loc_w = if narrow {
        16
    } else {
        (w * 28 / 100).clamp(20, 44)
    };
    let src_w = if narrow { 0 } else { 6 };
    let prefix = 8 + 2 + 6 + 1 + src_w + loc_w + 2;
    let suffix = if repeat > 1 {
        format!(" ×{repeat}")
    } else {
        String::new()
    };
    let msg_w = w.saturating_sub(prefix + 1).max(20);

    let message = if ev.source == Source::K8sLog {
        strip_log_timestamp(&ev.message)
    } else {
        &ev.message
    };
    let mut text_lines = tui::wrap(message, msg_w);
    if !suffix.is_empty() {
        let last = text_lines
            .last_mut()
            .expect("wrap returns at least one line");
        if tui::width(last) + tui::width(&suffix) > msg_w {
            text_lines.push(String::new());
        }
    }
    let n = text_lines.len();

    let rail = "│ ".dimmed().to_string();
    let mut out = String::new();
    for (i, chunk) in text_lines.iter().enumerate() {
        if i == 0 && !cont {
            let time = ev.timestamp.format("%H:%M:%S").to_string();
            let loc = tui::pad(&tui::ellipsize_middle(location, loc_w), loc_w);
            let loc = if ev.severity >= Severity::Warning {
                loc.bold().to_string()
            } else if ev.severity == Severity::Normal {
                loc.dimmed().to_string()
            } else {
                loc
            };
            out.push_str(&time.dimmed().to_string());
            out.push_str("  ");
            out.push_str(&sev_cell(ev.severity));
            out.push(' ');
            if src_w > 0 {
                out.push_str(&source_tag(ev.source));
                out.push(' ');
            }
            out.push_str(&loc);
            out.push_str("  ");
        } else if i == 0 {
            // Same object as the line above: keep only a severity change.
            out.push_str(&" ".repeat(10));
            if ev.severity >= Severity::Warning {
                out.push_str(&sev_cell(ev.severity));
            } else {
                out.push_str(&" ".repeat(6));
            }
            out.push_str(&" ".repeat(1 + src_w + loc_w));
            out.push_str(&rail);
        } else {
            out.push_str(&" ".repeat(prefix - 2));
            out.push_str(if cont { &rail } else { "  " });
        }
        out.push_str(&style_message(chunk, ev.severity));
        if i + 1 == n && !suffix.is_empty() {
            out.push_str(&suffix.bold().yellow().to_string());
        }
        out.push('\n');
    }
    (out, n)
}

/// Apply the severity color scheme:
/// Normal → dim gray, Warning → yellow, Error/Critical → red, Info → default.
fn colorize_severity(text: &str, severity: Severity) -> String {
    match severity {
        Severity::Info => text.to_string(),
        Severity::Normal => text.dimmed().to_string(),
        Severity::Warning => text.yellow().to_string(),
        Severity::Error => text.red().to_string(),
        Severity::Critical => text.red().bold().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Source;
    use chrono::{TimeZone, Utc};

    fn sample() -> SecEvent {
        SecEvent::builder(
            Source::K8sEvent,
            Utc.with_ymd_and_hms(2026, 8, 11, 18, 30, 5).unwrap(),
        )
        .kind("Failed")
        .severity(Severity::Warning)
        .namespace("default")
        .object("pod/academy")
        .message("Error: ImagePullBackOff")
        .build()
    }

    #[test]
    fn pretty_without_color_is_plain_and_ordered() {
        let printer = Printer {
            format: OutputFormat::Pretty,
            color: false,
            live: None,
        };
        let line = printer.render_pretty(&sample());
        assert_eq!(
            line,
            "18:30:05  WARN    default/pod/academy  Error: ImagePullBackOff"
        );
        // No ANSI escapes when color is off.
        assert!(!line.contains('\u{1b}'));
    }

    #[test]
    fn pretty_with_color_wraps_in_ansi() {
        let printer = Printer {
            format: OutputFormat::Pretty,
            color: true,
            live: None,
        };
        let line = printer.render_pretty(&sample());
        assert!(
            line.contains('\u{1b}'),
            "expected ANSI escapes when color on"
        );
        // The message text itself is still present verbatim.
        assert!(line.contains("Error: ImagePullBackOff"));
    }

    #[test]
    fn live_groups_same_object_and_collapses_repeats() {
        // Drop SGR colour codes, keep cursor moves.
        let strip = |s: String| {
            let mut out = String::new();
            let mut it = s.chars().peekable();
            while let Some(c) = it.next() {
                if c == '\u{1b}' && it.peek() == Some(&'[') {
                    let mut seq = String::from("\u{1b}");
                    for d in it.by_ref() {
                        seq.push(d);
                        if d.is_ascii_alphabetic() {
                            break;
                        }
                    }
                    if !seq.ends_with('m') {
                        out.push_str(&seq);
                    }
                } else {
                    out.push(c);
                }
            }
            out
        };
        let mut live = Live::new();
        let a = strip(live.emit(&sample()));
        assert!(
            a.contains("default/pod/academy") && a.contains("WARN"),
            "{a}"
        );
        // Same object, other message: a rail, no repeated location.
        let mut ev = sample();
        ev.message = "Back-off pulling image".into();
        let b = strip(live.emit(&ev));
        assert!(
            b.contains("│ Back-off") && !b.contains("default/pod/academy"),
            "{b}"
        );
        // Exact repeat: rewrites the line above with a count.
        let c = strip(live.emit(&ev));
        assert!(c.contains("\x1b[1A") && c.contains("×2"), "{c}");
        assert_eq!(live.total(), 3);
    }

    #[test]
    fn log_timestamps_are_stripped() {
        assert_eq!(
            strip_log_timestamp("2026/12/15 22:08:58 [notice] 1#1: exit"),
            "[notice] 1#1: exit"
        );
        assert_eq!(
            strip_log_timestamp("2026-12-15T22:08:58.123Z INFO ready"),
            "INFO ready"
        );
        assert_eq!(strip_log_timestamp("[2026-12-15 22:08:58] boot"), "boot");
        assert_eq!(strip_log_timestamp("plain line"), "plain line");
        assert_eq!(strip_log_timestamp("2026 was fine"), "2026 was fine");
    }

    #[test]
    fn json_format_is_single_ndjson_line() {
        let printer = Printer::new(OutputFormat::Json);
        assert!(!printer.color);
        let ev = sample();
        let rendered = ev.to_ndjson().unwrap();
        assert!(!rendered.contains('\n'));
        let v: serde_json::Value = serde_json::from_str(&rendered).unwrap();
        assert_eq!(v["source"], "k8s-event");
        assert_eq!(v["object"], "pod/academy");
    }
}
