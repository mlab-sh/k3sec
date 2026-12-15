//! Small terminal-drawing helpers shared by the live `watch` printer and the
//! `vulns` / `inventory` reports: width, padding, pills, bars, sparklines.
//!
//! Everything measures in display cells (`unicode-width`), never bytes, and
//! only ever emits plain SGR colours plus `\r`, `\x1b[2K`, `\x1b[nA`, `\x1b[J`.

use std::io::IsTerminal;

use owo_colors::OwoColorize;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// Rich output: stdout is a TTY, `NO_COLOR` unset, `TERM` not `dumb`.
pub fn rich_stdout() -> bool {
    std::io::stdout().is_terminal()
        && std::env::var_os("NO_COLOR").is_none()
        && std::env::var("TERM").map_or(true, |t| t != "dumb")
}

/// Terminal width in cells: `$COLUMNS` when exported (containers, tests),
/// else the tty, else 100.
pub fn term_width() -> usize {
    std::env::var("COLUMNS")
        .ok()
        .and_then(|c| c.parse::<usize>().ok())
        .or_else(|| terminal_size::terminal_size().map(|(w, _)| w.0 as usize))
        .unwrap_or(100)
        .max(40)
}

/// Display width of `s` in terminal cells.
pub fn width(s: &str) -> usize {
    UnicodeWidthStr::width(s)
}

/// Cut `s` to at most `max` cells, keeping head and tail: `demo/pod/ngi…-l8lzs`.
pub fn ellipsize_middle(s: &str, max: usize) -> String {
    if width(s) <= max {
        return s.to_string();
    }
    if max <= 1 {
        return "…".into();
    }
    let keep = max - 1;
    let tail_n = keep / 2;
    let head_n = keep - tail_n;
    let head = take_cells(s, head_n);
    let rev: String = s.chars().rev().collect();
    let tail: String = take_cells(&rev, tail_n).chars().rev().collect();
    format!("{head}…{tail}")
}

fn take_cells(s: &str, n: usize) -> String {
    let mut out = String::new();
    let mut w = 0;
    for c in s.chars() {
        let cw = c.width().unwrap_or(0);
        if w + cw > n {
            break;
        }
        w += cw;
        out.push(c);
    }
    out
}

/// Pad `s` with spaces to `n` cells (after measuring, before colouring).
pub fn pad(s: &str, n: usize) -> String {
    let w = width(s);
    if w >= n {
        s.to_string()
    } else {
        format!("{s}{}", " ".repeat(n - w))
    }
}

/// Split `s` into chunks of at most `n` cells, breaking on spaces when possible.
pub fn wrap(s: &str, n: usize) -> Vec<String> {
    let n = n.max(8);
    let mut lines = Vec::new();
    let mut cur = String::new();
    let mut w = 0;
    for word in s.split(' ') {
        let ww = width(word);
        if w > 0 && w + 1 + ww > n {
            lines.push(std::mem::take(&mut cur));
            w = 0;
        }
        if ww > n {
            // a single word longer than the line: hard-cut it
            for c in word.chars() {
                let cw = c.width().unwrap_or(0);
                if w + cw > n {
                    lines.push(std::mem::take(&mut cur));
                    w = 0;
                }
                cur.push(c);
                w += cw;
            }
            continue;
        }
        if w > 0 {
            cur.push(' ');
            w += 1;
        }
        cur.push_str(word);
        w += ww;
    }
    lines.push(cur);
    lines
}

/// Braille spinner frames, 80–100 ms each.
pub const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

const SPARK: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

/// One sparkline glyph for `v` on a `0..=max` scale (`' '`-free: 0 is `▁`).
pub fn spark(v: u64, max: u64) -> char {
    if max == 0 || v == 0 {
        return SPARK[0];
    }
    let i = ((v as f64 / max as f64) * 7.0).ceil() as usize;
    SPARK[i.min(7)]
}

const EIGHTHS: [char; 8] = ['▏', '▎', '▍', '▌', '▋', '▊', '▉', '█'];

/// A horizontal bar of `v / max` over `cells` cells, with eighth-cell precision.
pub fn hbar(v: usize, max: usize, cells: usize) -> String {
    if max == 0 || v == 0 {
        return String::new();
    }
    let eighths = ((v as f64 / max as f64) * (cells * 8) as f64)
        .round()
        .max(1.0) as usize;
    let mut s = "█".repeat(eighths / 8);
    if !eighths.is_multiple_of(8) {
        s.push(EIGHTHS[eighths % 8 - 1]);
    }
    s
}

/// ` LABEL ` on a background: the pill used for severities and KEV.
pub fn pill(label: &str, tone: Tone) -> String {
    let t = format!(" {label} ");
    match tone {
        Tone::Crit => t.on_red().white().bold().to_string(),
        Tone::Bad => t.on_bright_red().black().to_string(),
        Tone::Warn => t.on_yellow().black().to_string(),
        Tone::Note => t.on_blue().white().to_string(),
        Tone::Dim => t.dimmed().to_string(),
        Tone::Plain => t,
    }
}

/// Colour roles; one place to retune the palette.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Crit,
    Bad,
    Warn,
    Note,
    Dim,
    Plain,
}

/// Paint `s` in the foreground colour of `tone`.
pub fn fg(s: &str, tone: Tone) -> String {
    match tone {
        Tone::Crit => s.red().bold().to_string(),
        Tone::Bad => s.bright_red().to_string(),
        Tone::Warn => s.yellow().to_string(),
        Tone::Note => s.blue().to_string(),
        Tone::Dim => s.dimmed().to_string(),
        Tone::Plain => s.to_string(),
    }
}

/// stderr writer for `tracing`: on a TTY, first clears the current line, so a
/// diagnostic never lands glued to the end of the live status line.
pub struct StderrLine {
    fresh: bool,
}

impl StderrLine {
    pub fn make() -> Self {
        Self {
            fresh: std::io::stderr().is_terminal(),
        }
    }
}

impl std::io::Write for StderrLine {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut err = std::io::stderr().lock();
        if std::mem::take(&mut self.fresh) {
            err.write_all(b"\r\x1b[2K")?;
        }
        err.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        std::io::stderr().flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ellipsis_keeps_head_and_tail_within_width() {
        let s = ellipsize_middle("demo/pod/nginx-57fcccff77-l8lzs", 20);
        assert_eq!(width(&s), 20);
        assert!(s.starts_with("demo/pod/") && s.ends_with("l8lzs") && s.contains('…'));
        assert_eq!(ellipsize_middle("short", 20), "short");
    }

    #[test]
    fn wrap_respects_width() {
        let lines = wrap("one two three four five six seven", 10);
        assert!(lines.iter().all(|l| width(l) <= 10), "{lines:?}");
        assert_eq!(lines.join(" "), "one two three four five six seven");
        assert!(wrap(&"x".repeat(25), 10).iter().all(|l| width(l) <= 10));
    }

    #[test]
    fn bars_scale() {
        assert_eq!(hbar(10, 10, 4), "████");
        assert_eq!(hbar(0, 10, 4), "");
        assert_eq!(hbar(1, 1000, 4).chars().count(), 1);
        assert_eq!(spark(0, 9), '▁');
        assert_eq!(spark(9, 9), '█');
    }
}
