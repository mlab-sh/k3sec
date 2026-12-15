# k3sec terminal output: design proposal

Status: proposal, nothing implemented. Scope: the `-o pretty` output of
`k3sec watch` and `k3sec vulns` (and `inventory`, which shares the report code).

Goal: a clean, modern-looking terminal output (colour, aligned columns,
badges, a live status line, small charts, real animation) that **stays a log
stream**: every event is still one line in the scrollback, `grep`-able, and
nothing takes over the screen.

## 1. Inspiration

Source: the user's X history, limited to the last 3 months (mid-September to
mid-December 2026), about 90 posts. Almost none of them are actual terminal
apps. They are mostly web and product UI: agent dashboards, log viewers,
charts. The ideas below are the parts that carry over to a terminal. Each is
described in my own words.

| Post | What it shows | What to take for k3sec |
|---|---|---|
| https://x.com/zzzzshawn/status/2119398278337073555 | Test runner: a "tests finished per second" chart on top, then one row per test file with a segmented progress bar | A rate strip above a stream; rows of small block segments as inline bars. This is the main model for the `watch` status line and the `vulns` bars. |
| https://x.com/yurigok/status/2120460686874558738 | Webhook message log: a dot-matrix density strip of the last 30 min, then rows with a status pill, a latency bar and a right-aligned time | An activity strip (events per time bucket) at the head of a log; a status pill per row; the numbers right-aligned in a fixed column. |
| https://x.com/DilumSanjaya/status/2119110143027880210 | Protocol explorer: a dense "packet flow" table with a coloured status dot, monospaced columns and a header with live/pause | The **watch** line layout: a coloured dot, then fixed columns (time, source, location), with the free text last. A live/paused state in the header. |
| https://x.com/flohoeller/status/2120905618168983565 | Agent trail: a checklist with a vertical rail, sub-steps indented under the current step, the time per step on the right, a highlighted "Testing" / "Approval" tag | Tree rendering with `├─ └─` rails to **group** consecutive events of one object (a rollout, a vuln burst). The current state as a coloured word, durations dimmed on the right. |
| https://x.com/flohoeller/status/2119386429164028251 and https://x.com/componest/status/2132045417177284705 | Agent orchestration and investigation screens: a swim-lane timeline per agent, horizontal bars per tool, KPI tiles (duration, tokens, cost) | KPI tiles become one **counter line** (`crit 2 · err 5 · warn 31`). Horizontal bars per category become the per-image bars in `vulns`. |
| https://x.com/kshvbgde/status/2120782192385355974 | Storage scanner: a big number ("149.3 GB of 512 GB"), a multicolour stacked bar, a category legend with sizes, a "Calculating /path..." line | The **vulns summary**: one big total, one stacked severity bar, a legend with counts. While a scan runs, show a "scanning image..." line. |
| https://x.com/UXzadriel/status/2132864395357442438 | Dark card with a glowing scatter chart and 4 KPI cells underneath | Dark-first palette: one accent colour on dim grey, with the numbers in bold. |
| https://x.com/jubayer6910/status/2120608500833239261 | Attack-path UI: a graph and a findings table with red/orange/green severity pills | Background-filled severity pills (`CRIT` white on red), which read faster than coloured text. |
| https://x.com/yurigok/status/2120061404615192598 | Tool-call graph: rounded cards on a dark grid, call counts and latencies in dimmed monospace | Dim secondary data (counts, ids, digests), keep the primary label bright. |
| https://x.com/codycollier/status/2117973199384416637 | A monospace font whose glyphs turn into arrows and masks (`sk-proj-Lm4N•••••`) | Use plain Unicode glyphs (`→ ● ○ ▏ ▁▂▃▅▇`) as UI, and mask secrets in event messages. |
| https://x.com/stackedlol/status/2112257760628986188 | ASCII/pixel animation around an input box | Animation used sparingly: a spinner, plus a short flash of new data, never motion for its own sake. |

Common threads: a dark background with one accent per severity, dimmed
secondary text, fixed-width numeric columns, a pill for status, a small
chart at the head, and trees to show hierarchy.

## 2. How it renders today

- `watch`: `k3sec_core::output::Printer` (`crates/k3sec-core/src/output.rs`).
  One line per event: `time  BADGE   location  message`. The badge is coloured
  text (dim/yellow/red), the location is bold, and the message is red for error
  and above. One `emit` holds the stdout lock, so lines never interleave.
  Colour is on only for pretty output on a TTY with `NO_COLOR` unset.
- Source state (connected, failed) and Ctrl+C go to **stderr** through
  `tracing` (`cli.rs`: `connected to cluster, starting watch ...`, `source failed: ...`).
- `vulns` / `inventory`: `crates/k3sec-inventory/src/render.rs` builds one
  `String` with `writeln!`, coloured through a small `paint(on, s, f)` helper.
  Colour detection is a second copy of the same rule (`vulns.rs::color()`).
- Deps already in the tree: `owo-colors 4` (direct), and through clap,
  `unicode-width`, `anstyle` and `anstream`. `libc`/`rustix` are transitive.

Today (from `wiki/Watch.md`, `wiki/Watch-Vulns.md`):

```text
14:43:06  NORMAL  demo/deployment/nginx  Scaled up replica set nginx-57fcccff77 from 0 to 1
14:43:06  NORMAL  demo/replicaset/nginx-57fcccff77  Created pod: nginx-57fcccff77-l8lzs
14:43:06  NORMAL  demo/pod/nginx-57fcccff77-l8lzs  Successfully assigned demo/nginx-57fcccff77-l8lzs to k3sec-m4-node
14:43:06  NORMAL  demo/pod/nginx-57fcccff77-l8lzs  Container image "nginx:1.25.3" already present on machine
14:43:06  NORMAL  demo/pod/nginx-57fcccff77-l8lzs  Created container: nginx
14:43:06  NORMAL  demo/pod/nginx-57fcccff77-l8lzs  Started container nginx
14:43:07  INFO    demo/nginx-75b7c5fd7b-dhmqv/nginx  2026/10/29 14:43:07 [notice] 1#1: signal 3 (SIGQUIT) received, shutting down
14:44:58  CRIT    demo/python/python  docker.io/library/python:3.12-slim: 164 vulns, 46 loaded (0 KEV loaded), 87 packages
14:44:58  CRIT    demo/python/python  CVE-2019-1010022 in libc-bin 2.41-12+deb13u4 (loaded, CVSS 9.8)
14:44:58  CRIT    demo/python/python  CVE-2019-1010022 in libc6 2.41-12+deb13u4 (loaded, CVSS 9.8)
14:44:58  ERROR   demo/python/python  CVE-2026-19499 in libc-bin 2.41-12+deb13u4 (loaded, CVSS 7.7)
```

The problems: the location column is not aligned, so the message starts at a
different column on every line. Nothing tells which source produced a line.
A rollout or a vuln burst repeats the same location 5 to 50 times. Whether
each source is connected is only visible on stderr, mixed with diagnostics.
A quiet watch looks exactly like a dead one.

## 3. `watch` proposal

### 3.1 Line layout

```
HH:MM:SS  ● SEV   src    location (fixed width, middle-ellipsised)   message
```

- **Severity**: a coloured dot plus a short label. `CRIT` and `ERR ` become pills
  (bold white on red background, 4 cells wide), `WARN` is yellow text,
  `INFO` is default, and `NORM` plus its whole line are dimmed. Normal k8s
  churn then recedes and the threats stand out.
- **Source tag**, 4 cells, dim, with a colour per source: `k8s`, `log`,
  `ebpf`, `yara`, `vuln`, `audit`. This is new information on screen; JSON
  already carries it.
- **Location** padded to a column width set from the terminal width (about
  30% of it, min 20, max 48). When it is too long, cut it in the middle:
  `demo/pod/nginx-57f…-l8lzs`. The message always starts in the same column.
- **Message** fills the rest of the line and wraps with a hanging indent to
  the message column, so a wrapped line never runs back into the time column.
  CVE ids, `→ fixed` versions and MITRE tags (`T1609`) get light highlighting
  (CVE bold, fix green, tag in brackets and dim).

### 3.2 Grouping consecutive events (tree rails)

When the next event has the **same location and source** as the previous one,
within 2 s, print a rail instead of repeating the time and location:

```text
14:43:06  ● NORM  k8s   demo/deployment/nginx              Scaled up replica set nginx-57fcccff77 from 0 to 1
14:43:06  ● NORM  k8s   demo/replicaset/nginx-57fcccff77   Created pod: nginx-57fcccff77-l8lzs
14:43:06  ● NORM  k8s   demo/pod/nginx-57fcccff77-l8lzs    Successfully assigned to k3sec-m4-node
                                                         ├─ Container image "nginx:1.25.3" already present on machine
                                                         ├─ Created container: nginx
                                                         └─ Started container nginx
14:43:07  ● INFO  log   demo/nginx-75b7c5fd7b-dhmqv/nginx  [notice] 1#1: signal 3 (SIGQUIT) received, shutting down
14:44:58  ▌CRIT▐  vuln  demo/python/python                 python:3.12-slim  164 vulns · 46 loaded · 0 KEV · 87 pkgs
                                                         ├─ ▌CRIT▐ 9.8  CVE-2019-1010022  libc-bin 2.41-12+deb13u4  loaded
                                                         ├─ ▌CRIT▐ 9.8  CVE-2019-1010022  libc6 2.41-12+deb13u4     loaded
                                                         └─ ▌ERR ▐ 7.7  CVE-2026-19499    libc-bin 2.41-12+deb13u4  loaded
```

(`▌CRIT▐` stands for a red-background pill; the rail is dim grey.)

The `├─` / `└─` problem: when the line is printed we don't know yet whether
another child will follow. Two options:

1. Always print `├─`, and on a TTY rewrite it to `└─` when the group closes
   (cursor up one line, which is safe only while nothing else has printed
   since). This is the nicer result.
2. Use `│ ` for every child (no corner). It is simpler and needs no rewrite.
   **Recommended first.**

A group only ever hides fields that are identical to the line above, so no
information is lost. A severity change inside a group still shows its pill.

### 3.3 Collapsing exact repeats

Identical consecutive events (same source, kind, location and message: a
crash-looping `BackOff`, a log line spammed by a liveness probe) update the
previous line in place on a TTY: `… Back-off restarting failed container ×14`,
with the count bumped by rewriting the last line (`\r` + cursor-up + clear).
This is safe because `Printer` is the only writer to stdout and holds the lock.
Without a TTY, nothing is collapsed: each event stays a line.

### 3.4 Live status line (bottom, TTY only)

One line pinned below the stream, redrawn by `Printer`. Before each event it
clears the status line (`\r\x1b[2K`), prints the event, then redraws the
status. The scrollback contains only events, never status lines.

```text
 ⠹ k3sec watch · demo   k8s ●  logs ●  ebpf ◌ connecting  yara ●  audit ✕   ▁▁▂▁▅▇▃▁▁▂  4.2/s   crit 2 · err 5 · warn 31   00:12:48
```

- **Spinner** (braille frames `⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏`, 80 ms) while any source is connecting
  or the stream is idle. It becomes a steady `●` when everything is up. A
  moving spinner says "alive" when nothing is happening.
- **Source states**: `●` green connected, `◌` + spinner while connecting or
  reconnecting (the watch backoff), `✕` red failed. The stderr `tracing` message
  stays unchanged. The status line only reflects it.
- **Sparkline**: events per second over the last 60 s in `▁▂▃▄▅▆▇█`, coloured by
  the highest severity in each bucket. This is the "tests per second" strip
  and the message-log density strip, in one line of text.
- **Counters** per severity since start; zero counts hidden.
- **Elapsed** time on the right; on narrow terminals, items drop from the
  right (elapsed, then sparkline, then counters).
- On Ctrl+C the status line is replaced by a one-line final summary
  (`stopped after 00:12:48 · 3 104 events · crit 2 · err 5 · warn 31`).

The redraw tick needs a timer (`tokio::time::interval` in the printer task in
`cli.rs`), and source states need a small shared struct the source tasks
update (`Arc<[AtomicU8]>` or a `watch` channel). That is the only change outside
the renderer.

### 3.5 Before / after (narrow, 80 columns)

```text
14:43:06 ● NORM k8s  demo/pod/nginx-5…-l8lzs  Successfully assigned to
                                              k3sec-m4-node
                                            │ Created container: nginx
14:44:58 ▌CRIT▐ vuln demo/python/python       python:3.12-slim 164 vulns ·
                                              46 loaded · 0 KEV
 ⠹ k8s ● ebpf ◌ ▁▂▅▇▃ 4.2/s crit 2 err 5
```

Below about 60 columns: no source tag, the location column shrinks to 16,
and the status line shows only spinner, counters and `●`/`✕` per source.

## 4. `vulns` proposal

### 4.1 Report

```text
 k3sec vulns · node k3sec-m4-node · v1.33.5+k3s1 · containerd 2.1.4 · kernel 7.0.0-38

  11 507 vulns   335 loaded   1 KEV loaded   7 images

  loaded by severity  ████████████████▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▒▒▒▒▒▒░░░  crit 62 · high 141 · med 98 · low 34

  image                                   loaded / total
  httpd:2.4.58              ██████████▏    104 / 9 492
  nginx:1.25.3              ██████████▏    104 /   829   1 KEV
  redis:7.0.15              ███████▏        73 /   489
  rockylinux:9-minimal      ███▋            38 /   371
  node/k3sec-m4-node        █▏              12 /    12
  alpine:3.19               ▍                4 /    17
  coredns:1.12.3                             0 /   117   ✓ nothing loaded

── nginx:1.25.3 ─────────────────── sha256:c7a6ad68be85 · Debian 12 (bookworm) ──
   pods  demo/nginx-75b7c5fd7b-dhmqv/nginx  demo/nginx-75b7c5fd7b-qsx24/nginx
   829 vulns · 104 loaded · cached

   ● LOADED  ▌KEV▐  ▌HIGH▐  7.5  CVE-2023-44487     nginx    1.25.3-1~bookworm
   ● LOADED         ▌CRIT▐  9.8  CVE-2019-1010022   libc6    2.36-9+deb12u4
   ● LOADED         ▌CRIT▐  9.8  CVE-2026-31789     libssl3  3.0.11-1~deb12u2  → 3.0.19-1~deb12u2
   ○ dormant        ▌CRIT▐  9.8  CVE-2025-39682     linux-libc-dev 6.1.76-1    → 6.1.153-1
   ⚠ 3 packages not scanned by the API this run (not clean)
```

- **Header**: the totals as big numbers in bold, as in the storage-scanner card.
- **Stacked severity bar** of loaded findings (crit red `█`, high
  orange/red `▓`, medium yellow `▒`, low dim `░`), with a legend. Without colour
  the shading characters still differ.
- **Per-image bar chart**, sorted by loaded count, with eighth-block
  precision (`▏▎▍▌▋▊▉█`). A KEV marker sits on the right of the row. An image with
  nothing loaded gets a green `✓`.
- **Per-image section**: a rule with the image name, and digest + OS
  right-aligned and dim. Registry prefixes (`docker.io/library/`) are dropped in
  pretty output; JSON keeps them.
- **Rows**: `● LOADED` (red, bold) vs `○ dormant` (the whole row dimmed);
  KEV and severity as background pills; CVSS right-aligned; package and
  version in aligned columns sized to the section; `→ fixed` in green.
  The current column order stays: the reachability-first sort is the point
  of the tool.
- **Warnings** as `⚠` in yellow, one line each, at the end of the section.

### 4.2 Progress while it runs

`vulns` spends seconds to minutes in inventory and matching. On **stderr**,
only if stderr is a TTY, show one line, replaced in place:

```text
 ⠼ inventory  4/7 images  ██████████░░░░░░░  redis:7.0.15 · 212 packages
 ⠼ matching   2/7 images  █████░░░░░░░░░░░░  httpd:2.4.58 (cache hit)
```

It is cleared before the report is written to stdout, so
`k3sec vulns > report.txt` gets a clean report while the user still sees
progress.

`inventory` gets the same header rule and the same section style. It has no
severity chart.

## 5. What must keep working

- **`-o json` is untouched**: the NDJSON in `watch` and the single document in
  `vulns` stay byte-for-byte the same. The renderer changes only the pretty branch.
- **Plain mode stays exactly as it is today** when stdout is not a TTY or
  `NO_COLOR` is set. No status line, no in-place rewrites, no collapsing, no
  pills, and the same line format as now, so pipes, `grep`, log shippers and the
  existing test `pretty_without_color_is_plain_and_ordered` keep working.
  Rails and charts are allowed in plain mode only if we decide to change
  that format on purpose (see the open questions in §7).
- **Colour detection** is one shared function (today it exists twice,
  `Printer::new` and `vulns.rs::color()`). Add `TERM=dumb` → plain.
  Optionally `CLICOLOR_FORCE=1` / `--color always`, for `| less -R`.
- **Narrow terminals**: everything is measured in display cells with
  `unicode-width`, never in bytes. Columns shrink before they wrap. Nothing
  assumes more than 40 columns. Width is re-read on each line, or on
  `SIGWINCH`, so a resize applies to the next line.
- **Unicode fallback**: rails, blocks and braille need a UTF-8 terminal.
  If `LANG`/`LC_ALL` is not UTF-8, use ASCII (`|-`, `#`, `-\|/`).
- **Broken pipe** keeps being swallowed (`k3sec watch | head`).
- **stderr** keeps the `tracing` diagnostics as they are. The status line
  only mirrors them.
- **Concurrency**: all of this goes through the one `Printer` that already owns
  stdout. Nothing else may write to stdout, or the in-place redraws will tear.
- **Performance**: an eBPF burst can be thousands of events per second. The
  status line redraws on a timer (≤ 10 Hz), not once per event, and the
  sparkline is a 60-slot ring buffer.

## 6. Dependencies

| Need | Covered by | Note |
|---|---|---|
| Colours, bold, dim, background pills | `owo-colors 4` (already direct) | `on_red()`, `bright_white()` etc. exist. |
| Display width of strings (CJK, emoji in pod logs) | `unicode-width 0.2` (already in the lockfile through clap) | Add it as a direct dep: no new code is compiled. |
| Terminal width | nothing direct today | Options: (a) `COLUMNS` env, else 100: zero deps, wrong after a resize; (b) `libc::ioctl(TIOCGWINSZ)`, `libc` is already compiled, ~10 lines of `unsafe`; (c) the `terminal_size` crate, small, uses `rustix` (already in the lockfile). **Recommend (c)**: safe and nearly free. |
| Spinner, sparkline, bars, rails | stdlib | ~150 lines in total: glyph tables plus a ring buffer. |
| Cursor moves, line clear | stdlib (raw `\x1b[...]` escapes) | Only `\r`, `\x1b[2K` and `\x1b[1A` are needed. |

**Rejected:**

- `ratatui` + `crossterm` (a full TUI): an alternate screen, no scrollback, no
  `grep`, no piping, and a big dependency. It contradicts "stays a log stream".
  If an interactive dashboard is wanted one day, make it a separate `k3sec top`
  subcommand.
- `indicatif`: a good progress-bar crate, but its multi-bar plus log-line mode
  fights with the single-writer `Printer`. Our needs (one spinner line, one bar)
  are a few lines of code. It would be worth reconsidering only if `vulns` grows
  parallel per-image progress bars.
- `crossterm` alone, for cursor control: three escape codes don't justify it.
  The terminals k3sec targets (Linux/macOS) all speak ANSI.

Net result: **one new small crate** (`terminal_size`), one dependency promoted
from transitive to direct (`unicode-width`), and no change to the TUI framework.

## 7. Suggested order and open questions

Each step can ship on its own:

1. Shared colour/width detection plus aligned `watch` columns with pills and
   source tags (renderer only, `output.rs`).
2. `vulns` report: header numbers, per-image bars, section rules, pills
   (`render.rs` only).
3. Grouping rails (`│`) and repeat collapsing in `watch`.
4. Live status line: spinner, source states, sparkline, counters (needs the
   timer plus shared source state in `cli.rs`).
5. Progress line on stderr for `vulns`.

Open questions for the user:

- Plain (non-TTY) output: keep today's exact format (recommended: scripts may
  parse it), or adopt the aligned columns and the `src` tag there too?
- Dim `NORMAL` k8s lines entirely, or hide them by default behind
  `--min-severity`?
- Should the status line be on by default or behind `--status`?

## 8. Prototype (branch `feat/tui-pretty`)

Built and tested against the wiki lab cluster (single-node k3s in Docker):

- `crates/k3sec-core/src/tui.rs`: width, middle ellipsis, wrap, pills, bars,
  sparkline, spinner, and a `tracing` stderr writer that clears the status
  line before a diagnostic.
- `watch` (`output.rs`, `cli.rs`): aligned columns, severity pills, a source
  tag, `│` rails for consecutive events of one object, in-place `×N` for
  exact repeats, a pinned status line (spinner, per-source state, 30 s
  sparkline, rate, counters, quiet time, elapsed), and a summary on Ctrl+C.
  Log lines drop their own leading timestamp.
- `vulns` (`render.rs`, `vulns.rs`): a stderr spinner while it works; per-image
  sections first, and **the summary last** (totals, severity bar, per-image
  chart), so it is what stays on screen after a long list.
- Unchanged: `-o json`, plain output (pipe, `NO_COLOR`, `TERM=dumb`).
  `K3SEC_CLASSIC=1` brings back the old colour output on a TTY.
- New deps: `terminal_size` (new), `unicode-width` (was already transitive).
