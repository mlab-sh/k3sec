//! Pretty and JSON reports for `k3sec inventory` / `k3sec vulns`.

use std::fmt::Write;

use owo_colors::OwoColorize;
use serde_json::json;

use k3sec_core::tui::{self, Tone};
use k3sec_core::NodeVersions;

use crate::model::{ImageInventory, PackageKind, Reachability};
use crate::vuln::{Finding, ImageVulns, VulnSeverity};

/// Which findings to show (`--min-severity`, `--only-loaded`, `--kev-only`).
#[derive(Debug, Clone, Default)]
pub struct Filter {
    pub min_severity: Option<VulnSeverity>,
    pub only_loaded: bool,
    pub kev_only: bool,
}

impl Filter {
    pub fn keeps(&self, f: &Finding) -> bool {
        self.min_severity.is_none_or(|m| f.severity >= m)
            && (!self.only_loaded || f.reachability == Reachability::Loaded)
            && (!self.kev_only || f.is_kev())
    }
}

/// Paint `s` only when `on` (pretty output on a TTY).
fn paint(on: bool, s: &str, f: impl Fn(&str) -> String) -> String {
    if on {
        f(s)
    } else {
        s.to_string()
    }
}

fn image_title(inv: &ImageInventory, color: bool) -> String {
    let digest = inv
        .digest
        .as_deref()
        .map(|d| format!(" ({})", d.chars().take(19).collect::<String>()))
        .unwrap_or_default();
    let os = inv
        .os
        .as_ref()
        .map(|o| {
            format!(
                "  {}",
                if o.pretty_name.is_empty() {
                    &o.id
                } else {
                    &o.pretty_name
                }
            )
        })
        .unwrap_or_default();
    format!(
        "{}{digest}{os}",
        paint(color, &inv.image, |s| s.bold().to_string())
    )
}

fn pods(inv: &ImageInventory) -> String {
    let mut names: Vec<String> = inv
        .containers
        .iter()
        .map(|c| format!("{}/{}/{}", c.namespace, c.pod, c.container))
        .collect();
    let extra = names.len().saturating_sub(3);
    names.truncate(3);
    let mut s = names.join(", ");
    if extra > 0 {
        let _ = write!(s, " +{extra} more");
    }
    s
}

fn node_line(node: &NodeVersions) -> String {
    format!(
        "node {}  {} · {} · kernel {}",
        node.node, node.kubelet, node.container_runtime, node.kernel
    )
}

pub fn inventory_pretty(
    node: Option<&NodeVersions>,
    images: &[ImageInventory],
    color: bool,
) -> String {
    let mut out = String::new();
    if let Some(n) = node {
        let _ = writeln!(out, "{}\n", node_line(n));
    }
    if images.is_empty() {
        out.push_str("no running containers with processes on this node\n");
    }
    for inv in images {
        let os = inv
            .packages
            .iter()
            .filter(|p| p.kind == PackageKind::Os)
            .count();
        let lang = inv
            .packages
            .iter()
            .filter(|p| p.kind == PackageKind::Lang)
            .count();
        let _ = writeln!(out, "{}", image_title(inv, color));
        let _ = writeln!(out, "  pods: {}", pods(inv));
        let _ = writeln!(
            out,
            "  packages: {os} OS ({} loaded, {} dormant), {lang} language deps · {} mapped files",
            inv.count(Reachability::Loaded),
            inv.count(Reachability::Dormant),
            inv.mapped_files
        );
        let loaded: Vec<String> = inv
            .packages
            .iter()
            .filter(|p| p.reachability == Reachability::Loaded)
            .map(|p| format!("{} {}", p.name, p.version))
            .collect();
        if !loaded.is_empty() {
            let _ = writeln!(out, "  loaded: {}", loaded.join(", "));
        }
        for w in &inv.warnings {
            let _ = writeln!(
                out,
                "  {} {w}",
                paint(color, "!", |s| s.yellow().to_string())
            );
        }
        out.push('\n');
    }
    out
}

pub fn inventory_json(node: Option<&NodeVersions>, images: &[ImageInventory]) -> serde_json::Value {
    json!({ "node": node, "images": images })
}

fn finding_line(f: &Finding, color: bool) -> String {
    let reach = match f.reachability {
        Reachability::Loaded => paint(color, "LOADED ", |s| s.red().bold().to_string()),
        Reachability::Dormant => paint(color, "dormant", |s| s.dimmed().to_string()),
        Reachability::Unknown => "unknown".to_string(),
    };
    let kev = match f.kev {
        Some(true) => paint(color, "KEV", |s| s.red().bold().to_string()),
        Some(false) => "   ".to_string(),
        None => "?  ".to_string(),
    };
    let sev = format!("{:<4}", f.severity.label());
    let sev = match f.severity {
        VulnSeverity::Critical | VulnSeverity::High => paint(color, &sev, |s| s.red().to_string()),
        VulnSeverity::Medium => paint(color, &sev, |s| s.yellow().to_string()),
        _ => sev,
    };
    let cvss = f
        .cvss
        .map(|c| format!("{c:>4.1}"))
        .unwrap_or_else(|| "   -".into());
    let fixed = f
        .fixed
        .as_deref()
        .map(|v| format!("  → {v}"))
        .unwrap_or_default();
    format!(
        "  {reach}  {kev}  {sev} {cvss}  {:<18} {} {}{fixed}",
        f.id, f.package, f.version
    )
}

fn kept<'a>(v: &'a ImageVulns, filter: &'a Filter) -> impl Iterator<Item = &'a Finding> {
    v.findings.iter().filter(|f| filter.keeps(f))
}

fn totals(results: &[(&ImageInventory, &ImageVulns)], filter: &Filter) -> (usize, usize, usize) {
    let all: Vec<&Finding> = results.iter().flat_map(|(_, v)| kept(v, filter)).collect();
    let loaded = all
        .iter()
        .filter(|f| f.reachability == Reachability::Loaded);
    (
        all.len(),
        loaded.clone().count(),
        loaded.filter(|f| f.is_kev()).count(),
    )
}

pub fn vulns_pretty(
    node: Option<&NodeVersions>,
    results: &[(&ImageInventory, &ImageVulns)],
    filter: &Filter,
    color: bool,
) -> String {
    if color && std::env::var_os("K3SEC_CLASSIC").is_none() {
        return vulns_rich(node, results, filter, tui::term_width());
    }
    let (total, loaded, kev) = totals(results, filter);
    let mut out = format!(
        "{} vulns, {} loaded ({} known exploited) across {} images\n",
        total,
        paint(color, &loaded.to_string(), |s| s.red().bold().to_string()),
        kev,
        results
            .iter()
            .filter(|(i, _)| i.digest.is_some() || !i.containers.is_empty())
            .count(),
    );
    if let Some(n) = node {
        let _ = writeln!(out, "{}", node_line(n));
    }
    out.push('\n');
    for (inv, v) in results {
        let shown: Vec<&Finding> = kept(v, filter).collect();
        let n_loaded = shown
            .iter()
            .filter(|f| f.reachability == Reachability::Loaded)
            .count();
        let _ = writeln!(out, "{}", image_title(inv, color));
        if !inv.containers.is_empty() {
            let _ = writeln!(out, "  pods: {}", pods(inv));
        }
        let _ = writeln!(
            out,
            "  {} vulns, {n_loaded} loaded{}",
            shown.len(),
            if v.cached { " (cached)" } else { "" }
        );
        for f in &shown {
            let _ = writeln!(out, "{}", finding_line(f, color));
        }
        let warn = |out: &mut String, msg: String| {
            let _ = writeln!(
                out,
                "  {} {msg}",
                paint(color, "!", |s| s.yellow().to_string())
            );
        };
        if let Some(e) = &v.error {
            warn(&mut out, format!("NOT checked for vulnerabilities: {e}"));
        }
        if v.unscanned > 0 {
            warn(
                &mut out,
                format!(
                    "{} packages not scanned by the API this run (not clean)",
                    v.unscanned
                ),
            );
        }
        for w in &inv.warnings {
            warn(&mut out, w.clone());
        }
        out.push('\n');
    }
    out
}

/// `docker.io/library/nginx:1.25.3` → `nginx:1.25.3` (pretty output only).
fn short_image(image: &str) -> &str {
    image
        .strip_prefix("docker.io/library/")
        .or_else(|| image.strip_prefix("docker.io/"))
        .unwrap_or(image)
}

fn sev_pill(s: VulnSeverity) -> String {
    match s {
        VulnSeverity::Critical => tui::pill("CRIT", Tone::Crit),
        VulnSeverity::High => tui::pill("HIGH", Tone::Bad),
        VulnSeverity::Medium => tui::pill("MED ", Tone::Warn),
        VulnSeverity::Low => tui::pill("LOW ", Tone::Dim),
        VulnSeverity::Unknown => tui::pill("UNKN", Tone::Dim),
    }
}

/// A `cells`-wide bar split by severity: crit █, high ▓, med ▒, low/unknown ░.
fn severity_bar(counts: &[usize; 5], cells: usize) -> String {
    let total: usize = counts.iter().sum();
    if total == 0 {
        return "░".repeat(cells).dimmed().to_string();
    }
    let mut out = String::new();
    let mut used = 0;
    // Critical first; every non-zero class gets at least one cell.
    for (i, (glyph, tone)) in [
        ("█", Tone::Crit),
        ("▓", Tone::Bad),
        ("▒", Tone::Warn),
        ("░", Tone::Dim),
        ("░", Tone::Dim),
    ]
    .iter()
    .enumerate()
    {
        let n = counts[4 - i];
        if n == 0 {
            continue;
        }
        let mut c = ((n as f64 / total as f64) * cells as f64).round().max(1.0) as usize;
        c = c.min(cells.saturating_sub(used));
        used += c;
        out.push_str(&tui::fg(&glyph.repeat(c), *tone));
    }
    if used < cells {
        out.push_str(&"·".repeat(cells - used).dimmed().to_string());
    }
    out
}

fn sev_slot(s: VulnSeverity) -> usize {
    match s {
        VulnSeverity::Unknown => 0,
        VulnSeverity::Low => 1,
        VulnSeverity::Medium => 2,
        VulnSeverity::High => 3,
        VulnSeverity::Critical => 4,
    }
}

/// The TTY report: headline numbers, a severity bar, a per-image chart, then
/// one ruled section per image with pill-styled, aligned findings.
pub fn vulns_rich(
    node: Option<&NodeVersions>,
    results: &[(&ImageInventory, &ImageVulns)],
    filter: &Filter,
    w: usize,
) -> String {
    let (total, loaded, kev) = totals(results, filter);
    let mut out = String::new();

    let head = match node {
        Some(n) => format!(
            " {} {} {}  {}",
            "k3sec vulns".bold(),
            "·".dimmed(),
            n.node.bold(),
            format!(
                "{} · {} · kernel {}",
                n.kubelet, n.container_runtime, n.kernel
            )
            .dimmed()
        ),
        None => format!(" {}", "k3sec vulns".bold()),
    };
    let _ = writeln!(out, "{head}\n");
    // Summary goes LAST: after a long list it is what is left on screen.
    let mut summary = String::new();
    let n_images = results.len();
    let _ = writeln!(
        summary,
        "   {} {}    {} {}    {} {}    {} {}\n",
        total.to_string().bold(),
        "vulns".dimmed(),
        loaded.to_string().red().bold(),
        "loaded".dimmed(),
        if kev > 0 {
            kev.to_string().on_red().white().bold().to_string()
        } else {
            "0".green().to_string()
        },
        "known exploited".dimmed(),
        n_images.to_string().bold(),
        "images".dimmed(),
    );

    // Loaded findings by severity, as one stacked bar.
    let mut by_sev = [0usize; 5];
    for (_, v) in results {
        for f in kept(v, filter).filter(|f| f.reachability == Reachability::Loaded) {
            by_sev[sev_slot(f.severity)] += 1;
        }
    }
    let bar_w = (w / 3).clamp(16, 40);
    let legend: Vec<String> = [
        (4, "crit", Tone::Crit),
        (3, "high", Tone::Bad),
        (2, "med", Tone::Warn),
        (1, "low", Tone::Dim),
    ]
    .iter()
    .filter(|(i, _, _)| by_sev[*i] > 0)
    .map(|(i, l, t)| tui::fg(&format!("{l} {}", by_sev[*i]), *t))
    .collect();
    let _ = writeln!(
        summary,
        "   {}  {}  {}\n",
        "loaded by severity".dimmed(),
        severity_bar(&by_sev, bar_w),
        legend.join(&" · ".dimmed().to_string())
    );

    // Per-image chart, most loaded first.
    let mut rows: Vec<(&ImageInventory, usize, usize, usize)> = results
        .iter()
        .map(|(inv, v)| {
            let shown: Vec<&Finding> = kept(v, filter).collect();
            let l = shown
                .iter()
                .filter(|f| f.reachability == Reachability::Loaded)
                .count();
            let k = shown
                .iter()
                .filter(|f| f.reachability == Reachability::Loaded && f.is_kev())
                .count();
            (*inv, l, shown.len(), k)
        })
        .collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then(b.2.cmp(&a.2)));
    let name_w = rows
        .iter()
        .map(|r| tui::width(short_image(&r.0.image)))
        .max()
        .unwrap_or(10)
        .clamp(10, (w / 3).max(10));
    let max_loaded = rows.iter().map(|r| r.1).max().unwrap_or(0);
    let chart_w = w.saturating_sub(name_w + 40).clamp(8, 30);
    let tot_w = rows
        .iter()
        .map(|r| r.2.to_string().len())
        .max()
        .unwrap_or(1);
    let lw = rows
        .iter()
        .map(|r| r.1.to_string().len())
        .max()
        .unwrap_or(1);
    for (inv, l, t, k) in &rows {
        let name = tui::pad(
            &tui::ellipsize_middle(short_image(&inv.image), name_w),
            name_w,
        );
        let bar = tui::pad(&tui::hbar(*l, max_loaded, chart_w), chart_w);
        let tail = if *k > 0 {
            format!("  {}", tui::pill(&format!("{k} KEV"), Tone::Crit))
        } else if *l == 0 {
            format!("  {}", "✓ nothing loaded".green())
        } else {
            String::new()
        };
        let _ = writeln!(
            summary,
            "   {name}  {}  {} {} {}{tail}",
            bar.red(),
            format!("{l:>lw$}").bold(),
            "/".dimmed(),
            format!("{t:>tot_w$}").dimmed(),
        );
    }
    summary.push('\n');

    // One section per image.
    for (inv, v) in results {
        let shown: Vec<&Finding> = kept(v, filter).collect();
        let n_loaded = shown
            .iter()
            .filter(|f| f.reachability == Reachability::Loaded)
            .count();
        let name = short_image(&inv.image);
        let digest = inv
            .digest
            .as_deref()
            .map(|d| d.chars().take(19).collect::<String>());
        let os = inv.os.as_ref().map(|o| {
            if o.pretty_name.is_empty() {
                o.id.clone()
            } else {
                o.pretty_name.clone()
            }
        });
        let meta: Vec<String> = digest.into_iter().chain(os).collect();
        let meta = meta.join(" · ");
        // "── name ─…─ meta ──" must fit in w - 1 cells.
        let fill = w
            .saturating_sub(tui::width(name) + tui::width(&meta) + 9)
            .clamp(3, 120);
        let _ = writeln!(
            out,
            "{} {} {} {} {}",
            "──".dimmed(),
            name.bold(),
            "─".repeat(fill).dimmed(),
            meta.dimmed(),
            "──".dimmed()
        );
        if !inv.containers.is_empty() {
            let _ = writeln!(out, "   {}  {}", "pods".dimmed(), pods(inv));
        }
        let _ = writeln!(
            out,
            "   {} {} {} {}{}",
            shown.len().to_string().bold(),
            "vulns ·".dimmed(),
            if n_loaded > 0 {
                n_loaded.to_string().red().bold().to_string()
            } else {
                "0".green().to_string()
            },
            "loaded".dimmed(),
            if v.cached {
                " · cached".dimmed().to_string()
            } else {
                String::new()
            }
        );
        if !shown.is_empty() {
            out.push('\n');
        }
        let id_w = shown.iter().map(|f| f.id.len()).max().unwrap_or(0).min(20);
        let pkg_w = shown
            .iter()
            .map(|f| tui::width(&f.package))
            .max()
            .unwrap_or(0)
            .min(24);
        let ver_w = shown
            .iter()
            .map(|f| tui::width(&f.version))
            .max()
            .unwrap_or(0)
            .min(26);
        for f in &shown {
            let loaded = f.reachability == Reachability::Loaded;
            let reach = match f.reachability {
                Reachability::Loaded => format!("{} {}", "●".red(), "LOADED ".red().bold()),
                Reachability::Dormant => "○ dormant".dimmed().to_string(),
                Reachability::Unknown => "? unknown".dimmed().to_string(),
            };
            let kev = match f.kev {
                Some(true) => tui::pill("KEV", Tone::Crit),
                Some(false) => "     ".to_string(),
                None => " ?   ".dimmed().to_string(),
            };
            let cvss = f
                .cvss
                .map(|c| format!("{c:>4.1}"))
                .unwrap_or_else(|| "   -".into());
            let id = tui::pad(&f.id, id_w);
            let pkg = tui::pad(&tui::ellipsize_middle(&f.package, pkg_w), pkg_w);
            let ver = tui::pad(&tui::ellipsize_middle(&f.version, ver_w), ver_w);
            let fixed = f
                .fixed
                .as_deref()
                .map(|v| format!("  {} {}", "→".green(), v.green()))
                .unwrap_or_default();
            let body = format!("{id}  {pkg}  {ver}");
            let body = if loaded {
                format!("{}{fixed}", body.bold())
            } else {
                format!("{}{}", body.dimmed(), fixed.dimmed())
            };
            let _ = writeln!(
                out,
                "   {reach}  {kev} {} {}  {body}",
                sev_pill(f.severity),
                if loaded {
                    cvss.bold().to_string()
                } else {
                    cvss.dimmed().to_string()
                },
            );
        }
        let warn = |out: &mut String, msg: String| {
            let _ = writeln!(out, "   {} {}", "⚠".yellow(), msg.yellow());
        };
        if let Some(e) = &v.error {
            warn(&mut out, format!("NOT checked for vulnerabilities: {e}"));
        }
        if v.unscanned > 0 {
            warn(
                &mut out,
                format!(
                    "{} packages not scanned by the API this run (not clean)",
                    v.unscanned
                ),
            );
        }
        for w in &inv.warnings {
            warn(&mut out, w.clone());
        }
        out.push('\n');
    }
    let rule = w.saturating_sub(14).min(120);
    let _ = writeln!(
        out,
        "{} {} {}\n",
        "──".dimmed(),
        "summary".bold(),
        "─".repeat(rule).dimmed()
    );
    out.push_str(&summary);
    out
}

pub fn vulns_json(
    node: Option<&NodeVersions>,
    results: &[(&ImageInventory, &ImageVulns)],
    filter: &Filter,
) -> serde_json::Value {
    let (total, loaded, kev) = totals(results, filter);
    let images: Vec<_> = results
        .iter()
        .map(|(inv, v)| {
            json!({
                "image": inv.image,
                "digest": inv.digest,
                "os": inv.os,
                "containers": inv.containers,
                "findings": kept(v, filter).collect::<Vec<_>>(),
                "unmatched_packages": v.unmatched,
                "unscanned_packages": v.unscanned,
                "cached": v.cached,
                "error": v.error,
                "warnings": inv.warnings,
            })
        })
        .collect();
    json!({
        "summary": { "vulns": total, "loaded": loaded, "kev_loaded": kev },
        "node": node,
        "images": images,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(id: &str, r: Reachability, kev: bool, sev: VulnSeverity) -> Finding {
        Finding {
            id: id.into(),
            advisories: vec![],
            package: "openssl".into(),
            version: "3.0.11".into(),
            purl: "pkg:deb/debian/openssl@3.0.11".into(),
            severity: sev,
            cvss: Some(7.5),
            kev: Some(kev),
            fixed: Some("3.0.15".into()),
            summary: String::new(),
            reachability: r,
        }
    }

    fn sample() -> (ImageInventory, ImageVulns) {
        let inv = ImageInventory {
            image: "nginx:1.27".into(),
            digest: Some("sha256:0123456789abcdef0123".into()),
            os: None,
            containers: vec![],
            packages: vec![],
            mapped_files: 0,
            warnings: vec![],
        };
        let v = ImageVulns {
            findings: vec![
                finding("CVE-1", Reachability::Loaded, true, VulnSeverity::High),
                finding(
                    "CVE-2",
                    Reachability::Dormant,
                    false,
                    VulnSeverity::Critical,
                ),
                finding("CVE-3", Reachability::Loaded, false, VulnSeverity::Low),
            ],
            unscanned: 2,
            ..Default::default()
        };
        (inv, v)
    }

    #[test]
    fn pretty_header_and_filters() {
        let (inv, v) = sample();
        let out = vulns_pretty(None, &[(&inv, &v)], &Filter::default(), false);
        assert!(
            out.starts_with("3 vulns, 2 loaded (1 known exploited) across 1 images"),
            "{out}"
        );
        assert!(out.contains("LOADED   KEV  HIGH  7.5  CVE-1"), "{out}");
        assert!(out.contains("→ 3.0.15"));
        assert!(out.contains("2 packages not scanned"));

        let rich = vulns_rich(None, &[(&inv, &v)], &Filter::default(), 100);
        assert!(
            rich.contains("nginx:1.27") && rich.contains("CVE-1"),
            "{rich}"
        );
        assert!(rich.contains("not scanned"));

        let only = Filter {
            only_loaded: true,
            min_severity: Some(VulnSeverity::Medium),
            ..Default::default()
        };
        let out = vulns_pretty(None, &[(&inv, &v)], &only, false);
        assert!(out.starts_with("1 vulns, 1 loaded"), "{out}");

        let json = vulns_json(
            None,
            &[(&inv, &v)],
            &Filter {
                kev_only: true,
                ..Default::default()
            },
        );
        assert_eq!(json["summary"]["vulns"], 1);
        assert_eq!(json["images"][0]["findings"][0]["id"], "CVE-1");
        assert_eq!(json["images"][0]["findings"][0]["reachability"], "loaded");
    }
}
