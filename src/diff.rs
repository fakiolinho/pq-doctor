//! `pq-doctor diff`: compare two saved `--json` reports.
//!
//! Rows are matched by their asset and stable finding id, falling back to
//! check + layer when an id is missing or changed. Changes are classified as
//! new, regressed, improved, fixed, changed or removed. Unchanged rows are
//! counted but left out. Reads local files only and never contacts anything.

use std::collections::{BTreeMap, HashSet};
use std::io::Read as _;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::report::{check_for_layer, layer_slug, Finding, Status};
use crate::ui;

/// A report as `diff` reads it (single reports and fleet reports alike).
#[derive(Debug, Clone, Deserialize)]
pub struct Input {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub generated_at_unix: u64,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub asset: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub findings: Vec<Finding>,
}

/// The report-level fields kept on each side of a diff.
#[derive(Debug, Clone, Serialize)]
pub struct Meta {
    pub asset: String,
    pub scope: String,
    pub hostname: String,
    pub os: String,
    pub version: String,
    pub profile: String,
    pub generated_at_unix: u64,
}

impl From<&Input> for Meta {
    fn from(r: &Input) -> Self {
        Meta {
            asset: r.asset.clone(),
            scope: r.scope.clone(),
            hostname: r.hostname.clone(),
            os: r.os.clone(),
            version: r.version.clone(),
            profile: if r.profile.is_empty() {
                "pq".into()
            } else {
                r.profile.clone()
            },
            generated_at_unix: r.generated_at_unix,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Side {
    pub status: Status,
    pub detail: String,
}

impl From<&Finding> for Side {
    fn from(f: &Finding) -> Self {
        Side {
            status: f.status,
            detail: f.detail.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Change {
    pub kind: &'static str,
    pub asset: String,
    pub id: String,
    pub layer: String,
    pub check: String,
    pub before: Option<Side>,
    pub after: Option<Side>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Summary {
    pub new: u64,
    pub regressed: u64,
    pub fixed: u64,
    pub improved: u64,
    pub changed: u64,
    pub removed: u64,
    pub unchanged: u64,
    /// New rows that aren't PQ ready, plus every regression. `--fail-on-new`
    /// exits 2 when this is non-zero.
    pub needs_attention: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Diff {
    pub tool: &'static str,
    pub version: &'static str,
    pub scope: &'static str,
    pub generated_at_unix: u64,
    pub before: Meta,
    pub after: Meta,
    pub summary: Summary,
    pub changes: Vec<Change>,
}

/// Read one saved `--json` report (`-` is stdin).
pub fn load(path: &Path) -> Result<Input> {
    let name = path.display().to_string();
    let mut bytes = Vec::new();
    if name == "-" {
        std::io::stdin()
            .take(crate::fleet::MAX_FILE + 1)
            .read_to_end(&mut bytes)
            .context("reading the report from stdin")?;
    } else {
        std::fs::File::open(path)
            .and_then(|f| {
                f.take(crate::fleet::MAX_FILE + 1)
                    .read_to_end(&mut bytes)
                    .map(|_| ())
            })
            .with_context(|| format!("reading {name}"))?;
    }
    if bytes.len() as u64 > crate::fleet::MAX_FILE {
        bail!(
            "{name}: over {} MiB; not a pq-doctor report",
            crate::fleet::MAX_FILE >> 20
        );
    }
    let from = if name == "-" { "stdin" } else { &name };
    let v: Value = serde_json::from_slice(&bytes)
        .with_context(|| format!("{from} is not JSON (save reports with --json)"))?;
    let Some(o) = v.as_object() else {
        bail!("{from} is not a pq-doctor report: not a JSON object");
    };
    if o.get("tool").and_then(Value::as_str) != Some("pq-doctor") {
        bail!(
            "{from} is not a pq-doctor report (no \"tool\": \"pq-doctor\"); save one with --json"
        );
    }
    match o.get("schema_version").and_then(Value::as_str) {
        Some(s) if s.starts_with("1.") => {}
        Some(s) => bail!("{from}: schema_version {s}: this pq-doctor reads 1.x reports"),
        None => bail!("{from}: no schema_version (made by pq-doctor before 0.9?)"),
    }
    if !o.get("findings").is_some_and(Value::is_array) {
        bail!("{from} is not a pq-doctor report: no \"findings\" list");
    }
    let mut r: Input =
        serde_json::from_value(v).with_context(|| format!("{from}: malformed pq-doctor report"))?;
    if r.asset.trim().is_empty() {
        r.asset = if r.hostname.is_empty() {
            "unknown".into()
        } else {
            r.hostname.clone()
        };
    }
    if r.findings.iter().any(|f| f.id.is_empty()) {
        fill_ids(&mut r.findings);
    }
    Ok(r)
}

fn check_of(f: &Finding) -> String {
    if f.check.is_empty() {
        check_for_layer(&f.layer).to_string()
    } else {
        f.check.clone()
    }
}

/// Fill only the missing finding ids, leaving existing ids untouched.
fn fill_ids(findings: &mut [Finding]) {
    let mut seen: HashSet<String> = findings
        .iter()
        .filter(|f| !f.id.is_empty())
        .map(|f| f.id.clone())
        .collect();
    for f in findings.iter_mut().filter(|f| f.id.is_empty()) {
        let check = check_of(f);
        let base = format!("{check}:{}", layer_slug(&f.layer, &check));
        let mut id = base.clone();
        let mut n = 2;
        while !seen.insert(id.clone()) {
            id = format!("{base}-{n}");
            n += 1;
        }
        f.id = id;
    }
}

/// Apply `--redact` to a report before comparing it.
pub fn redact(input: &mut Input, r: &crate::redact::Redactor) {
    r.learn_host(&input.hostname);
    r.findings(&mut input.findings);
    let (asset, hostname) = r.asset(&input.asset, &input.hostname);
    input.asset = asset;
    input.hostname = hostname;
}

fn asset_of(report_asset: &str, report_hostname: &str, f: &Finding) -> String {
    if !f.asset.is_empty() {
        f.asset.clone()
    } else if !report_asset.is_empty() {
        report_asset.to_string()
    } else if !report_hostname.is_empty() {
        report_hostname.to_string()
    } else {
        "unknown".into()
    }
}

/// Worse than another status: higher is worse; `Info` is not a verdict.
fn severity(s: Status) -> Option<u8> {
    match s {
        Status::Pq => Some(0),
        Status::Partial => Some(1),
        Status::Unknown => Some(2),
        Status::NotPq => Some(3),
        Status::Info => None,
    }
}

fn needs_attention(kind: &str, after: Option<&Status>) -> bool {
    match kind {
        "regressed" => true,
        "new" => matches!(
            after,
            Some(Status::NotPq | Status::Partial | Status::Unknown)
        ),
        _ => false,
    }
}

fn take_unused(indices: Option<&Vec<usize>>, used: &mut [bool]) -> Option<usize> {
    let i = indices?
        .iter()
        .copied()
        .find(|&i| !used.get(i).copied().unwrap_or(true))?;
    used[i] = true;
    Some(i)
}

fn classify(b: &Finding, a: &Finding) -> &'static str {
    if b.status != a.status {
        if a.status == Status::Pq && b.status != Status::Pq {
            return "fixed";
        }
        match (severity(b.status), severity(a.status)) {
            (Some(bs), Some(as_)) if as_ > bs => "regressed",
            (Some(bs), Some(as_)) if as_ < bs => "improved",
            _ => "changed",
        }
    } else if b.detail != a.detail {
        "changed"
    } else {
        "same"
    }
}

/// Compare two reports.
pub fn build(before: Input, after: Input) -> Diff {
    let before_meta = Meta::from(&before);
    let after_meta = Meta::from(&after);
    let before_asset = if before.asset.is_empty() {
        before.hostname.as_str()
    } else {
        before.asset.as_str()
    };
    let before_hostname = before.hostname.as_str();
    let after_asset = if after.asset.is_empty() {
        after.hostname.as_str()
    } else {
        after.asset.as_str()
    };
    let after_hostname = after.hostname.as_str();
    let before_rows: Vec<(String, Finding)> = before
        .findings
        .into_iter()
        .map(|f| (asset_of(before_asset, before_hostname, &f), f))
        .collect();
    let after_rows: Vec<(String, Finding)> = after
        .findings
        .into_iter()
        .map(|f| (asset_of(after_asset, after_hostname, &f), f))
        .collect();

    let mut by_id: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    let mut by_layer: BTreeMap<(String, String, String), Vec<usize>> = BTreeMap::new();
    for (i, (asset, f)) in before_rows.iter().enumerate() {
        if !f.id.is_empty() {
            by_id
                .entry((asset.clone(), f.id.clone()))
                .or_default()
                .push(i);
        }
        by_layer
            .entry((asset.clone(), check_of(f), f.layer.clone()))
            .or_default()
            .push(i);
    }

    let mut used = vec![false; before_rows.len()];
    let mut pairs: Vec<(String, Option<Finding>, Option<Finding>)> = Vec::new();
    for (asset, f) in after_rows {
        let mut idx = None;
        if !f.id.is_empty() {
            idx = take_unused(by_id.get(&(asset.clone(), f.id.clone())), &mut used);
        }
        if idx.is_none() {
            let key = (asset.clone(), check_of(&f), f.layer.clone());
            idx = take_unused(by_layer.get(&key), &mut used);
        }
        match idx {
            Some(i) => pairs.push((asset, Some(before_rows[i].1.clone()), Some(f))),
            None => pairs.push((asset, None, Some(f))),
        }
    }
    for (i, (asset, f)) in before_rows.iter().enumerate() {
        if !used[i] {
            pairs.push((asset.clone(), Some(f.clone()), None));
        }
    }

    let mut summary = Summary::default();
    let mut changes = Vec::new();
    for (asset, b, a) in pairs {
        let kind = match (&b, &a) {
            (None, Some(_)) => "new",
            (Some(_), None) => "removed",
            (Some(b), Some(a)) => classify(b, a),
            (None, None) => continue,
        };
        if kind == "same" {
            summary.unchanged += 1;
            continue;
        }
        match kind {
            "new" => summary.new += 1,
            "regressed" => summary.regressed += 1,
            "fixed" => summary.fixed += 1,
            "improved" => summary.improved += 1,
            "changed" => summary.changed += 1,
            "removed" => summary.removed += 1,
            _ => {}
        }
        let attention = needs_attention(kind, a.as_ref().map(|x| &x.status));
        if attention {
            summary.needs_attention += 1;
        }
        let (layer, check, fix) = match a.as_ref().or(b.as_ref()) {
            Some(f) => (
                f.layer.clone(),
                check_of(f),
                f.fix.as_ref().map(|x| x.summary.clone()),
            ),
            None => (String::new(), String::new(), None),
        };
        let id = a
            .as_ref()
            .map(|f| f.id.clone())
            .filter(|id| !id.is_empty())
            .or_else(|| b.as_ref().map(|f| f.id.clone()).filter(|id| !id.is_empty()))
            .unwrap_or_else(|| format!("{check}:{}", layer_slug(&layer, &check)));
        changes.push(Change {
            kind,
            asset,
            id,
            layer,
            check,
            before: b.as_ref().map(Side::from),
            after: a.as_ref().map(Side::from),
            fix,
        });
    }
    changes.sort_by(|x, y| {
        let rank = |k: &str| match k {
            "regressed" => 0,
            "new" => 1,
            "fixed" => 2,
            "improved" => 3,
            "changed" => 4,
            "removed" => 5,
            _ => 6,
        };
        let att = |c: &Change| {
            if needs_attention(c.kind, c.after.as_ref().map(|s| &s.status)) {
                0u8
            } else {
                1u8
            }
        };
        let sev = |c: &Change| {
            c.after
                .as_ref()
                .and_then(|s| severity(s.status))
                .or_else(|| c.before.as_ref().and_then(|s| severity(s.status)))
                .unwrap_or(0)
        };
        (rank(x.kind), att(x), sev(x), &x.asset, &x.layer, &x.id).cmp(&(
            rank(y.kind),
            att(y),
            sev(y),
            &y.asset,
            &y.layer,
            &y.id,
        ))
    });
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Diff {
        tool: "pq-doctor",
        version: env!("CARGO_PKG_VERSION"),
        scope: "diff",
        generated_at_unix: now,
        before: before_meta,
        after: after_meta,
        summary,
        changes,
    }
}

fn fit(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(n.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

fn pad(s: &str, n: usize) -> String {
    format!("{s}{}", " ".repeat(n.saturating_sub(s.chars().count())))
}

fn plain_transition(c: &Change) -> String {
    match (&c.before, &c.after) {
        (None, Some(a)) => format!("new · {}", a.status.word()),
        (Some(b), None) => format!("removed · {}", b.status.word()),
        (Some(b), Some(a)) => format!("{} → {}", b.status.word(), a.status.word()),
        (None, None) => String::new(),
    }
}

fn colored_transition(c: &Change, st: &ui::Style) -> String {
    match (&c.before, &c.after) {
        (None, Some(a)) => format!("new · {}", st.status(a.status)),
        (Some(b), None) => format!("removed · {}", st.status(b.status)),
        (Some(b), Some(a)) => format!("{} → {}", st.status(b.status), st.status(a.status)),
        (None, None) => String::new(),
    }
}

fn title(d: &Diff) -> String {
    if d.before.asset == d.after.asset && d.before.scope == d.after.scope {
        format!("{} ({})", d.after.asset, d.after.scope)
    } else {
        format!(
            "{} ({}) → {} ({})",
            d.before.asset, d.before.scope, d.after.asset, d.after.scope
        )
    }
}

fn show_asset(d: &Diff) -> bool {
    d.before.scope == "fleet"
        || d.after.scope == "fleet"
        || d.before.asset != d.after.asset
        || d.changes
            .iter()
            .any(|c| c.asset != d.before.asset && c.asset != d.after.asset)
}

/// The diff for a terminal.
pub fn table(d: &Diff, st: &ui::Style) -> String {
    let mut out = String::new();
    let sub = format!("diff · {}", title(d));
    if st.color {
        out.push_str(&st.banner(&sub));
        out.push('\n');
    } else {
        out.push_str(&format!(
            "{} {}\n\n",
            st.bold("pq-doctor"),
            st.dim(&format!("· {sub}"))
        ));
    }
    if d.changes.is_empty() {
        out.push_str("  No changes between the reports.\n");
    } else {
        let assets: Vec<String> = d.changes.iter().map(|c| fit(&c.asset, 28)).collect();
        let wa = if show_asset(d) {
            assets
                .iter()
                .map(|s| s.chars().count())
                .max()
                .unwrap_or(0)
                .max(5)
        } else {
            0
        };
        let layers: Vec<String> = d.changes.iter().map(|c| fit(&c.layer, 36)).collect();
        let wl = layers
            .iter()
            .map(|s| s.chars().count())
            .max()
            .unwrap_or(0)
            .max(5);
        let trans: Vec<String> = d.changes.iter().map(plain_transition).collect();
        let wt = trans
            .iter()
            .map(|s| s.chars().count())
            .max()
            .unwrap_or(0)
            .max(4);
        let show_fix = d
            .changes
            .iter()
            .any(|c| c.fix.as_deref().is_some_and(|f| !f.is_empty()));
        let base = 2 + 10 + 2 + wl + 2 + wt + 2 + if wa > 0 { wa + 2 } else { 0 };
        let avail = st.width.max(60).saturating_sub(base).max(20);
        let (wd, wf) = if show_fix {
            let wf = (avail * 2 / 5).max(16);
            (avail.saturating_sub(wf + 2).max(20), wf)
        } else {
            (avail, 0)
        };
        let mut head = format!("  {}  {}", pad("KIND", 10), pad("LAYER", wl));
        if wa > 0 {
            head.push_str(&format!("  {}", pad("ASSET", wa)));
        }
        head.push_str(&format!("  {}  {}", pad("STATUS", wt), "DETAIL"));
        if show_fix {
            head.push_str(&format!("  {}", pad("FIX", wf)));
        }
        out.push_str(&st.dim(&head));
        out.push('\n');
        for (i, c) in d.changes.iter().enumerate() {
            let mut line = format!("  {}  {}", pad(c.kind, 10), pad(&layers[i], wl));
            if wa > 0 {
                line.push_str(&format!("  {}", pad(&assets[i], wa)));
            }
            let detail = c
                .after
                .as_ref()
                .or(c.before.as_ref())
                .map(|s| fit(&s.detail.replace(['\r', '\n'], " "), wd))
                .unwrap_or_default();
            line.push_str(&format!(
                "  {}  {detail}",
                pad(&colored_transition(c, st), wt)
            ));
            if show_fix {
                let fix = c
                    .fix
                    .as_deref()
                    .map(|f| fit(&f.replace(['\r', '\n'], " "), wf))
                    .unwrap_or_default();
                line.push_str(&format!("  {}", pad(&fix, wf)));
            }
            out.push_str(&line);
            out.push('\n');
        }
    }
    let s = &d.summary;
    out.push_str(&format!(
        "\n  {} {} new · {} regressed · {} fixed · {} improved · {} changed · {} removed · {} unchanged\n",
        st.bold("Summary:"),
        s.new,
        s.regressed,
        s.fixed,
        s.improved,
        s.changed,
        s.removed,
        s.unchanged
    ));
    if s.needs_attention > 0 {
        out.push_str(&ui::note(
            "New rows that are not PQ ready and regressions need attention; --fail-on-new exits 2 on them.",
            st,
        ));
    }
    out
}

fn md_cell(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace(['\r', '\n'], " ")
}

/// The diff as Markdown.
pub fn markdown(d: &Diff) -> String {
    let mut o = vec!["# pq-doctor diff".to_string(), String::new()];
    o.push(format!(
        "Before: {} ({}, {})  ",
        md_cell(&d.before.asset),
        md_cell(&d.before.scope),
        if d.before.version.is_empty() {
            "unknown version"
        } else {
            &d.before.version
        }
    ));
    o.push(format!(
        "After: {} ({}, {})  ",
        md_cell(&d.after.asset),
        md_cell(&d.after.scope),
        if d.after.version.is_empty() {
            "unknown version"
        } else {
            &d.after.version
        }
    ));
    let s = &d.summary;
    o.push(format!(
        "Changes: {} new, {} regressed, {} fixed, {} improved, {} changed, {} removed, {} unchanged",
        s.new, s.regressed, s.fixed, s.improved, s.changed, s.removed, s.unchanged
    ));
    o.push(String::new());
    if d.changes.is_empty() {
        o.push("No changes between the reports.".into());
        return o.join("\n") + "\n";
    }
    o.push("| change | asset | layer | before | after | detail | fix |".into());
    o.push("| --- | --- | --- | --- | --- | --- | --- |".into());
    for c in &d.changes {
        let before = c.before.as_ref().map(|s| s.status.word()).unwrap_or("n/a");
        let after = c.after.as_ref().map(|s| s.status.word()).unwrap_or("n/a");
        let detail = c
            .after
            .as_ref()
            .or(c.before.as_ref())
            .map(|s| s.detail.as_str())
            .unwrap_or("");
        let fix = c.fix.as_deref().unwrap_or("");
        o.push(format!(
            "| {} | {} | {} | {} | {} | {} | {} |",
            c.kind,
            md_cell(&c.asset),
            md_cell(&c.layer),
            before,
            after,
            md_cell(detail),
            md_cell(fix)
        ));
    }
    o.join("\n") + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(asset: &str, rows: &[(&str, &str, Status, &str)]) -> Input {
        let mut findings = Vec::new();
        for (id, layer, status, detail) in rows {
            let mut f = Finding::new(*layer, *status, *detail);
            f.id = (*id).into();
            f.check = "tls".into();
            findings.push(f);
        }
        Input {
            version: "0.20.1".into(),
            generated_at_unix: 1,
            scope: "host".into(),
            asset: asset.into(),
            hostname: asset.into(),
            os: "Ubuntu 24.04".into(),
            profile: "pq".into(),
            findings,
        }
    }

    #[test]
    fn classifies_changes() {
        let before = report(
            "web-01",
            &[
                ("tls:a", "a", Status::NotPq, "old"),
                ("tls:b", "b", Status::Pq, "pq"),
                ("tls:c", "c", Status::Partial, "partial"),
                ("tls:d", "d", Status::Pq, "same"),
                ("tls:f", "f", Status::NotPq, "bad"),
            ],
        );
        let after = report(
            "web-01",
            &[
                ("tls:a", "a", Status::NotPq, "old"),
                ("tls:b", "b", Status::Partial, "partial"),
                ("tls:c", "c", Status::Pq, "pq"),
                ("tls:d", "d", Status::Pq, "same"),
                ("tls:e", "e", Status::NotPq, "new bad"),
                ("tls:f", "f", Status::Partial, "partly"),
            ],
        );
        let d = build(before, after);
        assert_eq!(d.summary.new, 1);
        assert_eq!(d.summary.regressed, 1);
        assert_eq!(d.summary.fixed, 1);
        assert_eq!(d.summary.improved, 1);
        assert_eq!(d.summary.unchanged, 2);
        assert_eq!(d.summary.needs_attention, 2);
        let kinds: Vec<&str> = d.changes.iter().map(|c| c.kind).collect();
        assert_eq!(kinds, ["regressed", "new", "fixed", "improved"]);
    }

    #[test]
    fn falls_back_to_check_and_layer_when_ids_differ() {
        let before = report(
            "web-01",
            &[("old-id", "tls example:443", Status::NotPq, "old")],
        );
        let after = report(
            "web-01",
            &[("new-id", "tls example:443", Status::NotPq, "old")],
        );
        let d = build(before, after);
        assert_eq!(d.summary.unchanged, 1);
        assert_eq!(d.summary.new, 0);
        assert_eq!(d.summary.removed, 0);
    }

    #[test]
    fn fix_hints_are_kept_in_json_table_and_markdown() {
        let before = report("web-01", &[("tls:a", "a", Status::Pq, "pq")]);
        let mut after = report("web-01", &[("tls:a", "a", Status::NotPq, "classical")]);
        after.findings[0].fix = Some(crate::heal::Remedy {
            summary: "Enable ML-KEM in nginx.".into(),
            steps: vec![],
            verify: None,
        });
        let d = build(before, after);
        assert_eq!(d.changes[0].kind, "regressed");
        assert_eq!(d.changes[0].fix.as_deref(), Some("Enable ML-KEM in nginx."));
        let j = serde_json::to_value(&d).unwrap();
        assert_eq!(j["changes"][0]["fix"], "Enable ML-KEM in nginx.");
        assert!(table(&d, &ui::Style::plain(120)).contains("Enable ML-KEM in nginx."));
        assert!(markdown(&d).contains("| Enable ML-KEM in nginx. |"));
    }

    #[test]
    fn new_pq_rows_do_not_need_attention() {
        let before = report("web-01", &[]);
        let after = report("web-01", &[("tls:a", "a", Status::Pq, "pq")]);
        let d = build(before, after);
        assert_eq!(d.summary.new, 1);
        assert_eq!(d.summary.needs_attention, 0);
    }

    #[test]
    fn removed_and_changed() {
        let before = report(
            "web-01",
            &[
                ("tls:a", "a", Status::Pq, "pq"),
                ("tls:b", "b", Status::Pq, "v1"),
            ],
        );
        let after = report("web-01", &[("tls:b", "b", Status::Pq, "v2")]);
        let d = build(before, after);
        assert_eq!(d.summary.removed, 1);
        assert_eq!(d.summary.changed, 1);
        assert_eq!(d.changes.len(), 2);
    }

    #[test]
    fn json_and_markdown_render() {
        let before = report("web-01", &[("tls:a", "a", Status::NotPq, "old")]);
        let after = report("web-01", &[]);
        let d = build(before, after);
        let j = serde_json::to_value(&d).unwrap();
        assert_eq!(j["scope"], "diff");
        assert_eq!(j["changes"][0]["kind"], "removed");
        let md = markdown(&d);
        assert!(md.contains("# pq-doctor diff"));
        assert!(md.contains("removed"));
        let t = table(&d, &ui::Style::plain(100));
        assert!(t.contains("removed"));
        assert!(t.contains("Summary:"));
    }

    #[test]
    fn fleet_assets_are_kept_apart() {
        let mut before = report("fleet", &[("web-01/tls:a", "a", Status::Pq, "pq")]);
        before.scope = "fleet".into();
        before.findings[0].asset = "web-01".into();
        let mut after = report("fleet", &[("web-02/tls:a", "a", Status::Pq, "pq")]);
        after.scope = "fleet".into();
        after.findings[0].asset = "web-02".into();
        let d = build(before, after);
        assert_eq!(d.summary.removed, 1);
        assert_eq!(d.summary.new, 1);
        assert_eq!(d.changes[0].asset, "web-02");
    }
}
