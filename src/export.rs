//! `--format markdown` (for issues and PRs) and `--format sarif` (SARIF
//! 2.1.0, for GitHub code scanning), both built from the JSON report.

use serde_json::{json, Value};

use crate::report::{glossary_link, Finding, Report, Status};

/// A Markdown table cell: `|` and `\` escaped, line breaks folded.
fn cell(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_break = false;
    for c in s.chars() {
        match c {
            '\r' | '\n' => {
                if !in_break {
                    out.push(' ');
                }
                in_break = true;
                continue;
            }
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            _ => out.push(c),
        }
        in_break = false;
    }
    out
}

/// The gate decision as one sentence (Markdown and GitHub job summaries).
pub fn gate_sentence(g: &crate::report::Gate) -> String {
    let flags = if g.flags.is_empty() {
        "none".to_string()
    } else {
        g.flags.join(", ")
    };
    let min = g
        .min_coverage
        .map(|m| m.to_string())
        .unwrap_or_else(|| "null".into());
    let unreachable = if g.unreachable.is_empty() {
        "none".to_string()
    } else {
        g.unreachable
            .iter()
            .map(|u| format!("{} ({}, {})", u.target, u.reason, u.detail))
            .collect::<Vec<_>>()
            .join("; ")
    };
    let reasons = if g.reasons.is_empty() {
        "none".to_string()
    } else {
        g.reasons.join(", ")
    };
    let nist_rows = if g.nist_disallowed_rows.is_empty() {
        "none".to_string()
    } else {
        g.nist_disallowed_rows.join("; ")
    };
    format!(
        "Gate: result {}; exit_code {}; flags [{}]; min_coverage {}; unreachable [{}]; allowed_unreachable {}; partly_ready_rows {}; reasons [{}]; nist_disallowed_rows [{}].",
        g.result, g.exit_code, flags, min, unreachable, g.allowed_unreachable, g.partly_ready_rows, reasons, nist_rows
    )
}

/// The report as Markdown: a short summary and one table row per finding.
/// The HTML report's Markdown export makes the same document.
pub fn markdown(r: &Report) -> String {
    let mut o = vec!["# pq-doctor report".to_string(), String::new()];
    o.push(format!("Scope: {}  ", cell(&r.scope)));
    if !r.identity.asset.is_empty() {
        o.push(format!("Asset: {}  ", cell(&r.identity.asset)));
    }
    match r.profile.as_str() {
        "cnsa2" => o.push("Profile: CNSA 2.0 (only ML-KEM-1024 key exchange is PQ ready)  ".into()),
        "fips" => o.push("Profile: FIPS 203 (final ML-KEM with handshake/config evidence; not a CMVP certification)  ".into()),
        "nist" => {
            let as_of = r
                .nist
                .as_ref()
                .and_then(|n| n.get("as_of"))
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(crate::nist::current_as_of);
            o.push(format!("Profile: NIST · as of {as_of}  "));
        }
        "mixed" => {
            o.push("Profile: mixed (the reports were judged under different profiles)  ".into())
        }
        _ => {}
    }
    if let Some(warning) = r
        .nist_catalog
        .as_ref()
        .and_then(|c| c.get("warning"))
        .and_then(Value::as_str)
    {
        o.push(format!("{warning}  "));
    }
    let c = &r.counts;
    if let Some(p) = r.coverage.percent {
        let mut cov = format!(
            "Coverage: {} of {} judged rows {} ({p}%)",
            r.coverage.pq,
            r.coverage.total,
            Status::Pq.word()
        );
        if c.unknown > 0 {
            cov.push_str(&format!(
                "; {} row{} could not be tested",
                c.unknown,
                if c.unknown == 1 { "" } else { "s" }
            ));
        }
        if c.info > 0 {
            cov.push_str(&format!(
                "; {} info row{} not judged",
                c.info,
                if c.info == 1 { "" } else { "s" }
            ));
        }
        o.push(format!("{cov}  "));
    }
    o.push(format!(
        "Rows: {} {}, {} {}, {} {}, {} {}, {} {}",
        c.not_pq,
        Status::NotPq.word(),
        c.partial,
        Status::Partial.word(),
        c.unknown,
        Status::Unknown.word(),
        c.pq,
        Status::Pq.word(),
        c.info,
        Status::Info.word()
    ));
    if let Some(g) = &r.gate {
        o.push(gate_sentence(g));
    }
    o.push(String::new());
    let show_nist = r.findings.iter().any(|f| f.nist.is_some());
    if show_nist {
        o.push("| section | layer | status | nist | detail | check | fix |".into());
        o.push(format!("|{}", " --- |".repeat(7)));
    } else {
        o.push("| section | layer | status | detail | check | fix |".into());
        o.push(format!("|{}", " --- |".repeat(6)));
    }
    for f in &r.findings {
        let fix = f.fix.as_ref().map(|x| x.summary.as_str()).unwrap_or("");
        let nist = f
            .nist
            .as_ref()
            .map(crate::nist::short_label)
            .unwrap_or_default();
        if show_nist {
            o.push(format!(
                "| {} | {} | {} | {} | {} | {} | {} |",
                cell(&f.section),
                cell(&f.layer),
                cell(f.status.word()),
                cell(&nist),
                cell(f.display_detail()),
                cell(&f.check),
                cell(fix)
            ));
        } else {
            o.push(format!(
                "| {} | {} | {} | {} | {} | {} |",
                cell(&f.section),
                cell(&f.layer),
                cell(f.status.word()),
                cell(f.display_detail()),
                cell(&f.check),
                cell(fix)
            ));
        }
    }
    if r.profile == "nist" {
        o.push(String::new());
        o.push(crate::nist::closing_line(&r.findings));
    }
    if let Some(x) = &r.exposure {
        let nist = (r.profile == "nist").then(|| {
            r.nist_catalog
                .as_ref()
                .and_then(|c| c.get("dataset_version"))
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(crate::nist::catalog_version)
        });
        o.extend(crate::exposure::markdown_for(
            x,
            r.generated_at_unix as i64,
            &|s| cell(s),
            nist.as_deref(),
        ));
    }
    o.join("\n") + "\n"
}

/// How many rows the GitHub step summary shows before saying "more".
const GITHUB_SUMMARY_ROWS: usize = 10;
/// Most workflow annotations one run emits, so a huge repo can't flood a PR.
const GITHUB_ANNOTATIONS_MAX: usize = 30;
/// Most locations annotated for one non-info code finding.
const GITHUB_ANNOTATIONS_PER_ROW: usize = 10;

fn status_order(s: Status) -> u8 {
    match s {
        Status::NotPq => 0,
        Status::Partial => 1,
        Status::Unknown => 2,
        Status::Info => 3,
        Status::Pq => 4,
    }
}

/// First sentence of a row's detail, whitespace-collapsed and capped so a
/// GitHub summary stays readable.
fn first_sentence(text: &str) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let end = flat.find(". ").map(|i| i + 1).unwrap_or(flat.len());
    let sentence = flat[..end].trim();
    if sentence.chars().count() <= 260 {
        return sentence.to_string();
    }
    let mut out: String = sentence.chars().take(257).collect();
    out.push_str("...");
    out
}

/// The shortest actionable fix line for a row: its first step (plus a short
/// command when there is one), else the remedy summary, else the detail.
fn action_text(f: &Finding) -> String {
    if let Some(fix) = &f.fix {
        if let Some(step) = fix.steps.first() {
            let text = step.text.trim().trim_end_matches(':');
            let command = step.code.as_deref().and_then(|code| {
                let first = code.lines().next().unwrap_or("").trim();
                (!first.is_empty() && first.chars().count() <= 90).then(|| format!("(`{first}`)"))
            });
            if !text.is_empty() {
                let first = match command {
                    Some(cmd) => format!("{text} {cmd}"),
                    None => text.to_string(),
                };
                if first.starts_with("Measure ") {
                    if let Some(next) = fix.steps.get(1) {
                        let next_text = next.text.trim().trim_end_matches(':');
                        if !next_text.is_empty() {
                            return format!("{first}; {next_text}");
                        }
                    }
                }
                return first;
            }
        }
        if !fix.summary.is_empty() {
            return fix.summary.clone();
        }
    }
    first_sentence(f.display_detail())
}

/// Compact Markdown for `$GITHUB_STEP_SUMMARY`: the verdict or no-verdict
/// state, then the rows that need attention with their concrete next step.
pub fn github_summary(r: &Report) -> String {
    let mut o = vec![format!("## pq-doctor · {}", cell(&r.scope)), String::new()];
    if r.profile == "nist" {
        let as_of = r
            .nist
            .as_ref()
            .and_then(|n| n.get("as_of"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(crate::nist::current_as_of);
        o.push(format!("_NIST profile · as of {as_of}_"));
        o.push(String::new());
    }
    if let Some(warning) = r
        .nist_catalog
        .as_ref()
        .and_then(|c| c.get("warning"))
        .and_then(Value::as_str)
    {
        o.push(format!("**{warning}**"));
        o.push(String::new());
    }
    let c = &r.counts;
    if let Some(p) = r.coverage.percent {
        let mut parts = Vec::new();
        if c.not_pq > 0 {
            parts.push(format!("{} {}", c.not_pq, Status::NotPq.word()));
        }
        if c.partial > 0 {
            parts.push(format!("{} {}", c.partial, Status::Partial.word()));
        }
        if c.unknown > 0 {
            parts.push(format!("{} {}", c.unknown, Status::Unknown.word()));
        }
        if c.info > 0 {
            parts.push(format!("{} {}", c.info, Status::Info.word()));
        }
        let mut extra = String::new();
        if c.unknown > 0 {
            extra.push_str(&format!(
                "; {} row{} could not be tested",
                c.unknown,
                if c.unknown == 1 { "" } else { "s" }
            ));
        }
        if c.info > 0 {
            extra.push_str(&format!(
                "; {} info row{} not judged",
                c.info,
                if c.info == 1 { "" } else { "s" }
            ));
        }
        let suffix = if parts.is_empty() {
            String::new()
        } else {
            format!(" · {}", parts.join(" · "))
        };
        o.push(format!(
            "**{} of {} judged rows PQ ready ({p}%)**{extra}{suffix}",
            r.coverage.pq, r.coverage.total
        ));
    } else if r.findings.is_empty() {
        o.push("**No rows** · nothing to report".into());
    } else {
        let mut bits = vec!["**Nothing judged**".to_string()];
        if c.unknown > 0 {
            bits.push(format!(
                "{} row{} could not be tested",
                c.unknown,
                if c.unknown == 1 { "" } else { "s" }
            ));
        }
        if c.info > 0 {
            bits.push(format!(
                "{} info row{} not judged",
                c.info,
                if c.info == 1 { "" } else { "s" }
            ));
        }
        let mut head = bits.join(" · ");
        if r.scope == "code" {
            head.push_str(
                " · source scan only; verify the deployed runtime with `pq-doctor scan` or `pq-doctor probe`.",
            );
        } else {
            head.push_str(" · no row has a post-quantum verdict yet.");
        }
        o.push(head);
    }
    if let Some(g) = &r.gate {
        o.push(gate_sentence(g));
    }
    o.push(String::new());
    if r.findings.is_empty() {
        o.push("No known services, ports or runtimes found.".into());
    } else {
        let mut rows: Vec<&Finding> = r
            .findings
            .iter()
            .filter(|f| f.status != Status::Pq)
            .collect();
        rows.sort_by_key(|f| status_order(f.status));
        let total = rows.len();
        o.push("| | Layer | Finding | Next step |".into());
        o.push("| --- | --- | --- | --- |".into());
        for f in rows.iter().take(GITHUB_SUMMARY_ROWS) {
            let next = action_text(f);
            o.push(format!(
                "| {} | {} | {} | {} |",
                cell(f.status.word()),
                cell(&f.layer),
                cell(&first_sentence(f.display_detail())),
                cell(&next)
            ));
        }
        if total > GITHUB_SUMMARY_ROWS {
            o.push(String::new());
            o.push(format!(
                "_{} more row(s); run `pq-doctor {} --fix` for the full plan._",
                total - GITHUB_SUMMARY_ROWS,
                cell(&r.scope)
            ));
        }
    }
    o.push(String::new());
    let asset = if r.identity.asset.is_empty() {
        String::new()
    } else {
        format!(" · {}", cell(&r.identity.asset))
    };
    o.push(format!(
        "<sub>pq-doctor {}{} · [How checks work](https://fakiolinho.github.io/pq-doctor/reference/findings/)</sub>",
        cell(r.version),
        asset
    ));
    o.join("\n") + "\n"
}

/// Escape a workflow-command property (`file=`, `title=`, ...).
fn gh_property(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
        .replace(':', "%3A")
        .replace(',', "%2C")
}

/// Escape workflow-command message data.
fn gh_data(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

fn code_locations(f: &Finding) -> Vec<(String, u32)> {
    let mut locs: Vec<(String, u32)> = Vec::new();
    for item in &f.items {
        if let Some(loc) = code_location(&item.name) {
            if !locs.contains(&loc) {
                locs.push(loc);
            }
        }
    }
    locs
}

/// GitHub Actions workflow commands: inline annotations at source locations
/// for `code` rows, and job-level annotations for other judged rows. Info
/// rows annotate only their first source location, or stay silent.
pub fn github_annotations(r: &Report) -> String {
    let mut out = String::new();
    let mut emitted = 0usize;
    for f in &r.findings {
        if emitted >= GITHUB_ANNOTATIONS_MAX || f.status == Status::Pq {
            continue;
        }
        let cmd = match f.status {
            Status::NotPq => "error",
            Status::Partial | Status::Unknown => "warning",
            Status::Info => "notice",
            Status::Pq => continue,
        };
        let action = action_text(f);
        let message = if action.is_empty() {
            first_sentence(f.display_detail())
        } else {
            format!("{} ({}) · {}", f.layer, f.status.word(), action)
        };
        let title = format!("pq-doctor · {}", f.layer);
        let locs = code_locations(f);
        if locs.is_empty() {
            if f.status == Status::Info {
                continue;
            }
            out.push_str(&format!(
                "::{} title={}::{}\n",
                cmd,
                gh_property(&title),
                gh_data(&message)
            ));
            emitted += 1;
            continue;
        }
        let limit = if f.status == Status::Info {
            1
        } else {
            GITHUB_ANNOTATIONS_PER_ROW
        };
        for (path, line) in locs.into_iter().take(limit) {
            if emitted >= GITHUB_ANNOTATIONS_MAX {
                break;
            }
            out.push_str(&format!(
                "::{} file={},line={},title={}::{}\n",
                cmd,
                gh_property(&path),
                line,
                gh_property(&title),
                gh_data(&message)
            ));
            emitted += 1;
        }
    }
    out
}

/// The SARIF level for a status; `None` for rows that are not results
/// (post-quantum, info).
fn level(s: Status) -> Option<&'static str> {
    match s {
        Status::NotPq => Some("error"),
        Status::Partial | Status::Unknown => Some("warning"),
        Status::Pq | Status::Info => None,
    }
}

/// The report as a SARIF 2.1.0 log: one rule per check id, one result per
/// row that is not post-quantum (error), partial or unknown (warning).
/// There are no source files, so each result's location is the asset and
/// the layer: a logical location, plus a placeholder artifact URI
/// (`pq-doctor/<scope>/<asset>`) because GitHub code scanning only shows
/// results that have a physical location. In a fleet report (`merge`)
/// each row's own asset is used.
pub fn sarif(r: &Report) -> Value {
    let mut checks: Vec<&str> = Vec::new();
    for f in &r.findings {
        if !checks.contains(&f.check.as_str()) {
            checks.push(&f.check);
        }
    }
    let rules: Vec<Value> = checks
        .iter()
        .map(|c| {
            let link = glossary_link(c);
            json!({
                "id": c,
                "name": c,
                "shortDescription": { "text": format!("Post-quantum key exchange: {c}") },
                "fullDescription": {
                    "text": format!("pq-doctor's {c} check: whether this layer negotiates or offers a post-quantum (ML-KEM) key exchange.")
                },
                "helpUri": link,
                "help": {
                    "text": format!("What the {c} check looks at, what its verdicts mean and how to fix them: {link}"),
                    "markdown": format!("What the `{c}` check looks at, what its verdicts mean and how to fix them: [findings glossary]({link})")
                },
                "defaultConfiguration": { "level": "warning" },
                "properties": { "tags": ["security", "cryptography", "post-quantum"] }
            })
        })
        .collect();
    let asset = &r.identity.asset;
    let uri = format!("pq-doctor/{}/{}", r.scope, uri_part(asset));
    let results: Vec<Value> = r
        .findings
        .iter()
        .filter_map(|f| {
            let level = level(f.status)?;
            let index = checks.iter().position(|c| *c == f.check).unwrap_or(0);
            let mut text = format!("{}: {}", f.layer, f.status.word());
            if !f.display_detail().is_empty() {
                text.push_str(&format!(" ({})", f.display_detail()));
            }
            if let Some(fix) = &f.fix {
                text.push_str(&format!(". {}", fix.summary));
            }
            let mut props = json!({ "id": f.id, "status": f.status });
            if let Some(nist) = &f.nist {
                props["nist"] = nist.clone();
            }
            if !f.section.is_empty() {
                props["section"] = json!(f.section);
            }
            // A fleet report's rows each name their own asset.
            let (asset, uri) = if f.asset.is_empty() {
                (asset.as_str(), uri.clone())
            } else {
                props["asset"] = json!(f.asset);
                (
                    f.asset.as_str(),
                    format!("pq-doctor/{}/{}", r.scope, uri_part(&f.asset)),
                )
            };
            let mut locations = Vec::new();
            if r.scope == "code" || f.check.starts_with("code-") {
                for item in &f.items {
                    if let Some((path, line)) = code_location(&item.name) {
                        if locations.iter().any(|l: &Value| {
                            l["physicalLocation"]["artifactLocation"]["uri"].as_str()
                                == Some(path.as_str())
                                && l["physicalLocation"]["region"]["startLine"].as_u64()
                                    == Some(line as u64)
                        }) {
                            continue;
                        }
                        locations.push(json!({
                            "physicalLocation": {
                                "artifactLocation": { "uri": path },
                                "region": { "startLine": line }
                            },
                            "logicalLocations": [{
                                "name": f.layer,
                                "fullyQualifiedName": format!("{asset}/{}", f.layer),
                                "kind": "resource"
                            }]
                        }));
                    }
                }
            }
            if locations.is_empty() {
                locations.push(json!({
                    "physicalLocation": {
                        "artifactLocation": { "uri": uri },
                        "region": { "startLine": 1 }
                    },
                    "logicalLocations": [{
                        "name": f.layer,
                        "fullyQualifiedName": format!("{asset}/{}", f.layer),
                        "kind": "resource"
                    }]
                }));
            }
            Some(json!({
                "ruleId": f.check,
                "ruleIndex": index,
                "level": level,
                "message": { "text": text },
                "locations": locations,
                "partialFingerprints": { "pqDoctorFindingId/v1": f.id },
                "properties": props
            }))
        })
        .collect();
    let mut run_props = json!({
        "asset": asset,
        "hostname": r.identity.hostname,
        "os": r.identity.os,
        "profile": r.profile,
        "coverage": r.coverage
    });
    if let Some(g) = &r.gate {
        run_props["gate"] = json!(g);
    }
    if let Some(nist) = &r.nist {
        let mut nist = nist.clone();
        if let Some(as_of) = nist.get("as_of").and_then(Value::as_str) {
            nist["label"] = json!(format!("as of {as_of}"));
        }
        run_props["nist"] = nist;
    }
    if let Some(catalog) = &r.nist_catalog {
        run_props["nist_catalog"] = catalog.clone();
    }
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "pq-doctor",
                    "version": r.version,
                    "semanticVersion": r.version,
                    "informationUri": "https://fakiolinho.github.io/pq-doctor/",
                    "rules": rules
                }
            },
            "automationDetails": { "id": format!("pq-doctor/{}/{}/", r.scope, uri_part(asset)) },
            "results": results,
            "properties": run_props
        }]
    })
}

/// A source location from a `code` row item, `path:line`.
fn code_location(name: &str) -> Option<(String, u32)> {
    let (path, line) = name.rsplit_once(':')?;
    if path.is_empty() || path.contains(['\n', '\r']) {
        return None;
    }
    let line: u32 = line.parse().ok()?;
    (line > 0).then(|| (path.replace('\\', "/"), line))
}

/// An asset name as one URI path segment.
fn uri_part(s: &str) -> String {
    let out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        "unknown".into()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use crate::report::{Coverage, Finding};

    fn report() -> Report {
        let mut evil = Finding::new("a | b", Status::NotPq, "line one\nline two | \\ end");
        evil.section = "machine".into();
        let fs = vec![
            evil,
            Finding::new("tls x.example:443", Status::Pq, "X25519MLKEM768"),
            Finding::new("tls y.example:443", Status::Partial, "only some"),
            Finding::new("Tailscale", Status::Unknown, "no answer"),
            Finding::new("SSH keys", Status::Info, "2 keys").with_check("ssh-keys"),
        ];
        let id = Identity {
            asset: "web 01".into(),
            hostname: "web01".into(),
            machine_id: None,
            os: "Ubuntu 24.04".into(),
            labels: Default::default(),
        };
        Report::new("probe", fs.clone(), Coverage::of(&fs), None, id, 0)
    }

    #[test]
    fn markdown_has_a_summary_and_escaped_rows() {
        let md = markdown(&report());
        assert!(md.starts_with("# pq-doctor report\n\nScope: probe  \nAsset: web 01  \nCoverage: 1 of 3 judged rows PQ ready (33%); 1 row could not be tested; 1 info row not judged  \nRows: 1 not PQ ready, 1 partly ready, 1 unknown, 1 PQ ready, 1 info\n\n| section | layer | status | detail | check | fix |\n| --- | --- | --- | --- | --- | --- |\n"), "{md}");
        assert!(
            md.contains(
                "| machine | a \\| b | not PQ ready | line one line two \\| \\\\ end | tls |"
            ),
            "{md}"
        );
        // Every row has the same number of unescaped pipes.
        for line in md.lines().filter(|l| l.starts_with('|')) {
            let pipes = line
                .replace("\\\\", "")
                .replace("\\|", "")
                .matches('|')
                .count();
            assert_eq!(pipes, 7, "{line}");
        }
    }

    #[test]
    fn github_summary_is_tight_and_actionable() {
        let md = github_summary(&report());
        assert!(md.starts_with("## pq-doctor · probe\n\n"), "{md}");
        assert!(
            md.contains("**1 of 3 judged rows PQ ready (33%)**; 1 row could not be tested; 1 info row not judged"),
            "{md}"
        );
        assert!(
            md.contains("| not PQ ready | a \\| b | line one line two \\| \\\\ end |"),
            "{md}"
        );
        assert!(
            md.contains("| partly ready | tls y.example:443 | only some | only some |"),
            "{md}"
        );
        assert!(md.contains("| info | SSH keys | 2 keys | 2 keys |"), "{md}");
        assert!(md.contains("<sub>pq-doctor "), "{md}");
        // A code-only info report says there is no verdict and points to runtime checks.
        let mut code = report();
        code.scope = "code".into();
        code.findings = vec![
            Finding::new("Node runtime TLS", Status::Info, "Node >=22.0.0")
                .with_check("code-node-runtime"),
        ];
        code.counts = crate::report::Counts::of(&code.findings);
        code.coverage = Coverage::of(&code.findings);
        let md = github_summary(&code);
        assert!(
            md.contains("**Nothing judged** · 1 info row not judged"),
            "{md}"
        );
        assert!(md.contains("source scan only"), "{md}");
        assert!(md.contains("Node runtime TLS"), "{md}");
    }

    #[test]
    fn github_annotations_are_located_and_escaped() {
        use crate::report::Item;
        let mut code = report();
        code.scope = "code".into();
        let mut info = Finding::new("Node runtime TLS", Status::Info, "Node >=22.0.0")
            .with_check("code-node-runtime")
            .with_items(vec![
                Item {
                    name: "src/lib/a.ts:7".into(),
                    status: None,
                    detail: String::new(),
                },
                Item {
                    name: "src/lib/a.ts:7".into(),
                    status: None,
                    detail: String::new(),
                },
                Item {
                    name: "src/lib/b.ts:9".into(),
                    status: None,
                    detail: String::new(),
                },
            ]);
        info.fix = Some(crate::heal::Remedy {
            summary: "Upgrade Node.".into(),
            steps: vec![crate::heal::Step {
                text: "Upgrade to Node 24.x LTS, or 22.20+:".into(),
                code: None,
            }],
            verify: None,
        });
        let mut error = Finding::new(
            "Node TLS pin",
            Status::NotPq,
            "maxVersion pins TLS below 1.3",
        )
        .with_check("code-node-tls")
        .with_items(vec![Item {
            name: "src/tls.ts:2".into(),
            status: None,
            detail: "maxVersion".into(),
        }]);
        error.fix = Some(crate::heal::Remedy {
            summary: "Remove the pin.".into(),
            steps: vec![],
            verify: None,
        });
        code.findings = vec![info, error];
        let out = github_annotations(&code);
        assert_eq!(
            out.matches("::notice file=src/lib/a.ts,line=7").count(),
            1,
            "{out}"
        );
        assert!(!out.contains("src/lib/b.ts"), "{out}");
        assert!(
            out.contains("::error file=src/tls.ts,line=2,title=pq-doctor · Node TLS pin::"),
            "{out}"
        );
        assert!(out.contains("Upgrade to Node 24.x LTS, or 22.20+"), "{out}");
        // Non-code rows become job-level annotations, with escaped properties.
        let annotations = github_annotations(&report());
        assert!(
            annotations.contains("::error title=pq-doctor · a | b::"),
            "{annotations}"
        );
        assert!(
            annotations.contains("::warning title=pq-doctor · tls y.example%3A443::"),
            "{annotations}"
        );
        assert!(
            annotations.contains("::warning title=pq-doctor · Tailscale::"),
            "{annotations}"
        );
        assert!(!annotations.contains("SSH keys"), "{annotations}");
    }

    #[test]
    fn nist_tier_appears_in_markdown_and_sarif() {
        let mut r = report();
        r.findings[0].nist = Some(serde_json::json!({
            "status": "deprecated",
            "changes_on": "2028-01-01",
            "changes_to": "disallowed",
            "record_id": "ecdsa",
            "catalog_version": "0.1.0",
            "components": []
        }));
        let md = markdown(&r);
        assert!(md.contains("| nist |"), "{md}");
        assert!(md.contains("deprecated (changes 2028-01-01)"), "{md}");
        let s = sarif(&r);
        let result = &s["runs"][0]["results"][0];
        assert_eq!(result["properties"]["nist"]["status"], "deprecated");
        assert_eq!(result["properties"]["nist"]["changes_on"], "2028-01-01");
    }

    #[test]
    fn sarif_has_the_required_shape() {
        let s = sarif(&report());
        check_sarif(&s);
        let results = s["runs"][0]["results"].as_array().unwrap();
        let levels: Vec<&str> = results
            .iter()
            .map(|r| r["level"].as_str().unwrap())
            .collect();
        assert_eq!(levels, ["error", "warning", "warning"]);
        assert_eq!(
            results[0]["partialFingerprints"]["pqDoctorFindingId/v1"],
            "tls:a-b"
        );
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "pq-doctor/probe/web_01"
        );
        let rules = s["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 3, "tls, tailscale and ssh-keys");
        assert!(rules[0]["helpUri"]
            .as_str()
            .unwrap()
            .ends_with("/reference/findings/#tls"));
    }

    /// The fields SARIF 2.1.0 requires, and the ones GitHub code scanning
    /// reads.
    pub fn check_sarif(s: &Value) {
        assert_eq!(s["version"], "2.1.0");
        assert!(s["$schema"].as_str().unwrap().contains("sarif-2.1.0"));
        let runs = s["runs"].as_array().unwrap();
        assert_eq!(runs.len(), 1);
        let driver = &runs[0]["tool"]["driver"];
        assert_eq!(driver["name"], "pq-doctor");
        let rules = driver["rules"].as_array().unwrap();
        let ids: Vec<&str> = rules.iter().map(|r| r["id"].as_str().unwrap()).collect();
        let mut uniq = ids.clone();
        uniq.sort();
        uniq.dedup();
        assert_eq!(uniq.len(), ids.len(), "rule ids are unique");
        for r in rules {
            assert!(r["shortDescription"]["text"].is_string());
            assert!(r["helpUri"].as_str().unwrap().starts_with("https://"));
            assert!(r["help"]["text"].is_string());
        }
        for res in runs[0]["results"].as_array().unwrap() {
            let rule = res["ruleId"].as_str().unwrap();
            let i = res["ruleIndex"].as_u64().unwrap() as usize;
            assert_eq!(ids[i], rule);
            assert!(matches!(
                res["level"].as_str().unwrap(),
                "error" | "warning"
            ));
            assert!(!res["message"]["text"].as_str().unwrap().is_empty());
            let loc = &res["locations"][0];
            assert!(loc["physicalLocation"]["artifactLocation"]["uri"].is_string());
            assert!(loc["logicalLocations"][0]["name"].is_string());
            assert!(res["partialFingerprints"]["pqDoctorFindingId/v1"].is_string());
        }
    }
}
