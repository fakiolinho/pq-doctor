//! `--format markdown` (for issues and PRs) and `--format sarif` (SARIF
//! 2.1.0, for GitHub code scanning), both built from the JSON report.

use serde_json::{json, Value};

use crate::report::{glossary_link, Report, Status};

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
        "mixed" => {
            o.push("Profile: mixed (the reports were judged under different profiles)  ".into())
        }
        _ => {}
    }
    if let Some(p) = r.coverage.percent {
        o.push(format!(
            "Coverage: {} of {} {} ({p}%)  ",
            r.coverage.pq,
            r.coverage.total,
            Status::Pq.word()
        ));
    }
    let c = &r.counts;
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
    o.push(String::new());
    o.push("| section | layer | status | detail | check | fix |".into());
    o.push(format!("|{}", " --- |".repeat(6)));
    for f in &r.findings {
        let fix = f.fix.as_ref().map(|x| x.summary.as_str()).unwrap_or("");
        o.push(format!(
            "| {} | {} | {} | {} | {} | {} |",
            cell(&f.section),
            cell(&f.layer),
            cell(f.status.word()),
            cell(&f.detail),
            cell(&f.check),
            cell(fix)
        ));
    }
    if let Some(x) = &r.exposure {
        o.extend(crate::exposure::markdown(
            x,
            r.generated_at_unix as i64,
            &|s| cell(s),
        ));
    }
    o.join("\n") + "\n"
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
            if !f.detail.is_empty() {
                text.push_str(&format!(" ({})", f.detail));
            }
            if let Some(fix) = &f.fix {
                text.push_str(&format!(". {}", fix.summary));
            }
            let mut props = json!({ "id": f.id, "status": f.status });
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
            "properties": {
                "asset": asset,
                "hostname": r.identity.hostname,
                "os": r.identity.os,
                "coverage": r.coverage
            }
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
        assert!(md.starts_with("# pq-doctor report\n\nScope: probe  \nAsset: web 01  \nCoverage: 1 of 4 PQ ready (25%)  \nRows: 1 not PQ ready, 1 partly ready, 1 unknown, 1 PQ ready, 1 info\n\n| section | layer | status | detail | check | fix |\n| --- | --- | --- | --- | --- | --- |\n"), "{md}");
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
