//! `--format prometheus`: Prometheus text exposition (0.0.4), suitable for a
//! node_exporter textfile collector or an OpenMetrics-compatible scrape.
//!
//! Output is a single snapshot with no timestamps and no listener. Label
//! names are fixed and values are escaped and bounded, so a report with
//! hostile strings still produces valid exposition text.

use std::fmt::Write as _;

use crate::diff::Diff;
use crate::fleet::Asset;
use crate::report::{Report, Status};

/// Maximum characters kept in one label value. Long layers and identifiers
/// are truncated with `…`; the finding id stays available in its own label.
const MAX_LABEL_CHARS: usize = 256;

fn label(s: &str) -> String {
    let mut out = String::new();
    let mut n = 0;
    let mut cut = false;
    for c in s.chars() {
        let piece: String = match c {
            '\\' => "\\\\".into(),
            '"' => "\\\"".into(),
            '\n' => "\\n".into(),
            c if c.is_control() => " ".into(),
            c => c.to_string(),
        };
        let len = piece.chars().count();
        if n + len > MAX_LABEL_CHARS - 1 {
            cut = true;
            break;
        }
        out.push_str(&piece);
        n += len;
    }
    if cut {
        out.push('…');
    }
    out
}

fn sample(out: &mut String, metric: &str, labels: &[(&str, &str)], value: impl std::fmt::Display) {
    out.push_str(metric);
    if !labels.is_empty() {
        out.push('{');
        for (i, (k, v)) in labels.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(out, "{k}=\"{}\"", label(v));
        }
        out.push('}');
    }
    let _ = writeln!(out, " {value}");
}

fn header(out: &mut String, metric: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {metric} {help}");
    let _ = writeln!(out, "# TYPE {metric} {kind}");
}

fn status_key(s: Status) -> &'static str {
    match s {
        Status::Pq => "pq",
        Status::Partial => "partial",
        Status::NotPq => "not_pq",
        Status::Unknown => "unknown",
        Status::Info => "info",
    }
}

fn count_for(c: &crate::report::Counts, status: &str) -> u64 {
    match status {
        "pq" => c.pq,
        "partial" => c.partial,
        "not_pq" => c.not_pq,
        "unknown" => c.unknown,
        _ => c.info,
    }
}

const STATUSES: [&str; 5] = ["pq", "partial", "not_pq", "unknown", "info"];

/// A single report (or a merged fleet report) as Prometheus metrics. When
/// `assets` is non-empty, each asset's coverage and counts are emitted too,
/// alongside the fleet totals.
pub fn report_with_assets(r: &Report, assets: &[Asset]) -> String {
    let mut out = String::new();
    if let Some(warning) = r
        .nist_catalog
        .as_ref()
        .and_then(|c| c.get("warning"))
        .and_then(serde_json::Value::as_str)
    {
        let _ = writeln!(out, "# WARNING: {warning}");
    }
    let scope = r.scope.as_str();
    let asset = r.identity.asset.as_str();
    let profile = r.profile.as_str();

    header(
        &mut out,
        "pq_doctor_info",
        "gauge",
        "Information about a pq-doctor report or fleet asset; the value is always 1.",
    );
    sample(
        &mut out,
        "pq_doctor_info",
        &[
            ("scope", scope),
            ("asset", asset),
            ("version", r.version),
            ("profile", profile),
        ],
        1,
    );
    for a in assets {
        sample(
            &mut out,
            "pq_doctor_info",
            &[
                ("scope", &a.scope),
                ("asset", &a.asset),
                ("version", &a.version),
                ("profile", &a.profile),
            ],
            1,
        );
    }

    header(
        &mut out,
        "pq_doctor_coverage_percent",
        "gauge",
        "Share of judged rows that are PQ ready (0 to 100; connections for logs). Absent when nothing was judged.",
    );
    if let Some(p) = r.coverage.percent {
        sample(
            &mut out,
            "pq_doctor_coverage_percent",
            &[("scope", scope), ("asset", asset), ("profile", profile)],
            p,
        );
    }
    for a in assets {
        if let Some(p) = a.coverage.percent {
            sample(
                &mut out,
                "pq_doctor_coverage_percent",
                &[
                    ("scope", &a.scope),
                    ("asset", &a.asset),
                    ("profile", &a.profile),
                ],
                p,
            );
        }
    }

    header(
        &mut out,
        "pq_doctor_rows",
        "gauge",
        "Number of rows by status for the report and, for a fleet, each asset.",
    );
    for s in STATUSES {
        sample(
            &mut out,
            "pq_doctor_rows",
            &[("scope", scope), ("asset", asset), ("status", s)],
            count_for(&r.counts, s),
        );
    }
    for a in assets {
        for s in STATUSES {
            sample(
                &mut out,
                "pq_doctor_rows",
                &[("scope", &a.scope), ("asset", &a.asset), ("status", s)],
                count_for(&a.counts, s),
            );
        }
    }

    header(
        &mut out,
        "pq_doctor_row",
        "gauge",
        "One sample per finding row (always 1), labelled by scope, asset, check, id, layer and status.",
    );
    for f in &r.findings {
        let row_asset = if f.asset.is_empty() {
            asset
        } else {
            f.asset.as_str()
        };
        let row_scope = assets
            .iter()
            .find(|a| a.asset == row_asset)
            .map(|a| a.scope.as_str())
            .unwrap_or(scope);
        let check = if f.check.is_empty() {
            crate::report::check_for_layer(&f.layer)
        } else {
            f.check.as_str()
        };
        sample(
            &mut out,
            "pq_doctor_row",
            &[
                ("scope", row_scope),
                ("asset", row_asset),
                ("check", check),
                ("id", &f.id),
                ("layer", &f.layer),
                ("status", status_key(f.status)),
            ],
            1,
        );
    }
    out
}

/// A single report as Prometheus metrics.
pub fn report(r: &Report) -> String {
    report_with_assets(r, &[])
}

/// A `diff` document as Prometheus metrics: change counts and one sample per
/// changed row.
pub fn diff(d: &Diff) -> String {
    let mut out = String::new();
    header(
        &mut out,
        "pq_doctor_diff_changes",
        "gauge",
        "Number of rows in each diff change class.",
    );
    let s = &d.summary;
    for (kind, n) in [
        ("new", s.new),
        ("regressed", s.regressed),
        ("fixed", s.fixed),
        ("improved", s.improved),
        ("changed", s.changed),
        ("removed", s.removed),
        ("unchanged", s.unchanged),
    ] {
        sample(&mut out, "pq_doctor_diff_changes", &[("kind", kind)], n);
    }
    header(
        &mut out,
        "pq_doctor_diff_needs_attention",
        "gauge",
        "New rows that are not PQ ready plus regressions; --fail-on-new exits 2 on these.",
    );
    sample(
        &mut out,
        "pq_doctor_diff_needs_attention",
        &[],
        s.needs_attention,
    );
    header(
        &mut out,
        "pq_doctor_diff_change",
        "gauge",
        "One sample per changed row (always 1), labelled by kind, asset, check, id, layer and before/after status.",
    );
    for c in &d.changes {
        let before = c
            .before
            .as_ref()
            .map(|x| status_key(x.status))
            .unwrap_or("none");
        let after = c
            .after
            .as_ref()
            .map(|x| status_key(x.status))
            .unwrap_or("none");
        sample(
            &mut out,
            "pq_doctor_diff_change",
            &[
                ("kind", c.kind),
                ("asset", &c.asset),
                ("check", &c.check),
                ("id", &c.id),
                ("layer", &c.layer),
                ("before", before),
                ("after", after),
            ],
            1,
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use crate::report::{Coverage, Finding};
    use std::collections::BTreeMap;

    fn report_with(findings: Vec<Finding>) -> Report {
        let counts = crate::report::Counts::of(&findings);
        let coverage = Coverage::of(&findings);
        let mut r = Report::new(
            "host",
            findings,
            coverage,
            None,
            Identity {
                asset: "web-01".into(),
                hostname: "web-01".into(),
                machine_id: None,
                os: "Ubuntu 24.04".into(),
                labels: BTreeMap::new(),
            },
            1,
        );
        r.counts = counts;
        r
    }

    #[test]
    fn emits_coverage_counts_and_rows() {
        let mut f1 = Finding::new("tls example:443", Status::NotPq, "classical");
        f1.id = "tls:example-443".into();
        f1.check = "tls".into();
        let mut f2 = Finding::new("SSH server", Status::Pq, "mlkem768x25519-sha256");
        f2.id = "ssh:ssh-server".into();
        f2.check = "ssh-server".into();
        let r = report_with(vec![f1, f2]);
        let out = report(&r);
        assert!(
            out.contains("# TYPE pq_doctor_coverage_percent gauge"),
            "{out}"
        );
        assert!(
            out.contains(
                "pq_doctor_coverage_percent{scope=\"host\",asset=\"web-01\",profile=\"pq\"} 50"
            ),
            "{out}"
        );
        assert!(
            out.contains("pq_doctor_rows{scope=\"host\",asset=\"web-01\",status=\"pq\"} 1"),
            "{out}"
        );
        assert!(
            out.contains("pq_doctor_rows{scope=\"host\",asset=\"web-01\",status=\"not_pq\"} 1"),
            "{out}"
        );
        assert!(
            out.contains("pq_doctor_rows{scope=\"host\",asset=\"web-01\",status=\"info\"} 0"),
            "{out}"
        );
        assert!(out.contains("pq_doctor_row{scope=\"host\",asset=\"web-01\",check=\"tls\",id=\"tls:example-443\",layer=\"tls example:443\",status=\"not_pq\"} 1"), "{out}");
        assert!(out.ends_with('\n'));
    }

    #[test]
    fn labels_are_escaped_and_bounded() {
        let long = format!("line one\nline two \"quoted\" \\ {}", "x".repeat(400));
        let mut f = Finding::new(&long, Status::Partial, "detail\r\t");
        f.id = "tls:a\"b".into();
        f.check = "tls".into();
        let mut r = report_with(vec![f]);
        r.findings[0].id = "tls:a\"b".into();
        let out = report(&r);
        let row = out
            .lines()
            .find(|l| l.starts_with("pq_doctor_row{"))
            .expect("row sample");
        assert!(
            row.contains("layer=\"line one\\nline two \\\"quoted\\\" \\\\"),
            "{row}"
        );
        assert!(row.contains("id=\"tls:a\\\"b\""), "{row}");
        assert!(!row[..row.find("} 1").unwrap()].contains('\n'));
        assert!(!row.contains('\r'), "{row}");
        let val = row
            .split("layer=\"")
            .nth(1)
            .unwrap()
            .split("\",status=")
            .next()
            .unwrap();
        assert!(val.ends_with('…'), "{row}");
        assert!(
            val.chars().count() <= MAX_LABEL_CHARS,
            "{}",
            val.chars().count()
        );
    }

    #[test]
    fn fleet_metrics_include_each_asset() {
        let mut r = report_with(vec![]);
        r.scope = "fleet".into();
        r.identity.asset = "fleet".into();
        r.coverage = Coverage::new(1, 0, 1, 0);
        let mut counts = crate::report::Counts::of(&[]);
        counts.pq = 1;
        let asset = Asset {
            asset: "web-02".into(),
            scope: "host".into(),
            hostname: "web-02".into(),
            os: "Ubuntu".into(),
            labels: BTreeMap::new(),
            generated_at_unix: 1,
            version: "0.20.1".into(),
            profile: "pq".into(),
            signature: crate::sign::Summary::unsigned(),
            counts,
            coverage: Coverage::new(1, 0, 0, 0),
            worst: Status::Info,
            group: "web-02".into(),
        };
        let out = report_with_assets(&r, &[asset]);
        assert!(
            out.contains(
                "pq_doctor_coverage_percent{scope=\"fleet\",asset=\"fleet\",profile=\"pq\"} 50"
            ),
            "{out}"
        );
        assert!(
            out.contains(
                "pq_doctor_coverage_percent{scope=\"host\",asset=\"web-02\",profile=\"pq\"} 100"
            ),
            "{out}"
        );
        assert!(
            out.contains("pq_doctor_rows{scope=\"host\",asset=\"web-02\",status=\"pq\"} 1"),
            "{out}"
        );
        assert!(out.contains("pq_doctor_info{scope=\"host\",asset=\"web-02\",version=\"0.20.1\",profile=\"pq\"} 1"), "{out}");
    }

    #[test]
    fn diff_metrics() {
        let before = crate::diff::Input {
            version: "0.20.1".into(),
            generated_at_unix: 1,
            scope: "host".into(),
            asset: "web-01".into(),
            hostname: "web-01".into(),
            os: "Ubuntu".into(),
            profile: "pq".into(),
            findings: vec![{
                let mut f = Finding::new("a", Status::Pq, "pq");
                f.id = "tls:a".into();
                f.check = "tls".into();
                f
            }],
        };
        let after = crate::diff::Input {
            findings: vec![{
                let mut f = Finding::new("a", Status::NotPq, "classical");
                f.id = "tls:a".into();
                f.check = "tls".into();
                f
            }],
            generated_at_unix: 2,
            ..before.clone()
        };
        let d = crate::diff::build(before, after);
        let out = diff(&d);
        assert!(
            out.contains("pq_doctor_diff_changes{kind=\"regressed\"} 1"),
            "{out}"
        );
        assert!(out.contains("pq_doctor_diff_needs_attention 1"), "{out}");
        assert!(out.contains("pq_doctor_diff_change{kind=\"regressed\",asset=\"web-01\",check=\"tls\",id=\"tls:a\",layer=\"a\",before=\"pq\",after=\"not_pq\"} 1"), "{out}");
    }
}
