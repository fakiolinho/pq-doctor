//! `--format prometheus`: report, merge and diff metrics.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pq-doctor"));
    c.env("NO_COLOR", "1").env_remove("PQ_DOCTOR_REDACT_KEY");
    c
}

fn dir() -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("pq-doctor-prom-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&str]) -> Output {
    bin().args(args).output().unwrap()
}

fn ok(args: &[&str]) -> String {
    let o = run(args);
    assert!(
        matches!(o.status.code(), Some(0 | 2)),
        "{args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap()
}

fn log_file(d: &Path) -> PathBuf {
    let p = d.join("access.log");
    std::fs::write(
        &p,
        "1.2.3.4 \"GET / HTTP/2.0\" 200 TLSv1.3 X25519MLKEM768\n1.2.3.4 \"GET / HTTP/2.0\" 200 TLSv1.3 x25519\n",
    )
    .unwrap();
    p
}

/// Every sample line is a valid metric name, optional label set and a number,
/// and no series is repeated.
fn check_exposition(text: &str) {
    let mut seen = std::collections::HashSet::new();
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (series, value) = line
            .rsplit_once(' ')
            .unwrap_or_else(|| panic!("no value in {line:?}"));
        assert!(
            value == "NaN" || value.parse::<f64>().is_ok(),
            "bad value in {line:?}"
        );
        let name = series.split('{').next().unwrap();
        assert!(
            !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':'),
            "bad metric name in {line:?}"
        );
        assert!(seen.insert(series.to_string()), "duplicate series {series}");
        if let Some((_, rest)) = series.split_once('{') {
            let labels = rest.strip_suffix('}').expect("unterminated labels");
            // Labels are name="value" pairs; escaped quotes and newlines must
            // never break the line or the closing brace.
            let mut chars = labels.chars().peekable();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    let esc = chars.next().expect("dangling escape");
                    assert!(matches!(esc, '\\' | '"' | 'n'), "bad escape \\{esc}");
                } else if c == '"' {
                    // fine inside a value only after =; simplified check
                }
            }
        }
    }
}

#[test]
fn report_prometheus_output() {
    let d = dir();
    let log = log_file(&d);
    let asset = "web\"01\\prod";
    let out = ok(&[
        "logs",
        log.to_str().unwrap(),
        "--format",
        "prometheus",
        "--asset",
        asset,
    ]);
    check_exposition(&out);
    assert!(
        out.contains("# TYPE pq_doctor_coverage_percent gauge"),
        "{out}"
    );
    assert!(
        out.contains("pq_doctor_coverage_percent{scope=\"logs\",asset=\"web\\\"01\\\\prod\",profile=\"pq\"} 50"),
        "{out}"
    );
    assert!(
        out.contains(
            "pq_doctor_rows{scope=\"logs\",asset=\"web\\\"01\\\\prod\",status=\"not_pq\"} 1"
        ),
        "{out}"
    );
    assert!(
        out.contains("pq_doctor_row{scope=\"logs\",asset=\"web\\\"01\\\\prod\",check=\"tls\""),
        "{out}"
    );
    assert!(out.ends_with('\n'));
}

#[test]
fn merge_prometheus_output_has_fleet_and_asset_metrics() {
    let d = dir();
    let log = log_file(&d);
    let a = d.join("a.json");
    let b = d.join("b.json");
    let o = run(&[
        "logs",
        log.to_str().unwrap(),
        "--json",
        "--asset",
        "a.example",
    ]);
    std::fs::write(&a, &o.stdout).unwrap();
    let o = run(&[
        "logs",
        log.to_str().unwrap(),
        "--json",
        "--asset",
        "b.example",
    ]);
    std::fs::write(&b, &o.stdout).unwrap();
    let out = ok(&[
        "merge",
        a.to_str().unwrap(),
        b.to_str().unwrap(),
        "--format",
        "prometheus",
    ]);
    check_exposition(&out);
    assert!(
        out.contains(
            "pq_doctor_coverage_percent{scope=\"fleet\",asset=\"fleet\",profile=\"pq\"} 33"
        ),
        "{out}"
    );
    assert!(
        out.contains("pq_doctor_rows{scope=\"logs\",asset=\"a.example\",status=\"pq\"} 1"),
        "{out}"
    );
    assert!(
        out.contains("pq_doctor_row{scope=\"logs\",asset=\"b.example\""),
        "{out}"
    );
}

fn diff_report(path: &Path, status: &str, detail: &str) {
    std::fs::write(
        path,
        serde_json::json!({
            "schema_version": "1.1",
            "tool": "pq-doctor",
            "version": "0.20.1",
            "generated_at_unix": 1,
            "scope": "host",
            "asset": "web-01",
            "hostname": "web-01",
            "os": "Ubuntu 24.04",
            "profile": "pq",
            "findings": [
                {"id": "tls:a", "layer": "a \"quoted\"\nb", "status": status, "detail": detail, "check": "tls"}
            ]
        })
        .to_string(),
    )
    .unwrap();
}

#[test]
fn diff_and_heal_prometheus_output() {
    let d = dir();
    let before = d.join("before.json");
    let after = d.join("after.json");
    diff_report(&before, "pq", "pq");
    diff_report(&after, "not_pq", "classical");
    let out = ok(&[
        "diff",
        before.to_str().unwrap(),
        after.to_str().unwrap(),
        "--format",
        "prometheus",
    ]);
    check_exposition(&out);
    assert!(
        out.contains("pq_doctor_diff_changes{kind=\"regressed\"} 1"),
        "{out}"
    );
    assert!(out.contains("pq_doctor_diff_needs_attention 1"), "{out}");
    assert!(
        out.contains("pq_doctor_diff_change{kind=\"regressed\",asset=\"web-01\",check=\"tls\",id=\"tls:a\",layer=\"a \\\"quoted\\\"\\nb\",before=\"pq\",after=\"not_pq\"} 1"),
        "{out}"
    );

    let heal = ok(&[
        "heal",
        "--from",
        before.to_str().unwrap(),
        "--format",
        "prometheus",
    ]);
    check_exposition(&heal);
    assert!(heal.contains("pq_doctor_rows{scope=\"heal\""), "{heal}");
}

#[test]
fn prometheus_is_not_available_where_it_does_not_apply() {
    let d = dir();
    let log = log_file(&d);
    let o = run(&[
        "logs",
        log.to_str().unwrap(),
        "--json",
        "--asset",
        "x",
        "--format",
        "prometheus",
    ]);
    assert_eq!(o.status.code(), Some(1));
    let a = d.join("a.json");
    let b = d.join("b.json");
    diff_report(&a, "pq", "pq");
    diff_report(&b, "pq", "pq");
    let o = run(&[
        "diff",
        a.to_str().unwrap(),
        b.to_str().unwrap(),
        "--format",
        "html",
    ]);
    assert_eq!(o.status.code(), Some(1));
    let o = run(&["verify", "/no/such/pack.zip", "--format", "prometheus"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("prometheus"));
}
