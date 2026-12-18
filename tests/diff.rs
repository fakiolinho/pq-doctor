//! `pq-doctor diff`: comparing saved reports, exit codes and formats.

use std::path::PathBuf;
use std::process::Command;

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pq-doctor"));
    c.env("NO_COLOR", "1");
    c
}

fn tmp(name: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("pq-doctor-diff-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d.join(name)
}

fn report(name: &str, asset: &str, rows: &[(&str, &str, &str, &str)]) -> PathBuf {
    let findings: Vec<serde_json::Value> = rows
        .iter()
        .map(|(id, layer, status, detail)| {
            serde_json::json!({
                "id": id,
                "layer": layer,
                "status": status,
                "detail": detail,
                "check": "tls"
            })
        })
        .collect();
    let doc = serde_json::json!({
        "schema_version": "1.1",
        "tool": "pq-doctor",
        "version": "0.20.1",
        "generated_at_unix": 1,
        "scope": "host",
        "asset": asset,
        "hostname": asset,
        "os": "Ubuntu 24.04",
        "profile": "pq",
        "findings": findings
    });
    let p = tmp(name);
    std::fs::write(&p, serde_json::to_string(&doc).unwrap()).unwrap();
    p
}

fn run(args: &[&str]) -> std::process::Output {
    bin().args(args).output().unwrap()
}

fn out_json(args: &[&str]) -> serde_json::Value {
    let o = run(args);
    assert!(
        matches!(o.status.code(), Some(0 | 2)),
        "{args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    serde_json::from_slice(&o.stdout).unwrap()
}

#[test]
fn diff_classifies_and_json_has_the_summary() {
    let before = report(
        "before.json",
        "web-01",
        &[
            ("tls:a", "a", "not_pq", "old"),
            ("tls:b", "b", "pq", "pq"),
            ("tls:c", "c", "pq", "same"),
        ],
    );
    let after = report(
        "after.json",
        "web-01",
        &[
            ("tls:b", "b", "partial", "partial"),
            ("tls:c", "c", "pq", "same"),
            ("tls:d", "d", "not_pq", "new"),
        ],
    );
    let v = out_json(&[
        "diff",
        before.to_str().unwrap(),
        after.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(v["scope"], "diff");
    assert_eq!(v["before"]["asset"], "web-01");
    assert_eq!(v["after"]["asset"], "web-01");
    assert_eq!(v["summary"]["new"], 1);
    assert_eq!(v["summary"]["regressed"], 1);
    assert_eq!(v["summary"]["fixed"], 0);
    assert_eq!(v["summary"]["removed"], 1);
    assert_eq!(v["summary"]["unchanged"], 1);
    assert_eq!(v["summary"]["needs_attention"], 2);
    let kinds: Vec<&str> = v["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["regressed", "new", "removed"]);
}

#[test]
fn fail_on_new_only_fails_on_actionable_changes() {
    let before = report("before.json", "web-01", &[("tls:a", "a", "not_pq", "old")]);
    let after = report("after.json", "web-01", &[("tls:a", "a", "pq", "pq")]);
    let improved = run(&[
        "diff",
        before.to_str().unwrap(),
        after.to_str().unwrap(),
        "--fail-on-new",
    ]);
    assert_eq!(improved.status.code(), Some(0));

    let baseline = report("baseline.json", "web-01", &[("tls:a", "a", "pq", "pq")]);
    let worse = report(
        "worse.json",
        "web-01",
        &[
            ("tls:a", "a", "partial", "partial"),
            ("tls:new", "new", "not_pq", "new"),
        ],
    );
    let o = run(&[
        "diff",
        baseline.to_str().unwrap(),
        worse.to_str().unwrap(),
        "--fail-on-new",
    ]);
    assert_eq!(o.status.code(), Some(2));
    let o = run(&[
        "diff",
        baseline.to_str().unwrap(),
        worse.to_str().unwrap(),
        "--fail-on-new",
        "--json",
    ]);
    assert_eq!(o.status.code(), Some(2));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["summary"]["needs_attention"], 2);
}

#[test]
fn new_pq_row_is_not_a_gate_failure() {
    let before = report("before.json", "web-01", &[]);
    let after = report("after.json", "web-01", &[("tls:a", "a", "pq", "pq")]);
    let o = run(&[
        "diff",
        before.to_str().unwrap(),
        after.to_str().unwrap(),
        "--fail-on-new",
    ]);
    assert_eq!(o.status.code(), Some(0));
}

#[test]
fn table_and_markdown_render_changes() {
    let before = report("before.json", "web-01", &[("tls:a", "a", "not_pq", "old")]);
    let after = report("after.json", "web-01", &[("tls:a", "a", "pq", "pq")]);
    let o = run(&["diff", before.to_str().unwrap(), after.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(0));
    let t = String::from_utf8_lossy(&o.stdout);
    assert!(t.contains("pq-doctor"), "{t}");
    assert!(t.contains("fixed"), "{t}");
    assert!(t.contains("Summary: 0 new · 0 regressed · 1 fixed"), "{t}");

    let o = run(&[
        "diff",
        before.to_str().unwrap(),
        after.to_str().unwrap(),
        "--format",
        "markdown",
    ]);
    let md = String::from_utf8_lossy(&o.stdout);
    assert!(md.starts_with("# pq-doctor diff"), "{md}");
    assert!(md.contains("| fixed |"), "{md}");
}

#[test]
fn no_changes_and_format_errors() {
    let a = report("a.json", "web-01", &[("tls:a", "a", "pq", "pq")]);
    let b = report("b.json", "web-01", &[("tls:a", "a", "pq", "pq")]);
    let o = run(&["diff", a.to_str().unwrap(), b.to_str().unwrap()]);
    assert!(String::from_utf8_lossy(&o.stdout).contains("No changes"));
    let o = run(&[
        "diff",
        a.to_str().unwrap(),
        b.to_str().unwrap(),
        "--format",
        "html",
    ]);
    assert_eq!(o.status.code(), Some(1));
}

#[test]
fn rejects_reports_that_are_not_pq_doctor() {
    let a = tmp("a.json");
    std::fs::write(&a, r#"{"findings": []}"#).unwrap();
    let b = report("b.json", "web-01", &[]);
    let o = run(&["diff", a.to_str().unwrap(), b.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("pq-doctor report"));
}

#[test]
fn fleet_reports_keep_assets_apart() {
    let before = tmp("fleet-before.json");
    std::fs::write(
        &before,
        r#"{"schema_version":"1.1","tool":"pq-doctor","version":"0.20.1","scope":"fleet","asset":"fleet","hostname":"h","os":"Ubuntu","findings":[
            {"id":"web-01/tls:a","asset":"web-01","layer":"a","status":"pq","detail":"pq","check":"tls"}
        ]}"#,
    )
    .unwrap();
    let after = tmp("fleet-after.json");
    std::fs::write(
        &after,
        r#"{"schema_version":"1.1","tool":"pq-doctor","version":"0.20.1","scope":"fleet","asset":"fleet","hostname":"h","os":"Ubuntu","findings":[
            {"id":"web-02/tls:a","asset":"web-02","layer":"a","status":"not_pq","detail":"old","check":"tls"}
        ]}"#,
    )
    .unwrap();
    let v = out_json(&[
        "diff",
        before.to_str().unwrap(),
        after.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(v["summary"]["removed"], 1);
    assert_eq!(v["summary"]["new"], 1);
    assert_eq!(v["summary"]["needs_attention"], 1);
    let changes = v["changes"].as_array().unwrap();
    assert_eq!(changes[0]["asset"], "web-02");
}

#[test]
fn plan_lists_only_the_files_it_reads() {
    let a = report("a.json", "web-01", &[]);
    let b = report("b.json", "web-01", &[]);
    let o = run(&[
        "diff",
        a.to_str().unwrap(),
        b.to_str().unwrap(),
        "--plan",
        "--json",
    ]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["command"], "diff");
    let reads = v["reads"].as_array().unwrap();
    assert_eq!(reads.len(), 2);
    assert!(reads.iter().all(|x| x.as_str().unwrap().ends_with(".json")));
    assert_eq!(v["outbound"][0], "none");
}

#[test]
fn fallback_matching_and_fix_hints_from_saved_reports() {
    let before = tmp("before-fix.json");
    std::fs::write(
        &before,
        r#"{"schema_version":"1.1","tool":"pq-doctor","version":"0.20.1","generated_at_unix":1,"scope":"host","asset":"web-01","hostname":"web-01","os":"Ubuntu 24.04","findings":[
            {"id":"old-id","layer":"tls example:443","status":"pq","detail":"pq","check":"tls"}
        ]}"#,
    )
    .unwrap();
    let after = tmp("after-fix.json");
    std::fs::write(
        &after,
        r#"{"schema_version":"1.1","tool":"pq-doctor","version":"0.20.1","generated_at_unix":2,"scope":"host","asset":"web-01","hostname":"web-01","os":"Ubuntu 24.04","findings":[
            {"id":"new-id","layer":"tls example:443","status":"not_pq","detail":"classical","check":"tls","fix":{"summary":"Enable ML-KEM in nginx.","steps":[]}}
        ]}"#,
    )
    .unwrap();
    let v = out_json(&[
        "diff",
        before.to_str().unwrap(),
        after.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(v["summary"]["regressed"], 1);
    assert_eq!(v["summary"]["new"], 0);
    assert_eq!(v["summary"]["removed"], 0);
    assert_eq!(v["changes"][0]["fix"], "Enable ML-KEM in nginx.");
    let o = run(&[
        "diff",
        before.to_str().unwrap(),
        after.to_str().unwrap(),
        "--format",
        "markdown",
    ]);
    let md = String::from_utf8_lossy(&o.stdout);
    assert!(md.contains("| regressed |"), "{md}");
    assert!(md.contains("| Enable ML-KEM in nginx. |"), "{md}");
}
