//! The output flags, end to end: `--format`, `--json`, `-o`.

use std::path::PathBuf;
use std::process::{Command, Output};

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pq-doctor"));
    c.env("NO_COLOR", "1");
    c
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pq-doctor-cli-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d.join(name)
}

/// A saved report for `heal --from`: no host audit, no network.
fn saved_report() -> PathBuf {
    let p = tmp("saved.json");
    std::fs::write(
        &p,
        r#"{"findings":[
            {"layer":"tls db.internal:443","status":"not_pq","detail":"TLS 1.3, classical only: X25519","check":"tls"},
            {"layer":"<script>alert(1)</script>","status":"pq","detail":"\" onmouseover=alert(2)","check":"tls"}
        ]}"#,
    )
    .unwrap();
    p
}

fn run(args: &[&str]) -> Output {
    let o = bin().args(args).output().unwrap();
    assert!(
        o.status.success() || o.status.code() == Some(2),
        "{args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    o
}

fn without_time(json: &[u8]) -> serde_json::Value {
    let mut v: serde_json::Value = serde_json::from_slice(json).unwrap();
    v.as_object_mut().unwrap().remove("generated_at_unix");
    v
}

#[test]
fn format_json_equals_json() {
    let from = saved_report();
    let from = from.to_str().unwrap();
    let a = run(&["heal", "--from", from, "--json"]);
    let b = run(&["heal", "--from", from, "--format", "json"]);
    assert_eq!(without_time(&a.stdout), without_time(&b.stdout));
}

#[test]
fn output_writes_an_html_file() {
    let from = saved_report();
    let out = tmp("report.html");
    let o = run(&[
        "heal",
        "--from",
        from.to_str().unwrap(),
        "--format",
        "html",
        "-o",
        out.to_str().unwrap(),
    ]);
    assert!(o.stdout.is_empty(), "nothing on stdout with -o");
    assert!(String::from_utf8_lossy(&o.stderr).contains("Wrote "));
    let html = std::fs::read_to_string(&out).unwrap();
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("tls db.internal:443"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!html.contains("<script>alert"));
    // The inert JSON data block holds the raw value (JSON-escaped); check the page.
    let page = html
        .split("<script type=\"application/json\"")
        .next()
        .unwrap();
    assert!(!page.contains("\" onmouseover"));
}

#[test]
fn strict_exit_code_is_unchanged_with_html() {
    let from = saved_report();
    let o = bin()
        .args([
            "heal",
            "--from",
            from.to_str().unwrap(),
            "--format",
            "html",
            "--strict",
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stdout).contains("</html>"));
}

#[test]
fn json_and_format_conflict() {
    let o = bin()
        .args(["heal", "--json", "--format", "html"])
        .output()
        .unwrap();
    assert!(!o.status.success());
}
