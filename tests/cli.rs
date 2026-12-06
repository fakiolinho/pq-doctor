//! The command line, end to end: output flags (`--format`, `--json`, `-o`),
//! per-command options and exit statuses.

use std::path::PathBuf;
use std::process::{Command, Output};

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pq-doctor"));
    c.env("NO_COLOR", "1");
    c
}

/// A path in a directory of its own: tests run in parallel threads of one
/// process, so a shared name would let one test read another's half-written file.
fn tmp(name: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("pq-doctor-cli-{}-{n}", std::process::id()));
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

fn code(args: &[&str]) -> (Option<i32>, String, String) {
    let o = bin().args(args).output().unwrap();
    (
        o.status.code(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn usage_errors_exit_1_not_2() {
    let (c, _, err) = code(&["--no-such-flag"]);
    assert_eq!(c, Some(1), "{err}");
    let (c, _, _) = code(&["probe", "--timeout", "soon", "example.com"]);
    assert_eq!(c, Some(1));
    let (c, _, _) = code(&["completions"]);
    assert_eq!(c, Some(1), "a missing argument is a usage error too");
}

#[test]
fn help_and_version_exit_0() {
    for args in [
        &["--help"][..],
        &["-h"],
        &["--version"],
        &["help"],
        &["pcap", "--help"],
    ] {
        let (c, out, _) = code(args);
        assert_eq!(c, Some(0), "{args:?}");
        assert!(!out.is_empty(), "{args:?} prints on stdout");
    }
}

#[test]
fn options_of_other_commands_are_errors() {
    let (c, _, err) = code(&["heal", "--cbom"]);
    assert_eq!(c, Some(1));
    assert!(err.contains("'--cbom'"), "{err}");
    assert!(err.contains("--cbom applies to: scan, probe"), "{err}");
    let (c, _, err) = code(&["pcap", "x.pcap", "--ssh-port", "2222"]);
    assert_eq!(c, Some(1));
    assert!(err.contains("--ssh-port applies to: scan, heal"), "{err}");
    // Scan options before another command are refused the same way.
    let (c, _, err) = code(&["--domain", "example.com", "logs", "x.log"]);
    assert_eq!(c, Some(1));
    assert!(err.contains("--domain is a `scan` option"), "{err}");
    let (c, _, _) = code(&["heal", "--from", "x.json", "--ssh-port", "2222"]);
    assert_eq!(c, Some(1), "heal --from audits nothing locally");
}

#[test]
fn help_lists_only_the_commands_options() {
    let (_, out, _) = code(&["pcap", "--help"]);
    assert!(!out.contains("--ssh-port"), "{out}");
    assert!(!out.contains("--domain"), "{out}");
    assert!(out.contains("--strict") && out.contains("--json"), "{out}");
    let (_, out, _) = code(&["heal", "--help"]);
    assert!(
        !out.contains("--cbom") && !out.contains("--domain"),
        "{out}"
    );
    assert!(out.contains("--ssh-port"), "{out}");
}

#[test]
fn scan_options_still_work_without_a_command() {
    // `pq-doctor` runs scan; its options go before or after `scan`.
    for args in [
        &["--domain", "example.com", "--strict", "--plan"][..],
        &["--strict", "--ssh-port", "2222", "scan", "--plan"],
        &["scan", "--domain", "example.com", "--strict", "--plan"],
    ] {
        let (c, out, err) = code(args);
        assert_eq!(c, Some(0), "{args:?}: {err}");
        assert!(out.contains("`scan`"), "{args:?}: {out}");
    }
    let (_, out, _) = code(&["--ssh-port", "2222", "scan", "--plan"]);
    assert!(out.contains("127.0.0.1:2222"), "{out}");
}

#[test]
fn strict_not_pq_exits_2() {
    let from = saved_report();
    let (c, _, err) = code(&["heal", "--from", from.to_str().unwrap(), "--strict"]);
    assert_eq!(c, Some(2), "{err}");
    let (c, _, _) = code(&["heal", "--from", from.to_str().unwrap()]);
    assert_eq!(c, Some(0), "no --strict, no verdict in the status");
}

#[test]
fn strict_with_nothing_to_judge_exits_3() {
    let log = tmp("no-curve.log");
    std::fs::write(
        &log,
        "127.0.0.1 [06/Dec/2026] \"GET / HTTP/1.1\" 200 TLSv1.3\n",
    )
    .unwrap();
    let log = log.to_str().unwrap();
    for args in [
        &["logs", log, "--strict"][..],
        &["logs", log, "--strict", "--json"],
    ] {
        let (c, _, err) = code(args);
        assert_eq!(c, Some(3), "{args:?}: {err}");
    }
    let (c, _, _) = code(&["logs", log]);
    assert_eq!(c, Some(0), "without --strict an empty log is fine");
    let (c, _, _) = code(&["logs", log, "--strict", "--plan"]);
    assert_eq!(c, Some(0), "--plan judges nothing");

    // A capture without handshakes: a pcap header and no packets.
    let cap = tmp("empty.pcap");
    let mut hdr = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
    hdr.extend([0; 8]);
    hdr.extend(65535u32.to_le_bytes());
    hdr.extend(1u32.to_le_bytes());
    std::fs::write(&cap, hdr).unwrap();
    let (c, _, err) = code(&["pcap", cap.to_str().unwrap(), "--strict"]);
    assert_eq!(c, Some(3), "{err}");
}

#[test]
fn strict_with_a_pq_verdict_exits_0() {
    let log = tmp("pq.log");
    std::fs::write(&log, "1.2.3.4 \"GET /\" 200 TLSv1.3 X25519MLKEM768\n").unwrap();
    let (c, _, err) = code(&["logs", log.to_str().unwrap(), "--strict"]);
    assert_eq!(c, Some(0), "{err}");
}

#[test]
fn coverage_is_in_the_json() {
    let from = saved_report();
    let o = run(&["heal", "--from", from.to_str().unwrap(), "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(
        v["coverage"],
        serde_json::json!({"pq": 1, "partial": 0, "not_pq": 1, "unknown": 0, "total": 2, "percent": 50})
    );
    // logs counts connections.
    let log = tmp("half.log");
    std::fs::write(
        &log,
        "1.2.3.4 \"GET /\" 200 TLSv1.3 X25519MLKEM768\n1.2.3.4 \"GET /\" 200 TLSv1.3 x25519\n1.2.3.4 \"GET /\" 200 TLSv1.3 x25519\n",
    )
    .unwrap();
    let o = run(&["logs", log.to_str().unwrap(), "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["coverage"]["total"], 3);
    assert_eq!(v["coverage"]["percent"], 33, "rounded down");
    // Nothing judged: percent is null, not 0 or 100.
    let empty = tmp("empty-cov.log");
    std::fs::write(&empty, "no curve here\n").unwrap();
    let o = run(&["logs", empty.to_str().unwrap(), "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["coverage"]["total"], 0);
    assert!(v["coverage"]["percent"].is_null(), "{v}");
}

#[test]
fn coverage_is_in_the_table_and_html() {
    let from = saved_report();
    let from = from.to_str().unwrap();
    let (_, out, _) = code(&["heal", "--from", from]);
    assert!(out.contains("1 of 2 layers post-quantum (50%)"), "{out}");
    let (_, html, _) = code(&["heal", "--from", from, "--format", "html"]);
    assert!(html.contains("id=\"coverage\""), "no coverage line");
    assert!(html.contains("1 of 2 layers post-quantum (50%)"));
}

#[test]
fn min_coverage_exits_0_2_or_3() {
    let from = saved_report(); // 1 of 2 post-quantum: 50%
    let from = from.to_str().unwrap();
    let (c, _, err) = code(&["heal", "--from", from, "--min-coverage", "50"]);
    assert_eq!(c, Some(0), "{err}");
    let (c, _, err) = code(&["heal", "--from", from, "--min-coverage", "51"]);
    assert_eq!(c, Some(2), "{err}");
    let (c, _, _) = code(&["heal", "--from", from, "--min-coverage", "51", "--json"]);
    assert_eq!(c, Some(2), "same with --json");
    // --strict still fails on the classical row, whatever the threshold.
    let (c, _, _) = code(&["heal", "--from", from, "--min-coverage", "0", "--strict"]);
    assert_eq!(c, Some(2));

    let log = tmp("third.log");
    std::fs::write(
        &log,
        "1.2.3.4 \"GET /\" 200 TLSv1.3 X25519MLKEM768\n1.2.3.4 \"GET /\" 200 TLSv1.3 X25519MLKEM768\n1.2.3.4 \"GET /\" 200 TLSv1.3 x25519\n",
    )
    .unwrap();
    let log = log.to_str().unwrap();
    // 2 of 3 is 66.6%: 66, so 67 fails.
    let (c, _, _) = code(&["logs", log, "--min-coverage", "66"]);
    assert_eq!(c, Some(0));
    let (c, _, _) = code(&["logs", log, "--min-coverage", "67"]);
    assert_eq!(c, Some(2));

    // Nothing to judge: 3, even at 0.
    let empty = tmp("empty-min.log");
    std::fs::write(&empty, "no curve here\n").unwrap();
    for args in [
        &["logs", empty.to_str().unwrap(), "--min-coverage", "0"][..],
        &[
            "logs",
            empty.to_str().unwrap(),
            "--min-coverage",
            "80",
            "--json",
        ],
    ] {
        let (c, _, err) = code(args);
        assert_eq!(c, Some(3), "{args:?}: {err}");
    }
}

#[test]
fn min_coverage_is_validated_and_scoped() {
    for bad in ["101", "-1", "half", "80%"] {
        let (c, _, err) = code(&["heal", "--from", "x.json", "--min-coverage", bad]);
        assert_eq!(c, Some(1), "{bad}: {err}");
    }
    // Before or after `scan`, like --strict; --plan judges nothing.
    for args in [
        &["--min-coverage", "80", "--plan"][..],
        &["scan", "--min-coverage", "80", "--plan"],
        &["--min-coverage", "80", "scan", "--plan"],
    ] {
        let (c, _, err) = code(args);
        assert_eq!(c, Some(0), "{args:?}: {err}");
    }
    let (_, out, _) = code(&["probe", "--help"]);
    assert!(out.contains("--min-coverage <PERCENT>"), "{out}");
    let (c, _, err) = code(&["completions", "bash", "--min-coverage", "80"]);
    assert_eq!(c, Some(1), "{err}");
}

#[test]
fn privileged_is_accepted_hidden_and_changes_nothing() {
    let with = run(&["--privileged", "--plan"]);
    let without = run(&["--plan"]);
    assert_eq!(with.status.code(), Some(0));
    assert_eq!(
        with.stdout, without.stdout,
        "--privileged must not change the plan"
    );
    let help = run(&["--help"]);
    assert!(!String::from_utf8_lossy(&help.stdout).contains("--privileged"));
}
