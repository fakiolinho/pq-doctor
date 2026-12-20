//! Real output of the commands against the published JSON Schema
//! (docs/reference/report.schema.json), and the shape of the SARIF and
//! Markdown formats.

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

const SCHEMA: &str = include_str!("../docs/reference/report.schema.json");

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pq-doctor"));
    c.env("NO_COLOR", "1");
    c
}

fn tmp(name: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("pq-doctor-schema-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d.join(name)
}

fn saved_report() -> PathBuf {
    let p = tmp("saved.json");
    std::fs::write(
        &p,
        r#"{"findings":[
            {"layer":"tls db.internal:443","status":"not_pq","detail":"TLS 1.3, classical only: X25519","check":"tls"},
            {"layer":"tls db.internal:8443","status":"partial","detail":"some | pipes","check":"tls"},
            {"layer":"Tailscale","status":"partial","detail":"WireGuard"},
            {"layer":"SSH keys","status":"info","detail":"2 keys","check":"ssh-keys"}
        ]}"#,
    )
    .unwrap();
    p
}

fn log_file() -> PathBuf {
    let p = tmp("access.log");
    std::fs::write(
        &p,
        "1.2.3.4 \"GET / HTTP/2.0\" 200 TLSv1.3 X25519MLKEM768\n1.2.3.4 \"GET / HTTP/2.0\" 200 TLSv1.3 x25519\n",
    )
    .unwrap();
    p
}

fn stdout(args: &[&str]) -> String {
    let o = bin().args(args).output().unwrap();
    assert!(
        matches!(o.status.code(), Some(0 | 2)),
        "{args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap()
}

fn validate(args: &[&str]) -> Value {
    let schema: Value = serde_json::from_str(SCHEMA).unwrap();
    let validator = jsonschema::draft202012::new(&schema).expect("the schema compiles");
    let out = stdout(args);
    let v: Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{args:?}: {e}\n{out}"));
    let errors: Vec<String> = validator
        .iter_errors(&v)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{args:?}:\n{}", errors.join("\n"));
    // Ids are unique.
    let ids: Vec<&str> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["id"].as_str().unwrap())
        .collect();
    let mut uniq = ids.clone();
    uniq.sort();
    uniq.dedup();
    assert_eq!(uniq.len(), ids.len(), "{ids:?}");
    v
}

#[test]
fn heal_from_matches_the_schema() {
    let from = saved_report();
    let v = validate(&["heal", "--from", from.to_str().unwrap(), "--json"]);
    assert_eq!(v["scope"], "heal");
    assert_eq!(v["findings"][0]["id"], "tls:db.internal-443");
    assert_eq!(v["findings"][1]["id"], "tls:db.internal-8443");
    assert_eq!(v["counts"]["total"], 4);
    assert_eq!(v["counts"]["info"], 1);
    assert!(v["actions"].is_array());
}

#[test]
fn contacted_matches_the_schema() {
    let schema: Value = serde_json::from_str(SCHEMA).unwrap();
    let validator = jsonschema::draft202012::new(&schema).expect("the schema compiles");
    // Nothing contacted: the field is left out.
    let mut v = validate(&["heal", "--from", saved_report().to_str().unwrap(), "--json"]);
    assert!(v.get("contacted").is_none());
    // As the gate records it.
    v["contacted"] = serde_json::json!([
        {"host": "pq.cloudflareresearch.com", "port": 443, "why": "outbound checks"},
        {"host": "2001:db8::1", "port": 22, "why": "probe"}
    ]);
    assert!(validator.is_valid(&v));
    v["contacted"] = serde_json::json!([{"host": "h", "port": 0, "why": "probe"}]);
    assert!(!validator.is_valid(&v));
    v["contacted"] = serde_json::json!([{"host": "h", "port": 443}]);
    assert!(!validator.is_valid(&v));
}

#[test]
fn logs_is_in_the_envelope() {
    let log = log_file();
    let v = validate(&["logs", log.to_str().unwrap(), "--json"]);
    assert_eq!(v["scope"], "logs");
    assert_eq!(v["summary"]["lines"], 2);
    assert_eq!(v["summary"]["pq"], 1);
    assert_eq!(v["summary"]["groups"]["X25519MLKEM768"], 1);
    assert_eq!(v["coverage"]["percent"], 50);
    // An empty log: still the envelope, with no rows.
    let empty = tmp("empty.log");
    std::fs::write(&empty, "no groups here\n").unwrap();
    let v = validate(&["logs", empty.to_str().unwrap(), "--json"]);
    assert_eq!(v["findings"].as_array().unwrap().len(), 0);
    assert_eq!(v["summary"]["lines"], 1);
}

#[test]
fn probe_errors_match_the_schema() {
    // Targets that don't parse: no network.
    let v = validate(&["probe", "foo://x", ":0", "--json"]);
    assert_eq!(v["scope"], "probe");
}

/// A local port nothing listens on: probes are refused at once.
fn closed_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[test]
fn quic_probe_unknown_matches_schema() {
    // A UDP port nothing listens on: the QUIC probe is unknown, not not-PQ.
    let port = {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let p = s.local_addr().unwrap().port();
        drop(s);
        p
    };
    let target = format!("quic://127.0.0.1:{port}");
    let v = validate(&["probe", &target, "--json", "--timeout", "1"]);
    assert_eq!(v["scope"], "probe");
    assert_eq!(v["findings"][0]["check"], "quic");
    assert_eq!(v["findings"][0]["status"], "unknown");
    assert!(v["findings"][0]["layer"]
        .as_str()
        .unwrap()
        .starts_with("quic 127.0.0.1:"));
}

#[test]
fn probe_asset_is_the_endpoint_for_one_target() {
    let one = format!("127.0.0.1:{}", closed_port());
    let v = validate(&["probe", &one, "--json", "--timeout", "1"]);
    assert_eq!(v["asset"], one.as_str());
    assert_ne!(v["asset"], v["hostname"]);
    // A scheme and a path are not part of it.
    let url = format!("https://127.0.0.1:{}/health", closed_port());
    let v = validate(&["probe", &url, "--json", "--timeout", "1"]);
    assert!(v["asset"].as_str().unwrap().starts_with("127.0.0.1:"));
    // Two targets: the machine that ran the probes.
    let two = format!("127.0.0.1:{}", closed_port());
    let v = validate(&["probe", &one, &two, "--json", "--timeout", "1"]);
    assert_eq!(v["asset"], v["hostname"]);
    // --asset always wins.
    let v = validate(&["probe", &one, "--json", "--timeout", "1", "--asset", "edge"]);
    assert_eq!(v["asset"], "edge");
}

/// `k8s` from kubectl files: the asset is the current context, read with
/// `kubectl config current-context`; without kubectl, the hostname.
#[cfg(unix)]
#[test]
fn k8s_files_asset_is_the_kubectl_context() {
    use std::os::unix::fs::PermissionsExt;
    let svc = tmp("services.json");
    std::fs::write(&svc, r#"{"items":[]}"#).unwrap();
    let bin_dir = tmp("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let kubectl = bin_dir.join("kubectl");
    std::fs::write(
        &kubectl,
        "#!/bin/sh\n[ \"$1 $2\" = \"config current-context\" ] && echo prod-eu-west\n",
    )
    .unwrap();
    std::fs::set_permissions(&kubectl, std::fs::Permissions::from_mode(0o755)).unwrap();
    let run = |path: &std::path::Path, extra: &[&str]| -> Value {
        let mut args = vec!["k8s", "--services-json", svc.to_str().unwrap(), "--json"];
        args.extend(extra);
        let o = bin().env("PATH", path).args(&args).output().unwrap();
        assert_eq!(
            o.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&o.stderr)
        );
        serde_json::from_slice(&o.stdout).unwrap()
    };
    let v = run(&bin_dir, &[]);
    assert_eq!(v["scope"], "k8s");
    assert_eq!(v["asset"], "prod-eu-west");
    assert_eq!(run(&bin_dir, &["--asset", "eu"])["asset"], "eu");
    let empty = bin_dir.with_file_name("empty");
    std::fs::create_dir_all(&empty).unwrap();
    let v = run(&empty, &[]);
    assert_eq!(v["asset"], v["hostname"]);
}

#[test]
fn scan_matches_the_schema_with_asset_and_labels() {
    let v = validate(&[
        "scan",
        "--json",
        "--asset",
        "web-01",
        "--asset-label",
        "env=prod",
        "--asset-label",
        "team=payments",
    ]);
    assert_eq!(v["scope"], "host");
    assert_eq!(v["asset"], "web-01");
    assert_eq!(v["labels"]["env"], "prod");
    assert_eq!(v["labels"]["team"], "payments");
    assert!(v["hostname"].as_str().is_some_and(|h| !h.is_empty()));
    assert!(v["os"].as_str().is_some_and(|h| !h.is_empty()));
}

#[test]
fn ownership_labels_are_shortcuts_for_the_same_labels() {
    let from = saved_report();
    let o = bin()
        .args([
            "heal",
            "--from",
            from.to_str().unwrap(),
            "--json",
            "--supplier",
            " Acme Payments ",
            "--owner",
            "Platform Security",
            "--environment",
            "production",
            "--asset-label",
            "supplier=Acme Override",
        ])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["labels"]["supplier"], "Acme Override");
    assert_eq!(v["labels"]["owner"], "Platform Security");
    assert_eq!(v["labels"]["environment"], "production");
}

#[test]
fn bad_labels_are_usage_errors() {
    for args in [
        &["--asset-label", "noequals", "heal", "--plan"][..],
        &["--asset-label", "bad key=v", "heal", "--plan"],
        &["--asset-label", "k=a\u{1}b", "heal", "--plan"],
        &["--asset", "", "heal", "--plan"],
        &["--supplier", "", "heal", "--plan"],
        &["--owner", "a\u{1}b", "heal", "--plan"],
        &["--environment", &"x".repeat(257), "heal", "--plan"],
    ] {
        let o = bin().args(args).output().unwrap();
        assert_eq!(o.status.code(), Some(1), "{args:?}");
    }
}

#[test]
fn sarif_has_the_required_fields() {
    let from = saved_report();
    let out = stdout(&[
        "heal",
        "--from",
        from.to_str().unwrap(),
        "--format",
        "sarif",
        "--asset",
        "db host",
    ]);
    let s: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(s["version"], "2.1.0");
    assert!(s["$schema"].as_str().unwrap().contains("sarif-2.1.0"));
    let run = &s["runs"][0];
    let driver = &run["tool"]["driver"];
    assert_eq!(driver["name"], "pq-doctor");
    let rules = driver["rules"].as_array().unwrap();
    let rule_ids: Vec<&str> = rules.iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert_eq!(rule_ids, ["tls", "tailscale", "ssh-keys"]);
    for r in rules {
        assert!(r["helpUri"]
            .as_str()
            .unwrap()
            .starts_with("https://fakiolinho.github.io/pq-doctor/reference/findings/"));
        assert!(r["help"]["text"].is_string() && r["shortDescription"]["text"].is_string());
    }
    let results = run["results"].as_array().unwrap();
    // not_pq is an error, partial a warning; info rows are not results.
    let got: Vec<(&str, &str)> = results
        .iter()
        .map(|r| {
            (
                r["level"].as_str().unwrap(),
                r["partialFingerprints"]["pqDoctorFindingId/v1"]
                    .as_str()
                    .unwrap(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            ("error", "tls:db.internal-443"),
            ("warning", "tls:db.internal-8443"),
            ("warning", "tailscale:tailscale"),
        ]
    );
    for r in results {
        let i = r["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(rule_ids[i], r["ruleId"].as_str().unwrap());
        assert!(!r["message"]["text"].as_str().unwrap().is_empty());
        let loc = &r["locations"][0];
        assert_eq!(
            loc["physicalLocation"]["artifactLocation"]["uri"],
            "pq-doctor/heal/db_host"
        );
        assert!(loc["logicalLocations"][0]["fullyQualifiedName"]
            .as_str()
            .unwrap()
            .starts_with("db host/"));
    }
}

#[test]
fn markdown_has_a_summary_and_a_table() {
    let from = saved_report();
    let md = stdout(&[
        "heal",
        "--from",
        from.to_str().unwrap(),
        "--format",
        "markdown",
        "--asset",
        "db",
    ]);
    assert!(
        md.starts_with("# pq-doctor report\n\nScope: heal  \nAsset: db  \n"),
        "{md}"
    );
    assert!(md.contains("Rows: 1 not PQ ready, 2 partly ready, 0 unknown, 0 PQ ready, 1 info"));
    assert!(md.contains("| section | layer | status | detail | check | fix |"));
    assert!(md.contains("some \\| pipes"), "{md}");
}

#[test]
fn plan_lists_the_identity_reads_for_reports_only() {
    let o = stdout(&["scan", "--plan", "--json"]);
    assert!(o.contains("machine id"), "{o}");
    let o = stdout(&["scan", "--plan"]);
    assert!(!o.contains("machine id"), "{o}");
}
