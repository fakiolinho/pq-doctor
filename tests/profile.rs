//! `--profile cnsa2` and the classical public-key exposure summary, end to
//! end: probes against local TLS servers with known groups, exit codes with
//! --strict and --min-coverage, saved reports through heal and merge, and
//! the output against the published schema.

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::Value;

const SCHEMA: &str = include_str!("../docs/reference/report.schema.json");

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pq-doctor"));
    c.env("NO_COLOR", "1").env_remove("PQ_DOCTOR_NETWORK");
    c
}

fn tmp(name: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("pq-doctor-profile-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d.join(name)
}

/// A TLS server offering exactly these groups, answering handshakes until
/// the test ends.
fn server(groups: Vec<&'static dyn SupportedKxGroup>) -> String {
    let made = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut provider = default_provider();
    provider.kx_groups = groups;
    let cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(made.cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der())),
            )
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in listener.incoming() {
            let Ok(mut sock) = s else { return };
            let cfg = cfg.clone();
            std::thread::spawn(move || {
                let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
                let mut conn = rustls::ServerConnection::new(cfg).unwrap();
                while conn.is_handshaking() {
                    if conn.complete_io(&mut sock).is_err() {
                        return;
                    }
                }
                conn.send_close_notify();
                let _ = conn.complete_io(&mut sock);
            });
        }
    });
    format!("127.0.0.1:{port}")
}

fn run(args: &[&str]) -> Output {
    bin().args(args).output().unwrap()
}

fn json(args: &[&str]) -> Value {
    let o = run(args);
    assert!(
        matches!(o.status.code(), Some(0 | 2)),
        "{args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    let schema: Value = serde_json::from_str(SCHEMA).unwrap();
    let validator = jsonschema::draft202012::new(&schema).expect("the schema compiles");
    let errors: Vec<String> = validator
        .iter_errors(&v)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{args:?}:\n{}", errors.join("\n"));
    v
}

fn statuses(v: &Value) -> Vec<String> {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["status"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn cnsa2_judges_ml_kem_1024() {
    let mlkem768 = server(vec![kx_group::X25519MLKEM768, kx_group::X25519]);
    // AWS's CNSA 2.0 ELB policies: pure MLKEM1024 and secp384r1.
    let mlkem1024 = server(vec![kx_group::MLKEM1024, kx_group::SECP384R1]);
    let classical = server(vec![kx_group::X25519]);
    let targets = [mlkem768.as_str(), mlkem1024.as_str(), classical.as_str()];

    let mut args = vec!["probe", "--json", "--timeout", "5", "--profile", "cnsa2"];
    args.extend(targets);
    let v = json(&args);
    assert_eq!(v["profile"], "cnsa2");
    assert_eq!(v["schema_version"], "1.16");
    assert_eq!(statuses(&v), ["not_pq", "pq", "not_pq"]);
    let f = &v["findings"];
    let detail = |i: usize| f[i]["detail"].as_str().unwrap().to_string();
    assert!(
        detail(0).contains("when offered only pure MLKEM1024")
            && detail(0).contains("SecP384r1MLKEM1024"),
        "{}",
        detail(0)
    );
    assert!(f[0]["evidence"]["mlkem1024_refused"].is_string());
    assert!(f[0]["fix"]["steps"]
        .to_string()
        .contains("ssl_ecdh_curve MLKEM1024:secp384r1"));
    assert_eq!(f[1]["evidence"]["mlkem1024_key_exchange"], "MLKEM1024");
    assert_eq!(f[1]["evidence"]["mlkem1024_preferred"], "MLKEM1024");
    assert!(
        detail(1).contains("clients that don't offer ML-KEM-1024 get secp384r1"),
        "{}",
        detail(1)
    );
    // The classical server: the CNSA 2.0 fix, not the ML-KEM-768 one.
    assert!(f[2]["fix"]["steps"]
        .to_string()
        .contains("MLKEM1024:secp384r1"));
    // The classical server's key exchange is in the exposure summary.
    let x = &v["exposure"]["key_exchange"];
    assert_eq!(x[0]["algorithm"], "X25519");
    assert_eq!(x[0]["rows"][0], f[2]["id"]);

    // The default profile: ML-KEM-768 is PQ ready; a server that takes
    // only ML-KEM-1024 refuses the default ML-KEM-768 probe.
    let mut args = vec!["probe", "--json", "--timeout", "5"];
    args.extend(targets);
    let v = json(&args);
    assert_eq!(v["profile"], "pq");
    assert_eq!(statuses(&v), ["pq", "not_pq", "not_pq"]);
    assert!(v["findings"][0]["evidence"]["mlkem1024_refused"].is_null());
}

#[test]
fn probe_records_pure_mlkem768_and_tls12() {
    let modern = server(vec![
        kx_group::MLKEM768,
        kx_group::X25519MLKEM768,
        kx_group::X25519,
    ]);
    let v = json(&["probe", &modern, "--json", "--timeout", "5"]);
    let e = &v["findings"][0]["evidence"];
    assert_eq!(e["mlkem768_key_exchange"], "MLKEM768", "{e}");
    assert_eq!(e["tls12_key_exchange"], "X25519", "{e}");
    assert!(e.get("mlkem768_refused").is_none(), "{e}");
    assert!(e.get("tls12_refused").is_none(), "{e}");

    let classical = server(vec![kx_group::X25519]);
    let v = json(&["probe", &classical, "--json", "--timeout", "5"]);
    let e = &v["findings"][0]["evidence"];
    assert!(e["mlkem768_refused"].is_string(), "{e}");
    assert_eq!(e["tls12_key_exchange"], "X25519", "{e}");
}

#[test]
fn enumerate_groups_records_independent_group_probes() {
    let modern = server(vec![
        kx_group::SECP384R1MLKEM1024,
        kx_group::X25519MLKEM768,
        kx_group::X25519,
    ]);
    let v = json(&[
        "probe",
        &modern,
        "--json",
        "--timeout",
        "5",
        "--enumerate-groups",
    ]);
    let probes = v["findings"][0]["evidence"]["group_probes"]
        .as_array()
        .expect("group_probes array");
    assert_eq!(probes.len(), 5, "{probes:?}");
    let by_group: std::collections::BTreeMap<_, _> = probes
        .iter()
        .map(|p| (p["group"].as_str().unwrap(), p["result"].as_str().unwrap()))
        .collect();
    assert_eq!(by_group["SecP384r1MLKEM1024"], "accepted");
    assert_eq!(by_group["X25519MLKEM768"], "accepted");
    assert_eq!(by_group["MLKEM768"], "refused");
}

#[test]
fn cnsa2_works_with_strict_and_min_coverage() {
    let mlkem768 = server(vec![kx_group::X25519MLKEM768, kx_group::X25519]);
    let mlkem1024 = server(vec![kx_group::MLKEM1024, kx_group::SECP384R1]);
    let classical = server(vec![kx_group::X25519]);
    let code = |extra: &[&str], targets: &[&str]| {
        let mut args = vec!["probe", "--timeout", "5"];
        args.extend(extra);
        args.extend(targets);
        run(&args).status.code()
    };
    // ML-KEM-768 is PQ ready but not CNSA 2.0 ready: --strict fails it
    // under the profile, and passes it without.
    assert_eq!(
        code(&["--profile", "cnsa2", "--strict"], &[&mlkem768]),
        Some(2)
    );
    assert_eq!(code(&["--strict"], &[&mlkem768]), Some(0));
    assert_eq!(
        code(
            &["--profile", "cnsa2", "--min-coverage", "100"],
            &[&mlkem768]
        ),
        Some(2)
    );
    assert_eq!(
        code(&["--profile", "cnsa2", "--strict"], &[&mlkem1024]),
        Some(0)
    );
    assert_eq!(
        code(
            &["--profile", "cnsa2", "--min-coverage", "100", "--strict"],
            &[&mlkem1024]
        ),
        Some(0)
    );
    assert_eq!(
        code(&["--profile", "cnsa2", "--strict"], &[&classical]),
        Some(2)
    );
}

#[test]
fn table_names_the_profile_and_lists_exposure() {
    let mlkem768 = server(vec![kx_group::X25519MLKEM768, kx_group::X25519]);
    let o = run(&["probe", "--timeout", "5", "--profile", "cnsa2", &mlkem768]);
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(
        out.contains("probe · 1 row checked · CNSA 2.0 profile"),
        "{out}"
    );
    assert!(out.contains("Verdict (CNSA 2.0):"), "{out}");
    assert!(out.contains("Classical public-key exposure"), "{out}");
    assert!(out.contains("makes no claim"), "{out}");
    assert!(out.contains("ML-DSA-87"), "{out}");
    // Markdown carries both.
    let o = run(&[
        "probe",
        "--timeout",
        "5",
        "--profile",
        "cnsa2",
        "--format",
        "markdown",
        &mlkem768,
    ]);
    let md = String::from_utf8(o.stdout).unwrap();
    assert!(md.contains("Profile: CNSA 2.0"), "{md}");
    assert!(md.contains("## Classical public-key exposure"), "{md}");
}

/// A saved report with evidence: an SSH server with ML-KEM-768, a TLS one
/// with ML-KEM-768 and an RSA certificate, a classical TLS one.
fn saved() -> PathBuf {
    let p = tmp("saved.json");
    std::fs::write(
        &p,
        r#"{"schema_version":"1.0","tool":"pq-doctor","version":"0.16.1","generated_at_unix":1800000000,
            "scope":"probe","asset":"edge","hostname":"h","os":"Linux","findings":[
            {"layer":"ssh git.example.com:22","status":"pq","detail":"OpenSSH_10.0: mlkem768x25519-sha256","check":"ssh",
             "evidence":{"protocol":"ssh","key_exchange":"mlkem768x25519-sha256",
               "ssh_kex":["mlkem768x25519-sha256","curve25519-sha256"],"ssh_host_keys":["ssh-ed25519","rsa-sha2-512"]}},
            {"layer":"tls api.example.com:443","status":"pq","detail":"TLS 1.3, negotiates X25519MLKEM768","check":"tls",
             "evidence":{"protocol":"tls","key_exchange":"X25519MLKEM768","pq_key_exchange":"X25519MLKEM768",
               "cert":{"subject":"api.example.com","issuer":"CA","key_algorithm":"RSA","key_size":2048,
                 "signature_algorithm":"sha256WithRSAEncryption","not_before_unix":0,"not_after_unix":1900000000,
                 "sha256":"ab","pq":false}}},
            {"layer":"tls old.example.com:443","status":"not_pq","detail":"TLS 1.2, classical only: secp256r1","check":"tls",
             "evidence":{"protocol":"tls","key_exchange":"secp256r1"}}
        ]}"#,
    )
    .unwrap();
    p
}

#[test]
fn heal_from_a_saved_report_judges_by_its_evidence() {
    let from = saved();
    let v = json(&[
        "heal",
        "--from",
        from.to_str().unwrap(),
        "--json",
        "--profile",
        "cnsa2",
    ]);
    assert_eq!(v["profile"], "cnsa2");
    // No ML-KEM-1024 evidence anywhere: none is CNSA 2.0 ready.
    assert_eq!(statuses(&v), ["not_pq", "not_pq", "not_pq"]);
    let ssh_fix = v["findings"][0]["fix"].to_string();
    assert!(ssh_fix.contains("mlkem768x25519-sha256"), "{ssh_fix}");
    assert!(!ssh_fix.contains("mlkem1024-sha384"), "{ssh_fix}");
    // The summary lists what the evidence shows, with the rows' ids.
    let x = &v["exposure"];
    assert_eq!(x["key_exchange"][0]["algorithm"], "secp256r1");
    assert_eq!(x["key_exchange"][0]["rows"][0], "tls:old.example.com-443");
    let sigs = x["signatures"].to_string();
    assert!(
        sigs.contains("\"RSA-2048\"") && sigs.contains("\"ssh-ed25519\""),
        "{sigs}"
    );
    assert_eq!(x["certificates"][0]["key"], "RSA-2048");
    assert!(x["statement"]
        .as_str()
        .unwrap()
        .starts_with("https://www.whitehouse.gov/"));
    // Without --profile nothing changes.
    let v = json(&["heal", "--from", from.to_str().unwrap(), "--json"]);
    assert_eq!(v["profile"], "pq");
    assert_eq!(statuses(&v), ["pq", "pq", "not_pq"]);
}

#[test]
fn merge_keeps_profiles_and_aggregates_exposure() {
    let from = saved();
    let a = tmp("a.json");
    let b = tmp("b.json");
    let o = run(&[
        "heal",
        "--from",
        from.to_str().unwrap(),
        "--json",
        "--profile",
        "cnsa2",
        "--asset",
        "a",
    ]);
    std::fs::write(&a, o.stdout).unwrap();
    let o = run(&[
        "heal",
        "--from",
        from.to_str().unwrap(),
        "--json",
        "--asset",
        "b",
    ]);
    std::fs::write(&b, o.stdout).unwrap();
    let v = json(&["merge", a.to_str().unwrap(), b.to_str().unwrap(), "--json"]);
    assert_eq!(v["profile"], "mixed");
    let profiles: Vec<&str> = v["assets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["profile"].as_str().unwrap())
        .collect();
    assert_eq!(profiles, ["cnsa2", "pq"]);
    let kex = &v["exposure"]["key_exchange"][0];
    assert_eq!(kex["count"], 2);
    assert_eq!(
        kex["rows"],
        serde_json::json!(["a/tls:old.example.com-443", "b/tls:old.example.com-443"])
    );
    let v = json(&["merge", a.to_str().unwrap(), "--json"]);
    assert_eq!(v["profile"], "cnsa2");
    // merge keeps verdicts: it has no --profile.
    let o = run(&["merge", a.to_str().unwrap(), "--profile", "cnsa2"]);
    assert_eq!(o.status.code(), Some(1));
}

#[test]
fn plan_says_what_cnsa2_adds() {
    let o = run(&["probe", "127.0.0.1:9", "--profile", "cnsa2", "--plan"]);
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(out.contains("pure MLKEM1024"), "{out}");
    let o = run(&["probe", "127.0.0.1:9", "--plan"]);
    assert!(!String::from_utf8(o.stdout).unwrap().contains("ML-KEM-1024"));
}

#[test]
fn strict_declared_targets_must_have_a_verdict() {
    let root = tmp("audit-unreachable");
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("package.json"),
        r#"{"engines":{"node":">=22.0.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        root.join("src/s.ts"),
        "export const g=()=>fetch('https://a.example/x')\n",
    )
    .unwrap();
    let root = root.to_str().unwrap().to_string();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let refused = format!("https://127.0.0.1:{port}");
    let audit = |targets: &[&str], extra: &[&str]| -> Output {
        let mut args: Vec<String> = vec![
            "audit".into(),
            root.clone(),
            "--no-host".into(),
            "--color".into(),
            "never".into(),
        ];
        args.extend(extra.iter().map(|s| s.to_string()));
        for t in targets {
            args.push("--target".into());
            args.push(t.to_string());
        }
        bin().args(args).output().unwrap()
    };
    // DNS failure and connection refused: exit 3, with the message before Contacted.
    for (target, reason) in [
        ("https://no-such-host.invalid", "DNS lookup failed"),
        (refused.as_str(), "connection refused"),
    ] {
        let o = audit(&[target], &["--strict"]);
        let out = String::from_utf8_lossy(&o.stdout);
        assert_eq!(o.status.code(), Some(3), "{target}: {out}");
        assert!(
            out.contains("Could not test (exit 3): 1 declared target has no verdict:"),
            "{out}"
        );
        assert!(out.contains(reason), "{out}");
        assert!(
            out.trim_end()
                .lines()
                .last()
                .unwrap()
                .starts_with("Contacted:"),
            "{out}"
        );
        assert!(
            out.find("Could not test (exit 3)").unwrap() < out.find("Contacted:").unwrap(),
            "{out}"
        );
        let o = audit(&[target], &["--strict", "--allow-unreachable"]);
        let allow_out = String::from_utf8_lossy(&o.stdout);
        assert_eq!(o.status.code(), Some(3), "{target}: {allow_out}");
        assert!(
            allow_out.contains(
                "Nothing to judge (exit 3): every declared target was unreachable and no other row has a verdict."
            ),
            "{allow_out}"
        );
        assert!(
            !allow_out.contains("Could not test (exit 3)"),
            "{allow_out}"
        );
        let o = audit(&[target], &[]);
        assert_eq!(o.status.code(), Some(0), "{target}: {out}");
        let o = audit(&[target], &["--min-coverage", "0"]);
        assert_eq!(o.status.code(), Some(3), "{target}: {out}");
        let o = audit(&[target], &["--min-coverage", "0", "--allow-unreachable"]);
        assert_eq!(o.status.code(), Some(3), "{target}: {out}");
    }
    // Exit 2 wins over exit 3 when one target is not PQ ready and another is unreachable.
    let classical = server(vec![kx_group::X25519]);
    let o = audit(&[&classical, "https://no-such-host.invalid"], &["--strict"]);
    assert_eq!(
        o.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&o.stdout)
    );
    // Positional probe hosts follow the same rule.
    let o = bin()
        .args([
            "probe",
            "--strict",
            "--color",
            "never",
            "https://no-such-host.invalid",
        ])
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert_eq!(o.status.code(), Some(3), "{out}");
    assert!(
        out.contains("Could not test (exit 3): 1 declared target has no verdict:"),
        "{out}"
    );
}
