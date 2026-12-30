//! Third CI remark list, end to end: local listeners that close, answer
//! plain HTTP, hang or send TLS alerts; gate truth table, messages and JSON.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::{Duration, Instant};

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
    let d = std::env::temp_dir().join(format!("pq-doctor-gate-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d.join(name)
}

fn repo() -> String {
    let root = tmp("repo");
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
    root.to_str().unwrap().to_string()
}

fn run(args: &[&str]) -> Output {
    bin().args(args).output().unwrap()
}

fn validate(out: &Output) -> Value {
    let v: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stdout)));
    let schema: Value = serde_json::from_str(SCHEMA).unwrap();
    let validator = jsonschema::draft202012::new(&schema).expect("the schema compiles");
    let errors: Vec<String> = validator
        .iter_errors(&v)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    v
}

/// A. Accepts the TCP connection and closes it at once, sending no TLS bytes.
fn listener_close() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { return };
            std::thread::spawn(move || {
                // Drain the ClientHello, then close without sending any TLS bytes.
                let _ = s.set_read_timeout(Some(Duration::from_millis(100)));
                let mut buf = [0u8; 8192];
                loop {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => continue,
                    }
                }
                drop(s);
            });
        }
    });
    port
}

/// B. Answers every connection with plain HTTP.
fn listener_http() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { return };
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 400");
                let _ = s.flush();
            });
        }
    });
    port
}

/// C. Accepts and never answers.
fn listener_hang() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(s) = s else { return };
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(15));
                drop(s);
            });
        }
    });
    port
}

/// A raw listener that sends a fatal illegal_parameter alert record.
fn listener_illegal_parameter() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { return };
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                // TLS 1.2 record, alert, fatal, illegal_parameter (0x2f).
                let _ = s.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x2f]);
                let _ = s.flush();
            });
        }
    });
    port
}

/// A raw listener that answers every hello with fatal handshake_failure.
fn listener_alert_every_hello() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { return };
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
                let _ = s.flush();
            });
        }
    });
    port
}

fn tls_server(groups: Vec<&'static dyn SupportedKxGroup>) -> String {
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

fn audit_target(target: &str, extra: &[&str]) -> Output {
    let root = repo();
    let mut args = vec![
        "audit",
        root.as_str(),
        "--no-host",
        "--strict",
        "--color",
        "never",
    ];
    args.extend(extra.iter().copied());
    args.push("--target");
    args.push(target);
    run(&args)
}

#[test]
fn listener_a_closes_before_any_tls_reply() {
    let port = listener_close();
    let target = format!("https://127.0.0.1:{port}");
    let out = audit_target(&target, &[]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(3), "{stdout}");
    assert!(stdout.contains("closed before any TLS reply"), "{stdout}");
    assert!(!stdout.contains("refused"), "{stdout}");
    assert!(stdout.contains("unknown"), "{stdout}");
    let json = run(&[
        "audit",
        &repo(),
        "--no-host",
        "--strict",
        "--json",
        "--target",
        &target,
    ]);
    assert_eq!(json.status.code(), Some(3));
    let v = validate(&json);
    assert_eq!(v["gate"]["result"], "could_not_test");
    assert_eq!(v["gate"]["unreachable"][0]["reason"], "closed");
    let row = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["declared"] == true)
        .unwrap();
    assert_eq!(row["status"], "unknown");
    assert!(row["detail"]
        .as_str()
        .unwrap()
        .contains("closed before any TLS reply"));
}

#[test]
fn listener_b_answers_plain_http() {
    let port = listener_http();
    let target = format!("https://127.0.0.1:{port}");
    let out = audit_target(&target, &[]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(3), "{stdout}");
    let flat = stdout.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("the port answered, but not with TLS (first bytes: 'HTTP/1.1 400')"),
        "{flat}"
    );
    assert!(!stdout.contains("os error"), "{stdout}");
    let json = run(&[
        "audit",
        &repo(),
        "--no-host",
        "--strict",
        "--json",
        "--target",
        &target,
    ]);
    let v = validate(&json);
    assert_eq!(v["gate"]["unreachable"][0]["reason"], "not_tls");
    let row = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["declared"] == true)
        .unwrap();
    assert!(row["detail"]
        .as_str()
        .unwrap()
        .contains("first bytes: 'HTTP/1.1 400'"));
}

#[test]
fn listener_c_timeout_uses_seconds_and_no_errno() {
    let port = listener_hang();
    let target = format!("https://127.0.0.1:{port}");
    let started = Instant::now();
    let out = audit_target(&target, &["--timeout", "2", "--fix"]);
    let took = started.elapsed();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(3), "{stdout}");
    assert!(took < Duration::from_secs(4), "took {took:?}");
    assert!(stdout.contains("no reply within 2 s (timeout)"), "{stdout}");
    assert!(stdout.contains("timed out after 2 s"), "{stdout}");
    assert!(
        stdout.contains("Check firewalls or raise --timeout"),
        "{stdout}"
    );
    assert!(stdout.contains("--timeout 15"), "{stdout}");
    assert!(!stdout.contains("os error"), "{stdout}");
    let json = run(&[
        "audit",
        &repo(),
        "--no-host",
        "--strict",
        "--json",
        "--timeout",
        "2",
        "--target",
        &target,
    ]);
    let v = validate(&json);
    assert_eq!(v["gate"]["unreachable"][0]["reason"], "timeout");
    assert!(v["gate"]["unreachable"][0]["detail"]
        .as_str()
        .unwrap()
        .contains("no reply within 2 s (timeout)"));
}

#[test]
fn handshake_failure_and_illegal_parameter_name_the_alert() {
    let classical = tls_server(vec![kx_group::X25519]);
    let out = run(&["probe", &classical, "--json", "--timeout", "5"]);
    assert_eq!(out.status.code(), Some(0));
    let v = validate(&out);
    let detail = v["findings"][0]["detail"].as_str().unwrap();
    assert!(detail.contains("server sent handshake_failure"), "{detail}");
    assert!(detail.contains("classical only: X25519"), "{detail}");

    let port = listener_illegal_parameter();
    let target = format!("127.0.0.1:{port}");
    let out = run(&["probe", &target, "--json", "--timeout", "5"]);
    let v = validate(&out);
    assert_eq!(v["findings"][0]["status"], "unknown");
    let detail = v["findings"][0]["detail"].as_str().unwrap();
    assert!(detail.contains("server sent illegal_parameter"), "{detail}");
    assert!(!detail.contains("refused"), "{detail}");
}

#[test]
fn allow_unreachable_never_waives_nothing_judged() {
    let root = repo();
    let out = run(&[
        "audit",
        &root,
        "--no-host",
        "--strict",
        "--allow-unreachable",
        "--color",
        "never",
        "--target",
        "https://no-such-host.invalid",
    ]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(3), "{stdout}");
    assert!(
        stdout.contains(
            "Nothing to judge (exit 3): every declared target was unreachable and no other row has a verdict."
        ),
        "{stdout}"
    );

    // One ready row and one unreachable target: --allow-unreachable passes,
    // without it the gate exits 3.
    let ready = tls_server(vec![kx_group::X25519MLKEM768, kx_group::X25519]);
    let with_allow = run(&[
        "probe",
        &ready,
        "https://no-such-host.invalid",
        "--strict",
        "--allow-unreachable",
        "--color",
        "never",
        "--timeout",
        "5",
    ]);
    let stdout = String::from_utf8_lossy(&with_allow.stdout);
    assert_eq!(with_allow.status.code(), Some(0), "{stdout}");
    assert!(
        stdout.contains("Gate passed with 1 unreachable target allowed:"),
        "{stdout}"
    );
    assert!(
        stdout.contains("no-such-host.invalid:443 (DNS lookup failed)"),
        "{stdout}"
    );
    let without = run(&[
        "probe",
        &ready,
        "https://no-such-host.invalid",
        "--strict",
        "--color",
        "never",
        "--timeout",
        "5",
    ]);
    let stdout = String::from_utf8_lossy(&without.stdout);
    assert_eq!(without.status.code(), Some(3), "{stdout}");
    assert!(stdout.contains("Could not test (exit 3)"), "{stdout}");
}

#[test]
fn gate_messages_name_the_flag_in_use() {
    let root = repo();
    let min = run(&[
        "audit",
        &root,
        "--no-host",
        "--min-coverage",
        "50",
        "--color",
        "never",
        "--target",
        "https://no-such-host.invalid",
    ]);
    let stdout = String::from_utf8_lossy(&min.stdout);
    assert_eq!(min.status.code(), Some(3));
    assert!(
        stdout.contains("--min-coverage needs a verdict for every declared target."),
        "{stdout}"
    );
    assert!(!stdout.contains("--strict needs a verdict"), "{stdout}");
    let both = run(&[
        "audit",
        &root,
        "--no-host",
        "--strict",
        "--min-coverage",
        "50",
        "--color",
        "never",
        "--target",
        "https://no-such-host.invalid",
    ]);
    let stdout = String::from_utf8_lossy(&both.stdout);
    assert_eq!(both.status.code(), Some(3));
    assert!(
        stdout.contains("--strict and --min-coverage need a verdict for every declared target."),
        "{stdout}"
    );
    assert!(
        stdout.contains("Add --allow-unreachable to skip targets that cannot be reached."),
        "{stdout}"
    );
}

#[test]
fn strict_partial_passes_partly_ready_or_fails_it() {
    let report = tmp("partial.json");
    std::fs::write(
        &report,
        r#"{"findings":[
            {"layer":"tls a:443","status":"pq","detail":"negotiates X25519MLKEM768","check":"tls"},
            {"layer":"tls y:443","status":"partial","detail":"accepts ML-KEM but chose X25519","check":"tls"}
        ]}"#,
    )
    .unwrap();
    let path = report.to_str().unwrap();
    let pass = run(&["heal", "--from", path, "--strict", "--color", "never"]);
    let stdout = String::from_utf8_lossy(&pass.stdout);
    assert_eq!(pass.status.code(), Some(0), "{stdout}");
    assert!(
        stdout.contains("Gate passed with 1 partly ready row: tls y:443."),
        "{stdout}"
    );
    let fail = run(&[
        "heal",
        "--from",
        path,
        "--strict",
        "--strict-partial",
        "--color",
        "never",
    ]);
    assert_eq!(
        fail.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&fail.stdout)
    );
    let json = run(&[
        "heal",
        "--from",
        path,
        "--strict",
        "--strict-partial",
        "--json",
    ]);
    assert_eq!(json.status.code(), Some(2));
    let v = validate(&json);
    assert_eq!(v["gate"]["result"], "fail");
    assert_eq!(v["gate"]["exit_code"], 2);
    assert_eq!(v["gate"]["partly_ready_rows"], 1);
    assert_eq!(
        v["gate"]["flags"],
        serde_json::json!(["strict", "strict-partial"])
    );
}

#[test]
fn gate_json_covers_all_four_results_and_schema() {
    let ready = tls_server(vec![kx_group::X25519MLKEM768, kx_group::X25519]);
    let pass = run(&["probe", &ready, "--strict", "--json", "--timeout", "5"]);
    assert_eq!(pass.status.code(), Some(0));
    let v = validate(&pass);
    assert_eq!(v["gate"]["result"], "pass");
    assert_eq!(v["gate"]["exit_code"], 0);
    assert_eq!(v["findings"][0]["declared"], true);

    let classical = tls_server(vec![kx_group::X25519]);
    let fail = run(&["probe", &classical, "--strict", "--json", "--timeout", "5"]);
    assert_eq!(fail.status.code(), Some(2));
    let v = validate(&fail);
    assert_eq!(v["gate"]["result"], "fail");
    assert_eq!(v["gate"]["exit_code"], 2);

    let bad = run(&[
        "probe",
        "https://no-such-host.invalid",
        "--strict",
        "--json",
        "--timeout",
        "5",
    ]);
    assert_eq!(bad.status.code(), Some(3));
    let v = validate(&bad);
    assert_eq!(v["gate"]["result"], "could_not_test");
    assert_eq!(v["gate"]["exit_code"], 3);
    assert_eq!(v["gate"]["unreachable"][0]["reason"], "dns");

    let root = repo();
    let nothing = run(&["audit", &root, "--no-host", "--strict", "--json"]);
    assert_eq!(nothing.status.code(), Some(3));
    let v = validate(&nothing);
    assert_eq!(v["gate"]["result"], "nothing_judged");
    assert_eq!(v["gate"]["exit_code"], 3);

    // Markdown, GitHub summary and SARIF carry the same gate object/sentence.
    let md = run(&[
        "probe",
        "https://no-such-host.invalid",
        "--strict",
        "--format",
        "markdown",
        "--timeout",
        "5",
    ]);
    let md = String::from_utf8_lossy(&md.stdout);
    assert!(
        md.contains("Gate: result could_not_test; exit_code 3; flags [strict];"),
        "{md}"
    );
    let summary = tmp("summary.md");
    let _ = run(&[
        "probe",
        "https://no-such-host.invalid",
        "--strict",
        "--color",
        "never",
        "--timeout",
        "5",
        "--github-summary",
        summary.to_str().unwrap(),
    ]);
    let summary = std::fs::read_to_string(&summary).unwrap();
    assert!(
        summary.contains("Gate: result could_not_test; exit_code 3;"),
        "{summary}"
    );
    let sarif = run(&[
        "probe",
        "https://no-such-host.invalid",
        "--strict",
        "--format",
        "sarif",
        "--timeout",
        "5",
    ]);
    let s: Value = serde_json::from_slice(&sarif.stdout).unwrap();
    assert_eq!(
        s["runs"][0]["properties"]["gate"]["result"],
        "could_not_test"
    );
}

#[test]
fn alert_on_every_hello_is_described_as_such() {
    let port = listener_alert_every_hello();
    let target = format!("https://127.0.0.1:{port}");
    let out = audit_target(&target, &[]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(3), "{stdout}");
    let flat = stdout.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("server sent handshake_failure to every hello, classical included"),
        "{flat}"
    );
    let json = run(&[
        "audit",
        &repo(),
        "--no-host",
        "--strict",
        "--json",
        "--target",
        &target,
    ]);
    let v = validate(&json);
    let row = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["declared"] == true)
        .unwrap();
    assert_eq!(row["status"], "unknown");
    assert!(row["detail"]
        .as_str()
        .unwrap()
        .contains("server sent handshake_failure to every hello, classical included"));
}

#[test]
fn allow_unreachable_does_not_cover_hosts_that_answered() {
    for (port, reason) in [
        (listener_close(), "closed"),
        (listener_http(), "not_tls"),
        (listener_illegal_parameter(), "tls_alert"),
    ] {
        let target = format!("https://127.0.0.1:{port}");
        let out = audit_target(&target, &["--allow-unreachable"]);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(3), "{reason}: {stdout}");
        assert!(
            stdout.contains("answered but gave no verdict")
                && stdout.contains(&format!("({reason})"))
                && stdout.contains("--allow-unreachable does not cover hosts that answered."),
            "{reason}: {stdout}"
        );
    }
}

#[test]
fn exit2_strict_and_coverage_have_closing_lines() {
    let classical = tls_server(vec![kx_group::X25519]);
    let out = run(&[
        "probe",
        &classical,
        "--strict",
        "--color",
        "never",
        "--timeout",
        "5",
    ]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(2), "{stdout}");
    assert!(
        stdout.contains("Not PQ ready (exit 2): 1 row: tls ")
            && stdout.contains("--strict fails on rows that are not PQ ready."),
        "{stdout}"
    );
    assert!(
        stdout.find("Not PQ ready (exit 2)").unwrap() < stdout.find("Contacted:").unwrap(),
        "{stdout}"
    );
    let json = run(&["probe", &classical, "--strict", "--json", "--timeout", "5"]);
    let v = validate(&json);
    assert_eq!(v["gate"]["result"], "fail");
    assert_eq!(v["gate"]["failed_rows"].as_array().unwrap().len(), 1);

    let report = tmp("fully-reason.json");
    std::fs::write(
        &report,
        r#"{"findings":[
            {"layer":"tls a:443","status":"not_pq","detail":"classical","check":"tls"},
            {"layer":"tls b:443","status":"partial","detail":"partly","check":"tls"},
            {"layer":"tls c:443","status":"partial","detail":"partly","check":"tls"}
        ]}"#,
    )
    .unwrap();
    let out = run(&[
        "heal",
        "--from",
        report.to_str().unwrap(),
        "--strict",
        "--strict-partial",
        "--color",
        "never",
    ]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(2), "{stdout}");
    assert!(
        stdout.contains("Not PQ ready (exit 2): 1 not ready, 2 partly ready:")
            && stdout.contains("--strict-partial fails on both."),
        "{stdout}"
    );

    let coverage = tmp("coverage.json");
    std::fs::write(
        &coverage,
        r#"{"findings":[
            {"layer":"tls a:443","status":"pq","detail":"ok","check":"tls"},
            {"layer":"tls b:443","status":"pq","detail":"ok","check":"tls"},
            {"layer":"tls c:443","status":"not_pq","detail":"classical","check":"tls"},
            {"layer":"tls d:443","status":"not_pq","detail":"classical","check":"tls"},
            {"layer":"tls e:443","status":"partial","detail":"partly","check":"tls"}
        ]}"#,
    )
    .unwrap();
    let out = run(&[
        "heal",
        "--from",
        coverage.to_str().unwrap(),
        "--min-coverage",
        "80",
        "--color",
        "never",
    ]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(2), "{stdout}");
    assert!(
        stdout.contains(
            "Coverage 40% is below --min-coverage 80 (exit 2): 2 of 5 judged rows PQ ready."
        ),
        "{stdout}"
    );
}

#[test]
fn plan_title_is_an_action_and_found_is_the_trigger_only() {
    let classical = tls_server(vec![kx_group::X25519]);
    let out = run(&[
        "probe",
        &classical,
        "--fix",
        "--color",
        "never",
        "--timeout",
        "5",
    ]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("1. Upgrade the server's TLS stack to one with ML-KEM"),
        "{stdout}"
    );
    assert!(
        stdout.contains("a. Use a TLS stack that offers ML-KEM"),
        "{stdout}"
    );
    let found: Vec<&str> = stdout
        .lines()
        .filter(|l| l.trim_start().starts_with("Found"))
        .collect();
    assert!(!found.is_empty(), "{stdout}");
    let found = found.join(" ");
    assert!(
        found.contains("classical only: X25519; PQ-only hello got handshake_failure"),
        "{stdout}"
    );
    assert!(!found.contains("chain:"), "{stdout}");
}
