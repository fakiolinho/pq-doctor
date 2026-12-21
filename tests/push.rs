//! `pq-doctor push`, end to end, against a local HTTPS server with a
//! self-signed certificate (trusted with --ca) that records each request
//! and answers from a script.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

const TOKEN: &str = "pqd_test_SECRET_9f8e7d";
/// A name that isn't `localhost` itself, so the gate treats it as a host
/// elsewhere, but that resolves to loopback where *.localhost does
/// (systemd-resolved, macOS).
const NAMED: &str = "push-test.localhost";

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pq-doctor"));
    c.env("NO_COLOR", "1")
        .env_remove("PQ_DOCTOR_NETWORK")
        .env("PQ_DOCTOR_TOKEN", TOKEN);
    c
}

fn tmp(name: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("pq-doctor-push-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d.join(name)
}

struct Req {
    head: String,
    body: Vec<u8>,
    at: Instant,
    /// The key exchange the connection negotiated.
    kex: Option<String>,
}

struct Server {
    port: u16,
    ca: PathBuf,
    seen: Arc<Mutex<Vec<Req>>>,
}

impl Server {
    fn url(&self) -> String {
        format!("https://127.0.0.1:{}/api/v1/reports", self.port)
    }
    fn requests(&self) -> std::sync::MutexGuard<'_, Vec<Req>> {
        self.seen.lock().unwrap()
    }
}

/// An HTTPS server that answers each connection with the next response.
fn server(responses: &[&'static str]) -> Server {
    let made = rcgen::generate_simple_self_signed(vec![
        "localhost".into(),
        "127.0.0.1".into(),
        NAMED.into(),
    ])
    .unwrap();
    let ca = tmp("ca.pem");
    std::fs::write(&ca, made.cert.pem()).unwrap();
    let cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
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
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let responses: Vec<&'static str> = responses.to_vec();
    std::thread::spawn(move || {
        for resp in responses {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            sock.set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut conn = rustls::ServerConnection::new(cfg.clone()).unwrap();
            let mut tls = rustls::Stream::new(&mut conn, &mut sock);
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            let head_end = loop {
                if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break i + 4;
                }
                match tls.read(&mut chunk) {
                    Ok(0) | Err(_) => break 0,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            };
            if head_end == 0 {
                continue;
            }
            let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
            let len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0);
            let mut body = buf[head_end..].to_vec();
            while body.len() < len {
                match tls.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => body.extend_from_slice(&chunk[..n]),
                }
            }
            let kex = tls
                .conn
                .negotiated_key_exchange_group()
                .map(|g| format!("{:?}", g.name()));
            log.lock().unwrap().push(Req {
                head,
                body,
                at: Instant::now(),
                kex,
            });
            let _ = tls.write_all(resp.as_bytes());
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    });
    Server { port, ca, seen }
}

const CREATED: &str =
    "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 20\r\nConnection: close\r\n\r\n{\"status\":\"created\"}";
const DUPLICATE: &str =
    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 22\r\nConnection: close\r\n\r\n{\"status\":\"duplicate\"}";
const BUSY_1S: &str =
    "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

fn report(asset: &str, padding: usize) -> PathBuf {
    let p = tmp("report.json");
    let rows: Vec<String> = (0..padding)
        .map(|i| {
            format!(
                r#"{{"layer":"tls host-{i}.internal:443","status":"not_pq","detail":"TLS 1.3, classical only: X25519","check":"tls"}}"#
            )
        })
        .collect();
    std::fs::write(
        &p,
        format!(
            r#"{{"schema_version":"1.0","tool":"pq-doctor","asset":"{asset}","hostname":"h","os":"Linux","findings":[{}]}}"#,
            rows.join(",")
        ),
    )
    .unwrap();
    p
}

fn push(s: &Server, file: &std::path::Path, extra: &[&str]) -> Output {
    bin()
        .args([
            "push",
            &s.url(),
            "--file",
            file.to_str().unwrap(),
            "--ca",
            s.ca.to_str().unwrap(),
        ])
        .args(extra)
        .output()
        .unwrap()
}

fn text(o: &Output) -> (String, String) {
    let (out, err) = (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    );
    assert!(
        !out.contains(TOKEN) && !err.contains(TOKEN),
        "token printed"
    );
    (out, err)
}

#[test]
fn created_sends_the_report_with_the_token() {
    let s = server(&[CREATED]);
    let file = report("web-01", 2);
    let o = push(&s, &file, &[]);
    let (out, err) = text(&o);
    assert_eq!(o.status.code(), Some(0), "{err}");
    assert_eq!(out, "Pushed web-01 to 127.0.0.1 (created)\n");
    assert!(
        err.contains("Contacted: nothing outside this machine"),
        "{err}"
    );
    let reqs = s.requests();
    assert_eq!(reqs.len(), 1);
    let h = &reqs[0].head;
    assert!(h.starts_with("POST /api/v1/reports HTTP/1.1\r\n"), "{h}");
    assert!(
        h.contains(&format!("\r\nAuthorization: Bearer {TOKEN}\r\n")),
        "{h}"
    );
    assert!(h.contains("\r\nContent-Type: application/json\r\n"), "{h}");
    assert!(
        h.contains(&format!("\r\nHost: 127.0.0.1:{}\r\n", s.port)),
        "{h}"
    );
    assert!(h.contains("\r\nConnection: close\r\n"), "{h}");
    assert!(!h.contains("Content-Encoding"), "{h}");
    // The server offers every group; the client's first choice wins.
    assert_eq!(reqs[0].kex.as_deref(), Some("X25519MLKEM768"));
    // Sent as it is, byte for byte.
    assert_eq!(reqs[0].body, std::fs::read(&file).unwrap());
}

#[test]
fn duplicate_is_success_and_json_says_what_was_delivered() {
    let s = server(&[DUPLICATE]);
    let o = push(&s, &report("db-02", 1), &["--json"]);
    let (out, err) = text(&o);
    assert_eq!(o.status.code(), Some(0), "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        v,
        serde_json::json!({"status": "duplicate", "http_status": 200, "asset": "db-02", "url_host": "127.0.0.1"})
    );
    let s = server(&[DUPLICATE]);
    let o = push(&s, &report("db-02", 1), &[]);
    assert_eq!(
        text(&o).0,
        "Pushed db-02 to 127.0.0.1 (duplicate: already stored)\n"
    );
}

#[test]
fn server_refusals_exit_1_with_their_reason() {
    for (resp, want) in [
        (
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n",
            "token rejected (bad or revoked)",
        ),
        (
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
            "outside this token's label scope",
        ),
        (
            "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\n\r\n",
            "report too large (server limit)",
        ),
        (
            "HTTP/1.1 422 Unprocessable Content\r\nContent-Type: application/json\r\nContent-Length: 40\r\n\r\n{\"error\":\"labels.env: must be a string\"}",
            "(HTTP 422): labels.env: must be a string",
        ),
        (
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 11\r\n\r\nmaintenance",
            "HTTP 503: maintenance",
        ),
    ] {
        let s = server(&[resp]);
        let o = push(&s, &report("web-01", 1), &[]);
        let (out, err) = text(&o);
        assert_eq!(o.status.code(), Some(1), "{resp}: {err}");
        assert!(out.is_empty());
        assert!(
            err.contains(&format!("push to 127.0.0.1:{}: ", s.port)) && err.contains(want),
            "{want}: {err}"
        );
        assert_eq!(s.requests().len(), 1, "no retry for {resp}");
    }
}

#[test]
fn rate_limited_waits_and_retries_once() {
    let s = server(&[BUSY_1S, CREATED]);
    let o = push(&s, &report("web-01", 1), &[]);
    let (out, err) = text(&o);
    assert_eq!(o.status.code(), Some(0), "{err}");
    assert_eq!(out, "Pushed web-01 to 127.0.0.1 (created)\n");
    assert!(err.contains("HTTP 429"), "{err}");
    let reqs = s.requests();
    assert_eq!(reqs.len(), 2);
    let gap = reqs[1].at - reqs[0].at;
    assert!(
        gap >= Duration::from_millis(900) && gap < Duration::from_secs(5),
        "{gap:?}"
    );
    assert_eq!(reqs[0].body, reqs[1].body);
}

#[test]
fn rate_limited_twice_fails() {
    let s = server(&[BUSY_1S, BUSY_1S, CREATED]);
    let o = push(&s, &report("web-01", 1), &[]);
    let (_, err) = text(&o);
    assert_eq!(o.status.code(), Some(1));
    assert!(err.contains("rate limited (HTTP 429) twice"), "{err}");
    assert_eq!(s.requests().len(), 2);
}

#[test]
fn large_reports_are_gzipped() {
    let s = server(&[CREATED]);
    let file = report("web-01", 1000);
    let raw = std::fs::read(&file).unwrap();
    assert!(raw.len() > 64 * 1024);
    let o = push(&s, &file, &[]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o).1);
    let reqs = s.requests();
    assert!(reqs[0].head.contains("\r\nContent-Encoding: gzip\r\n"));
    assert!(reqs[0].body.len() < raw.len());
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(&reqs[0].body[..])
        .read_to_end(&mut out)
        .unwrap();
    assert_eq!(out, raw);
}

#[test]
fn stdin_and_bad_files() {
    let s = server(&[CREATED]);
    let file = report("from-stdin", 1);
    let mut child = bin()
        .args([
            "push",
            &s.url(),
            "--file",
            "-",
            "--ca",
            s.ca.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&std::fs::read(&file).unwrap())
        .unwrap();
    let o = child.wait_with_output().unwrap();
    assert_eq!(text(&o).0, "Pushed from-stdin to 127.0.0.1 (created)\n");

    let bad = tmp("bad.json");
    std::fs::write(&bad, r#"{"tool":"other","findings":[]}"#).unwrap();
    let s = server(&[CREATED]);
    let o = push(&s, &bad, &[]);
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o).1.contains("is not a pq-doctor report"));
    assert!(s.requests().is_empty());
}

#[test]
fn the_certificate_is_checked() {
    // Without --ca the self-signed certificate is not trusted.
    let s = server(&[CREATED]);
    let o = bin()
        .args([
            "push",
            &s.url(),
            "--file",
            report("web-01", 1).to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let (_, err) = text(&o);
    assert_eq!(o.status.code(), Some(1));
    assert!(err.contains("TLS handshake"), "{err}");
    assert!(s.requests().is_empty());
}

#[test]
fn air_gap_token_and_scheme_are_enforced() {
    let file = report("web-01", 1);
    let f = file.to_str().unwrap();
    let url = "https://control.example/api/v1/reports";
    // Air-gapped: refused whatever the flags.
    for args in [
        vec!["push", url, "--file", f],
        vec!["push", "--online", url, "--file", f],
    ] {
        let o = bin()
            .env("PQ_DOCTOR_NETWORK", "off")
            .args(&args)
            .output()
            .unwrap();
        let (_, err) = text(&o);
        assert_eq!(o.status.code(), Some(1), "{args:?}");
        assert!(err.contains("air-gapped by PQ_DOCTOR_NETWORK=off"), "{err}");
    }
    // Plain HTTP only for this machine.
    let o = bin()
        .args(["push", "--online", "http://control.example/x", "--file", f])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o).1.contains("plain http:// is accepted only"));
    // No token: stop before anything is read or sent.
    let o = bin()
        .env_remove("PQ_DOCTOR_TOKEN")
        .args(["push", "https://127.0.0.1:9/x", "--file", f])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("PQ_DOCTOR_TOKEN is not set"));
    // Only table or JSON output.
    let o = bin()
        .args([
            "push",
            "https://127.0.0.1:9/x",
            "--file",
            f,
            "--format",
            "html",
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
}

#[test]
fn plan_names_the_token_but_never_shows_it() {
    let o = bin()
        .args([
            "push",
            "https://control.example:8443/api/v1/reports",
            "--plan",
        ])
        .output()
        .unwrap();
    let (out, err) = text(&o);
    assert_eq!(o.status.code(), Some(0), "{err}");
    assert!(out.contains("what `push` would do"), "{out}");
    assert!(out.contains("$PQ_DOCTOR_TOKEN (set;"), "{out}");
    assert!(
        out.contains("  - control.example:8443/tcp: one POST of the JSON report to /api/v1/reports over HTTPS"),
        "{out}"
    );
    // A named target: no --online needed, and without it the scan stays
    // offline (no trace requests).
    assert!(!out.contains("REFUSED"), "{out}");
    assert!(!out.contains("pq.cloudflareresearch.com:443/tcp"), "{out}");
    let o = bin()
        .args([
            "push",
            "--online",
            "https://control.example/api/v1/reports",
            "--file",
            "r.json",
            "--plan",
        ])
        .output()
        .unwrap();
    let (out, _) = text(&o);
    assert!(out.contains("what `push --file` would do"), "{out}");
    assert!(
        out.contains("  - control.example:443/tcp: one POST"),
        "{out}"
    );
    assert!(out.contains("DNS lookups"), "{out}");
}

#[test]
fn a_url_elsewhere_needs_no_online_and_the_scan_stays_offline() {
    use std::net::ToSocketAddrs;
    let s = server(&[CREATED]);
    let resolves = (NAMED, s.port)
        .to_socket_addrs()
        .map(|mut a| a.any(|a| a.ip().is_loopback()))
        .unwrap_or(false);
    if !resolves {
        eprintln!("skipped: {NAMED} doesn't resolve to loopback here");
        return;
    }
    let root = tmp("root");
    std::fs::create_dir_all(&root).unwrap();
    let o = bin()
        .args([
            "push",
            &format!("https://{NAMED}:{}/api/v1/reports", s.port),
            "--ca",
            s.ca.to_str().unwrap(),
            "--config-root",
            root.to_str().unwrap(),
            "--ssh-port",
            "1",
            "--https-port",
            "1",
            "--timeout",
            "1",
        ])
        .output()
        .unwrap();
    let (out, err) = text(&o);
    assert_eq!(o.status.code(), Some(0), "{err}");
    assert!(out.ends_with(&format!(" to {NAMED} (created)\n")), "{out}");
    // Only the push server was contacted: no trace requests.
    assert!(
        err.trim_end()
            .ends_with(&format!("Contacted: {NAMED}:{} (push)", s.port)),
        "{err}"
    );
    let reqs = s.requests();
    assert!(reqs[0]
        .head
        .contains(&format!("\r\nHost: {NAMED}:{}\r\n", s.port)));
    let v: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
    assert!(v.get("contacted").is_none(), "{}", v["contacted"]);
}

#[test]
fn push_without_file_sends_a_fresh_scan() {
    let s = server(&[CREATED]);
    let root = tmp("root");
    std::fs::create_dir_all(&root).unwrap();
    let o = bin()
        .args([
            "push",
            &s.url(),
            "--ca",
            s.ca.to_str().unwrap(),
            "--asset",
            "scan-01",
            "--asset-label",
            "env=test",
            "--config-root",
            root.to_str().unwrap(),
            "--ssh-port",
            "1",
            "--https-port",
            "1",
            "--timeout",
            "1",
        ])
        .output()
        .unwrap();
    let (out, err) = text(&o);
    assert_eq!(o.status.code(), Some(0), "{err}");
    assert_eq!(out, "Pushed scan-01 to 127.0.0.1 (created)\n");
    let reqs = s.requests();
    let v: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
    assert_eq!(v["tool"], "pq-doctor");
    assert_eq!(v["scope"], "host");
    assert_eq!(v["asset"], "scan-01");
    assert_eq!(v["labels"]["env"], "test");
    assert!(v["findings"].is_array());
}

const ATTESTATION_ACCEPTED: &str =
    "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"attestation\":{\"public_id\":\"att_123\",\"status\":\"pending\"},\"duplicate\":false}";
const ATTESTATION_DUPLICATE: &str =
    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"attestation\":{\"public_id\":\"att_123\",\"status\":\"verified\"},\"duplicate\":true}";
const ATTESTATION_BAD: &str =
    "HTTP/1.1 422 Unprocessable Content\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"error\":\"invalid attestation\"}";

fn attestation_url(s: &Server) -> String {
    format!("https://127.0.0.1:{}/v1/attestations", s.port)
}

#[test]
fn attestation_upload_is_multipart_and_reports_status() {
    let s = server(&[ATTESTATION_ACCEPTED]);
    let pack = tmp("acme-attestation.zip");
    let pack_bytes = b"PK\x03\x04fake attestation zip bytes";
    std::fs::write(&pack, pack_bytes).unwrap();
    let statement = tmp("transparency.json");
    let statement_bytes = br#"{"format":"pq-doctor-transparency/1","status":"logged"}"#;
    std::fs::write(&statement, statement_bytes).unwrap();

    let o = bin()
        .args([
            "push-attestation",
            &attestation_url(&s),
            "--file",
            pack.to_str().unwrap(),
            "--transparency",
            statement.to_str().unwrap(),
            "--ca",
            s.ca.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let (out, err) = text(&o);
    assert_eq!(o.status.code(), Some(0), "{err}");
    assert_eq!(
        out,
        "Uploaded attestation to 127.0.0.1 (accepted, pending, att_123)\n"
    );
    assert!(
        err.contains("Contacted: nothing outside this machine"),
        "{err}"
    );
    let reqs = s.requests();
    assert_eq!(reqs.len(), 1);
    let h = &reqs[0].head;
    assert!(h.starts_with("POST /v1/attestations HTTP/1.1\r\n"), "{h}");
    assert!(
        h.contains(&format!("\r\nAuthorization: Bearer {TOKEN}\r\n")),
        "{h}"
    );
    assert!(
        h.contains("\r\nContent-Type: multipart/form-data; boundary=----pqdoctor")
            && h.contains("\r\nContent-Length: "),
        "{h}"
    );
    assert!(!h.contains("Content-Encoding"), "{h}");
    let body = String::from_utf8_lossy(&reqs[0].body);
    assert!(
        body.contains("name=\"pack\"; filename=\"acme-attestation.zip\""),
        "{body}"
    );
    assert!(body.contains("Content-Type: application/zip"), "{body}");
    assert!(body.contains("PK\u{3}\u{4}fake attestation zip bytes"));
    assert!(
        body.contains("name=\"transparency\"; filename=\"transparency.json\""),
        "{body}"
    );
    assert!(body.contains("Content-Type: application/json"), "{body}");
    assert!(body.contains("pq-doctor-transparency/1"), "{body}");
    assert!(body.ends_with("--\r\n"), "{body}");
}

#[test]
fn attestation_duplicate_and_json_output() {
    let s = server(&[ATTESTATION_DUPLICATE]);
    let pack = tmp("dup.zip");
    std::fs::write(&pack, b"PK\x03\x04dup").unwrap();
    let o = bin()
        .args([
            "push-attestation",
            &attestation_url(&s),
            "--file",
            pack.to_str().unwrap(),
            "--ca",
            s.ca.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    let (out, err) = text(&o);
    assert_eq!(o.status.code(), Some(0), "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        v,
        serde_json::json!({
            "status": "duplicate",
            "http_status": 200,
            "attestation_id": "att_123",
            "attestation_status": "verified",
            "url_host": "127.0.0.1"
        })
    );

    let s = server(&[ATTESTATION_DUPLICATE]);
    let o = bin()
        .args([
            "push-attestation",
            &attestation_url(&s),
            "--file",
            pack.to_str().unwrap(),
            "--ca",
            s.ca.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        text(&o).0,
        "Uploaded attestation to 127.0.0.1 (duplicate: already stored, verified, att_123)\n"
    );
}

#[test]
fn attestation_upload_errors_limits_and_plan() {
    let pack = tmp("acme.zip");
    std::fs::write(&pack, b"PK\x03\x04x").unwrap();
    let check = |o: &Output, want: &str| {
        let (out, err) = text(o);
        assert_eq!(o.status.code(), Some(1), "{err}");
        assert!(out.is_empty());
        assert!(err.contains(want), "{want}: {err}");
    };

    // Server-side validation errors are not retried and are named.
    let s = server(&[ATTESTATION_BAD]);
    let o = bin()
        .args([
            "push-attestation",
            &attestation_url(&s),
            "--file",
            pack.to_str().unwrap(),
            "--ca",
            s.ca.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    check(
        &o,
        "the server rejected the attestation (HTTP 422): invalid attestation",
    );
    assert_eq!(s.requests().len(), 1);

    // No token: stop before reading or sending.
    let o = bin()
        .env_remove("PQ_DOCTOR_TOKEN")
        .args([
            "push-attestation",
            "https://127.0.0.1:9/v1/attestations",
            "--file",
            pack.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("PQ_DOCTOR_TOKEN is not set"));

    // Air-gapped runs refuse a remote endpoint before reading the file.
    let o = bin()
        .env("PQ_DOCTOR_NETWORK", "off")
        .args([
            "push-attestation",
            "https://control.example/v1/attestations",
            "--file",
            pack.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    check(&o, "air-gapped by PQ_DOCTOR_NETWORK=off");

    // Empty pack, oversized transparency, and labels/redaction are rejected.
    let empty = tmp("empty.zip");
    std::fs::write(&empty, b"").unwrap();
    let s = server(&[ATTESTATION_ACCEPTED]);
    let o = bin()
        .args([
            "push-attestation",
            &attestation_url(&s),
            "--file",
            empty.to_str().unwrap(),
            "--ca",
            s.ca.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    check(&o, "the attestation pack is empty");
    let big = tmp("big-transparency.json");
    std::fs::write(&big, vec![b'x'; 65 * 1024]).unwrap();
    let o = bin()
        .args([
            "push-attestation",
            &attestation_url(&s),
            "--file",
            pack.to_str().unwrap(),
            "--transparency",
            big.to_str().unwrap(),
            "--ca",
            s.ca.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    check(&o, "transparency statement is over 64 KiB");
    let o = bin()
        .args([
            "push-attestation",
            &attestation_url(&s),
            "--file",
            pack.to_str().unwrap(),
            "--asset",
            "ignored",
        ])
        .output()
        .unwrap();
    check(&o, "a signed attestation pack is sent as it is");
    let o = bin()
        .args([
            "push-attestation",
            &attestation_url(&s),
            "--file",
            pack.to_str().unwrap(),
            "--redact",
        ])
        .output()
        .unwrap();
    check(&o, "use --redact when you run `pq-doctor attest`");

    // Plan lists the files, response/auth handling and write target.
    let o = bin()
        .args([
            "push-attestation",
            "https://control.example:8443/v1/attestations",
            "--file",
            pack.to_str().unwrap(),
            "--transparency",
            "transparency.json",
            "--plan",
            "--json",
        ])
        .output()
        .unwrap();
    let (out, err) = text(&o);
    assert_eq!(o.status.code(), Some(0), "{err}");
    let plan: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(plan["command"], "push-attestation");
    assert!(plan["reads"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r.as_str().unwrap().contains("acme.zip")));
    assert!(plan["reads"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r.as_str().unwrap().contains("transparency.json")));
    assert!(plan["outbound"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r.as_str().unwrap().contains("multipart/form-data")));
}
