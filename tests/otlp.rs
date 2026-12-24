//! `--otel-endpoint`: OTLP/HTTP JSON metrics export against a mock collector.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::mpsc::{self, Receiver};

use serde_json::Value;

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pq-doctor"));
    c.env("NO_COLOR", "1")
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
        .env_remove("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT")
        .env_remove("OTEL_EXPORTER_OTLP_HEADERS")
        .env_remove("OTEL_EXPORTER_OTLP_METRICS_HEADERS")
        .env_remove("PQ_DOCTOR_OTEL_TOKEN")
        .env_remove("PQ_DOCTOR_REDACT_KEY");
    c
}

fn dir() -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("pq-doctor-otlp-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&str]) -> Output {
    bin().args(args).output().unwrap()
}

fn log_file(d: &std::path::Path) -> PathBuf {
    let p = d.join("access.log");
    std::fs::write(
        &p,
        "1.2.3.4 \"GET / HTTP/2.0\" 200 TLSv1.3 X25519MLKEM768\n1.2.3.4 \"GET / HTTP/2.0\" 200 TLSv1.3 x25519\n",
    )
    .unwrap();
    p
}

#[derive(Debug)]
struct Captured {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Captured {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn json(&self) -> Value {
        let body = if self.header("content-encoding") == Some("gzip") {
            let mut out = Vec::new();
            flate2::read::GzDecoder::new(&self.body[..])
                .read_to_end(&mut out)
                .unwrap();
            out
        } else {
            self.body.clone()
        };
        serde_json::from_slice(&body).unwrap()
    }
}

/// One-request mock OTLP/HTTP collector.
fn collector(response: &'static [u8]) -> (u16, Receiver<Captured>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let head_end = loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
            let n = sock.read(&mut chunk).unwrap_or(0);
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&chunk[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
        let mut lines = head.split("\r\n");
        let first = lines.next().unwrap_or("");
        let mut parts = first.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let path = parts.next().unwrap_or("").to_string();
        let headers: Vec<(String, String)> = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
            .collect();
        let len: usize = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.parse().ok())
            .unwrap_or(0);
        let mut body = buf[head_end..].to_vec();
        while body.len() < len {
            let n = sock.read(&mut chunk).unwrap_or(0);
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body.truncate(len);
        tx.send(Captured {
            method,
            path,
            headers,
            body,
        })
        .unwrap();
        let _ = sock.write_all(response);
        let _ = sock.flush();
    });
    (port, rx)
}

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

#[test]
fn logs_exports_otlp_metrics_and_keeps_stdout() {
    let d = dir();
    let log = log_file(&d);
    let (port, rx) = collector(OK);
    let endpoint = format!("http://127.0.0.1:{port}");
    let o = run(&[
        "logs",
        log.to_str().unwrap(),
        "--json",
        "--asset",
        "web-01",
        "--otel-endpoint",
        &endpoint,
    ]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    // The normal JSON report is still on stdout.
    let report: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(report["asset"], "web-01");
    let got = rx.recv().unwrap();
    assert_eq!(got.method, "POST");
    assert_eq!(got.path, "/v1/metrics");
    assert_eq!(got.header("content-type"), Some("application/json"));
    let v = got.json();
    let rm = &v["resourceMetrics"][0];
    let attrs = rm["resource"]["attributes"].as_array().unwrap();
    let attr = |k: &str| {
        attrs
            .iter()
            .find(|a| a["key"] == k)
            .map(|a| a["value"]["stringValue"].as_str().unwrap().to_string())
    };
    assert_eq!(attr("service.name").as_deref(), Some("pq-doctor"));
    assert_eq!(attr("pq_doctor.asset").as_deref(), Some("web-01"));
    assert_eq!(attr("pq_doctor.scope").as_deref(), Some("logs"));
    let metrics = rm["scopeMetrics"][0]["metrics"].as_array().unwrap();
    let names: Vec<&str> = metrics
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"pq_doctor_coverage_percent"));
    assert!(names.contains(&"pq_doctor_rows"));
    assert!(names.contains(&"pq_doctor_row"));
    let row = metrics
        .iter()
        .find(|m| m["name"] == "pq_doctor_row")
        .unwrap();
    assert!(!row["gauge"]["dataPoints"].as_array().unwrap().is_empty());
}

#[test]
fn headers_token_and_failure_redaction() {
    let d = dir();
    let log = log_file(&d);
    let (port, rx) = collector(
        b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 30\r\nConnection: close\r\n\r\n{\"error\":\"bad secret-token-xyz\"}\n",
    );
    let endpoint = format!("http://127.0.0.1:{port}");
    let o = bin()
        .env("PQ_DOCTOR_OTEL_TOKEN", "secret-token-xyz")
        .env(
            "OTEL_EXPORTER_OTLP_HEADERS",
            "X-Test=hello%20world,Authorization=ignored",
        )
        .args([
            "logs",
            log.to_str().unwrap(),
            "--json",
            "--otel-endpoint",
            &endpoint,
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    let got = rx.recv().unwrap();
    assert_eq!(got.header("authorization"), Some("Bearer secret-token-xyz"));
    assert_eq!(got.header("x-test"), Some("hello world"));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("[token]"), "{err}");
    assert!(!err.contains("secret-token-xyz"), "{err}");
}

#[test]
fn custom_header_values_are_redacted_and_framing_headers_rejected() {
    let d = dir();
    let log = log_file(&d);
    let (port, rx) = collector(
        b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 31\r\nConnection: close\r\n\r\n{\"error\":\"echo secret-x-api-key\"}\n",
    );
    let endpoint = format!("http://127.0.0.1:{port}");
    let o = bin()
        .env("OTEL_EXPORTER_OTLP_HEADERS", "X-Api-Key=secret-x-api-key")
        .args([
            "logs",
            log.to_str().unwrap(),
            "--json",
            "--otel-endpoint",
            &endpoint,
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    let _ = rx.recv().unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!err.contains("secret-x-api-key"), "{err}");
    assert!(
        err.contains("[X-Api-Key]") || err.contains("[token]"),
        "{err}"
    );

    let o = bin()
        .env("OTEL_EXPORTER_OTLP_HEADERS", "Content-Length=999")
        .args([
            "logs",
            log.to_str().unwrap(),
            "--json",
            "--otel-endpoint",
            &endpoint,
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("not allowed"));
}

#[test]
fn env_endpoint_and_plan() {
    let d = dir();
    let log = log_file(&d);
    let (port, rx) = collector(OK);
    let endpoint = format!("http://127.0.0.1:{port}");
    let o = bin()
        .env("OTEL_EXPORTER_OTLP_ENDPOINT", &endpoint)
        .args(["logs", log.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(rx.recv().unwrap().path, "/v1/metrics");

    // --plan lists the destination, and never a token/header value.
    let o = bin()
        .env("PQ_DOCTOR_OTEL_TOKEN", "plan-secret-token")
        .args([
            "logs",
            log.to_str().unwrap(),
            "--plan",
            "--json",
            "--otel-endpoint",
            &endpoint,
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0));
    let plan: Value = serde_json::from_slice(&o.stdout).unwrap();
    let out = plan["outbound"].as_array().unwrap();
    assert!(
        out.iter().any(|x| x
            .as_str()
            .unwrap()
            .contains(&format!("{endpoint}/v1/metrics"))),
        "{plan}"
    );
    let all = String::from_utf8_lossy(&o.stdout);
    assert!(!all.contains("plan-secret-token"));
}

#[test]
fn redaction_is_applied_before_export() {
    let d = dir();
    let log = log_file(&d);
    let (port, rx) = collector(OK);
    let endpoint = format!("http://127.0.0.1:{port}");
    let o = run(&[
        "logs",
        log.to_str().unwrap(),
        "--json",
        "--asset",
        "web-01",
        "--redact",
        "--otel-endpoint",
        &endpoint,
    ]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let raw = String::from_utf8_lossy(&rx.recv().unwrap().body).to_string();
    assert!(!raw.contains("web-01"), "{raw}");
    let v: Value = serde_json::from_str(&raw).unwrap();
    let attrs = v["resourceMetrics"][0]["resource"]["attributes"]
        .as_array()
        .unwrap();
    let asset = attrs
        .iter()
        .find(|a| a["key"] == "pq_doctor.asset")
        .and_then(|a| a["value"]["stringValue"].as_str())
        .unwrap();
    assert!(asset.starts_with("asset-"), "{asset}");
}

#[test]
fn endpoint_security_and_unsupported_commands() {
    let d = dir();
    let log = log_file(&d);
    // Plain HTTP off this machine is refused, before any connection.
    let o = bin()
        .args([
            "logs",
            log.to_str().unwrap(),
            "--json",
            "--otel-endpoint",
            "http://collector.example:4318",
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("plain http://"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    // Air-gapped refuses an external HTTPS collector.
    let o = bin()
        .env("PQ_DOCTOR_NETWORK", "off")
        .args([
            "logs",
            log.to_str().unwrap(),
            "--json",
            "--otel-endpoint",
            "https://collector.example",
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("air-gapped"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    // Commands that don't emit report metrics reject the explicit flag.
    let o = run(&[
        "verify",
        "/no/such/pack.zip",
        "--otel-endpoint",
        "http://127.0.0.1:4318",
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("exports metrics for report commands"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn merge_and_diff_export_their_metrics() {
    let d = dir();
    let log = log_file(&d);
    let a = d.join("a.json");
    let b = d.join("b.json");
    for (name, path) in [("a.example", &a), ("b.example", &b)] {
        let o = run(&["logs", log.to_str().unwrap(), "--json", "--asset", name]);
        std::fs::write(path, &o.stdout).unwrap();
    }
    let (port, rx) = collector(OK);
    let endpoint = format!("http://127.0.0.1:{port}");
    let o = run(&[
        "merge",
        a.to_str().unwrap(),
        b.to_str().unwrap(),
        "--json",
        "--otel-endpoint",
        &endpoint,
    ]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let v = rx.recv().unwrap().json();
    let groups = v["resourceMetrics"].as_array().unwrap();
    assert_eq!(groups.len(), 3, "fleet + 2 assets");
    assert!(groups.iter().any(|g| {
        g["resource"]["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["key"] == "pq_doctor.asset" && a["value"]["stringValue"] == "a.example")
    }));

    let (port, rx) = collector(OK);
    let endpoint = format!("http://127.0.0.1:{port}");
    let o = run(&[
        "diff",
        a.to_str().unwrap(),
        b.to_str().unwrap(),
        "--json",
        "--otel-endpoint",
        &endpoint,
    ]);
    assert_eq!(o.status.code(), Some(0));
    let v = rx.recv().unwrap().json();
    let metrics = v["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
        .as_array()
        .unwrap();
    let names: Vec<&str> = metrics
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"pq_doctor_diff_changes"));
    assert!(names.contains(&"pq_doctor_diff_needs_attention"));
    assert!(names.contains(&"pq_doctor_diff_change"));
}
