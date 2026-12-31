//! `pq-doctor http`, end to end: the post-quantum-only TLS gate, request and
//! response handling, redirects, exact failure texts, JSON schema, and the
//! guarantee that no HTTP bytes are written before verification.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};
use serde_json::Value;

const SCHEMA: &str = include_str!("../docs/reference/report.schema.json");
const MESSAGES: &str = include_str!("../src/http_messages.json");

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pq-doctor"));
    c.env("NO_COLOR", "1").env_remove("PQ_DOCTOR_NETWORK");
    c
}

fn tmp(name: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("pq-doctor-http-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d.join(name)
}

fn code(args: &[&str]) -> (Option<i32>, String, String) {
    let o = bin().args(args).output().unwrap();
    (
        o.status.code(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn schema_validator() -> jsonschema::Validator {
    let full: Value = serde_json::from_str(SCHEMA).unwrap();
    let schema = serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": "#/$defs/http",
        "$defs": full["$defs"].clone(),
    });
    jsonschema::draft202012::new(&schema).expect("http schema compiles")
}

fn validate_http_json(v: &Value) {
    let validator = schema_validator();
    let errors: Vec<String> = validator
        .iter_errors(v)
        .map(|e| format!("{e} at {}", e.instance_path()))
        .collect();
    assert!(
        errors.is_empty(),
        "http JSON schema errors:\n{}",
        errors.join("\n")
    );
}

fn messages_json() -> Value {
    serde_json::from_str(MESSAGES).unwrap()
}

fn msg_template(id: &str) -> String {
    let m = messages_json();
    m["failures"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == id)
        .unwrap_or_else(|| panic!("no failure template {id}"))["template"]
        .as_str()
        .unwrap()
        .to_string()
}

fn expand(template: &str, vars: &[(&str, &str)], mark: &str) -> String {
    let mut s = template.replace("{mark}", mark);
    for (k, v) in vars {
        s = s.replace(&format!("{{{k}}}"), v);
    }
    s
}

struct Seen {
    head: String,
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    host: String,
    kex: String,
}

impl Seen {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Clone)]
struct Reply {
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    chunked: bool,
    close_without_response: bool,
    delay_after_headers: Duration,
}

impl Reply {
    fn ok(body: &str) -> Self {
        Reply {
            status: 200,
            reason: "OK".into(),
            headers: vec![],
            body: body.as_bytes().to_vec(),
            chunked: false,
            close_without_response: false,
            delay_after_headers: Duration::ZERO,
        }
    }
    fn status(status: u16) -> Self {
        Reply {
            status,
            reason: match status {
                204 => "No Content",
                302 => "Found",
                303 => "See Other",
                307 => "Temporary Redirect",
                308 => "Permanent Redirect",
                500 => "Internal Server Error",
                _ => "OK",
            }
            .into(),
            headers: vec![],
            body: vec![],
            chunked: false,
            close_without_response: false,
            delay_after_headers: Duration::ZERO,
        }
    }
    fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
    fn body(mut self, body: &str) -> Self {
        self.body = body.as_bytes().to_vec();
        self
    }
    fn chunked(mut self, body: &str) -> Self {
        self.chunked = true;
        self.body = body.as_bytes().to_vec();
        self
    }
    fn delay(mut self, ms: u64) -> Self {
        self.delay_after_headers = Duration::from_millis(ms);
        self
    }
    fn close_without_response(mut self) -> Self {
        self.close_without_response = true;
        self
    }
}

type Handler = Arc<dyn Fn(&Seen, usize) -> Reply + Send + Sync>;

struct Server {
    port: u16,
    ca: PathBuf,
    seen: Arc<Mutex<Vec<Seen>>>,
    logs: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn url(&self) -> String {
        format!("https://127.0.0.1:{}/", self.port)
    }
    fn url_at(&self, host: &str, path: &str) -> String {
        format!("https://{host}:{}{}", self.port, path)
    }
    fn seen(&self) -> Vec<Seen> {
        let v = self.seen.lock().unwrap();
        v.iter()
            .map(|s| Seen {
                head: s.head.clone(),
                method: s.method.clone(),
                path: s.path.clone(),
                headers: s.headers.clone(),
                body: s.body.clone(),
                host: s.host.clone(),
                kex: s.kex.clone(),
            })
            .collect()
    }
    fn logs(&self) -> Vec<String> {
        self.logs.lock().unwrap().clone()
    }
    fn assert_zero_http_bytes(&self, label: &str) {
        // The client exits as soon as it refuses to send the request. The
        // server-side connection thread can still be unwinding the TLS
        // session when the test process checks the log, so wait briefly for
        // that thread to record the outcome instead of racing it.
        let deadline = Instant::now() + Duration::from_secs(5);
        let logs = loop {
            let logs = self.logs();
            if !logs.is_empty() {
                break logs;
            }
            assert!(
                Instant::now() < deadline,
                "{label}: server was never contacted"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        println!("server log [{label}]: {}", logs.join(" | "));
        for line in logs {
            assert!(
                line.contains("0 HTTP bytes received"),
                "{label}: server received HTTP bytes: {line}"
            );
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Versions {
    Tls13,
    Tls12Only,
}

fn hybrid_groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![
        kx_group::X25519MLKEM768,
        kx_group::SECP256R1MLKEM768,
        kx_group::SECP384R1MLKEM1024,
        kx_group::X25519,
    ]
}

fn classical_groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![kx_group::X25519]
}

fn start_server_with(
    groups: Vec<&'static dyn SupportedKxGroup>,
    versions: Versions,
    names: Vec<String>,
    handler: Handler,
) -> Server {
    let names: Vec<String> = if names.is_empty() {
        vec!["127.0.0.1".to_string(), "localhost".to_string()]
    } else {
        names
    };
    let made = rcgen::generate_simple_self_signed(names).unwrap();
    let ca = tmp("ca.pem");
    std::fs::write(&ca, made.cert.pem()).unwrap();
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = groups;
    let vers: &[&'static rustls::SupportedProtocolVersion] = match versions {
        Versions::Tls13 => &[&rustls::version::TLS13],
        Versions::Tls12Only => &[&rustls::version::TLS12],
    };
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(vers)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(made.cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der())),
        )
        .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let cfg = Arc::new(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let logs = Arc::new(Mutex::new(Vec::new()));
    let seen_t = seen.clone();
    let logs_t = logs.clone();
    let handler_t = handler;
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(sock) = stream else { continue };
            let cfg = cfg.clone();
            let seen = seen_t.clone();
            let logs = logs_t.clone();
            let handler = handler_t.clone();
            std::thread::spawn(move || {
                handle_conn(sock, cfg, &seen, &logs, &handler);
            });
        }
    });
    Server {
        port,
        ca,
        seen,
        logs,
    }
}

fn handle_conn(
    mut sock: TcpStream,
    cfg: Arc<ServerConfig>,
    seen_all: &Arc<Mutex<Vec<Seen>>>,
    logs: &Arc<Mutex<Vec<String>>>,
    handler: &Handler,
) {
    let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = sock.set_write_timeout(Some(Duration::from_secs(5)));
    let mut conn = ServerConnection::new(cfg).unwrap();
    while conn.is_handshaking() {
        if let Err(e) = conn.complete_io(&mut sock) {
            logs.lock().unwrap().push(format!(
                "0 HTTP bytes received (TLS handshake failed: {e:?})"
            ));
            return;
        }
    }
    let kex = conn
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()))
        .unwrap_or_else(|| "unknown".into());
    let mut stream = rustls::Stream::new(&mut conn, &mut sock);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => {
                logs.lock().unwrap().push(format!(
                    "0 HTTP bytes received (connection closed before a request; kex={kex})"
                ));
                return;
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let headers: Vec<(String, String)> = head
        .lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    let len: usize = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse().ok())
        .unwrap_or(0);
    while buf.len() < head_end + len {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let body = buf[head_end..(head_end + len).min(buf.len())].to_vec();
    let mut parts = head.lines().next().unwrap_or("").split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    let seen = Seen {
        head: head.clone(),
        method: method.clone(),
        path: path.clone(),
        headers: headers.clone(),
        body: body.clone(),
        host: headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default(),
        kex: kex.clone(),
    };
    let index = {
        let mut g = seen_all.lock().unwrap();
        let i = g.len();
        g.push(Seen {
            head: seen.head.clone(),
            method: seen.method.clone(),
            path: seen.path.clone(),
            headers: seen.headers.clone(),
            body: seen.body.clone(),
            host: seen.host.clone(),
            kex: seen.kex.clone(),
        });
        i
    };
    let reply = handler(&seen, index);
    if reply.close_without_response {
        logs.lock().unwrap().push(format!(
            "request_bytes={} method={method} path={path} host={} (closing without response)",
            buf.len(),
            seen.host
        ));
        return;
    }
    logs.lock().unwrap().push(format!(
        "request_bytes={} method={method} path={path} host={} auth={} kex={kex}",
        buf.len(),
        seen.host,
        seen.header("authorization").unwrap_or("-")
    ));
    let status = reply.status;
    let no_body = method == "HEAD" || status == 204 || status == 304;
    let mut resp = format!("HTTP/1.1 {status} {}\r\n", reply.reason);
    let has_len = reply
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
    let has_te = reply
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"));
    for (k, v) in &reply.headers {
        resp.push_str(&format!("{k}: {v}\r\n"));
    }
    if reply.chunked {
        if !has_te {
            resp.push_str("Transfer-Encoding: chunked\r\n");
        }
    } else if !has_len && !matches!(status, 204 | 304) {
        resp.push_str(&format!("Content-Length: {}\r\n", reply.body.len()));
    }
    resp.push_str("Connection: close\r\n\r\n");
    if stream.write_all(resp.as_bytes()).is_err() || stream.flush().is_err() {
        return;
    }
    if !reply.delay_after_headers.is_zero() {
        std::thread::sleep(reply.delay_after_headers);
    }
    if !no_body {
        if reply.chunked {
            let body = &reply.body;
            let split = body.len().min(3);
            for part in [&body[..split], &body[split..]] {
                if part.is_empty() {
                    continue;
                }
                let _ = write!(stream, "{:x}\r\n", part.len());
                let _ = stream.write_all(part);
                let _ = stream.write_all(b"\r\n");
            }
            let _ = stream.write_all(b"0\r\n\r\n");
        } else {
            to_write(&mut stream, &reply.body);
        }
        let _ = stream.flush();
    }
    stream.conn.send_close_notify();
    let _ = stream.flush();
}

fn to_write(stream: &mut rustls::Stream<'_, ServerConnection, TcpStream>, body: &[u8]) {
    let _ = stream.write_all(body);
}

fn server(handler: Handler) -> Server {
    start_server_with(hybrid_groups(), Versions::Tls13, vec![], handler)
}

fn simple_server(body: &'static str) -> Server {
    server(Arc::new(move |_, _| Reply::ok(body)))
}

fn classical_server(handler: Handler) -> Server {
    start_server_with(classical_groups(), Versions::Tls13, vec![], handler)
}

fn tls12_server() -> Server {
    start_server_with(
        classical_groups(),
        Versions::Tls12Only,
        vec![],
        Arc::new(|_, _| Reply::ok("no")),
    )
}

fn raw_closed_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
}

fn has_server(a: &str, ca: &Path, extra: &[&str]) -> Output {
    let mut args = vec!["http", a, "--cacert", ca.to_str().unwrap()];
    args.extend(extra);
    bin().args(&args).output().unwrap()
}

fn combined_ca(a: &Path, b: &Path) -> PathBuf {
    let out = tmp("combined-ca.pem");
    let mut text = std::fs::read_to_string(a).unwrap();
    text.push('\n');
    text.push_str(&std::fs::read_to_string(b).unwrap());
    std::fs::write(&out, text).unwrap();
    out
}

fn http_get(url: &str, ca: &Path, extra: &[&str]) -> Output {
    has_server(url, ca, extra)
}

// 1. Hybrid server: exit 0, body matches, stderr names X25519MLKEM768.
#[test]
fn hybrid_server_succeeds_and_names_group() {
    let s = simple_server("hello pq\n");
    let o = http_get(&s.url(), &s.ca, &[]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(0), "{err}");
    assert_eq!(o.stdout, b"hello pq\n");
    assert!(err.contains("pq: X25519MLKEM768 · TLS 1.3 ·"), "{err}");
    assert!(err.contains("GET 200"), "{err}");
    let seen = s.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].kex, "X25519MLKEM768");
    assert_eq!(seen[0].header("accept-encoding"), Some("identity"));
    assert_eq!(seen[0].header("connection"), Some("close"));
    assert!(seen[0]
        .header("user-agent")
        .unwrap()
        .starts_with("pq-doctor/"));
}

// 2. Classical-only server, GET: exit 2, server log shows no HTTP bytes.
#[test]
fn classical_only_get_is_pq_refused_with_no_http_bytes() {
    let s = classical_server(Arc::new(|_, _| Reply::ok("should not happen")));
    let (code, out, err) = code(&["http", &s.url(), "--cacert", s.ca.to_str().unwrap()]);
    assert_eq!(code, Some(2), "{err}");
    assert!(out.is_empty());
    assert!(
        err.contains("did not negotiate post-quantum key exchange"),
        "{err}"
    );
    assert!(
        err.contains("offered:  X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024"),
        "{err}"
    );
    assert!(
        err.contains("sent:     nothing. No headers or body left this machine."),
        "{err}"
    );
    s.assert_zero_http_bytes("test 2");
}

// 3. --groups X25519 rejected at parse time.
#[test]
fn classical_group_is_rejected_at_parse_time() {
    let s = simple_server("no");
    let (code, out, err) = code(&[
        "http",
        &s.url(),
        "--cacert",
        s.ca.to_str().unwrap(),
        "--groups",
        "X25519",
    ]);
    assert_eq!(code, Some(1), "{err}");
    assert!(out.is_empty());
    assert!(
        err.contains("http only accepts post-quantum groups"),
        "{err}"
    );
    assert!(err.contains("try pq-doctor http --help"), "{err}");
    assert!(s.logs().is_empty());
}

// 4. Wrong-name certificate on a hybrid server: exit 3, no HTTP bytes.
#[test]
fn wrong_name_certificate_exits_3_with_no_http_bytes() {
    let s = start_server_with(
        hybrid_groups(),
        Versions::Tls13,
        vec!["wrong.invalid".into()],
        Arc::new(|_, _| Reply::ok("no")),
    );
    let o = http_get(&s.url(), &s.ca, &[]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(3), "{err}");
    assert!(o.stdout.is_empty());
    assert!(err.contains("certificate not valid for this name"), "{err}");
    assert!(
        err.contains("sent:     nothing. The request is only sent after the certificate is"),
        "{err}"
    );
    s.assert_zero_http_bytes("test 4");
}

// 5. URL with no scheme connects over https and succeeds.
#[test]
fn url_without_scheme_uses_https() {
    let s = simple_server("no scheme\n");
    let url = format!("127.0.0.1:{}/", s.port);
    let o = http_get(&url, &s.ca, &[]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(o.stdout, b"no scheme\n");
}

// 6. Explicit http:// exits 1 without opening a socket.
#[test]
fn explicit_http_url_fails_before_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let (code, out, err) = code(&["http", &format!("http://127.0.0.1:{port}/")]);
    assert_eq!(code, Some(1), "{err}");
    assert!(out.is_empty());
    assert!(err.contains("pq-doctor http only speaks HTTPS"), "{err}");
    assert!(err.contains("try pq-doctor http --help"), "{err}");
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

// 7. POST with -d: exact body and Content-Length received.
#[test]
fn post_data_and_content_length() {
    let s = simple_server("created\n");
    let o = http_get(&s.url(), &s.ca, &["-X", "POST", "-d", "alpha=1&beta=2"]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let seen = s.seen();
    assert_eq!(seen[0].method, "POST");
    assert_eq!(seen[0].body, b"alpha=1&beta=2");
    assert_eq!(seen[0].header("content-length"), Some("14"));
    assert_eq!(
        seen[0].header("content-type"),
        Some("application/x-www-form-urlencoded")
    );
}

// 8. POST with -d to classical-only server: exit 2, zero HTTP bytes.
#[test]
fn post_to_classical_only_server_is_refused_with_zero_http_bytes() {
    let s = classical_server(Arc::new(|_, _| Reply::ok("no")));
    let o = http_get(&s.url(), &s.ca, &["-X", "POST", "-d", "secret=1"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(2), "{err}");
    assert!(
        err.contains("sent:     nothing. No headers or body left this machine."),
        "{err}"
    );
    s.assert_zero_http_bytes("test 8");
}

// 9. PUT with -d @FILE: bytes match exactly, no trailing newline and binary.
#[test]
fn put_at_file_bytes_are_unchanged() {
    let s = simple_server("ok\n");
    let text = tmp("body-no-newline");
    std::fs::write(&text, b"no trailing newline").unwrap();
    let binary = tmp("body-binary");
    let bytes = [0u8, 159, 146, 150, 255, 13, 10, 1, 2, 3];
    std::fs::write(&binary, bytes).unwrap();
    for (path, expected) in [
        (&text, b"no trailing newline".as_slice()),
        (&binary, bytes.as_slice()),
    ] {
        let arg = format!("@{}", path.display());
        let o = http_get(&s.url(), &s.ca, &["-X", "PUT", "-d", &arg]);
        assert_eq!(
            o.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&o.stderr)
        );
        let seen = s.seen();
        assert_eq!(seen.last().unwrap().body, expected);
        assert_eq!(seen.last().unwrap().method, "PUT");
    }
}

// 10. DELETE without a body and with a body both succeed.
#[test]
fn delete_with_and_without_body() {
    let s = simple_server("deleted\n");
    let o = http_get(&s.url(), &s.ca, &["-X", "DELETE"]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let o = http_get(&s.url(), &s.ca, &["-X", "DELETE", "-d", "reason=old"]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let seen = s.seen();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].method, "DELETE");
    assert!(seen[0].body.is_empty());
    assert_eq!(seen[1].body, b"reason=old");
}

// 11. OPTIONS: Allow header shown with -v.
#[test]
fn options_verbose_shows_allow_header() {
    let s = server(Arc::new(|_, _| {
        Reply::ok("").header("Allow", "GET, POST, OPTIONS")
    }));
    let o = http_get(&s.url(), &s.ca, &["-X", "OPTIONS", "-v"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(0), "{err}");
    assert!(err.contains("Allow: GET, POST, OPTIONS"), "{err}");
    assert!(err.to_ascii_lowercase().contains("allow"), "{err}");
}

// 12. -d with -X GET: usage error.
#[test]
fn data_with_get_is_usage_error() {
    let s = simple_server("no");
    let o = http_get(&s.url(), &s.ca, &["-X", "GET", "-d", "x"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{err}");
    assert!(
        err.contains("-d/--data is not allowed with GET or HEAD"),
        "{err}"
    );
    assert!(err.contains("try pq-doctor http --help"), "{err}");
    assert!(s.logs().is_empty());
}

// 13. HEAD against a server that sends Content-Length: returns without waiting.
#[test]
fn head_does_not_wait_for_body() {
    let s = server(Arc::new(|_, _| {
        Reply::ok("").header("Content-Length", "999999").delay(1500)
    }));
    let start = Instant::now();
    let o = http_get(&s.url(), &s.ca, &["-I"]);
    let elapsed = start.elapsed();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(o.stdout.is_empty());
    assert!(
        elapsed < Duration::from_millis(1000),
        "HEAD waited {elapsed:?}"
    );
    assert_eq!(s.seen()[0].method, "HEAD");
}

// 14. -I with -X: usage error.
#[test]
fn head_with_request_is_usage_error() {
    let s = simple_server("no");
    let o = http_get(&s.url(), &s.ca, &["-I", "-X", "GET"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{err}");
    assert!(
        err.contains("-I/--head cannot be used with -X/--request"),
        "{err}"
    );
    assert!(err.contains("try pq-doctor http --help"), "{err}");
    assert!(s.logs().is_empty());
}

// 15. Chunked and Content-Length responses both produce the exact body.
#[test]
fn chunked_and_content_length_bodies_match() {
    let s = server(Arc::new(|seen, _| {
        if seen.path == "/chunked" {
            Reply::ok("").chunked("chunked body bytes")
        } else {
            Reply::ok("length body bytes")
        }
    }));
    let o = http_get(&format!("https://127.0.0.1:{}/length", s.port), &s.ca, &[]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(o.stdout, b"length body bytes");
    let o = http_get(&format!("https://127.0.0.1:{}/chunked", s.port), &s.ca, &[]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(o.stdout, b"chunked body bytes");
}

// 16. 204 response returns immediately with an empty body.
#[test]
fn no_content_is_empty() {
    let s = server(Arc::new(|_, _| Reply::status(204)));
    let o = http_get(&s.url(), &s.ca, &[]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(o.stdout.is_empty());
}

// 17. --fail on a 500 response: exit 4.
#[test]
fn fail_on_500_exits_4() {
    let s = server(Arc::new(|_, _| Reply::status(500).body("boom")));
    let o = http_get(&s.url(), &s.ca, &["--fail"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(4), "{err}");
    assert!(o.stdout.is_empty());
    assert!(err.contains(": HTTP 500"), "{err}");
    assert!(
        err.contains("sent:     your GET request and 0 byte body were sent."),
        "{err}"
    );
}

// 18. GET -L from hybrid to classical-only: exit 2 names second hop.
#[test]
fn redirect_to_classical_only_is_refused_and_names_hop() {
    let second = classical_server(Arc::new(|_, _| Reply::ok("no")));
    let second_url = second.url();
    let first = server(Arc::new(move |_, _| {
        Reply::status(302).header("Location", &second_url)
    }));
    let o = http_get(&first.url(), &first.ca, &["-L"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(2), "{err}");
    assert!(
        err.contains(&format!("hop 2 (127.0.0.1:{})", second.port)),
        "{err}"
    );
    assert!(err.contains("Nothing was sent to hop 2."), "{err}");
    second.assert_zero_http_bytes("test 18 hop 2");
}

// 19. -L to an http:// URL fails and names the hop.
#[test]
fn redirect_to_http_is_refused_and_names_hop() {
    let first = server(Arc::new(|_, _| {
        Reply::status(302).header("Location", "http://plain.example.com/")
    }));
    let o = http_get(&first.url(), &first.ca, &["-L"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{err}");
    assert!(err.contains("hop 2 (plain.example.com)"), "{err}");
    assert!(
        err.contains("redirect to http://plain.example.com/ is not allowed"),
        "{err}"
    );
    assert!(err.contains("Nothing was sent to hop 2."), "{err}");
}

// 20. POST, 307 to a second hybrid server: body sent once more, method kept.
#[test]
fn post_307_replays_method_and_body() {
    let second = simple_server("second ok\n");
    let second_url = second.url();
    let first = server(Arc::new(move |_, _| {
        Reply::status(307).header("Location", &second_url)
    }));
    let ca = combined_ca(&first.ca, &second.ca);
    let o = http_get(&first.url(), &ca, &["-X", "POST", "-d", "payload=7", "-L"]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(o.stdout, b"second ok\n");
    assert_eq!(first.seen()[0].method, "POST");
    assert_eq!(first.seen()[0].body, b"payload=7");
    assert_eq!(second.seen()[0].method, "POST");
    assert_eq!(second.seen()[0].body, b"payload=7");
}

// 21. POST, 303: second request is GET with no body.
#[test]
fn post_303_becomes_get_without_body() {
    let second = simple_server("done\n");
    let second_url = second.url();
    let first = server(Arc::new(move |_, _| {
        Reply::status(303).header("Location", &second_url)
    }));
    let ca = combined_ca(&first.ca, &second.ca);
    let o = http_get(&first.url(), &ca, &["-X", "POST", "-d", "payload=8", "-L"]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let seen = second.seen();
    assert_eq!(seen[0].method, "GET");
    assert!(seen[0].body.is_empty());
}

// 22. POST, 302: not followed, message names the location.
#[test]
fn post_302_is_not_followed() {
    let s = server(Arc::new(|_, _| {
        Reply::status(302).header("Location", "https://elsewhere.example/other")
    }));
    let o = http_get(&s.url(), &s.ca, &["-X", "POST", "-d", "abc", "-L"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{err}");
    assert!(err.contains("302 redirect on POST not followed"), "{err}");
    assert!(err.contains("https://elsewhere.example/other"), "{err}");
}

// 23. POST, 307 to a classical-only server: exit 2, second log zero HTTP bytes.
#[test]
fn post_307_to_classical_only_server_sends_zero_http_bytes() {
    let second = classical_server(Arc::new(|_, _| Reply::ok("no")));
    let second_url = second.url();
    let first = server(Arc::new(move |_, _| {
        Reply::status(307).header("Location", &second_url)
    }));
    let o = http_get(
        &first.url(),
        &first.ca,
        &["-X", "POST", "-d", "secret", "-L"],
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(2), "{err}");
    assert!(
        err.contains(&format!("hop 2 (127.0.0.1:{})", second.port)),
        "{err}"
    );
    second.assert_zero_http_bytes("test 23 hop 2");
    assert_eq!(first.seen()[0].body, b"secret");
}

// 24. Redirect to another host drops Authorization.
#[test]
fn redirect_to_another_host_drops_authorization() {
    let second = simple_server("no auth\n");
    let location = second.url_at("localhost", "/next");
    let first = server(Arc::new(move |_, _| {
        Reply::status(302).header("Location", &location)
    }));
    let ca = combined_ca(&first.ca, &second.ca);
    let o = http_get(
        &first.url(),
        &ca,
        &[
            "-H",
            "Authorization: Bearer SECRET",
            "-H",
            "Cookie: sid=SECRET",
            "-L",
        ],
    );
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(
        first.seen()[0].header("authorization"),
        Some("Bearer SECRET")
    );
    let seen = second.seen();
    assert_eq!(seen[0].host, format!("localhost:{}", second.port));
    assert_eq!(seen[0].header("authorization"), None);
    assert_eq!(seen[0].header("cookie"), None);
}

// 25. -v never prints an Authorization value.
#[test]
fn verbose_redacts_authorization() {
    let s = simple_server("ok\n");
    let o = http_get(
        &s.url(),
        &s.ca,
        &["-H", "Authorization: Bearer SECRET_VALUE", "-v"],
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(0), "{err}");
    assert!(!err.contains("SECRET_VALUE"), "{err}");
    assert!(err.contains("Authorization: <redacted>"), "{err}");
    assert_eq!(
        s.seen()[0].header("authorization"),
        Some("Bearer SECRET_VALUE")
    );
}

// 26. --json validates against the schema on success.
#[test]
fn json_success_matches_schema() {
    let s = simple_server("body not in json\n");
    let o = http_get(&s.url(), &s.ca, &["--json"]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    validate_http_json(&v);
    assert_eq!(v["pq"], true);
    assert_eq!(v["error"], Value::Null);
    assert_eq!(v["method"], "GET");
    assert_eq!(v["hops"][0]["status"], 200);
    assert_eq!(v["hops"][0]["group"], "X25519MLKEM768");
    assert_eq!(v["hops"][0]["tls_version"], "TLS 1.3");
}

// 27. Header value containing a newline is a usage error.
#[test]
fn header_newline_is_usage_error() {
    let s = simple_server("no");
    let o = http_get(&s.url(), &s.ca, &["-H", "X-Test: ok\nInjected: yes"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{err}");
    assert!(err.contains("must not contain CR or LF"), "{err}");
    assert!(s.logs().is_empty());
}

// 28. Every exit code path prints a "sent:" line.
#[test]
fn every_failure_exit_path_prints_sent_line() {
    let classical = classical_server(Arc::new(|_, _| Reply::ok("no")));
    let wrong = start_server_with(
        hybrid_groups(),
        Versions::Tls13,
        vec!["wrong.invalid".into()],
        Arc::new(|_, _| Reply::ok("no")),
    );
    let tls12 = tls12_server();
    let closed = raw_closed_port();
    let after = server(Arc::new(|_, _| Reply::ok("").close_without_response()));
    let redirect = server(Arc::new(|_, _| {
        Reply::status(302).header("Location", "https://elsewhere.example/")
    }));
    let status = server(Arc::new(|_, _| Reply::status(500)));
    let cases: Vec<(&str, Vec<String>, PathBuf)> = vec![
        (
            "pq",
            vec!["http".into(), classical.url()],
            classical.ca.clone(),
        ),
        ("cert", vec!["http".into(), wrong.url()], wrong.ca.clone()),
        ("tls13", vec!["http".into(), tls12.url()], tls12.ca.clone()),
        (
            "closed",
            vec!["http".into(), format!("https://127.0.0.1:{closed}/")],
            PathBuf::new(),
        ),
        ("after", vec!["http".into(), after.url()], after.ca.clone()),
        (
            "redirect",
            vec![
                "http".into(),
                redirect.url(),
                "-X".into(),
                "POST".into(),
                "-d".into(),
                "x".into(),
                "-L".into(),
            ],
            redirect.ca.clone(),
        ),
        (
            "status",
            vec!["http".into(), status.url(), "--fail".into()],
            status.ca.clone(),
        ),
    ];
    for (name, mut args, ca) in cases {
        if !ca.as_os_str().is_empty() {
            args.push("--cacert".into());
            args.push(ca.to_string_lossy().into_owned());
        }
        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
        let (code, _, err) = code(&argv);
        assert_ne!(code, Some(0), "{name}: {err}");
        assert!(err.contains("sent:"), "{name} missing sent line:\n{err}");
    }
}

// 29. Server closes after reading a POST body: request sent, bytes_sent > 0, exit 1.
#[test]
fn closed_after_post_says_request_was_sent() {
    let s = server(Arc::new(|_, _| Reply::ok("").close_without_response()));
    let o = http_get(
        &s.url(),
        &s.ca,
        &["-X", "POST", "-d", "0123456789", "--json"],
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{err}");
    assert!(
        err.contains("connection closed while reading the response"),
        "{err}"
    );
    assert!(
        err.contains("sent:     your POST request and 10 byte body were sent. The server"),
        "{err}"
    );
    assert!(err.contains("pq-doctor does not retry."), "{err}");
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    validate_http_json(&v);
    assert_eq!(v["error"]["kind"], "network");
    assert!(v["error"]["bytes_sent"].as_u64().unwrap() > 0);
    assert_eq!(s.seen()[0].body, b"0123456789");
}

// 30. With stderr not a terminal: output has "error:" and no ✗ or ANSI codes.
#[test]
fn non_terminal_failure_uses_error_prefix() {
    let s = classical_server(Arc::new(|_, _| Reply::ok("no")));
    let o = Command::new(env!("CARGO_BIN_EXE_pq-doctor"))
        .env_remove("NO_COLOR")
        .env_remove("PQ_DOCTOR_NETWORK")
        .args(["http", &s.url(), "--cacert", s.ca.to_str().unwrap()])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(2), "{err}");
    assert!(err.starts_with("error: "), "{err}");
    assert!(!err.contains('✗'), "{err}");
    assert!(!err.contains('\x1b'), "{err}");
}

// 31. --json failure objects validate for each error kind.
#[test]
fn json_failures_match_schema_for_each_kind() {
    let classical = classical_server(Arc::new(|_, _| Reply::ok("no")));
    let wrong = start_server_with(
        hybrid_groups(),
        Versions::Tls13,
        vec!["wrong.invalid".into()],
        Arc::new(|_, _| Reply::ok("no")),
    );
    let tls12 = tls12_server();
    let closed = raw_closed_port();
    let redirect = server(Arc::new(|_, _| {
        Reply::status(302).header("Location", "https://elsewhere.example/")
    }));
    let status = server(Arc::new(|_, _| Reply::status(500)));

    let mut cases: Vec<(String, Vec<String>, &str)> = vec![
        (
            "pq_refused".into(),
            vec![
                "http".into(),
                classical.url(),
                "--cacert".into(),
                classical.ca.display().to_string(),
                "--json".into(),
            ],
            "pq_refused",
        ),
        (
            "certificate".into(),
            vec![
                "http".into(),
                wrong.url(),
                "--cacert".into(),
                wrong.ca.display().to_string(),
                "--json".into(),
            ],
            "certificate",
        ),
        (
            "tls".into(),
            vec![
                "http".into(),
                tls12.url(),
                "--cacert".into(),
                tls12.ca.display().to_string(),
                "--json".into(),
            ],
            "tls",
        ),
        (
            "network".into(),
            vec![
                "http".into(),
                format!("https://127.0.0.1:{closed}/"),
                "--json".into(),
            ],
            "network",
        ),
        (
            "redirect".into(),
            vec![
                "http".into(),
                redirect.url(),
                "--cacert".into(),
                redirect.ca.display().to_string(),
                "-X".into(),
                "POST".into(),
                "-d".into(),
                "x".into(),
                "-L".into(),
                "--json".into(),
            ],
            "redirect",
        ),
        (
            "http_status".into(),
            vec![
                "http".into(),
                status.url(),
                "--cacert".into(),
                status.ca.display().to_string(),
                "--fail".into(),
                "--json".into(),
            ],
            "http_status",
        ),
        (
            "usage".into(),
            vec!["http".into(), "http://127.0.0.1/".into(), "--json".into()],
            "usage",
        ),
    ];
    // Timeout kind: a listener that accepts and never speaks TLS.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((sock, _)) = listener.accept() {
            std::thread::sleep(Duration::from_secs(3));
            drop(sock);
        }
    });
    cases.push((
        "timeout".into(),
        vec![
            "http".into(),
            format!("https://127.0.0.1:{port}/"),
            "--max-time".into(),
            "1".into(),
            "--connect-timeout".into(),
            "1".into(),
            "--json".into(),
        ],
        "timeout",
    ));
    for (name, args, kind) in cases {
        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
        let (code, out, err) = code(&argv);
        assert_ne!(code, Some(0), "{name}: {err}");
        let v: Value = serde_json::from_str(&out)
            .unwrap_or_else(|e| panic!("{name}: stdout is not JSON ({e}): {out:?}\n{err}"));
        validate_http_json(&v);
        assert_eq!(v["error"]["kind"], kind, "{name}: {v}");
    }
}

// 32. Each exact failure text in section 14 is asserted verbatim.
#[test]
fn exact_failure_texts_match_templates() {
    // PQ refused (first hop).
    let classical = classical_server(Arc::new(|_, _| Reply::ok("no")));
    let o = http_get(&classical.url(), &classical.ca, &[]);
    let host = format!("127.0.0.1:{}", classical.port);
    let expected = expand(
        &msg_template("pq_refused"),
        &[
            ("host", &host),
            (
                "groups",
                "X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024",
            ),
            ("server", "HandshakeFailure (alert 40)"),
        ],
        "error:",
    ) + "\n";
    assert_eq!(String::from_utf8_lossy(&o.stderr), expected);

    // Certificate invalid / name mismatch.
    let wrong = start_server_with(
        hybrid_groups(),
        Versions::Tls13,
        vec!["wrong.invalid".into()],
        Arc::new(|_, _| Reply::ok("no")),
    );
    let o = http_get(&wrong.url(), &wrong.ca, &[]);
    let host = format!("127.0.0.1:{}", wrong.port);
    let expected = expand(
        &msg_template("cert_name_mismatch"),
        &[("host", &host), ("group", "X25519MLKEM768")],
        "error:",
    ) + "\n";
    assert_eq!(String::from_utf8_lossy(&o.stderr), expected);

    // TLS 1.3 not supported.
    let tls12 = tls12_server();
    let o = http_get(&tls12.url(), &tls12.ca, &[]);
    let host = format!("127.0.0.1:{}", tls12.port);
    let expected = expand(
        &msg_template("tls13_unsupported"),
        &[("host", &host)],
        "error:",
    ) + "\n";
    assert_eq!(String::from_utf8_lossy(&o.stderr), expected);

    // Network failure before the request: connection refused.
    let closed = raw_closed_port();
    let addr = format!("127.0.0.1:{closed}");
    let (_, _, err) = code(&["http", &format!("https://{addr}/")]);
    let expected = expand(
        &msg_template("network_refused"),
        &[("host", &addr)],
        "error:",
    ) + "\n";
    assert_eq!(err, expected);

    // Untrusted issuer before the request.
    let untrusted = simple_server("no");
    let host = format!("127.0.0.1:{}", untrusted.port);
    let (_, _, err) = code(&["http", &untrusted.url()]);
    let expected = expand(
        &msg_template("cert_untrusted"),
        &[("host", &host), ("group", "X25519MLKEM768")],
        "error:",
    ) + "\n";
    assert_eq!(err, expected);

    // DNS lookup failure before the request.
    let host = "no-such-host.invalid";
    let (_, _, err) = code(&["http", &format!("https://{host}/")]);
    let expected = expand(&msg_template("network_dns"), &[("host", host)], "error:") + "\n";
    assert_eq!(err, expected);

    // Timeout before the request (a listener that accepts and says nothing).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((sock, _)) = listener.accept() {
            std::thread::sleep(Duration::from_secs(2));
            drop(sock);
        }
    });
    let host = format!("127.0.0.1:{port}");
    let (_, _, err) = code(&[
        "http",
        &format!("https://{host}/"),
        "--max-time",
        "1",
        "--connect-timeout",
        "1",
    ]);
    let expected = expand(
        &msg_template("network_timeout"),
        &[("host", &host), ("seconds", "1")],
        "error:",
    ) + "\n";
    assert_eq!(err, expected);

    // Failure after the request was written.
    let after = server(Arc::new(|_, _| Reply::ok("").close_without_response()));
    let o = http_get(&after.url(), &after.ca, &["-X", "POST", "-d", "0123456789"]);
    let host = format!("127.0.0.1:{}", after.port);
    let expected = expand(
        &msg_template("after_request_closed"),
        &[
            ("host", &host),
            ("group", "X25519MLKEM768"),
            ("method", "POST"),
            ("bytes", "10"),
        ],
        "error:",
    ) + "\n";
    assert_eq!(String::from_utf8_lossy(&o.stderr), expected);

    // Redirect not followed.
    let redirect = server(Arc::new(|_, _| {
        Reply::status(302).header("Location", "https://elsewhere.example/other")
    }));
    let o = http_get(
        &redirect.url(),
        &redirect.ca,
        &["-X", "POST", "-d", "abc", "-L"],
    );
    let host = format!("127.0.0.1:{}", redirect.port);
    let expected = expand(
        &msg_template("redirect_not_followed"),
        &[
            ("host", &host),
            ("status", "302"),
            ("method", "POST"),
            ("bytes", "3"),
            ("location", "https://elsewhere.example/other"),
        ],
        "error:",
    ) + "\n";
    assert_eq!(String::from_utf8_lossy(&o.stderr), expected);

    // HTTP status with --fail.
    let status = server(Arc::new(|_, _| Reply::status(500).body("boom")));
    let o = http_get(&status.url(), &status.ca, &["--fail"]);
    let host = format!("127.0.0.1:{}", status.port);
    let expected = expand(
        &msg_template("http_status"),
        &[
            ("host", &host),
            ("status", "500"),
            ("group", "X25519MLKEM768"),
            ("method", "GET"),
            ("bytes", "0"),
        ],
        "error:",
    ) + "\n";
    assert_eq!(String::from_utf8_lossy(&o.stderr), expected);

    // Redirect hop refuses PQ.
    let second = classical_server(Arc::new(|_, _| Reply::ok("no")));
    let second_url = second.url();
    let first = server(Arc::new(move |_, _| {
        Reply::status(302).header("Location", &second_url)
    }));
    let o = http_get(&first.url(), &first.ca, &["-L"]);
    let first_host = format!("127.0.0.1:{}", first.port);
    let second_host = format!("127.0.0.1:{}", second.port);
    let hop_line = format!(
        "  {:<9} {} · {} · {}",
        "hop 1:", first_host, "X25519MLKEM768", 302
    );
    let expected = expand(
        &msg_template("pq_refused_hop"),
        &[
            ("hop", "2"),
            ("host", &second_host),
            ("hop_lines", &hop_line),
            ("method", "GET"),
            ("earlier", "1"),
        ],
        "error:",
    ) + "\n";
    let err = String::from_utf8_lossy(&o.stderr).to_string();
    // The real hop line uses the HopJson host (hostname, not host:port).
    let hop_line_real = format!(
        "  {:<9} {} · {} · {}",
        "hop 1:", "127.0.0.1", "X25519MLKEM768", 302
    );
    let expected_real = expand(
        &msg_template("pq_refused_hop"),
        &[
            ("hop", "2"),
            ("host", &second_host),
            ("hop_lines", &hop_line_real),
            ("method", "GET"),
            ("earlier", "1"),
        ],
        "error:",
    ) + "\n";
    assert_eq!(
        err, expected_real,
        "expected with port hop line would be:\n{expected}"
    );
}

#[test]
fn sni_and_private_ca_work_and_name_check_is_enforced() {
    let s = start_server_with(
        hybrid_groups(),
        Versions::Tls13,
        vec!["api.internal.example".into()],
        Arc::new(|_, _| Reply::ok("sni ok\n")),
    );
    let o = http_get(&s.url(), &s.ca, &["--sni", "api.internal.example"]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(o.stdout, b"sni ok\n");
    let o = http_get(&s.url(), &s.ca, &[]);
    assert_eq!(o.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&o.stderr).contains("certificate not valid for this name"));
}

#[test]
fn docs_match_shared_messages_and_exit_table() {
    let data = messages_json();
    let reference = std::fs::read_to_string("docs/reference/http.md")
        .unwrap()
        .replace("\r\n", "\n");
    let guide = std::fs::read_to_string("docs/guides/pq-only-requests.md")
        .unwrap()
        .replace("\r\n", "\n");
    assert!(reference.contains(data["summary"].as_str().unwrap()));
    assert!(reference.contains(data["scope"].as_str().unwrap()));
    for e in data["exit_codes"].as_array().unwrap() {
        let row = format!(
            "| {} | {} | {} |",
            e["code"].as_u64().unwrap(),
            e["meaning"].as_str().unwrap(),
            e["sent"].as_str().unwrap()
        );
        assert!(reference.contains(&row), "reference missing {row}");
        assert!(guide.contains(&row), "guide missing {row}");
    }
    for f in data["failures"].as_array().unwrap() {
        let mut template = f["template"].as_str().unwrap().replace("{mark}", "✗");
        for (k, v) in f["sample"].as_object().unwrap() {
            template = template.replace(&format!("{{{k}}}"), v.as_str().unwrap());
        }
        assert!(
            reference.contains(&template),
            "docs/reference/http.md missing generated failure text for {}:\n{template}",
            f["id"]
        );
    }
    let o = bin().args(["http", "--help"]).output().unwrap();
    assert_eq!(o.status.code(), Some(0));
    let help = String::from_utf8_lossy(&o.stdout);
    assert!(help.contains(data["summary"].as_str().unwrap()));
    assert!(help.contains(data["scope"].as_str().unwrap()));
    for h in ["Request:", "TLS:", "Output:"] {
        assert!(help.contains(h), "help missing {h}");
    }
    assert_eq!(help.matches("  pq-doctor http ").count(), 5, "{help}");
    for e in data["exit_codes"].as_array().unwrap() {
        let line = format!(
            "  {}  {}",
            e["code"].as_u64().unwrap(),
            e["meaning"].as_str().unwrap()
        );
        assert!(help.contains(&line), "help missing {line}");
    }
}

#[test]
fn uses_in_repo_trace_server_fixture() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let ca = tmp("trace-server-ca.pem");
    let mut child = Command::new(env!("CARGO_BIN_EXE_pq-doctor"))
        .args([
            "trace-server",
            "--listen",
            &format!("127.0.0.1:{port}"),
            "--cert-out",
            ca.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let start = Instant::now();
    while !ca.exists() && start.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(ca.exists(), "trace-server did not write its certificate");
    let o = http_get(&format!("https://127.0.0.1:{port}/cdn-cgi/trace"), &ca, &[]);
    let _ = child.kill();
    let _ = child.wait();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(0), "{err}");
    let body = String::from_utf8_lossy(&o.stdout);
    assert!(body.contains("kex=X25519MLKEM768"), "{body}");
    assert!(err.contains("GET 200"), "{err}");
}

#[test]
fn redirect_to_same_host_different_port_drops_credentials() {
    let second = simple_server("different port\n");
    let location = second.url();
    let first = server(Arc::new(move |_, _| {
        Reply::status(302).header("Location", &location)
    }));
    let ca = combined_ca(&first.ca, &second.ca);
    let o = http_get(
        &first.url(),
        &ca,
        &[
            "-H",
            "Authorization: Bearer SECRET",
            "-H",
            "Cookie: sid=SECRET",
            "-H",
            "Proxy-Authorization: Basic SECRET",
            "-L",
        ],
    );
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(
        first.seen()[0].header("authorization"),
        Some("Bearer SECRET")
    );
    let seen = second.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].host, format!("127.0.0.1:{}", second.port));
    assert_eq!(seen[0].header("authorization"), None);
    assert_eq!(seen[0].header("cookie"), None);
    assert_eq!(seen[0].header("proxy-authorization"), None);
}
