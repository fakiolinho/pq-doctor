//! `pq-doctor push <URL>`: send a JSON report to a fleet server that accepts
//! pq-doctor reports. The URL is a target the user names, like `probe`'s:
//! the connection goes through the network gate (`Why::Push`), needs no
//! `--online` (which only turns on the scan's outbound checks), is listed
//! in the contact line, and air-gapped runs refuse any server elsewhere.
//!
//! HTTPS only (plain `http://` is accepted for this machine alone, for
//! testing), with X25519MLKEM768 offered first and the server's certificate
//! verified against the Mozilla roots plus `--ca`. There is no flag to skip
//! verification. The token comes from `PQ_DOCTOR_TOKEN` only, and is never
//! printed: not in errors, not in `--plan`.
//!
//! A minimal HTTP/1.1 client: one POST per connection (`Connection:
//! close`), redirects are not followed (the token goes only where the user
//! pointed it), and at most 64 KiB of the response body is read.

use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::net::{self, Why};

/// The environment variable the bearer token is read from.
pub const TOKEN_ENV: &str = "PQ_DOCTOR_TOKEN";
/// Bodies larger than this are sent gzip-compressed.
pub const GZIP_OVER: usize = 64 * 1024;
/// The most of the response body read; the rest is ignored.
const MAX_BODY: usize = 64 * 1024;
/// The most of the status line and headers read.
const MAX_HEAD: usize = 16 * 1024;
/// The longest wait a `Retry-After` gets.
pub const MAX_RETRY_WAIT: Duration = Duration::from_secs(60);
/// The wait after a 429 without a usable `Retry-After`.
const DEFAULT_RETRY_WAIT: Duration = Duration::from_secs(5);
/// The most of a saved report `--file` reads.
const MAX_FILE: u64 = 64 * 1024 * 1024;
/// The most of an attestation pack `push-attestation --file` reads.
pub const ATTESTATION_MAX_FILE: u64 = 50 * 1024 * 1024;
/// The most of a transparency statement reads.
pub const TRANSPARENCY_MAX_FILE: u64 = crate::transparency::MAX_FILE;
/// Read and write timeout once connected: the server may take a while to
/// store the report.
const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Where the report goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub https: bool,
    pub host: String,
    pub port: u16,
    /// The path and query, starting with `/`.
    pub path: String,
}

impl Url {
    /// `https://host[:port][/path]`, or `http://` for a host on this
    /// machine.
    pub fn parse(url: &str) -> Result<Url> {
        let url = url.trim();
        if let Some(c) = url.chars().find(|c| !c.is_ascii_graphic()) {
            bail!("push URL {url:?}: {c:?} is not allowed in it");
        }
        let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (false, r)
        } else {
            bail!("push URL {url:?} must start with https://");
        };
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        if authority.contains('@') {
            bail!(
                "push URL {url:?}: no user names or passwords (the token comes from {TOKEN_ENV})"
            );
        }
        let default_port = if https { 443 } else { 80 };
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (h, after) = v6
                .split_once(']')
                .with_context(|| format!("push URL {url:?}: unclosed ["))?;
            let port = match after.strip_prefix(':') {
                Some(p) => p.parse().ok(),
                None if after.is_empty() => Some(default_port),
                None => None,
            };
            (h.to_string(), port)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), p.parse().ok()),
                None => (authority.to_string(), Some(default_port)),
            }
        };
        let port = port.with_context(|| format!("push URL {url:?}: bad port"))?;
        if host.is_empty() || port == 0 {
            bail!("push URL {url:?}: no host");
        }
        if !https && !net::is_local(&host) {
            bail!(
                "push URL {url:?}: plain http:// is accepted only for a server on this machine \
                 (for testing); use https://"
            );
        }
        // The fragment is never sent.
        let tail = tail.split('#').next().unwrap_or("");
        let path = match tail {
            "" => "/".to_string(),
            t if t.starts_with('?') => format!("/{t}"),
            t => t.to_string(),
        };
        Ok(Url {
            https,
            host,
            port,
            path,
        })
    }

    /// `host:port`, as the contact line shows it.
    pub fn endpoint(&self) -> String {
        net::endpoint(&self.host, self.port)
    }

    /// The `Host` header: the port only when it isn't the scheme's default.
    fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == if self.https { 443 } else { 80 } {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

/// The bearer token from [`TOKEN_ENV`]. Never echoed.
pub fn token() -> Result<String> {
    token_from(std::env::var(TOKEN_ENV).ok())
}

fn token_from(v: Option<String>) -> Result<String> {
    let t = v.map(|t| t.trim().to_string()).unwrap_or_default();
    if t.is_empty() {
        bail!(
            "{TOKEN_ENV} is not set: put the fleet server's ingest token in it \
             (pq-doctor reads the token from the environment only, never from a flag)"
        );
    }
    if t.chars().any(|c| !c.is_ascii_graphic()) {
        bail!("{TOKEN_ENV} holds spaces, control or non-ASCII characters; check the token");
    }
    Ok(t)
}

/// A report ready to send.
pub struct Report {
    pub json: Vec<u8>,
    /// Its `asset` (or `hostname`), for the line printed after.
    pub asset: String,
}

/// Read a saved report (`-` is stdin).
pub fn read_file(path: &Path) -> Result<Report> {
    let mut bytes = Vec::new();
    let name = path.display().to_string();
    if name == "-" {
        std::io::stdin()
            .take(MAX_FILE + 1)
            .read_to_end(&mut bytes)
            .context("reading the report from stdin")?;
    } else {
        std::fs::File::open(path)
            .and_then(|f| f.take(MAX_FILE + 1).read_to_end(&mut bytes))
            .with_context(|| format!("reading {name}"))?;
    }
    if bytes.len() as u64 > MAX_FILE {
        bail!(
            "{name}: over {} MiB; not a pq-doctor report",
            MAX_FILE >> 20
        );
    }
    let from = if name == "-" { "stdin" } else { &name };
    check_report(bytes, from)
}

/// Is this a pq-doctor JSON report? It is sent as it is, byte for byte.
pub fn check_report(bytes: Vec<u8>, from: &str) -> Result<Report> {
    let v: serde_json::Value = crate::jsoncheck::parse(&bytes)
        .with_context(|| format!("{from} is not JSON (push sends `--json` reports)"))?;
    if v.get("tool").and_then(|t| t.as_str()) != Some("pq-doctor") {
        bail!(
            "{from} is not a pq-doctor report: no \"tool\": \"pq-doctor\" (save one with --json)"
        );
    }
    if !v.get("findings").is_some_and(|f| f.is_array()) {
        bail!("{from} is not a pq-doctor report: no \"findings\" list");
    }
    let asset = ["asset", "hostname"]
        .iter()
        .find_map(|k| v.get(*k).and_then(|a| a.as_str()))
        .unwrap_or("report")
        .to_string();
    Ok(Report { json: bytes, asset })
}

fn read_limited(path: &Path, max: u64, what: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let name = if path == Path::new("-") {
        "stdin".to_string()
    } else {
        path.display().to_string()
    };
    if path == Path::new("-") {
        std::io::stdin()
            .take(max + 1)
            .read_to_end(&mut bytes)
            .context(format!("reading the {what} from stdin"))?;
    } else {
        std::fs::File::open(path)
            .and_then(|f| f.take(max + 1).read_to_end(&mut bytes))
            .with_context(|| format!("reading {name}"))?;
    }
    if bytes.is_empty() {
        bail!("{name}: the {what} is empty");
    }
    if bytes.len() as u64 > max {
        let limit = if max >= (1 << 20) {
            format!("{} MiB", max >> 20)
        } else {
            format!("{} KiB", max >> 10)
        };
        bail!("{name}: the {what} is over {limit}");
    }
    Ok(bytes)
}

/// Read a signed attestation pack (`.zip`, or `-` for stdin).
pub fn read_attestation_file(path: &Path) -> Result<Vec<u8>> {
    read_limited(path, ATTESTATION_MAX_FILE, "attestation pack")
}

/// Read a detached transparency/revocation statement (JSON, or `-` for stdin).
pub fn read_transparency_file(path: &Path) -> Result<Vec<u8>> {
    read_limited(path, TRANSPARENCY_MAX_FILE, "transparency statement")
}

/// A harmless filename for the multipart `Content-Disposition` header.
fn safe_filename(name: &str, fallback: &str) -> String {
    let base = Path::new(name)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(fallback);
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() && c != '"' && c != '\\' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        fallback.to_string()
    } else {
        cleaned
    }
}

/// Encode a multipart/form-data upload: `pack` and optional `transparency`.
pub fn multipart(pack: &[u8], filename: &str, transparency: Option<&[u8]>) -> (String, Vec<u8>) {
    let mut random = [0u8; 16];
    ::aws_lc_rs::rand::fill(&mut random).expect("random bytes");
    let boundary: String = format!(
        "----pqdoctor{}",
        random
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let pack_name = safe_filename(filename, "attestation.zip");
    let mut body = Vec::new();
    let mut part = |name: &str, file: &str, content_type: &str, bytes: &[u8]| {
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"{file}\"\r\nContent-Type: {content_type}\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(bytes);
        body.extend_from_slice(b"\r\n");
    };
    part("pack", &pack_name, "application/zip", pack);
    if let Some(statement) = transparency {
        part(
            "transparency",
            "transparency.json",
            "application/json",
            statement,
        );
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

/// The client's TLS config: X25519MLKEM768 first, the Mozilla roots plus
/// the certificates in `ca`.
pub fn tls_config(ca: Option<&Path>) -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(ca) = ca {
        let certs = CertificateDer::pem_file_iter(ca)
            .with_context(|| format!("reading {}", ca.display()))?
            .collect::<Result<Vec<_>, _>>()
            .with_context(|| format!("parsing {}", ca.display()))?;
        if certs.is_empty() {
            bail!("{} holds no PEM certificate", ca.display());
        }
        for c in certs {
            roots
                .add(c)
                .with_context(|| format!("a certificate in {}", ca.display()))?;
        }
    }
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ];
    let cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .context("building the TLS config")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// The body as sent, and whether it is gzip-compressed.
pub fn encode(json: &[u8]) -> Result<(Vec<u8>, bool)> {
    if json.len() <= GZIP_OVER {
        return Ok((json.to_vec(), false));
    }
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(json)?;
    Ok((gz.finish()?, true))
}

/// The request head.
fn head(url: &Url, token: &str, len: usize, content_type: &str, encoding: Option<&str>) -> String {
    format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: pq-doctor/{}\r\nAccept: application/json\r\n\
         Content-Type: {content_type}\r\n{}Content-Length: {len}\r\n\
         Authorization: Bearer {token}\r\nConnection: close\r\n\r\n",
        url.path,
        url.host_header(),
        env!("CARGO_PKG_VERSION"),
        encoding
            .map(|e| format!("Content-Encoding: {e}\r\n"))
            .unwrap_or_default(),
    )
}

/// What the server answered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    /// Header names in lower case.
    pub headers: Vec<(String, String)>,
    /// At most 64 KiB of it.
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

trait Conn: Read + Write {}
impl<T: Read + Write> Conn for T {}

/// One POST, on a connection of its own, through the network gate.
fn send(
    url: &Url,
    cfg: &Arc<ClientConfig>,
    token: &str,
    body: &[u8],
    content_type: &str,
    encoding: Option<&str>,
    timeout: Duration,
) -> Result<Response> {
    let sock = {
        let _p = net::purpose(Why::Push);
        crate::tls::connect(&url.host, url.port, timeout)?
    };
    sock.set_read_timeout(Some(IO_TIMEOUT.max(timeout)))?;
    sock.set_write_timeout(Some(IO_TIMEOUT.max(timeout)))?;
    let mut conn: Box<dyn Conn> = if url.https {
        let name = ServerName::try_from(url.host.clone())
            .with_context(|| format!("{:?} is not a valid server name", url.host))?;
        let c = ClientConnection::new(cfg.clone(), name).context("starting TLS")?;
        let mut s = StreamOwned::new(c, sock);
        // The handshake now, so a certificate problem reads as one.
        while s.conn.is_handshaking() {
            s.conn
                .complete_io(&mut crate::tls::NoIntr(&mut s.sock))
                .context("TLS handshake (the server's certificate is checked against the Mozilla roots and --ca)")?;
        }
        Box::new(s)
    } else {
        Box::new(sock)
    };
    conn.write_all(head(url, token, body.len(), content_type, encoding).as_bytes())
        .context("sending the request")?;
    conn.write_all(body).context("sending the report")?;
    conn.flush()?;
    read_response(&mut conn)
}

/// One GET for the public index API, through the same TLS client and network gate.
pub fn get_json(url: &str, timeout: Duration) -> Result<Vec<u8>> {
    let url = Url::parse(url)?;
    if let Some(r) = net::gate().refusal(&url.host, url.port, Why::Index) {
        bail!(r);
    }
    let cfg = tls_config(None)?;
    let sock = {
        let _p = net::purpose(Why::Index);
        crate::tls::connect(&url.host, url.port, timeout)?
    };
    sock.set_read_timeout(Some(IO_TIMEOUT.max(timeout)))?;
    sock.set_write_timeout(Some(IO_TIMEOUT.max(timeout)))?;
    let mut conn: Box<dyn Conn> = if url.https {
        let name = ServerName::try_from(url.host.clone())
            .with_context(|| format!("{:?} is not a valid server name", url.host))?;
        let c = ClientConnection::new(cfg, name).context("starting TLS")?;
        let mut s = StreamOwned::new(c, sock);
        while s.conn.is_handshaking() {
            s.conn
                .complete_io(&mut crate::tls::NoIntr(&mut s.sock))
                .context("TLS handshake")?;
        }
        Box::new(s)
    } else {
        Box::new(sock)
    };
    let head = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: pq-doctor/{}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        url.path,
        url.host_header(),
        env!("CARGO_PKG_VERSION"),
    );
    conn.write_all(head.as_bytes())
        .context("sending the request")?;
    conn.flush()?;
    let resp = read_response_limit(&mut conn, 4 * 1024 * 1024)?;
    if resp.status != 200 {
        bail!(
            "index API answered HTTP {}: {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
                .chars()
                .take(200)
                .collect::<String>()
        );
    }
    Ok(resp.body)
}

/// Read a response: the head, then the body by `Content-Length`, chunked,
/// or until the server closes; at most [`MAX_BODY`] of it.
pub fn read_response(r: &mut dyn Read) -> Result<Response> {
    read_response_limit(r, MAX_BODY)
}

pub fn read_response_limit(r: &mut dyn Read, max_body: usize) -> Result<Response> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(i) = find(&buf, b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() > MAX_HEAD {
            bail!("the response headers are over {} KiB", MAX_HEAD >> 10);
        }
        match r.read(&mut chunk) {
            Ok(0) => bail!("the server closed the connection without a response"),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e).context("reading the response"),
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.splitn(3, ' ');
    let (proto, code) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if !proto.starts_with("HTTP/1.") {
        bail!("not an HTTP response: {:?}", clean(status_line, 80));
    }
    let status: u16 = code
        .parse()
        .with_context(|| format!("bad status line {:?}", clean(status_line, 80)))?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let mut resp = Response {
        status,
        headers,
        body: buf[head_end..].to_vec(),
    };
    let length: Option<usize> = resp.header("content-length").and_then(|v| v.parse().ok());
    let chunked = resp
        .header("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let want = length.unwrap_or(usize::MAX).min(max_body);
    while resp.body.len() < want && !(chunked && find(&resp.body, b"0\r\n\r\n").is_some()) {
        match r.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => resp.body.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            // A server that closes without TLS close_notify, or stalls
            // after the body: what was read is the body.
            Err(_) => break,
        }
    }
    if chunked {
        resp.body = dechunk(&resp.body);
    }
    resp.body.truncate(max_body);
    Ok(resp)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// A chunked body, as far as it goes.
fn dechunk(mut raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(i) = find(raw, b"\r\n") {
        let size = String::from_utf8_lossy(&raw[..i]);
        let Ok(n) = usize::from_str_radix(size.split(';').next().unwrap_or("").trim(), 16) else {
            break;
        };
        if n == 0 {
            break;
        }
        let data = &raw[i + 2..];
        out.extend_from_slice(&data[..n.min(data.len())]);
        let Some(step) = n.checked_add(2) else {
            break;
        };
        if data.len() < step {
            break;
        }
        raw = &data[step..];
    }
    out
}

/// Printable, on one line, at most `max` characters.
fn clean(s: &str, max: usize) -> String {
    let one: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let one = one.split_whitespace().collect::<Vec<_>>().join(" ");
    match one.char_indices().nth(max) {
        Some((i, _)) => format!("{}...", &one[..i]),
        None => one,
    }
}

/// What the server said about the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Created,
    Duplicate,
}

impl Outcome {
    pub fn name(self) -> &'static str {
        match self {
            Outcome::Created => "created",
            Outcome::Duplicate => "duplicate",
        }
    }
}

/// Read a response: success, try again after a wait (429), or an error.
pub enum Verdict {
    Done(Outcome),
    Retry(Duration),
    Failed(String),
}

/// What a response means. `token` is blanked out of anything quoted from
/// the server.
pub fn judge(resp: &Response, token: &str, now: SystemTime) -> Verdict {
    let body = String::from_utf8_lossy(&resp.body).replace(token, "[token]");
    let json: Option<serde_json::Value> = serde_json::from_str(&body).ok();
    let field = |k: &str| {
        json.as_ref()
            .and_then(|j| j.get(k))
            .and_then(|v| v.as_str())
            .map(|s| clean(s, 300))
    };
    let code = resp.status;
    match code {
        201 => Verdict::Done(Outcome::Created),
        200 if field("status").as_deref() == Some("duplicate") => {
            Verdict::Done(Outcome::Duplicate)
        }
        200 => Verdict::Failed(
            "unexpected answer (HTTP 200 without {\"status\":\"duplicate\"}): is this the ingest URL of a server that accepts pq-doctor reports?"
                .into(),
        ),
        300..=399 => Verdict::Failed(format!(
            "the server redirected (HTTP {code}) to {}; redirects aren't followed, so the token only goes where you point it: push to that URL instead",
            resp
                .header("location")
                .map(|l| clean(&l.replace(token, "[token]"), 200))
                .unwrap_or_else(|| "nowhere".into())
        )),
        401 => Verdict::Failed("token rejected (bad or revoked) (HTTP 401)".into()),
        403 => Verdict::Failed("outside this token's label scope (HTTP 403)".into()),
        413 => Verdict::Failed("report too large (server limit) (HTTP 413)".into()),
        422 => Verdict::Failed(format!(
            "the server rejected the report (HTTP 422): {}",
            field("error").unwrap_or_else(|| clean(&body, 300))
        )),
        429 => Verdict::Retry(retry_after(resp.header("retry-after"), now)),
        _ => {
            let short = field("error")
                .or_else(|| field("message"))
                .unwrap_or_else(|| clean(&body, 200));
            Verdict::Failed(if short.is_empty() {
                format!("HTTP {code}")
            } else {
                format!("HTTP {code}: {short}")
            })
        }
    }
}

/// How long to wait after a 429: `Retry-After` in seconds or as an
/// HTTP-date, at most a minute.
pub fn retry_after(v: Option<&str>, now: SystemTime) -> Duration {
    let Some(v) = v.map(str::trim) else {
        return DEFAULT_RETRY_WAIT;
    };
    let wait = if let Ok(secs) = v.parse::<u64>() {
        Duration::from_secs(secs)
    } else if let Some(at) = http_date(v) {
        let now = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        Duration::from_secs(at.saturating_sub(now))
    } else {
        DEFAULT_RETRY_WAIT
    };
    wait.min(MAX_RETRY_WAIT)
}

/// An IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`) as Unix seconds.
fn http_date(s: &str) -> Option<u64> {
    let rest = s.split_once(", ")?.1;
    let p: Vec<&str> = rest.split_whitespace().collect();
    if p.len() != 5 || p[4] != "GMT" {
        return None;
    }
    let day: i64 = p[0].parse().ok()?;
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|m| *m == p[1])? as i64
        + 1;
    let year: i64 = p[2].parse().ok()?;
    let t: Vec<i64> = p[3].split(':').filter_map(|x| x.parse().ok()).collect();
    if t.len() != 3 || !(1..=31).contains(&day) || t[0] > 23 || t[1] > 59 || t[2] > 60 {
        return None;
    }
    // Days from the civil date (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400 + t[0] * 3600 + t[1] * 60 + t[2]).ok()
}

/// What `push` did.
pub struct Pushed {
    pub outcome: Outcome,
    pub http_status: u16,
}

/// Check the gate before anything else runs: a refusal stops the command
/// before a scan or a file read.
pub fn preflight(url: &Url) -> Result<()> {
    if let Some(r) = net::gate().refusal(&url.host, url.port, Why::Push) {
        bail!(r);
    }
    Ok(())
}

/// Send the report; after a 429, wait as told (at most a minute) and try
/// once more.
pub fn push(
    url: &Url,
    cfg: &Arc<ClientConfig>,
    token: &str,
    json: &[u8],
    timeout: Duration,
    sleep: &dyn Fn(Duration),
) -> Result<Pushed> {
    let (body, gzip) = encode(json)?;
    let fail = |m: String| anyhow::anyhow!("push to {}: {m}", url.endpoint());
    for attempt in 0..2 {
        let resp = send(
            url,
            cfg,
            token,
            &body,
            "application/json",
            if gzip { Some("gzip") } else { None },
            timeout,
        )
        .map_err(|e| fail(format!("{e:#}").replace(token, "[token]")))?;
        match judge(&resp, token, SystemTime::now()) {
            Verdict::Done(outcome) => {
                return Ok(Pushed {
                    outcome,
                    http_status: resp.status,
                })
            }
            Verdict::Retry(wait) if attempt == 0 => {
                crate::progress::note(&format!(
                    "pq-doctor: the server is busy (HTTP 429); trying again in {} s",
                    wait.as_secs_f32().ceil()
                ));
                sleep(wait);
            }
            Verdict::Retry(_) => {
                return Err(fail(
                    "rate limited (HTTP 429) twice; try again later".into(),
                ))
            }
            Verdict::Failed(m) => return Err(fail(m)),
        }
    }
    unreachable!("the loop returns")
}

/// What `push-attestation` did.
pub struct Uploaded {
    pub outcome: Outcome,
    pub http_status: u16,
    pub public_id: Option<String>,
    pub status: Option<String>,
}

fn response_json(resp: &Response, token: &str) -> Option<serde_json::Value> {
    let body = String::from_utf8_lossy(&resp.body).replace(token, "[token]");
    serde_json::from_str(&body).ok()
}

fn response_field(json: Option<&serde_json::Value>, key: &str) -> Option<String> {
    json.and_then(|j| {
        j.pointer(&format!("/attestation/{key}"))
            .or_else(|| j.get(key))
            .and_then(|v| v.as_str())
            .map(|s| clean(s, 300))
    })
}

/// What an answer to `push-attestation` means.
pub fn judge_attestation(resp: &Response, token: &str, now: SystemTime) -> Verdict {
    let body = String::from_utf8_lossy(&resp.body).replace(token, "[token]");
    let json: Option<serde_json::Value> = serde_json::from_str(&body).ok();
    let field = |k: &str| {
        json.as_ref()
            .and_then(|j| j.get(k))
            .and_then(|v| v.as_str())
            .map(|s| clean(s, 300))
    };
    let duplicate = json
        .as_ref()
        .and_then(|j| j.get("duplicate"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || field("status").as_deref() == Some("duplicate");
    let code = resp.status;
    match code {
        201 | 202 => Verdict::Done(Outcome::Created),
        200 if duplicate => Verdict::Done(Outcome::Duplicate),
        200 if json
            .as_ref()
            .and_then(|j| j.get("attestation"))
            .is_some() =>
        {
            Verdict::Done(Outcome::Created)
        }
        200 => Verdict::Failed(
            "unexpected answer (HTTP 200 without a duplicate or attestation JSON): is this the attestation import URL of a server that accepts pq-doctor attestations?"
                .into(),
        ),
        300..=399 => Verdict::Failed(format!(
            "the server redirected (HTTP {code}) to {}; redirects aren't followed, so the token only goes where you point it: push to that URL instead",
            resp.header("location")
                .map(|l| clean(&l.replace(token, "[token]"), 200))
                .unwrap_or_else(|| "nowhere".into())
        )),
        401 => Verdict::Failed("token rejected (bad or revoked) (HTTP 401)".into()),
        403 => Verdict::Failed("outside this token's scope (HTTP 403)".into()),
        413 => Verdict::Failed("attestation pack too large (server limit) (HTTP 413)".into()),
        422 => Verdict::Failed(format!(
            "the server rejected the attestation (HTTP 422): {}",
            field("error")
                .or_else(|| field("message"))
                .or_else(|| field("reason"))
                .unwrap_or_else(|| clean(&body, 300))
        )),
        429 => Verdict::Retry(retry_after(resp.header("retry-after"), now)),
        _ => {
            let short = field("error")
                .or_else(|| field("message"))
                .unwrap_or_else(|| clean(&body, 200));
            Verdict::Failed(if short.is_empty() {
                format!("HTTP {code}")
            } else {
                format!("HTTP {code}: {short}")
            })
        }
    }
}

/// The files of one `push-attestation` upload.
pub struct UploadPack<'a> {
    pub bytes: &'a [u8],
    pub filename: &'a str,
    pub transparency: Option<&'a [u8]>,
}

/// Upload a signed attestation pack (and optional transparency statement) as
/// multipart/form-data. Retries once after a 429.
pub fn upload_attestation(
    url: &Url,
    cfg: &Arc<ClientConfig>,
    token: &str,
    upload: &UploadPack<'_>,
    timeout: Duration,
    sleep: &dyn Fn(Duration),
) -> Result<Uploaded> {
    let (content_type, body) = multipart(upload.bytes, upload.filename, upload.transparency);
    let fail = |m: String| anyhow::anyhow!("push-attestation to {}: {m}", url.endpoint());
    for attempt in 0..2 {
        let resp = send(url, cfg, token, &body, &content_type, None, timeout)
            .map_err(|e| fail(format!("{e:#}").replace(token, "[token]")))?;
        match judge_attestation(&resp, token, SystemTime::now()) {
            Verdict::Done(outcome) => {
                let json = response_json(&resp, token);
                return Ok(Uploaded {
                    outcome,
                    http_status: resp.status,
                    public_id: response_field(json.as_ref(), "public_id"),
                    status: response_field(json.as_ref(), "status"),
                });
            }
            Verdict::Retry(wait) if attempt == 0 => {
                crate::progress::note(&format!(
                    "pq-doctor: the server is busy (HTTP 429); trying again in {} s",
                    wait.as_secs_f32().ceil()
                ));
                sleep(wait);
            }
            Verdict::Retry(_) => {
                return Err(fail(
                    "rate limited (HTTP 429) twice; try again later".into(),
                ))
            }
            Verdict::Failed(m) => return Err(fail(m)),
        }
    }
    unreachable!("the loop returns")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let u = Url::parse("https://control.example/api/v1/reports").unwrap();
        assert_eq!(
            u,
            Url {
                https: true,
                host: "control.example".into(),
                port: 443,
                path: "/api/v1/reports".into()
            }
        );
        assert_eq!(u.host_header(), "control.example");
        let u = Url::parse("https://[::1]:8443?x=1#frag").unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.path.as_str()),
            ("::1", 8443, "/?x=1")
        );
        assert_eq!(u.host_header(), "[::1]:8443");
        assert_eq!(u.endpoint(), "[::1]:8443");
        let u = Url::parse("http://127.0.0.1:9000/in").unwrap();
        assert!(!u.https);
        assert_eq!(u.host_header(), "127.0.0.1:9000");
        assert!(Url::parse("http://control.example/x").is_err());
        assert!(Url::parse("ftp://h/").is_err());
        assert!(Url::parse("https://u:p@h/").is_err());
        assert!(Url::parse("https://h:x/").is_err());
        assert!(Url::parse("https:///x").is_err());
        assert!(Url::parse("https://h/a b").is_err());
        assert!(Url::parse("https://h/a\r\nX: y").is_err());
    }

    #[test]
    fn tokens() {
        assert!(token_from(None).is_err());
        assert!(token_from(Some("  ".into())).is_err());
        let e = token_from(Some("abc\r\nX-Evil: 1".into())).unwrap_err();
        assert!(!format!("{e}").contains("abc"));
        assert_eq!(token_from(Some(" pqd_123 \n".into())).unwrap(), "pqd_123");
    }

    #[test]
    fn reports_are_checked_and_kept_as_they_are() {
        let raw = br#"{"tool":"pq-doctor","asset":"web-01","findings":[]}"#.to_vec();
        let r = check_report(raw.clone(), "r.json").unwrap();
        assert_eq!(r.json, raw);
        assert_eq!(r.asset, "web-01");
        assert!(check_report(b"{}".to_vec(), "x").is_err());
        assert!(check_report(br#"{"tool":"other","findings":[]}"#.to_vec(), "x").is_err());
        assert!(check_report(br#"{"tool":"pq-doctor"}"#.to_vec(), "x").is_err());
        assert!(check_report(b"not json".to_vec(), "x").is_err());
    }

    #[test]
    fn large_bodies_are_gzipped() {
        let small = vec![b'a'; GZIP_OVER];
        assert!(!encode(&small).unwrap().1);
        let big = vec![b'a'; GZIP_OVER + 1];
        let (body, gz) = encode(&big).unwrap();
        assert!(gz);
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(&body[..])
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(out, big);
    }

    #[test]
    fn responses_parse() {
        let raw = b"HTTP/1.1 422 Unprocessable\r\nContent-Type: application/json\r\nContent-Length: 17\r\n\r\n{\"error\":\"bad x\"}";
        let r = read_response(&mut &raw[..]).unwrap();
        assert_eq!(r.status, 422);
        assert_eq!(r.header("content-type"), Some("application/json"));
        assert_eq!(r.body, br#"{"error":"bad x"}"#);
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"sta\r\n11\r\ntus\":\"duplicate\"}\r\n0\r\n\r\n";
        let r = read_response(&mut &raw[..]).unwrap();
        assert_eq!(r.body, br#"{"status":"duplicate"}"#);
        assert!(read_response(&mut &b""[..]).is_err());
        assert!(read_response(&mut &b"SSH-2.0-x\r\n\r\n"[..]).is_err());
        // Bodies past 64 KiB are cut.
        let mut raw = b"HTTP/1.1 500 Oops\r\n\r\n".to_vec();
        raw.extend(vec![b'x'; MAX_BODY * 2]);
        assert_eq!(read_response(&mut &raw[..]).unwrap().body.len(), MAX_BODY);
    }

    fn resp(status: u16, headers: &[(&str, &str)], body: &str) -> Response {
        Response {
            status,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: body.as_bytes().to_vec(),
        }
    }

    fn failed(v: Verdict) -> String {
        match v {
            Verdict::Failed(m) => m,
            _ => panic!("expected a failure"),
        }
    }

    #[test]
    fn verdicts() {
        let now = SystemTime::now();
        let t = "secret-token";
        assert!(matches!(
            judge(&resp(201, &[], ""), t, now),
            Verdict::Done(Outcome::Created)
        ));
        assert!(matches!(
            judge(&resp(200, &[], r#"{"status":"duplicate"}"#), t, now),
            Verdict::Done(Outcome::Duplicate)
        ));
        assert!(failed(judge(&resp(200, &[], "<html>"), t, now)).contains("ingest URL"));
        assert!(failed(judge(&resp(401, &[], ""), t, now)).contains("bad or revoked"));
        assert!(failed(judge(&resp(403, &[], ""), t, now)).contains("label scope"));
        assert!(failed(judge(&resp(413, &[], ""), t, now)).contains("too large"));
        assert!(failed(judge(
            &resp(422, &[], r#"{"error":"asset missing"}"#),
            t,
            now
        ))
        .ends_with("asset missing"));
        let m = failed(judge(
            &resp(302, &[("location", "https://elsewhere/")], ""),
            t,
            now,
        ));
        assert!(m.contains("https://elsewhere/"), "{m}");
        // The token is never quoted back.
        let m = failed(judge(&resp(500, &[], "echo: Bearer secret-token"), t, now));
        assert_eq!(m, "HTTP 500: echo: Bearer [token]");
        assert!(matches!(
            judge(&resp(429, &[("retry-after", "3")], ""), t, now),
            Verdict::Retry(d) if d == Duration::from_secs(3)
        ));
    }

    #[test]
    fn retry_after_values() {
        let now = UNIX_EPOCH + Duration::from_secs(784_111_777); // Sun, 06 Nov 1994 08:49:37 GMT
        assert_eq!(
            http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777)
        );
        assert_eq!(http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(http_date("Sun, 06 Nov 1994 08:49:37"), None);
        assert_eq!(retry_after(Some("1"), now), Duration::from_secs(1));
        assert_eq!(retry_after(Some("3600"), now), MAX_RETRY_WAIT);
        assert_eq!(
            retry_after(Some("Sun, 06 Nov 1994 08:49:47 GMT"), now),
            Duration::from_secs(10)
        );
        // A date in the past: no wait.
        assert_eq!(
            retry_after(Some("Sun, 06 Nov 1994 08:00:00 GMT"), now),
            Duration::ZERO
        );
        assert_eq!(retry_after(None, now), DEFAULT_RETRY_WAIT);
        assert_eq!(retry_after(Some("soon"), now), DEFAULT_RETRY_WAIT);
    }
}
