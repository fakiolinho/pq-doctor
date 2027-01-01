use serde::Serialize;
use tokio::io::AsyncReadExt;

use crate::api::{ErrorJson, HandshakeJson, RootEntry};
use crate::shared::{self, Host};
use crate::state::{
    AppState, RateInfo, MAX_CONCURRENT_PER_SOURCE, PROFILE_RUN_CONNECTIONS, RATE_LIMIT,
    RATE_WINDOW_SECS,
};

const REDOC_JS: &str = include_str!("../assets/redoc.standalone.js");
const REDOC_INIT_JS: &str = include_str!("../assets/redoc-init.js");
const DOCS_HTML: &str = include_str!("../assets/docs.html");
const LANDING_CSS: &str = include_str!("../assets/landing.css");
const LANDING_JS: &str = include_str!("../assets/landing.js");
const MARK_SVG: &str = include_str!("../assets/mark.svg");
const HAMMER_CONTROL_SVG: &str = include_str!("../assets/hammer-control.svg");
const CHANGELOG: &str = include_str!("../CHANGELOG.md");
const POSTMAN_JSON: &str = include_str!("../postman.json");

pub const PRIVACY_TXT: &str = "\
pq-lab privacy
==============

What is stored per visitor: nothing.
- No IP addresses.
- No ClientHello contents, fingerprints or user agents.
- No cookies, no request bodies (they are never read).
- Access logs contain only: time, endpoint, status, duration and handshake
  outcome. They contain no address and no hello contents.
- Prometheus metrics are aggregate counters on a loopback-only listener.

The only file kept is one counters file, written atomically once an hour:
- per endpoint: completed handshakes, failed handshakes;
- how many ClientHellos offered a hybrid group;
- how many ClientHellos offered ML-DSA.

The rate limiter keeps short-lived counts per source network in memory only
(IPv4 address or IPv6 /64 prefix), never on disk and never in logs. /healthz
and loopback are exempt. They are discarded when the 60 second window ends.
";

pub const SECURITY_TXT: &str = "\
Contact: https://github.com/fakiolinho/pq-doctor/security/advisories/new
Expires: 2027-12-31T00:00:00Z
Canonical: https://lab.postquantumindex.org/.well-known/security.txt
Policy: https://github.com/fakiolinho/pq-doctor/blob/main/lab/SECURITY.md
Preferred-Languages: en
";

pub const ROBOTS_TXT: &str = "User-agent: *\nAllow: /\n";

pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub extra_headers: Vec<(String, String)>,
}

impl Response {
    fn new(status: u16, content_type: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            content_type,
            body: body.into(),
            extra_headers: Vec::new(),
        }
    }
    fn json<T: Serialize>(status: u16, value: &T) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self::new(status, "application/json; charset=utf-8", body)
    }
    fn json_raw(status: u16, body: String) -> Self {
        Self::new(status, "application/json; charset=utf-8", body.into_bytes())
    }
    fn error(status: u16, code: &str, message: &str) -> Self {
        let e = ErrorJson {
            code: code.to_string(),
            message: message.to_string(),
        };
        Self::json(status, &e)
    }
    fn header(mut self, k: &str, v: impl Into<String>) -> Self {
        self.extra_headers.push((k.to_string(), v.into()));
        self
    }
    pub fn is_json(&self) -> bool {
        self.content_type.starts_with("application/json")
    }
    pub fn is_html(&self) -> bool {
        self.content_type.starts_with("text/html")
    }
}

pub enum ParsedRequest {
    Request { method: String, path: String },
    BadRequest,
    Empty,
}

pub async fn read_request<S: AsyncReadExt + Unpin>(stream: &mut S, max: usize) -> ParsedRequest {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if buf.len() >= max {
            return ParsedRequest::BadRequest;
        }
        match stream.read(&mut tmp).await {
            Ok(0) => {
                if buf.is_empty() {
                    return ParsedRequest::Empty;
                }
                return ParsedRequest::BadRequest;
            }
            Ok(n) => {
                let take = n.min(max - buf.len());
                buf.extend_from_slice(&tmp[..take]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
                if take < n {
                    return ParsedRequest::BadRequest;
                }
            }
            Err(_) => return ParsedRequest::Empty,
        }
    }
    let end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let head = String::from_utf8_lossy(&buf[..end]);
    let first = head.lines().next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if method.is_empty() || target.is_empty() || !version.starts_with("HTTP/") {
        return ParsedRequest::BadRequest;
    }
    let path = target.split('?').next().unwrap_or(target).to_string();
    if !path.starts_with('/') {
        return ParsedRequest::BadRequest;
    }
    ParsedRequest::Request {
        method: method.to_string(),
        path,
    }
}

pub fn route(
    state: &AppState,
    host: &Host,
    handshake: Option<&HandshakeJson>,
    method: &str,
    path: &str,
    rate: RateInfo,
) -> Response {
    if method != "GET" && method != "HEAD" {
        return Response::error(
            405,
            "method_not_allowed",
            "method not allowed; GET and HEAD are supported",
        )
        .header("Allow", "GET, HEAD");
    }
    // /healthz is checked before the rate decision and never consumes budget.
    if path == "/healthz" {
        return Response::new(200, "text/plain; charset=utf-8", "ok");
    }
    if rate.limited {
        let retry = rate.reset_secs.max(1).to_string();
        return Response::error(429, "rate_limited", "rate limit exceeded")
            .header("Retry-After", retry);
    }
    let is_base = host.id == "base";

    if path == "/readyz" {
        let ready = state.ready();
        let status = if ready.ready { 200 } else { 503 };
        return Response::json(status, &ready);
    }
    if path == "/version" {
        return Response::json(200, &state.version());
    }
    if path == "/hello.json" {
        if let Some(h) = handshake {
            return Response::json(200, h);
        }
        return Response::error(500, "internal_error", "no handshake data");
    }
    if path == "/" {
        if is_base {
            let roots = state.roots.read().unwrap().clone();
            return Response::new(200, "text/html; charset=utf-8", landing_html(host, &roots));
        }
        if let Some(h) = handshake {
            return Response::json(200, h);
        }
        return Response::error(500, "internal_error", "no handshake data");
    }

    if is_base {
        match path {
            "/docs" => {
                return Response::new(200, "text/html; charset=utf-8", DOCS_HTML);
            }
            "/openapi.json" => {
                return Response::json_raw(200, crate::openapi::openapi_json().to_string());
            }
            "/postman.json" => {
                return Response::json_raw(200, POSTMAN_JSON.to_string());
            }
            "/status" => {
                return Response::json(200, &state.status());
            }
            "/roots/" => {
                return Response::json(200, &state.roots_json());
            }
            "/llms.txt" => {
                return Response::new(200, "text/plain; charset=utf-8", llms_txt());
            }
            "/privacy.txt" => {
                return Response::new(200, "text/plain; charset=utf-8", PRIVACY_TXT);
            }
            "/changelog" => {
                return Response::new(200, "text/plain; charset=utf-8", CHANGELOG);
            }
            "/.well-known/security.txt" => {
                return Response::new(200, "text/plain; charset=utf-8", SECURITY_TXT);
            }
            "/robots.txt" => {
                return Response::new(200, "text/plain; charset=utf-8", ROBOTS_TXT);
            }
            "/assets/redoc.standalone.js" => {
                return Response::new(200, "application/javascript; charset=utf-8", REDOC_JS);
            }
            "/assets/redoc-init.js" => {
                return Response::new(200, "application/javascript; charset=utf-8", REDOC_INIT_JS);
            }
            "/assets/landing.css" => {
                return Response::new(200, "text/css; charset=utf-8", LANDING_CSS);
            }
            "/assets/landing.js" => {
                return Response::new(200, "application/javascript; charset=utf-8", LANDING_JS);
            }
            "/assets/mark.svg" => {
                return Response::new(200, "image/svg+xml; charset=utf-8", MARK_SVG);
            }
            "/assets/hammer-control.svg" => {
                return Response::new(200, "image/svg+xml; charset=utf-8", HAMMER_CONTROL_SVG);
            }
            _ => {}
        }
        if let Some(file) = path.strip_prefix("/roots/") {
            if !file.is_empty() && !file.contains('/') && !file.contains("..") {
                let roots = state.roots.read().unwrap();
                if let Some(root) = roots.iter().find(|r| r.file == file) {
                    return Response::new(
                        200,
                        "application/x-pem-file; charset=utf-8",
                        root.pem.clone(),
                    )
                    .header(
                        "Content-Disposition",
                        format!("attachment; filename=\"{}\"", root.file),
                    );
                }
            }
        }
    }

    Response::error(404, "not_found", "not found")
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn root_name_for(host: &Host) -> Option<&str> {
    match host.certificate.as_str() {
        "public" => None,
        "mixed" => Some("classical"),
        other => Some(other),
    }
}

fn groups_for(host: &Host) -> &'static str {
    match host.id.as_str() {
        "classical" => "X25519",
        "mldsa87" => "SecP384r1MLKEM1024",
        _ => "X25519MLKEM768",
    }
}

pub fn commands_for(host: &Host) -> (String, String, String) {
    let h = &host.hostname;
    let group = groups_for(host);
    let root_name = root_name_for(host);
    let root_file = root_name.map(|r| format!("{r}.pem"));
    let download = root_file
        .as_ref()
        .map(|f| format!("curl -sS https://lab.postquantumindex.org/roots/{f} -o {f}"));
    let curl = match &root_file {
        None => format!("curl -sS https://{h}/hello.json"),
        Some(f) => {
            let use_line = if host.id == "mldsa87" {
                format!("curl -sS --curves SecP384r1MLKEM1024 --cacert {f} https://{h}/hello.json")
            } else {
                format!("curl -sS --cacert {f} https://{h}/hello.json")
            };
            format!("{}\n{use_line}", download.clone().unwrap())
        }
    };
    let s_client = if let Some(f) = &root_file {
        format!(
            "printf 'GET /hello.json HTTP/1.1\\r\\nHost: {h}\\r\\nConnection: close\\r\\n\\r\\n' | openssl s_client -connect {h}:443 -servername {h} -tls1_3 -groups {group} -CAfile {f} -quiet"
        )
    } else {
        format!(
            "printf 'GET /hello.json HTTP/1.1\\r\\nHost: {h}\\r\\nConnection: close\\r\\n\\r\\n' | openssl s_client -connect {h}:443 -servername {h} -tls1_3 -groups {group} -quiet"
        )
    };
    let openssl = match &download {
        Some(d) => format!("{d}\n{s_client}"),
        None => s_client,
    };
    let doctor = if host.id == "mldsa87" {
        format!("pq-doctor probe https://{h} --profile cnsa2 --json")
    } else {
        format!("pq-doctor probe https://{h} --json")
    };
    (curl, openssl, doctor)
}

pub fn hostname_table_html() -> String {
    let mut out = String::from(
        "<div class=\"table-wrap\"><table><thead><tr><th>Hostname</th><th>Certificate</th><th>Groups</th><th>Purpose</th><th>Checks</th></tr></thead><tbody>",
    );
    for h in &shared::shared().hostnames {
        out.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
            esc(&h.hostname),
            esc(&h.certificate),
            esc(&h.groups.join(", ")),
            esc(&h.purpose),
            esc(&h.checks.join(", ")),
        ));
    }
    out.push_str("</tbody></table></div>");
    out
}

fn command_block_html(label: &str, command: &str) -> String {
    format!(
        "<div class=\"cmd-block\"><button class=\"copy-btn\" type=\"button\" aria-label=\"Copy {} command\">Copy</button><pre><code class=\"language-shell\">{}</code></pre></div>",
        esc(label),
        esc(command),
    )
}

fn host_commands_html() -> String {
    let mut out = String::from(
        "<h2 id=\"commands\">Hostnames and copy-paste commands</h2>\
         <p class=\"muted\">The commands need OpenSSL 3.5+ and a curl linked against it (on macOS use Homebrew <code>curl</code> and <code>openssl@3</code>; the system LibreSSL 3.3 has no ML-KEM groups). ML-DSA and mixed hosts first download that root from <code>/roots/&lt;name&gt;.pem</code> and verify with the local file; public hosts use the default trust store.</p>",
    );
    for h in &shared::shared().hostnames {
        let (curl, openssl, doctor) = commands_for(h);
        out.push_str(&format!(
            "<div class=\"host\"><h3><code>{}</code></h3><div class=\"meta\">{} Certificate: {} · groups: <code>{}</code> · checks: {}</div>\
             <div class=\"cmd-label\">curl</div>{}\
             <div class=\"cmd-label\">openssl s_client</div>{}\
             <div class=\"cmd-label\">pq-doctor</div>{}</div>",
            esc(&h.hostname),
            esc(&h.name),
            esc(&h.certificate),
            esc(&h.groups.join(", ")),
            esc(&h.checks.join(", ")),
            command_block_html("curl", &curl),
            command_block_html("openssl s_client", &openssl),
            command_block_html("pq-doctor", &doctor),
        ));
    }
    out
}

fn check_guides_html() -> String {
    let mut out = String::from(
        "<div class=\"table-wrap\"><table><thead><tr><th>Check</th><th>What a pass means</th><th>Host and client behaviour that triggers it</th></tr></thead><tbody>",
    );
    for g in shared::CHECK_GUIDES {
        out.push_str(&format!(
            "<tr><td><strong>{}</strong></td><td>{}</td><td>{}</td></tr>",
            esc(g.id),
            esc(g.meaning),
            esc(g.where_triggered)
        ));
    }
    out.push_str("</tbody></table></div>");
    out
}

fn ca_key_types_html() -> String {
    let table: serde_json::Value =
        serde_json::from_str(shared::CA_KEY_TYPES_JSON).unwrap_or_else(|_| serde_json::json!({}));
    let mut out = String::from(
        "<h3>Test CA key types</h3><div class=\"table-wrap\"><table><thead><tr><th>Role</th><th>Name</th><th>Key type</th><th>Chain</th></tr></thead><tbody>",
    );
    for (role, singular) in [
        ("roots", "root"),
        ("intermediates", "intermediate"),
        ("leaves", "leaf"),
    ] {
        if let Some(items) = table.get(role).and_then(serde_json::Value::as_array) {
            for item in items {
                let name = item
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let key_type = item
                    .get("key_type")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let chain = item
                    .get("chain")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                out.push_str(&format!(
                    "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
                    esc(singular),
                    esc(name),
                    esc(key_type),
                    esc(chain)
                ));
            }
        }
    }
    out.push_str("</tbody></table></div>");
    out
}

fn roots_html(roots: &[RootEntry]) -> String {
    let mut out = String::from(
        "<div class=\"card\"><h2>Trust the test roots</h2>\
         <p>Download a root PEM directly below (the same roots are listed as JSON at <a href=\"/roots/\">/roots/</a>). \
         Each SHA-256 is computed over the <strong>DER-encoded certificate</strong>, not the PEM text; reproduce one with \
         <code>openssl x509 -in &lt;file&gt;.pem -outform DER | openssl dgst -sha256 -r</code>. \
         These roots can only sign names under <code>lab.postquantumindex.org</code> (critical nameConstraints); \
         they cannot impersonate any other site. <strong>Never add them to a system trust store</strong> — \
         trust a root only for one request or one process, and remove it afterwards.</p><ul>",
    );
    for r in roots {
        out.push_str(&format!(
            "<li><a href=\"/roots/{file}\"><code>{file}</code></a> — SHA-256 <code>{sha}</code> ({name}; key {key_type})</li>",
            file = esc(&r.file),
            sha = esc(&r.sha256),
            name = esc(&r.name),
            key_type = esc(&r.key_type)
        ));
    }
    out.push_str("</ul>");
    out.push_str(&ca_key_types_html());
    out.push_str("</div>");
    out
}

pub fn landing_html(base: &Host, roots: &[RootEntry]) -> String {
    format!(
        r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PQ LAB — Post-Quantum Index</title>
<meta name="description" content="Public endpoints for testing post-quantum TLS handshakes: K1–K4 key exchange, C4/C6 classical paths, A1–A3/A6 authentication, ML-DSA and mixed certificate chains.">
<meta name="theme-color" content="#030712">
<link rel="icon" href="/assets/mark.svg" type="image/svg+xml">
<link rel="stylesheet" href="/assets/landing.css">
<script src="/assets/landing.js" defer></script>
</head>
<body>
<a class="skip-link" href="#main">Skip to content</a>
<header class="top">
  <div class="inner">
    <a class="brand" href="/" aria-label="PQ LAB home">
      <img class="brand-logo" src="/assets/mark.svg" alt="" width="34" height="34">
      <span class="brand-text">Post-Quantum Index <small>· PQ LAB v1</small></span>
    </a>
    <nav class="links" aria-label="Primary">
      <a href="https://postquantumindex.org/" target="_blank" rel="noopener">Post-Quantum Index <span aria-hidden="true">↗</span></a>
      <a href="https://github.com/fakiolinho/pq-doctor" target="_blank" rel="noopener">pq-doctor <span aria-hidden="true">↗</span></a>
      <a href="/docs">Docs</a>
      <a href="#commands">Hostnames</a>
      <a href="#sponsor" class="nav-sponsor">Sponsor</a>
      <a href="/privacy.txt">Privacy</a>
      <a href="/changelog">Changelog</a>
    </nav>
  </div>
</header>
<main class="wrap" id="main">
  <div class="eyebrow">PQ LAB v1</div>
  <h1>Test post-quantum TLS from your client</h1>
  <p class="lede">Public endpoints for the profile's client-side checks: K1, K2, K3, K4 (key exchange), C4, C6 (classical fallback and interim path) and A1, A2, A3, A6 (authentication). Mutual TLS (A5) is the next milestone after lab-v0.2.0. Front door: <strong>{hostname}</strong>. Port 80 is closed by design — use <code>https://</code>.</p>

  <section class="card result" aria-live="polite">
    <h2 style="margin-top:0">Your handshake</h2>
    <div id="handshake-result" class="is-loading" aria-busy="true">Checking this browser's TLS handshake…</div>
    <p class="muted">This result is your own browser's handshake. The JSON returned by <code>/hello.json</code> (and <code>/</code> on the other hosts) always describes the caller's own handshake, not your application's.</p>
    <p class="muted">Timelines: <a href="https://fakiolinho.github.io/pq-doctor/guides/nist-timelines/" target="_blank" rel="noopener">NIST timelines <span aria-hidden="true">↗</span></a> · NIST catalog <span id="nist-catalog-version">0.1.0</span>.</p>
  </section>

  <h2 id="checks">What each check means</h2>
  <p class="lede">K1–K4 are not all answered by every host, K3 needs a specific client behaviour, C4 is reported only on <code>classical</code> and C6 only on <code>p384-only</code>. The <a href="https://postquantumindex.org/profile/" target="_blank" rel="noopener">profile page <span aria-hidden="true">↗</span></a> defines the checks; dataset DOI <a href="https://doi.org/10.5281/zenodo.25835401" target="_blank" rel="noopener">10.5281/zenodo.25835401 <span aria-hidden="true">↗</span></a>.</p>
  {check_guides}

  <h2 id="hosts">Hostname table</h2>
  {table}

  {host_commands}

  {roots}

  <h2 id="limits">Limits, privacy and protocol</h2>
  <ul>
    <li><strong>Rate limit:</strong> {rate_limit} connections per {window} s per IPv4 address or IPv6 /64 prefix. One measured full pq-doctor profile run costs {profile_run} connections, so this allows at least three runs per minute. When exceeded, JSON responses return <code>429</code> with <code>code: "rate_limited"</code> and a <code>Retry-After</code> header with the seconds until the {window} s window resets. <code>/healthz</code> and loopback are exempt.</li>
    <li>Per-source concurrent connections are capped at {per_source}; global cap {max_conn}; 2 s handshake timeout; {total_timeout} s total connection time.</li>
    <li><strong>Protocol:</strong> TLS 1.3 only; HTTP/1.1 only (HTTP/2 is not served); <code>ALPN</code> selects <code>http/1.1</code> when offered; every response uses <code>Connection: close</code>. Unknown or missing SNI receives a fatal <code>handshake_failure</code> alert; there is no default certificate.</li>
    <li><strong>Privacy:</strong> nothing per visitor is stored — no IP addresses, no ClientHello contents, no user agents. Only aggregate counters are flushed hourly to one file. See <a href="/privacy.txt">/privacy.txt</a> and <a href="/.well-known/security.txt">security.txt</a>.</li>
    <li>Every hostname serves <code>GET /</code> (handshake JSON; this page on the front door), <code>GET /hello.json</code>, <code>GET /healthz</code>, <code>GET /readyz</code> and <code>GET /version</code>. Base-only: <a href="/docs">/docs</a>, <a href="/openapi.json">/openapi.json</a>, <a href="/postman.json">/postman.json</a>, <a href="/status">/status</a>, <a href="/roots/">/roots/</a>, <a href="/llms.txt">/llms.txt</a>, <a href="/privacy.txt">/privacy.txt</a>, <a href="/changelog">/changelog</a>, <a href="/.well-known/security.txt">/.well-known/security.txt</a> and <a href="/robots.txt">/robots.txt</a>.</li>
  </ul>

  <aside class="sponsor" id="sponsor" aria-label="Sponsor">
    <div class="sponsor-label">Sponsor</div>
    <div class="sponsor-card">
      <img class="sponsor-logo" src="/assets/hammer-control.svg" alt="" width="48" height="48">
      <div class="sponsor-copy">
        <h2>Hammer Control</h2>
        <p>Check your own fleet: scan your own hosts and CI for post-quantum readiness. Hammer Control is a HelloWorld product and funds the Post-Quantum Index.</p>
      </div>
      <a class="sponsor-link" href="https://hammercontrol.com/?utm_source=pq-index&amp;utm_medium=lab-sponsor" target="_blank" rel="noopener">Visit Hammer Control <span aria-hidden="true">↗</span></a>
    </div>
  </aside>
</main>
<footer class="site-footer">
  <div class="footer-inner">
    <div class="footer-grid">
      <div class="footer-brand">
        <a class="brand" href="/">
          <img class="brand-logo" src="/assets/mark.svg" alt="" width="34" height="34">
          <span class="brand-text">Post-Quantum Index <small>· PQ LAB v1</small></span>
        </a>
        <p>Public test endpoints for post-quantum TLS handshakes, owned by HelloWorld PC and part of the Post-Quantum Index.</p>
      </div>
      <div>
        <h2>Explore</h2>
        <ul>
          <li><a href="https://postquantumindex.org/" target="_blank" rel="noopener">Post-Quantum Index <span aria-hidden="true">↗</span></a></li>
          <li><a href="https://postquantumindex.org/profile/" target="_blank" rel="noopener">Profile checks <span aria-hidden="true">↗</span></a></li>
          <li><a href="https://postquantumindex.org/test-your-client/" target="_blank" rel="noopener">Test your client <span aria-hidden="true">↗</span></a></li>
          <li><a href="https://github.com/fakiolinho/pq-doctor" target="_blank" rel="noopener">pq-doctor on GitHub <span aria-hidden="true">↗</span></a></li>
        </ul>
      </div>
      <div>
        <h2>Lab</h2>
        <ul>
          <li><a href="/docs">API docs</a></li>
          <li><a href="/openapi.json">OpenAPI 3.1</a></li>
          <li><a href="/roots/">Test roots</a></li>
          <li><a href="/status">Status</a></li>
          <li><a href="/privacy.txt">Privacy</a></li>
          <li><a href="/changelog">Changelog</a></li>
          <li><a href="/llms.txt">llms.txt</a></li>
        </ul>
      </div>
      <div>
        <h2>Sponsor</h2>
        <ul>
          <li><a href="https://hammercontrol.com/?utm_source=pq-index&amp;utm_medium=lab-footer" target="_blank" rel="noopener">Hammer Control <span aria-hidden="true">↗</span></a></li>
          <li><a href="https://hammercontrol.com/?utm_source=pq-index&amp;utm_medium=lab-footer" target="_blank" rel="noopener">Check your fleet <span aria-hidden="true">↗</span></a></li>
          <li><a href="https://helloworldpc.com/" target="_blank" rel="noopener">HelloWorld PC <span aria-hidden="true">↗</span></a></li>
        </ul>
      </div>
    </div>
    <div class="footer-bottom">
      <span>Built and maintained by <a href="https://helloworldpc.com/" target="_blank" rel="noopener">HelloWorld PC <span aria-hidden="true">↗</span></a>.</span>
      <span>Code MIT · Post-Quantum Index data <a href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noopener">CC BY 4.0 <span aria-hidden="true">↗</span></a></span>
      <span>Post-Quantum Index · pq-doctor</span>
    </div>
  </div>
</footer>
</body>
</html>
"##,
        hostname = esc(&base.hostname),
        check_guides = check_guides_html(),
        table = hostname_table_html(),
        host_commands = host_commands_html(),
        roots = roots_html(roots),
        rate_limit = RATE_LIMIT,
        window = RATE_WINDOW_SECS,
        profile_run = PROFILE_RUN_CONNECTIONS,
        per_source = MAX_CONCURRENT_PER_SOURCE,
        max_conn = crate::state::MAX_CONNECTIONS,
        total_timeout = crate::state::CONNECTION_TIMEOUT.as_secs(),
    )
}

pub fn llms_txt() -> String {
    let mut out = String::new();
    out.push_str("# PQ LAB v1\n\n");
    out.push_str("Public endpoints for testing post-quantum TLS handshakes, owned by HelloWorld PC and part of the Post-Quantum Index. Run the profile client-side checks K1, K2, K3, K4 (key exchange), C4, C6 (classical fallback and interim path) and A1, A2, A3, A6 (authentication); mutual TLS (A5) is the next milestone after lab-v0.2.0. TLS 1.3 only; HTTP/1.1 only (HTTP/2 is not served); port 80 is closed by design.\n\n");
    out.push_str("## The nine hostnames and the checks they answer\n\n");
    for h in &shared::shared().hostnames {
        out.push_str(&format!(
            "- `{}` ({}, certificate {}): checks {}. {}\n",
            h.hostname,
            h.name,
            h.certificate,
            h.checks.join(", "),
            h.purpose
        ));
    }
    out.push_str("\n## Checks: what a pass means and what triggers it\n\n");
    for g in shared::CHECK_GUIDES {
        out.push_str(&format!(
            "- **{}** — {} Trigger: {}\n",
            g.id, g.meaning, g.where_triggered
        ));
    }
    out.push_str("\n## Handshake JSON fields\n\n");
    out.push_str(
        "- `service`, `version`, `commit`, `endpoint`, `time` — what answered and when (UTC).\n",
    );
    out.push_str("- `negotiated` — `tls_version` (1.3), `group`, `cipher_suite`, `hello_retry_request`, `server_signature_algorithm`.\n");
    out.push_str("- `client_hello` — `supported_groups`, `key_share_groups`, `signature_algorithms`, `signature_algorithms_cert` (or null), `supported_versions`, `cipher_suites`, `alpn`; read from the first TLS record. Code points are written `Name (0xhex)`.\n");
    out.push_str("- `pq_only_offer` — true when the caller's `supported_groups` contained at least one group and every group was PQ/hybrid; false for a mixed offer.\n");
    out.push_str("- `classical` — NIST classical-tier view: `negotiated_group` (`identifier`, `status`, `changes_on`, `classical_component`), `server_signature` (`identifier`, `status`, `changes_on`), `client_fallback` (first classical group in `supported_groups` with its tier, or null), `fallback_exercised` (on p384-only only: false when a hybrid or ML-KEM group was negotiated, true when secp384r1 was negotiated), `client_signature_offers` (each offered scheme with `status`, `changes_on` and the sign-timeline note), `nist_catalog` (`dataset_version`, `sha256`), and `as_of` (today UTC). Unknown code points report `unknown_identifier`, never a status.\n");
    out.push_str(&format!("- `checks` — only the checks that hostname reports: K1/K3/A1 on lab and hello; K2/A1 on pq-only; C6/A1 on p384-only; C4/A1 on classical; A1/A2/A6 on mldsa44/65/87; A1/A3 on mixed. `check_notes` carries a one-line reason when a check is not_triggered (K3) and, on classical, the client's `supported_groups` order and the group chosen for C4. K2: {}\n", shared::K2_SENTENCE));
    out.push_str("- `chain` — `kind` (public, mldsa44, mldsa65, mldsa87, mixed) and SHA-256 fingerprints of the served chain, leaf first.\n");
    out.push_str("\n## Test roots\n\n");
    out.push_str("Roots and SHA-256 fingerprints: https://lab.postquantumindex.org/roots/ ; individual PEM files: /roots/mldsa44.pem, /roots/mldsa65.pem, /roots/mldsa87.pem, /roots/classical.pem. `/roots/` also publishes the key type of every root and intermediate: classical root/intermediate EC P-384 (secp384r1), mldsa44 root/intermediate ML-DSA-44, mldsa65 root/intermediate ML-DSA-65, mldsa87 root/intermediate ML-DSA-87; the public leaf is EC P-384 and the mixed leaf is ML-DSA-65 under the classical test CA. The SHA-256 is over the DER-encoded certificate, not the PEM text; reproduce one with `openssl x509 -in <file>.pem -outform DER | openssl dgst -sha256 -r` (the first hex token is the fingerprint). Critical nameConstraints permit only names under lab.postquantumindex.org. Never add a test root to a system trust store.\n\n");
    out.push_str(&format!(
        "## Rate limit and limits\n\n{} connections per {} s per IPv4 address or IPv6 /64 prefix (one measured full pq-doctor profile run is {} connections; three runs fit per minute). A 429 response has `code: \"rate_limited\"` and a `Retry-After` header with seconds until the window resets. `/healthz` and loopback are exempt. Per-source concurrent connections are capped at {}, {} s handshake timeout, {} s total connection time, {} global connections. HTTP/1.1 only; `Connection: close`.\n\n",
        RATE_LIMIT, RATE_WINDOW_SECS, PROFILE_RUN_CONNECTIONS, MAX_CONCURRENT_PER_SOURCE,
        crate::state::HANDSHAKE_TIMEOUT.as_secs(),
        crate::state::CONNECTION_TIMEOUT.as_secs(),
        crate::state::MAX_CONNECTIONS
    ));
    out.push_str("## Rule\n\nThe JSON describes the caller's own handshake, not your application's. A browser, curl or Postman sees its own handshake in the JSON. Use your client or application to make the request. Nothing per visitor is stored; see https://lab.postquantumindex.org/privacy.txt.\n");
    out
}

pub fn response_bytes(
    resp: &Response,
    host: &Host,
    rate: RateInfo,
    request_id: &str,
    head: bool,
) -> Vec<u8> {
    let reason = match resp.status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "OK",
    };
    let mut headers = String::new();
    use std::fmt::Write as _;
    let _ = write!(headers, "HTTP/1.1 {} {}\r\n", resp.status, reason);
    let _ = write!(
        headers,
        "Content-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.content_type,
        resp.body.len()
    );
    let _ = write!(
        headers,
        "X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Request-Id: {request_id}\r\n"
    );
    if host.id == "base" {
        headers.push_str("Strict-Transport-Security: max-age=31536000\r\n");
    }
    if resp.is_html() {
        headers.push_str("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'\r\n");
    }
    if resp.is_json() {
        headers.push_str("Cache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\n");
        let _ = write!(
            headers,
            "RateLimit-Limit: {}\r\nRateLimit-Remaining: {}\r\nRateLimit-Reset: {}\r\n",
            rate.limit, rate.remaining, rate.reset_secs
        );
        let _ = write!(
            headers,
            "X-RateLimit-Limit: {}\r\nX-RateLimit-Remaining: {}\r\nX-RateLimit-Reset: {}\r\n",
            rate.limit, rate.remaining, rate.reset_secs
        );
    }
    for (k, v) in &resp.extra_headers {
        let _ = write!(headers, "{k}: {v}\r\n");
    }
    headers.push_str("\r\n");
    let mut out = headers.into_bytes();
    if !head {
        out.extend_from_slice(&resp.body);
    }
    out
}
