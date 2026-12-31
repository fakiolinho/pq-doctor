use serde::Serialize;
use tokio::io::AsyncReadExt;

use crate::api::{ErrorJson, HandshakeJson};
use crate::shared::{self, Host};
use crate::state::{AppState, RateInfo};

const REDOC_JS: &str = include_str!("../assets/redoc.standalone.js");
const REDOC_INIT_JS: &str = include_str!("../assets/redoc-init.js");
const DOCS_HTML: &str = include_str!("../assets/docs.html");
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

The rate limiter keeps counts per source address in memory only, never on
disk and never in logs. They are discarded when the 60 second window ends.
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
        Self::new(
            status,
            "application/json; charset=utf-8",
            body.into_bytes(),
        )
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

pub async fn read_request<S: AsyncReadExt + Unpin>(
    stream: &mut S,
    max: usize,
) -> ParsedRequest {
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
    if rate.limited {
        let retry = rate.reset_secs.max(1).to_string();
        return Response::error(429, "rate_limited", "rate limit exceeded")
            .header("Retry-After", retry);
    }
    if method != "GET" && method != "HEAD" {
        return Response::error(
            405,
            "method_not_allowed",
            "method not allowed; GET and HEAD are supported",
        )
        .header("Allow", "GET, HEAD");
    }
    let is_base = host.id == "base";

    if path == "/healthz" {
        return Response::new(200, "text/plain; charset=utf-8", "ok");
    }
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
            return Response::new(200, "text/html; charset=utf-8", landing_html(host));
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
            _ => {}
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

pub fn hostname_table_html() -> String {
    let mut out = String::from(
        "<table><thead><tr><th>Hostname</th><th>Certificate</th><th>Groups</th><th>Purpose</th><th>Checks</th></tr></thead><tbody>",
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
    out.push_str("</tbody></table>");
    out
}

pub fn landing_html(base: &Host) -> String {
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PQ LAB — post-quantum TLS test endpoints</title>
<style>
body{{max-width:960px;margin:2rem auto;padding:0 1rem;font-family:system-ui,sans-serif;line-height:1.5;color:#111}}
code{{font-family:ui-monospace,Menlo,Consolas,monospace}}
table{{border-collapse:collapse;width:100%;font-size:.9rem}}
th,td{{border:1px solid #ccc;padding:.4rem;text-align:left;vertical-align:top}}
th{{background:#f3f3f3}}
a{{color:#3949ab}}
</style>
</head>
<body>
<h1>PQ LAB</h1>
<p>Public endpoints for testing post-quantum TLS handshakes. Run the profile's client-side checks K1, K2, K3, K4 (key exchange) and A1, A2, A3, A6 (authentication) against this server. Mutual TLS (A5) is v2.</p>
<p><strong>{hostname}</strong> is the front door. Every endpoint serves <code>GET /</code> (handshake JSON; this page on the front door), <code>GET /hello.json</code>, <code>GET /healthz</code>, <code>GET /readyz</code> and <code>GET /version</code>. This hostname also serves <a href="/docs">/docs</a> (Redoc), <a href="/openapi.json">/openapi.json</a>, <a href="/postman.json">/postman.json</a>, <a href="/status">/status</a>, <a href="/roots/">/roots/</a>, <a href="/privacy.txt">/privacy.txt</a>, <a href="/changelog">/changelog</a>, <a href="/.well-known/security.txt">/.well-known/security.txt</a> and <a href="/robots.txt">/robots.txt</a>.</p>
<h2>Hostnames</h2>
{table}
<h2>Notes</h2>
<ul>
<li>TLS 1.3 only. Unknown or missing SNI receives a fatal <code>handshake_failure</code> alert; there is no default certificate.</li>
<li>The JSON describes the handshake of the client that made the request. A browser or Postman sees its own handshake, not your application's.</li>
<li>No request bodies are read. Nothing per visitor is stored; see <a href="/privacy.txt">/privacy.txt</a>.</li>
<li>How to test your client, trust the test roots and read the JSON fields: see the <a href="https://postquantumindex.org/test-your-client/">Test your client</a> page on the index site.</li>
</ul>
</body>
</html>
"#,
        hostname = esc(&base.hostname),
        table = hostname_table_html()
    )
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
