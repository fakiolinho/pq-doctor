//! `pq-doctor http`: send one HTTPS request that requires post-quantum key
//! exchange.
//!
//! The guarantee is enforced by the type-state sequence
//! `Connecting -> Handshaking -> Verified(group) -> RequestWritten(bytes) -> ResponseRead`:
//! the request writer takes a [`Verified`] value as an argument, and a
//! `Verified` value is only constructed after the TLS 1.3 handshake completed
//! with an allowed post-quantum group *and* rustls verified the server
//! certificate against the configured trust anchors. There is no API path
//! that writes request bytes before verification.
//!
//! No request line, header (including Authorization and Cookie) or body is
//! written until that state is reached. A verified application-byte counter
//! records what was written, so failure messages say whether nothing left the
//! machine or the request was sent and the server may have acted on it.
//!
//! There is no classical fallback: TLS 1.2 is never offered, and only the
//! allowed post-quantum groups are configured. There are no automatic
//! retries.
//!
//! ponytail: HTTP/1.1 only; servers that require HTTP/2 answer 4xx or close.
//! Upgrade path: ALPN h2 with an HTTP/2 crate.
//! ponytail: no proxy support. Upgrade path: HTTPS_PROXY with CONNECT.
//! ponytail: request body is buffered in memory; ceiling is available RAM.
//! Upgrade path: stream from a file with a known length.
//! ponytail: response body has no size cap other than --max-time.
//! Upgrade path: --max-filesize.

use std::collections::HashMap;
use std::io::{IsTerminal, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::Result;
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, ProtocolVersion, StreamOwned};
use serde::{Deserialize, Serialize};

use crate::net::{self, Why};
use crate::ui::ColorChoice;

const DEFAULT_GROUPS: [&str; 3] = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"];

#[derive(Deserialize)]
struct Messages {
    summary: String,
    scope: String,
    online_fallback: String,
    exit_codes: Vec<ExitCodeMsg>,
    failures: Vec<FailureMsg>,
}

#[derive(Deserialize)]
struct ExitCodeMsg {
    code: u8,
    meaning: String,
}

#[derive(Deserialize)]
struct FailureMsg {
    id: String,
    template: String,
}

fn messages() -> &'static Messages {
    static MESSAGES: OnceLock<Messages> = OnceLock::new();
    MESSAGES.get_or_init(|| {
        serde_json::from_str(include_str!("http_messages.json")).expect("http_messages.json parses")
    })
}

fn template(id: &str) -> &'static str {
    messages()
        .failures
        .iter()
        .find(|f| f.id == id)
        .map(|f| f.template.as_str())
        .unwrap_or("error: {host}: this is a bug, please report it: https://github.com/fakiolinho/pq-doctor/issues")
}

/// The text after `--help`'s options: examples and the exit-code table,
/// generated from the same `http_messages.json` as the reference page.
pub fn help_after() -> String {
    let mut out = String::new();
    out.push_str("Examples:\n");
    out.push_str("  pq-doctor http https://github.com/\n");
    out.push_str("  pq-doctor http https://postquantumindex.org/ -v\n");
    out.push_str("  pq-doctor http https://api.example.com/items -X POST -d '{\"a\":1}' -H 'Content-Type: application/json'\n");
    out.push_str("  pq-doctor http https://api.example.com/items --groups X25519MLKEM768,SecP256r1MLKEM768 --fail --json\n");
    out.push_str("  pq-doctor http https://internal.example.com/health --cacert private-ca.pem --sni internal.example.com -L\n\n");
    out.push_str(&exit_code_table());
    out
}

/// The exit-code table used by `--help`, the reference page and the guide.
pub fn exit_code_table() -> String {
    let mut out = String::from("Exit codes:\n");
    for e in &messages().exit_codes {
        out.push_str(&format!("  {}  {}\n", e.code, e.meaning));
    }
    out
}

/// The summary line plus the scope sentence for `--help` and the man page,
/// from the shared message source.
pub fn long_about() -> String {
    format!("{}\n\n{}", messages().summary, messages().scope)
}

/// Options collected by the clap definition in main.rs.
#[derive(Debug, Clone)]
pub struct Options {
    pub url: String,
    pub request: Option<String>,
    pub head: bool,
    pub data: Option<String>,
    pub headers: Vec<String>,
    pub location: bool,
    pub groups: Option<String>,
    pub cacert: Option<PathBuf>,
    pub sni: Option<String>,
    pub connect_timeout: u64,
    pub max_time: u64,
    pub fail: bool,
    pub json: bool,
    pub output: Option<PathBuf>,
    pub verbose: bool,
    pub color: ColorChoice,
    pub online: bool,
}

#[derive(Debug, Clone)]
struct Url {
    https: bool,
    host: String,
    port: u16,
    path: String,
}

fn percent_safe_path(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect::<String>()
}

impl Url {
    fn parse(input: &str) -> Result<Url, String> {
        let raw = input.trim();
        if raw.is_empty() {
            return Err("missing URL".into());
        }
        if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!(
                "URL {raw:?} contains whitespace or control characters"
            ));
        }
        let (https, rest) = if let Some(r) = raw.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = raw.strip_prefix("http://") {
            (false, r)
        } else if raw.contains("://") {
            return Err(format!("URL {raw:?} must start with https://"));
        } else {
            (true, raw)
        };
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        if authority.is_empty() {
            return Err(format!("URL {raw:?} has no host"));
        }
        if authority.contains('@') {
            return Err("URLs with user names or passwords are not supported".into());
        }
        let default_port = if https { 443 } else { 80 };
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (h, after) = v6
                .split_once(']')
                .ok_or_else(|| format!("URL {raw:?}: unclosed ["))?;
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
        let port = port.ok_or_else(|| format!("URL {raw:?}: bad port"))?;
        if host.is_empty() || port == 0 {
            return Err(format!("URL {raw:?}: no host"));
        }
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
            path: percent_safe_path(&path),
        })
    }

    fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default = if self.https { 443 } else { 80 };
        if self.port == default {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// `host` or `host:port` when not the default port; this is what the
    /// failure messages and the summary line call the host.
    fn host_label(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default = if self.https { 443 } else { 80 };
        if self.port == default {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    fn display(&self) -> String {
        let scheme = if self.https { "https" } else { "http" };
        format!("{scheme}://{}{}", self.host_header(), self.path)
    }
}

/// For `--plan`: parse the target without opening a socket.
pub fn parse_plan_url(input: &str) -> Result<(String, u16), String> {
    let u = Url::parse(input)?;
    if !u.https {
        return Err("pq-doctor http only speaks HTTPS".into());
    }
    Ok((u.host, u.port))
}

fn resolve_location(base: &Url, loc: &str) -> Result<Url, String> {
    let loc = loc.trim();
    if loc.is_empty() {
        return Err("empty redirect location".into());
    }
    if loc.chars().any(|c| c == '\r' || c == '\n') {
        return Err("redirect location contains a newline".into());
    }
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return Url::parse(loc);
    }
    if let Some(rest) = loc.strip_prefix("//") {
        return Url::parse(&format!("https://{rest}"));
    }
    let mut next = base.clone();
    if loc.starts_with('/') {
        next.path = loc.to_string();
    } else if loc.starts_with('?') {
        next.path = format!("{}{}", base.path.split('?').next().unwrap_or("/"), loc);
    } else {
        let dir = base
            .path
            .split('?')
            .next()
            .unwrap_or("/")
            .rsplit_once('/')
            .map(|(d, _)| d)
            .unwrap_or("");
        let joined = if dir.is_empty() {
            format!("/{loc}")
        } else {
            format!("{dir}/{loc}")
        };
        // Collapse . and .. path segments without touching query strings.
        let (p, q) = match joined.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (joined.as_str(), None),
        };
        let mut segments = Vec::new();
        for seg in p.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    segments.pop();
                }
                s => segments.push(s),
            }
        }
        let mut path = format!("/{}", segments.join("/"));
        if p.ends_with('/') && !path.ends_with('/') {
            path.push('/');
        }
        if let Some(q) = q {
            path.push('?');
            path.push_str(q);
        }
        next.path = path;
    }
    next.path = percent_safe_path(&next.path);
    Ok(next)
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn parse_header(raw: &str) -> Result<(String, String), String> {
    if raw.contains('\r') || raw.contains('\n') {
        return Err("header names and values must not contain CR or LF".into());
    }
    let (name, value) = raw
        .split_once(':')
        .ok_or_else(|| "header must be in the form 'Name: value'".to_string())?;
    let name = name.trim();
    if name.is_empty() || !name.bytes().all(is_tchar) {
        return Err(format!("invalid header name {name:?}"));
    }
    let value = value.trim_matches([' ', '\t']).to_string();
    if value.contains('\0') {
        return Err("header value contains a NUL byte".into());
    }
    Ok((name.to_string(), value))
}

#[derive(Debug, Clone)]
struct Resolved {
    url: Url,
    origin_url: String,
    method: String,
    body: Option<Vec<u8>>,
    headers: Vec<(String, String)>,
    group_names: Vec<String>,
    sni_name: String,
    connect_timeout: Duration,
    max_time: Duration,
    cfg: Arc<ClientConfig>,
}

fn validate(opts: &Options) -> Result<Resolved, String> {
    let url = Url::parse(&opts.url)?;
    if !url.https {
        return Err("pq-doctor http only speaks HTTPS".into());
    }
    let (method, explicit_x) = match &opts.request {
        Some(m) => {
            let m = m.trim().to_ascii_uppercase();
            if !matches!(
                m.as_str(),
                "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "OPTIONS"
            ) {
                return Err(format!("unsupported method {m:?}"));
            }
            (m, true)
        }
        None => (String::new(), false),
    };
    if opts.head && explicit_x {
        return Err("-I/--head cannot be used with -X/--request".into());
    }
    let method = if opts.head {
        "HEAD".to_string()
    } else if explicit_x {
        method
    } else if opts.data.is_some() {
        "POST".to_string()
    } else {
        "GET".to_string()
    };
    if opts.data.is_some() && matches!(method.as_str(), "GET" | "HEAD") {
        return Err("-d/--data is not allowed with GET or HEAD".into());
    }
    let headers = opts
        .headers
        .iter()
        .map(|h| parse_header(h))
        .collect::<Result<Vec<_>, _>>()?;
    let body = match &opts.data {
        None => None,
        Some(d) => {
            if let Some(rest) = d.strip_prefix('@') {
                if rest == "-" {
                    let mut bytes = Vec::new();
                    std::io::stdin()
                        .read_to_end(&mut bytes)
                        .map_err(|e| format!("reading request body from stdin: {e}"))?;
                    Some(bytes)
                } else if rest.is_empty() {
                    return Err("empty @FILE body reference".into());
                } else {
                    let bytes = std::fs::read(rest)
                        .map_err(|e| format!("reading request body {rest}: {e}"))?;
                    Some(bytes)
                }
            } else {
                Some(d.as_bytes().to_vec())
            }
        }
    };
    let group_names: Vec<String> = match &opts.groups {
        Some(list) => {
            let mut out = Vec::new();
            for raw in list.split(',') {
                let name = raw.trim();
                if name.is_empty() {
                    return Err("--groups contains an empty group name".into());
                }
                if !crate::tls::HTTP_GROUPS.contains(&name) {
                    return Err(format!(
                        "http only accepts post-quantum groups: {name} is not one of {}",
                        crate::tls::HTTP_GROUPS.join(", ")
                    ));
                }
                if !out.iter().any(|n| n == name) {
                    out.push(name.to_string());
                }
            }
            if out.is_empty() {
                return Err("--groups needs at least one group".into());
            }
            out
        }
        None => DEFAULT_GROUPS.iter().map(|s| s.to_string()).collect(),
    };
    let groups: Vec<&'static dyn SupportedKxGroup> = group_names
        .iter()
        .map(|n| crate::tls::http_group(n).expect("validated allowed group"))
        .collect();
    let sni_name = opts.sni.clone().unwrap_or_else(|| url.host.clone());
    ServerName::try_from(sni_name.clone())
        .map_err(|_| format!("invalid server name {sni_name:?}"))?;
    if opts.connect_timeout == 0 {
        return Err("--connect-timeout must be greater than 0".into());
    }
    if opts.max_time == 0 {
        return Err("--max-time must be greater than 0".into());
    }
    if let Some(ca) = &opts.cacert {
        if !ca.is_file() {
            return Err(format!("cannot read --cacert {}: not a file", ca.display()));
        }
    }
    let cfg =
        crate::tls::http_client_config(groups.clone(), opts.cacert.as_deref()).map_err(|e| {
            if opts.cacert.is_some() {
                format!("cannot load --cacert: {}", plain_anyhow(&e))
            } else {
                format!("cannot build TLS config: {}", plain_anyhow(&e))
            }
        })?;
    Ok(Resolved {
        origin_url: url.display(),
        url,
        method,
        body,
        headers,
        group_names,
        sni_name,
        connect_timeout: Duration::from_secs(opts.connect_timeout),
        max_time: Duration::from_secs(opts.max_time),
        cfg,
    })
}

fn plain_anyhow(e: &anyhow::Error) -> String {
    let s = format!("{e:#}");
    s.replace('\n', " ")
}

#[derive(Debug, Clone)]
struct Header {
    name: String,
    value: String,
}

#[derive(Debug)]
struct PreparedRequest {
    request_line: String,
    headers: Vec<Header>,
    head: Vec<u8>,
    body: Vec<u8>,
}

fn prepare_request(
    url: &Url,
    method: &str,
    body: Option<&[u8]>,
    user_headers: &[(String, String)],
) -> PreparedRequest {
    let mut headers = vec![
        Header {
            name: "Host".into(),
            value: url.host_header(),
        },
        Header {
            name: "User-Agent".into(),
            value: format!("pq-doctor/{}", env!("CARGO_PKG_VERSION")),
        },
        Header {
            name: "Accept".into(),
            value: "*/*".into(),
        },
        Header {
            name: "Accept-Encoding".into(),
            value: "identity".into(),
        },
        Header {
            name: "Connection".into(),
            value: "close".into(),
        },
    ];
    let set_or_add = |headers: &mut Vec<Header>, name: &str, value: String| {
        if let Some(h) = headers
            .iter_mut()
            .find(|h| h.name.eq_ignore_ascii_case(name))
        {
            h.value = value;
        } else {
            headers.push(Header {
                name: name.to_string(),
                value,
            });
        }
    };
    for (name, value) in user_headers {
        // Never send framing headers that the guarantee forbids or that
        // could desynchronise the request body framing.
        if name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("expect")
        {
            continue;
        }
        set_or_add(&mut headers, name, value.clone());
    }
    let body_bytes = body.map(|b| b.len()).unwrap_or(0);
    if body.is_some()
        && !headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("content-type"))
    {
        headers.push(Header {
            name: "Content-Type".into(),
            value: "application/x-www-form-urlencoded".into(),
        });
    }
    set_or_add(&mut headers, "Content-Length", body_bytes.to_string());
    let request_line = format!("{method} {} HTTP/1.1", url.path);
    let mut head = Vec::new();
    head.extend_from_slice(request_line.as_bytes());
    head.extend_from_slice(b"\r\n");
    for h in &headers {
        head.extend_from_slice(h.name.as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(h.value.as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    head.extend_from_slice(b"\r\n");
    PreparedRequest {
        request_line,
        headers,
        head,
        body: body.unwrap_or(&[]).to_vec(),
    }
}

fn remaining(deadline: Instant) -> Result<Duration, ()> {
    match deadline.checked_duration_since(Instant::now()) {
        Some(d) if !d.is_zero() => Ok(d),
        _ => Err(()),
    }
}

fn set_deadline(sock: &TcpStream, deadline: Instant) -> std::io::Result<()> {
    let d = remaining(deadline)
        .map_err(|()| std::io::Error::new(std::io::ErrorKind::TimedOut, "request timed out"))?;
    let d = d.max(Duration::from_millis(1));
    sock.set_read_timeout(Some(d))?;
    sock.set_write_timeout(Some(d))?;
    Ok(())
}

#[derive(Debug)]
enum ErrorCase {
    PqRefused {
        server: String,
        groups: String,
    },
    CertNameMismatch {
        group: String,
    },
    CertUntrusted {
        group: String,
    },
    CertInvalid {
        group: String,
    },
    Tls13Unsupported,
    NetworkRefused,
    NetworkDns,
    NetworkTimeout {
        seconds: u64,
    },
    NetworkOther,
    TlsOther,
    NoAllowedGroup {
        groups: String,
        selected: String,
    },
    AfterRequestClosed {
        group: String,
        method: String,
        body: usize,
    },
    RedirectNotFollowed {
        status: u16,
        method: String,
        body: usize,
        location: String,
    },
    RedirectToHttp {
        url: String,
        method: String,
    },
    TooManyRedirects,
    HttpStatus {
        status: u16,
        group: String,
        method: String,
        body: usize,
    },
    Usage {
        message: String,
    },
}

impl ErrorCase {
    fn kind(&self) -> &'static str {
        match self {
            ErrorCase::PqRefused { .. } => "pq_refused",
            ErrorCase::CertNameMismatch { .. }
            | ErrorCase::CertUntrusted { .. }
            | ErrorCase::CertInvalid { .. } => "certificate",
            ErrorCase::Tls13Unsupported
            | ErrorCase::TlsOther
            | ErrorCase::NoAllowedGroup { .. } => "tls",
            ErrorCase::NetworkRefused
            | ErrorCase::NetworkDns
            | ErrorCase::NetworkOther
            | ErrorCase::AfterRequestClosed { .. } => "network",
            ErrorCase::NetworkTimeout { .. } => "timeout",
            ErrorCase::RedirectNotFollowed { .. }
            | ErrorCase::RedirectToHttp { .. }
            | ErrorCase::TooManyRedirects => "redirect",
            ErrorCase::HttpStatus { .. } => "http_status",
            ErrorCase::Usage { .. } => "usage",
        }
    }

    fn exit(&self) -> u8 {
        match self {
            ErrorCase::PqRefused { .. } => 2,
            ErrorCase::CertNameMismatch { .. }
            | ErrorCase::CertUntrusted { .. }
            | ErrorCase::CertInvalid { .. }
            | ErrorCase::Tls13Unsupported
            | ErrorCase::TlsOther
            | ErrorCase::NoAllowedGroup { .. } => 3,
            ErrorCase::HttpStatus { .. } => 4,
            _ => 1,
        }
    }

    fn detail(&self) -> String {
        match self {
            ErrorCase::PqRefused { .. } => "did not negotiate post-quantum key exchange".into(),
            ErrorCase::CertNameMismatch { .. } => "certificate not valid for this name".into(),
            ErrorCase::CertUntrusted { .. } => "certificate issuer is not trusted".into(),
            ErrorCase::CertInvalid { .. } => "certificate is not valid".into(),
            ErrorCase::Tls13Unsupported => "does not support TLS 1.3".into(),
            ErrorCase::NetworkRefused => "connection refused".into(),
            ErrorCase::NetworkDns => "DNS lookup failed".into(),
            ErrorCase::NetworkTimeout { seconds } => format!("timed out after {seconds}s"),
            ErrorCase::NetworkOther => "connection failed".into(),
            ErrorCase::TlsOther => "TLS handshake failed".into(),
            ErrorCase::NoAllowedGroup { .. } => {
                "did not negotiate an allowed post-quantum group".into()
            }
            ErrorCase::AfterRequestClosed { .. } => {
                "connection closed while reading the response".into()
            }
            ErrorCase::RedirectNotFollowed { status, method, .. } => {
                format!("{status} redirect on {method} not followed")
            }
            ErrorCase::RedirectToHttp { url, .. } => {
                format!("redirect to {url} is not allowed; every hop must use HTTPS")
            }
            ErrorCase::TooManyRedirects => "too many redirects (maximum 10 hops)".into(),
            ErrorCase::HttpStatus { status, .. } => format!("HTTP {status}"),
            ErrorCase::Usage { message } => message.clone(),
        }
    }
}

#[derive(Debug)]
struct Failure {
    case: ErrorCase,
    host: String,
    hop: usize,
    /// Completed earlier hops (JSON form); for redirect failures that name
    /// the next hop, this includes the redirecting hop.
    hops_before: Vec<HopJson>,
    total_bytes_sent: usize,
    extra: Option<String>,
}

impl Failure {
    fn kind(&self) -> &'static str {
        self.case.kind()
    }
    fn exit(&self) -> u8 {
        self.case.exit()
    }
    fn detail(&self) -> String {
        self.case.detail()
    }
}

fn color_enabled(choice: ColorChoice) -> bool {
    match choice {
        ColorChoice::Always => true,
        ColorChoice::Never => false,
        ColorChoice::Auto => {
            std::io::stderr().is_terminal()
                && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
                && std::env::var("TERM").map_or(true, |t| t != "dumb")
        }
    }
}

fn mark_for(choice: ColorChoice) -> String {
    let on = color_enabled(choice);
    let sym = if on { "✗" } else { "error:" };
    if on {
        format!("\x1b[1;31m{sym}\x1b[0m")
    } else {
        sym.to_string()
    }
}

fn hop_lines(hops: &[HopJson]) -> String {
    hops.iter()
        .enumerate()
        .map(|(i, h)| {
            format!(
                "  {:<9} {} · {} · {}",
                format!("hop {}:", i + 1),
                h.host,
                h.group,
                h.status
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn earlier_list(hops: &[HopJson]) -> String {
    (1..=hops.len())
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

fn render_template_with_message(id: &str, vars: HashMap<&str, String>, mark: &str) -> String {
    let mut s = template(id).replace("{mark}", mark);
    for (k, v) in vars {
        s = s.replace(&format!("{{{k}}}"), &v);
    }
    s
}

fn render_failure(f: &Failure, opts: &Options) -> String {
    let mark = mark_for(opts.color);
    let host = f.host.clone();
    let mut vars: HashMap<&str, String> = HashMap::new();
    vars.insert("host", host.clone());
    let (id, is_redirect_hop) = match &f.case {
        ErrorCase::PqRefused { server, groups } => {
            vars.insert("groups", groups.clone());
            vars.insert("server", server.clone());
            if f.hop > 1 {
                vars.insert("hop", f.hop.to_string());
                vars.insert("hop_lines", hop_lines(&f.hops_before));
                let method = f
                    .hops_before
                    .last()
                    .map(|h| h.method.clone())
                    .unwrap_or_else(|| "GET".into());
                vars.insert("method", method);
                vars.insert("earlier", earlier_list(&f.hops_before));
                ("pq_refused_hop", true)
            } else {
                ("pq_refused", false)
            }
        }
        ErrorCase::CertNameMismatch { group } => {
            vars.insert("group", group.clone());
            ("cert_name_mismatch", false)
        }
        ErrorCase::CertUntrusted { group } => {
            vars.insert("group", group.clone());
            ("cert_untrusted", false)
        }
        ErrorCase::CertInvalid { group } => {
            vars.insert("group", group.clone());
            ("cert_invalid", false)
        }
        ErrorCase::Tls13Unsupported => ("tls13_unsupported", false),
        ErrorCase::NetworkRefused => ("network_refused", false),
        ErrorCase::NetworkDns => ("network_dns", false),
        ErrorCase::NetworkTimeout { seconds } => {
            vars.insert("seconds", seconds.to_string());
            ("network_timeout", false)
        }
        ErrorCase::NetworkOther => ("network_other", false),
        ErrorCase::TlsOther => ("tls_other", false),
        ErrorCase::NoAllowedGroup { groups, selected } => {
            vars.insert("groups", groups.clone());
            vars.insert("selected", selected.clone());
            ("no_allowed_group", false)
        }
        ErrorCase::AfterRequestClosed {
            group,
            method,
            body,
        } => {
            vars.insert("group", group.clone());
            vars.insert("method", method.clone());
            vars.insert("bytes", body.to_string());
            ("after_request_closed", false)
        }
        ErrorCase::RedirectNotFollowed {
            status,
            method,
            body,
            location,
        } => {
            vars.insert("status", status.to_string());
            vars.insert("method", method.clone());
            vars.insert("bytes", body.to_string());
            vars.insert("location", location.clone());
            ("redirect_not_followed", false)
        }
        ErrorCase::RedirectToHttp { url, method } => {
            vars.insert("hop", f.hop.to_string());
            vars.insert("url", url.clone());
            vars.insert("method", method.clone());
            vars.insert("hop_lines", hop_lines(&f.hops_before));
            vars.insert("earlier", earlier_list(&f.hops_before));
            ("redirect_to_http", true)
        }
        ErrorCase::TooManyRedirects => {
            vars.insert("hop", f.hop.to_string());
            vars.insert("hop_lines", hop_lines(&f.hops_before));
            vars.insert("earlier", earlier_list(&f.hops_before));
            vars.insert("method", "GET".into());
            ("too_many_redirects", true)
        }
        ErrorCase::HttpStatus {
            status,
            group,
            method,
            body,
        } => {
            vars.insert("status", status.to_string());
            vars.insert("group", group.clone());
            vars.insert("method", method.clone());
            vars.insert("bytes", body.to_string());
            ("http_status", false)
        }
        ErrorCase::Usage { message } => {
            let mut out = format!("{mark} {message}\n");
            if let Some(extra) = &f.extra {
                out.push_str(extra);
                out.push('\n');
            }
            return out;
        }
    };
    let _ = is_redirect_hop;
    let mut out = render_template_with_message(id, vars, &mark);
    if let Some(extra) = &f.extra {
        out.push('\n');
        out.push_str(extra);
    }
    out.push('\n');
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HopJson {
    host: String,
    method: String,
    group: String,
    tls_version: String,
    cipher: String,
    status: u16,
    request_body_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ErrorJson {
    kind: String,
    detail: String,
    bytes_sent: usize,
    hop: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OutputJson {
    url: String,
    final_url: String,
    method: String,
    hops: Vec<HopJson>,
    pq: bool,
    error: Option<ErrorJson>,
}

#[derive(Debug)]
struct CompletedHop {
    json: HopJson,
}

fn write_json_stdout(v: &serde_json::Value) -> std::io::Result<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(
        serde_json::to_string_pretty(v)
            .unwrap_or_else(|_| "{}".into())
            .as_bytes(),
    )?;
    out.write_all(b"\n")?;
    out.flush()
}

fn emit_failure(
    opts: &Options,
    origin_url: &str,
    final_url: &str,
    method: &str,
    hops: &[HopJson],
    pq: bool,
    failure: Failure,
) -> std::process::ExitCode {
    let mut failure = failure;
    if matches!(failure.case, ErrorCase::PqRefused { .. }) && opts.online {
        failure.extra = Some(online_index_note(
            &failure.host,
            Duration::from_secs(opts.connect_timeout.max(1)),
        ));
    }
    let text = render_failure(&failure, opts);
    eprint!("{text}");
    if opts.json {
        let out = OutputJson {
            url: origin_url.to_string(),
            final_url: final_url.to_string(),
            method: method.to_string(),
            hops: hops.to_vec(),
            pq,
            error: Some(ErrorJson {
                kind: failure.kind().to_string(),
                detail: failure.detail(),
                bytes_sent: failure.total_bytes_sent,
                hop: failure.hop,
            }),
        };
        let _ = write_json_stdout(&serde_json::to_value(out).unwrap_or(serde_json::Value::Null));
    }
    std::process::ExitCode::from(failure.exit())
}

fn usage_exit(opts: &Options, message: &str) -> std::process::ExitCode {
    let mark = mark_for(opts.color);
    eprintln!("{mark} {message}");
    eprintln!("try pq-doctor http --help");
    if opts.json {
        let out = OutputJson {
            url: opts.url.clone(),
            final_url: opts.url.clone(),
            method: opts
                .request
                .as_deref()
                .map(|m| m.to_ascii_uppercase())
                .filter(|m| !m.is_empty())
                .unwrap_or_else(|| {
                    if opts.head {
                        "HEAD".into()
                    } else if opts.data.is_some() {
                        "POST".into()
                    } else {
                        "GET".into()
                    }
                }),
            hops: Vec::new(),
            pq: false,
            error: Some(ErrorJson {
                kind: "usage".into(),
                detail: message.to_string(),
                bytes_sent: 0,
                hop: 1,
            }),
        };
        let _ = write_json_stdout(&serde_json::to_value(out).unwrap_or(serde_json::Value::Null));
    }
    std::process::ExitCode::from(1)
}

fn online_index_note(host: &str, timeout: Duration) -> String {
    let fallback = messages().online_fallback.clone();
    let line =
        match crate::push::get_json("https://postquantumindex.org/data/endpoints.json", timeout) {
            Ok(body) => match serde_json::from_slice::<serde_json::Value>(&body) {
                Ok(data) => data
                    .get("results")
                    .and_then(|r| r.as_array())
                    .and_then(|rows| {
                        rows.iter().find_map(|row| {
                            let target = row.get("target").and_then(|t| t.as_str())?;
                            let target_host = Url::parse(target).ok().map(|u| u.host);
                            if target_host.as_deref() == Some(host)
                                || target_host.as_deref()
                                    == Some(host.split(':').next().unwrap_or(host))
                            {
                                let name = row.get("name").and_then(|v| v.as_str()).unwrap_or("");
                                let id = row.get("id").and_then(|v| v.as_str()).unwrap_or("");
                                let verdict =
                                    row.get("verdict").and_then(|v| v.as_str()).unwrap_or("");
                                let detail =
                                    row.get("detail").and_then(|v| v.as_str()).unwrap_or("");
                                Some(format!("{name} ({id}): {verdict} — {detail}"))
                            } else {
                                None
                            }
                        })
                    }),
                Err(_) => None,
            },
            Err(_) => None,
        };
    format!("  {:<9} {}", "index:", line.unwrap_or(fallback))
}

fn alert_code(d: &rustls::AlertDescription) -> u8 {
    use rustls::AlertDescription::*;
    match d {
        CloseNotify => 0,
        UnexpectedMessage => 10,
        BadRecordMac => 20,
        DecryptionFailed => 21,
        RecordOverflow => 22,
        DecompressionFailure => 30,
        HandshakeFailure => 40,
        NoCertificate => 41,
        BadCertificate => 42,
        UnsupportedCertificate => 43,
        CertificateRevoked => 44,
        CertificateExpired => 45,
        CertificateUnknown => 46,
        IllegalParameter => 47,
        UnknownCA => 48,
        AccessDenied => 49,
        DecodeError => 50,
        DecryptError => 51,
        ExportRestriction => 60,
        ProtocolVersion => 70,
        InsufficientSecurity => 71,
        InternalError => 80,
        InappropriateFallback => 86,
        UserCanceled => 90,
        NoRenegotiation => 100,
        MissingExtension => 109,
        UnsupportedExtension => 110,
        CertificateUnobtainable => 111,
        UnrecognisedName => 112,
        BadCertificateStatusResponse => 113,
        BadCertificateHashValue => 114,
        UnknownPSKIdentity => 115,
        CertificateRequired => 116,
        NoApplicationProtocol => 120,
        EncryptedClientHelloRequired => 121,
        _ => 255,
    }
}

fn classify_rustls_error(
    err: &rustls::Error,
    group: Option<String>,
    groups_offered: &str,
) -> ErrorCase {
    use rustls::CertificateError;
    match err {
        rustls::Error::InvalidCertificate(ce) => {
            let group = group.unwrap_or_else(|| "unknown".into());
            match ce {
                CertificateError::NotValidForName
                | CertificateError::NotValidForNameContext { .. } => {
                    ErrorCase::CertNameMismatch { group }
                }
                CertificateError::Expired
                | CertificateError::ExpiredContext { .. }
                | CertificateError::NotValidYet
                | CertificateError::NotValidYetContext { .. }
                | CertificateError::BadEncoding
                | CertificateError::Revoked
                | CertificateError::UnhandledCriticalExtension => ErrorCase::CertInvalid { group },
                CertificateError::UnknownIssuer => ErrorCase::CertUntrusted { group },
                _ => ErrorCase::CertInvalid { group },
            }
        }
        rustls::Error::AlertReceived(desc) => match desc {
            rustls::AlertDescription::ProtocolVersion => ErrorCase::Tls13Unsupported,
            rustls::AlertDescription::HandshakeFailure
            | rustls::AlertDescription::InsufficientSecurity => ErrorCase::PqRefused {
                server: format!("{desc:?} (alert {})", alert_code(desc)),
                groups: groups_offered.to_string(),
            },
            rustls::AlertDescription::NoApplicationProtocol => ErrorCase::TlsOther,
            _ => ErrorCase::TlsOther,
        },
        rustls::Error::PeerIncompatible(pi) => match pi {
            rustls::PeerIncompatible::NoKxGroupsInCommon
            | rustls::PeerIncompatible::NoCipherSuitesInCommon
            | rustls::PeerIncompatible::NamedGroupsExtensionRequired
            | rustls::PeerIncompatible::KeyShareExtensionRequired => ErrorCase::PqRefused {
                server: "no common group".into(),
                groups: groups_offered.to_string(),
            },
            rustls::PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig
            | rustls::PeerIncompatible::ServerDoesNotSupportTls12Or13 => {
                ErrorCase::Tls13Unsupported
            }
            _ => ErrorCase::TlsOther,
        },
        rustls::Error::NoApplicationProtocol => ErrorCase::TlsOther,
        _ => ErrorCase::TlsOther,
    }
}

#[derive(Debug)]
struct HopFailure {
    case: ErrorCase,
    bytes_written: usize,
    host: String,
    pq: bool,
}

impl HopFailure {
    fn before_request(case: ErrorCase, groups_offered: &str, host: &str, method: &str) -> Self {
        let _ = (groups_offered, method);
        HopFailure {
            case,
            bytes_written: 0,
            host: host.to_string(),
            pq: false,
        }
    }
}

fn rustls_error_from_io(err: &std::io::Error) -> Option<&rustls::Error> {
    err.get_ref()?.downcast_ref::<rustls::Error>()
}

fn connect_tcp(
    host: &str,
    port: u16,
    deadline: Instant,
    connect_timeout: Duration,
    groups_offered: &str,
    host_label: &str,
    method: &str,
) -> Result<TcpStream, HopFailure> {
    if let Err(_e) = net::allow_connect(host, port) {
        return Err(HopFailure::before_request(
            ErrorCase::NetworkOther,
            groups_offered,
            host_label,
            method,
        ));
    }
    net::pace();
    let addrs: Vec<SocketAddr> = match net::literal_addrs(host, port) {
        Some(a) => a,
        None => (host, port)
            .to_socket_addrs()
            .map_err(|_| {
                HopFailure::before_request(
                    ErrorCase::NetworkDns,
                    groups_offered,
                    host_label,
                    method,
                )
            })?
            .collect(),
    };
    if addrs.is_empty() {
        return Err(HopFailure::before_request(
            ErrorCase::NetworkDns,
            groups_offered,
            host_label,
            method,
        ));
    }
    let rem = remaining(deadline).unwrap_or(Duration::ZERO);
    if rem.is_zero() {
        return Err(HopFailure::before_request(
            ErrorCase::NetworkTimeout {
                seconds: connect_timeout.as_secs().max(1),
            },
            groups_offered,
            host_label,
            method,
        ));
    }
    let timeout = connect_timeout.min(rem).max(Duration::from_millis(1));
    let mut last = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(sock) => {
                let _ = sock.set_nodelay(true);
                let _ = set_deadline(&sock, deadline);
                return Ok(sock);
            }
            Err(e) => last = Some(e),
        }
    }
    let e = last.unwrap_or_else(|| std::io::Error::other("connection failed"));
    let case = match e.kind() {
        std::io::ErrorKind::ConnectionRefused => ErrorCase::NetworkRefused,
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
            ErrorCase::NetworkTimeout {
                seconds: connect_timeout.as_secs().max(1),
            }
        }
        _ => ErrorCase::NetworkOther,
    };
    Err(HopFailure::before_request(
        case,
        groups_offered,
        host_label,
        method,
    ))
}

/// The verified state. Constructed only after the TLS handshake reached TLS
/// 1.3 with an allowed post-quantum group and rustls verified the
/// certificate against the configured trust anchors.
struct Verified {
    stream: StreamOwned<ClientConnection, TcpStream>,
    group: String,
    cipher: String,
    cert_subject: String,
    cert_signatures: Vec<String>,
    deadline: Instant,
}

impl Verified {
    fn refresh(&self) -> std::io::Result<()> {
        set_deadline(&self.stream.sock, self.deadline)
    }
}

#[derive(Default)]
struct SentCounter {
    total: usize,
    body: usize,
}

struct RequestSent {
    verified: Verified,
    total: usize,
    body: usize,
}

struct RequestWriteFailure {
    total: usize,
    body: usize,
    error: std::io::Error,
}

fn write_counted(
    verified: &mut Verified,
    bytes: &[u8],
    counter: &mut SentCounter,
    is_body: bool,
) -> std::io::Result<()> {
    let mut off = 0;
    while off < bytes.len() {
        verified.refresh()?;
        let n = verified.stream.write(&bytes[off..])?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "could not write request",
            ));
        }
        off += n;
        counter.total += n;
        if is_body {
            counter.body += n;
        }
    }
    Ok(())
}

/// The request writer requires the [`Verified`] state as an argument:
/// callers cannot write request bytes before certificate verification.
fn write_request(
    mut verified: Verified,
    req: &PreparedRequest,
) -> Result<RequestSent, RequestWriteFailure> {
    let mut counter = SentCounter::default();
    let res = (|| -> std::io::Result<()> {
        write_counted(&mut verified, &req.head, &mut counter, false)?;
        write_counted(&mut verified, &req.body, &mut counter, true)?;
        verified.refresh()?;
        verified.stream.flush()?;
        Ok(())
    })();
    match res {
        Ok(()) => Ok(RequestSent {
            total: counter.total,
            body: counter.body,
            verified,
        }),
        Err(error) => Err(RequestWriteFailure {
            total: counter.total,
            body: counter.body,
            error,
        }),
    }
}

/// `pq-doctor http`'s handshake, still before the Verified state: connecting
/// and handshaking are separate states so the request writer can only be
/// called with `Verified`.
struct Connecting {
    sock: TcpStream,
    conn: ClientConnection,
    deadline: Instant,
    host_label: String,
    method: String,
}

impl Connecting {
    fn connect(
        cfg: &Arc<ClientConfig>,
        url: &Url,
        sni_name: &str,
        deadline: Instant,
        connect_timeout: Duration,
        groups_offered: &str,
        method: &str,
    ) -> Result<Connecting, HopFailure> {
        let sock = connect_tcp(
            &url.host,
            url.port,
            deadline,
            connect_timeout,
            groups_offered,
            &url.host_label(),
            method,
        )?;
        let name = ServerName::try_from(sni_name.to_string()).map_err(|_| {
            HopFailure::before_request(
                ErrorCase::NetworkOther,
                groups_offered,
                &url.host_label(),
                method,
            )
        })?;
        let conn = ClientConnection::new(cfg.clone(), name).map_err(|_| {
            HopFailure::before_request(
                ErrorCase::TlsOther,
                groups_offered,
                &url.host_label(),
                method,
            )
        })?;
        Ok(Connecting {
            sock,
            conn,
            deadline,
            host_label: url.host_label(),
            method: method.to_string(),
        })
    }

    fn handshake(
        mut self,
        allowed_names: &[String],
        groups_offered: &str,
        timeout_secs: u64,
    ) -> Result<Verified, HopFailure> {
        let deadline = self.deadline;
        let host_label = self.host_label.clone();
        let method = self.method.clone();
        let offered = groups_offered.to_string();
        while self.conn.is_handshaking() {
            if set_deadline(&self.sock, deadline).is_err() {
                return Err(HopFailure::before_request(
                    ErrorCase::NetworkTimeout {
                        seconds: timeout_secs,
                    },
                    &offered,
                    &host_label,
                    &method,
                ));
            }
            if let Err(e) = self
                .conn
                .complete_io(&mut crate::tls::NoIntr(&mut self.sock))
            {
                let group = self
                    .conn
                    .negotiated_key_exchange_group()
                    .map(|g| crate::tls::group_name(u16::from(g.name())));
                if let Some(re) = rustls_error_from_io(&e) {
                    let case = classify_rustls_error(re, group, &offered);
                    let pq = matches!(
                        case,
                        ErrorCase::CertNameMismatch { .. }
                            | ErrorCase::CertUntrusted { .. }
                            | ErrorCase::CertInvalid { .. }
                    );
                    return Err(HopFailure {
                        case,
                        bytes_written: 0,
                        host: host_label,
                        pq,
                    });
                }
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) {
                    return Err(HopFailure::before_request(
                        ErrorCase::NetworkTimeout {
                            seconds: timeout_secs,
                        },
                        &offered,
                        &host_label,
                        &method,
                    ));
                }
                // TLS 1.3 with only PQ groups offered: a peer that closes the
                // connection without an alert has no common signature group.
                let case = if matches!(
                    e.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::BrokenPipe
                ) {
                    ErrorCase::PqRefused {
                        server: "no common group".into(),
                        groups: offered.clone(),
                    }
                } else {
                    ErrorCase::TlsOther
                };
                return Err(HopFailure::before_request(
                    case,
                    &offered,
                    &host_label,
                    &method,
                ));
            }
        }
        let group = self
            .conn
            .negotiated_key_exchange_group()
            .map(|g| crate::tls::group_name(u16::from(g.name())));
        let Some(group_name) = group else {
            return Err(HopFailure::before_request(
                ErrorCase::NoAllowedGroup {
                    groups: offered.clone(),
                    selected: "none".into(),
                },
                &offered,
                &host_label,
                &method,
            ));
        };
        if self.conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
            return Err(HopFailure::before_request(
                ErrorCase::Tls13Unsupported,
                &offered,
                &host_label,
                &method,
            ));
        }
        if !allowed_names.iter().any(|n| n == &group_name) {
            return Err(HopFailure::before_request(
                ErrorCase::NoAllowedGroup {
                    groups: offered.clone(),
                    selected: group_name,
                },
                &offered,
                &host_label,
                &method,
            ));
        }
        let cipher = self
            .conn
            .negotiated_cipher_suite()
            .map(|c| format!("{:?}", c.suite()))
            .unwrap_or_else(|| "unknown".into());
        let certs: Vec<CertificateDer<'static>> = self
            .conn
            .peer_certificates()
            .map(|c| c.to_vec())
            .unwrap_or_default();
        let cert_subject = certs
            .first()
            .and_then(|c| crate::cert::parse(c))
            .map(|c| c.subject)
            .unwrap_or_else(|| "unknown".into());
        let cert_signatures: Vec<String> = certs
            .iter()
            .filter_map(|c| crate::cert::parse(c))
            .map(|c| c.signature_algorithm)
            .collect();
        let stream = StreamOwned::new(self.conn, self.sock);
        Ok(Verified {
            stream,
            group: group_name,
            cipher,
            cert_subject,
            cert_signatures,
            deadline,
        })
    }
}

#[derive(Debug)]
struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Response {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

struct RespReader<'a> {
    verified: &'a mut Verified,
    buf: Vec<u8>,
}

impl<'a> RespReader<'a> {
    fn new(verified: &'a mut Verified) -> Self {
        RespReader {
            verified,
            buf: Vec::new(),
        }
    }

    fn read_more(&mut self) -> std::io::Result<bool> {
        self.verified.refresh()?;
        let mut chunk = [0u8; 8192];
        let n = self.verified.stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(false);
        }
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(true)
    }

    fn take_prefix(&mut self, n: usize) -> Vec<u8> {
        let tail = self.buf.split_off(n);
        std::mem::replace(&mut self.buf, tail)
    }

    fn find(&self, needle: &[u8]) -> Option<usize> {
        self.buf.windows(needle.len()).position(|w| w == needle)
    }

    fn read_head(&mut self) -> std::io::Result<String> {
        loop {
            if let Some(i) = self.find(b"\r\n\r\n") {
                let bytes = self.take_prefix(i + 4);
                return Ok(String::from_utf8_lossy(&bytes).into_owned());
            }
            if self.buf.len() > 64 * 1024 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "response headers too large",
                ));
            }
            if !self.read_more()? {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "server closed without a response",
                ));
            }
        }
    }

    fn read_exact(&mut self, n: usize) -> std::io::Result<Vec<u8>> {
        while self.buf.len() < n {
            if !self.read_more()? {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "server closed while reading the response",
                ));
            }
        }
        Ok(self.take_prefix(n))
    }

    fn read_line(&mut self) -> std::io::Result<String> {
        loop {
            if let Some(i) = self.find(b"\r\n") {
                let bytes = self.take_prefix(i + 2);
                return Ok(String::from_utf8_lossy(&bytes[..i]).into_owned());
            }
            if self.buf.len() > 1024 * 1024 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "chunk line too long",
                ));
            }
            if !self.read_more()? {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "server closed while reading the response",
                ));
            }
        }
    }

    fn read_to_eof(&mut self) -> std::io::Result<Vec<u8>> {
        while self.read_more()? {}
        Ok(std::mem::take(&mut self.buf))
    }

    fn read_chunked(&mut self) -> std::io::Result<Vec<u8>> {
        let mut body = Vec::new();
        loop {
            let line = self.read_line()?;
            let hex = line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(hex, 16).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "bad chunk size")
            })?;
            if size == 0 {
                loop {
                    if self.read_line()?.is_empty() {
                        break;
                    }
                }
                break;
            }
            let chunk = self.read_exact(size)?;
            body.extend_from_slice(&chunk);
            let crlf = self.read_exact(2)?;
            if crlf != b"\r\n" {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "bad chunk terminator",
                ));
            }
        }
        Ok(body)
    }
}

fn read_response(
    verified: &mut Verified,
    method: &str,
    verbose: bool,
) -> std::io::Result<Response> {
    let mut reader = RespReader::new(verified);
    let head = reader.read_head()?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.splitn(3, ' ');
    let proto = parts.next().unwrap_or("");
    let code = parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/1.") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not an HTTP/1.1 response",
        ));
    }
    let status: u16 = code
        .parse()
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad HTTP status"))?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    let no_body = method.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304;
    let body = if no_body {
        Vec::new()
    } else if headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    }) {
        reader.read_chunked()?
    } else if let Some(len) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
    {
        reader.read_exact(len)?
    } else {
        reader.read_to_eof()?
    };
    if verbose {
        for (k, v) in &headers {
            eprintln!("response header: {k}: {v}");
        }
    }
    Ok(Response {
        status,
        headers,
        body,
    })
}

fn redact_header_value(name: &str, value: &str) -> String {
    if name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("cookie")
        || name.eq_ignore_ascii_case("proxy-authorization")
    {
        "<redacted>".into()
    } else {
        value.to_string()
    }
}

#[derive(Debug)]
struct HopOutcome {
    response: Response,
    group: String,
    cipher: String,
    host: String,
    host_label: String,
    bytes_total: usize,
    body_bytes: usize,
}

#[allow(clippy::too_many_arguments)]
fn execute_hop(
    opts: &Options,
    resolved: &Resolved,
    url: &Url,
    method: &str,
    body: Option<&[u8]>,
    user_headers: &[(String, String)],
    deadline: Instant,
    groups_offered: &str,
) -> Result<HopOutcome, HopFailure> {
    let host_label = url.host_label();
    let connecting = Connecting::connect(
        &resolved.cfg,
        url,
        &resolved.sni_name,
        deadline,
        resolved.connect_timeout,
        groups_offered,
        method,
    )?;
    let verified = connecting.handshake(
        &resolved.group_names,
        groups_offered,
        resolved.max_time.as_secs().max(1),
    )?;
    // From here on every branch either reaches Verified and writes through
    // write_request, or returns before any request byte exists.
    if opts.verbose {
        eprintln!("offered groups: {groups_offered}");
        eprintln!("selected group: {}", verified.group);
        eprintln!("certificate subject: {}", verified.cert_subject);
        eprintln!(
            "certificate signature algorithms: {}",
            if verified.cert_signatures.is_empty() {
                "none".to_string()
            } else {
                verified.cert_signatures.join(", ")
            }
        );
    }
    let req = prepare_request(url, method, body, user_headers);
    if opts.verbose {
        eprintln!("request: {}", req.request_line);
        for h in &req.headers {
            eprintln!(
                "request header: {}: {}",
                h.name,
                redact_header_value(&h.name, &h.value)
            );
        }
    }
    let group = verified.group.clone();
    let cipher = verified.cipher.clone();
    let sent = match write_request(verified, &req) {
        Ok(s) => s,
        Err(e) => {
            let pq = true;
            let case = if e.total == 0 {
                if matches!(
                    e.error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) {
                    ErrorCase::NetworkTimeout {
                        seconds: resolved.max_time.as_secs().max(1),
                    }
                } else {
                    ErrorCase::NetworkOther
                }
            } else {
                ErrorCase::AfterRequestClosed {
                    group: group.clone(),
                    method: method.to_string(),
                    body: e.body,
                }
            };
            return Err(HopFailure {
                case,
                bytes_written: e.total,
                host: host_label,
                pq,
            });
        }
    };
    let mut verified = sent.verified;
    let response = match read_response(&mut verified, method, opts.verbose) {
        Ok(r) => r,
        Err(_) => {
            return Err(HopFailure {
                case: ErrorCase::AfterRequestClosed {
                    group: group.clone(),
                    method: method.to_string(),
                    body: sent.body,
                },
                bytes_written: sent.total,
                host: host_label,
                pq: true,
            });
        }
    };
    if method.eq_ignore_ascii_case("OPTIONS") && opts.verbose {
        if let Some(allow) = response.header("allow") {
            eprintln!("allow: {allow}");
        }
    }
    Ok(HopOutcome {
        response,
        group,
        cipher,
        host: url.host.clone(),
        host_label,
        bytes_total: sent.total,
        body_bytes: sent.body,
    })
}

fn output_body(opts: &Options, body: &[u8]) -> Result<(), String> {
    if let Some(path) = &opts.output {
        std::fs::write(path, body).map_err(|e| format!("writing {}: {e}", path.display()))?;
        return Ok(());
    }
    let mut out = std::io::stdout().lock();
    match out.write_all(body).and_then(|()| out.flush()) {
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        other => other.map_err(|e| format!("writing stdout: {e}")),
    }
}

/// Run `pq-doctor http`. The command handles its own failure output because
/// its exact messages and exit codes are part of its contract.
pub fn run(opts: &Options) -> std::process::ExitCode {
    net::set_purpose(Why::Target("http"));
    let resolved = match validate(opts) {
        Ok(r) => r,
        Err(message) => return usage_exit(opts, &message),
    };
    let deadline = Instant::now() + resolved.max_time;
    let groups_offered = resolved.group_names.join(", ");
    let mut current_url = resolved.url.clone();
    let method0 = resolved.method.clone();
    let mut method = method0.clone();
    let mut body = resolved.body.clone();
    let mut user_headers = resolved.headers.clone();
    let mut hops: Vec<CompletedHop> = Vec::new();
    let mut total_bytes = 0usize;
    let mut hop_index = 1usize;
    let origin_url = resolved.origin_url.clone();

    loop {
        let attempt = execute_hop(
            opts,
            &resolved,
            &current_url,
            &method,
            body.as_deref(),
            &user_headers,
            deadline,
            &groups_offered,
        );
        match attempt {
            Err(e) => {
                let case = match e.case {
                    ErrorCase::PqRefused { server, groups } => ErrorCase::PqRefused {
                        server,
                        groups: if groups.is_empty() {
                            groups_offered.clone()
                        } else {
                            groups
                        },
                    },
                    other => other,
                };
                let failure = Failure {
                    case,
                    host: e.host,
                    hop: hop_index,
                    hops_before: hops.iter().map(|h| h.json.clone()).collect(),
                    total_bytes_sent: total_bytes + e.bytes_written,
                    extra: None,
                };
                return emit_failure(
                    opts,
                    &origin_url,
                    &current_url.display(),
                    &method,
                    &hops.iter().map(|h| h.json.clone()).collect::<Vec<_>>(),
                    e.pq,
                    failure,
                );
            }
            Ok(out) => {
                let status = out.response.status;
                let is_redirect = matches!(status, 301 | 302 | 303 | 307 | 308);
                let location = out.response.header("location").map(str::to_string);
                if let (true, true, Some(location)) = (opts.location, is_redirect, location) {
                    if matches!(status, 301 | 302) && !matches!(method.as_str(), "GET" | "HEAD") {
                        let failure = Failure {
                            case: ErrorCase::RedirectNotFollowed {
                                status,
                                method: method.clone(),
                                body: out.body_bytes,
                                location: location.clone(),
                            },
                            host: out.host_label.clone(),
                            hop: hop_index,
                            hops_before: hops.iter().map(|h| h.json.clone()).collect(),
                            total_bytes_sent: total_bytes + out.bytes_total,
                            extra: None,
                        };
                        return emit_failure(
                            opts,
                            &origin_url,
                            &current_url.display(),
                            &method,
                            &hops.iter().map(|h| h.json.clone()).collect::<Vec<_>>(),
                            true,
                            failure,
                        );
                    }
                    let next = match resolve_location(&current_url, &location) {
                        Ok(u) => u,
                        Err(msg) => {
                            let failure = Failure {
                                case: ErrorCase::Usage { message: msg },
                                host: out.host_label.clone(),
                                hop: hop_index + 1,
                                hops_before: hops.iter().map(|h| h.json.clone()).collect(),
                                total_bytes_sent: total_bytes + out.bytes_total,
                                extra: None,
                            };
                            return emit_failure(
                                opts,
                                &origin_url,
                                &current_url.display(),
                                &method,
                                &hops.iter().map(|h| h.json.clone()).collect::<Vec<_>>(),
                                true,
                                failure,
                            );
                        }
                    };
                    let hop_json = HopJson {
                        host: out.host.clone(),
                        method: method.clone(),
                        group: out.group.clone(),
                        tls_version: "TLS 1.3".into(),
                        cipher: out.cipher.clone(),
                        status,
                        request_body_bytes: body.as_ref().map(|b| b.len()).unwrap_or(0),
                    };
                    let completed = CompletedHop {
                        json: hop_json.clone(),
                    };
                    let previous_bytes = total_bytes;
                    if !next.https {
                        hops.push(completed);
                        total_bytes += out.bytes_total;
                        let failure = Failure {
                            case: ErrorCase::RedirectToHttp {
                                url: next.display(),
                                method: hops
                                    .last()
                                    .map(|h| h.json.method.clone())
                                    .unwrap_or_else(|| method.clone()),
                            },
                            host: next.host_label(),
                            hop: hop_index + 1,
                            hops_before: hops.iter().map(|h| h.json.clone()).collect(),
                            total_bytes_sent: total_bytes,
                            extra: None,
                        };
                        return emit_failure(
                            opts,
                            &origin_url,
                            &current_url.display(),
                            &method,
                            &hops.iter().map(|h| h.json.clone()).collect::<Vec<_>>(),
                            false,
                            failure,
                        );
                    }
                    if hop_index >= 10 {
                        hops.push(completed);
                        total_bytes += out.bytes_total;
                        let failure = Failure {
                            case: ErrorCase::TooManyRedirects,
                            host: out.host_label.clone(),
                            hop: hop_index + 1,
                            hops_before: hops.iter().map(|h| h.json.clone()).collect(),
                            total_bytes_sent: total_bytes,
                            extra: None,
                        };
                        return emit_failure(
                            opts,
                            &origin_url,
                            &current_url.display(),
                            &method,
                            &hops.iter().map(|h| h.json.clone()).collect::<Vec<_>>(),
                            true,
                            failure,
                        );
                    }
                    hops.push(completed);
                    total_bytes = previous_bytes + out.bytes_total;
                    let old_origin = (
                        current_url.https,
                        current_url.host.to_ascii_lowercase(),
                        current_url.port,
                    );
                    let new_origin = (next.https, next.host.to_ascii_lowercase(), next.port);
                    if old_origin != new_origin {
                        user_headers.retain(|(name, _)| {
                            !name.eq_ignore_ascii_case("authorization")
                                && !name.eq_ignore_ascii_case("cookie")
                                && !name.eq_ignore_ascii_case("proxy-authorization")
                        });
                    }
                    match status {
                        303 => {
                            method = "GET".into();
                            body = None;
                        }
                        301 | 302 => {
                            body = None;
                        }
                        _ => {}
                    }
                    current_url = next;
                    hop_index += 1;
                    continue;
                }
                let hop_json = HopJson {
                    host: out.host.clone(),
                    method: method.clone(),
                    group: out.group.clone(),
                    tls_version: "TLS 1.3".into(),
                    cipher: out.cipher.clone(),
                    status,
                    request_body_bytes: body.as_ref().map(|b| b.len()).unwrap_or(0),
                };
                if opts.fail && status >= 400 {
                    let all_bytes = total_bytes + out.bytes_total;
                    let failure = Failure {
                        case: ErrorCase::HttpStatus {
                            status,
                            group: out.group.clone(),
                            method: method.clone(),
                            body: out.body_bytes,
                        },
                        host: out.host_label.clone(),
                        hop: hop_index,
                        hops_before: hops.iter().map(|h| h.json.clone()).collect(),
                        total_bytes_sent: all_bytes,
                        extra: None,
                    };
                    return emit_failure(
                        opts,
                        &origin_url,
                        &current_url.display(),
                        &method,
                        &hops.iter().map(|h| h.json.clone()).collect::<Vec<_>>(),
                        true,
                        failure,
                    );
                }
                hops.push(CompletedHop { json: hop_json });
                if opts.verbose {
                    eprintln!("summary:");
                }
                eprintln!(
                    "pq: {} · TLS 1.3 · {} · {} {} · {}",
                    out.group, out.cipher, method, status, out.host_label
                );
                if opts.json {
                    let doc = OutputJson {
                        url: origin_url.clone(),
                        final_url: current_url.display(),
                        method: method.clone(),
                        hops: hops.iter().map(|h| h.json.clone()).collect(),
                        pq: true,
                        error: None,
                    };
                    if write_json_stdout(
                        &serde_json::to_value(doc).unwrap_or(serde_json::Value::Null),
                    )
                    .is_err()
                    {
                        return std::process::ExitCode::from(1);
                    }
                } else if let Err(err) = output_body(opts, &out.response.body) {
                    eprintln!("error: {}: {}", out.host_label, err);
                    return std::process::ExitCode::from(1);
                }
                return std::process::ExitCode::SUCCESS;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_parsing_and_redirects() {
        let u = Url::parse("example.com/a?b=1#frag").unwrap();
        assert_eq!(u.display(), "https://example.com/a?b=1");
        assert_eq!(u.host_label(), "example.com");
        let h = Url::parse("http://example.com/").unwrap();
        assert!(!h.https);
        let base = Url::parse("https://example.com/a/b").unwrap();
        let next = resolve_location(&base, "c").unwrap();
        assert_eq!(next.display(), "https://example.com/a/c");
        let next = resolve_location(&base, "http://plain.example/").unwrap();
        assert!(!next.https);
    }

    #[test]
    fn headers_reject_newlines_and_groups_are_pq_only() {
        assert!(parse_header("X-A: b\nc").is_err());
        let opts = Options {
            url: "http://example.com/".into(),
            request: None,
            head: false,
            data: None,
            headers: vec![],
            location: false,
            groups: None,
            cacert: None,
            sni: None,
            connect_timeout: 10,
            max_time: 60,
            fail: false,
            json: false,
            output: None,
            verbose: false,
            color: ColorChoice::Never,
            online: false,
        };
        assert_eq!(
            validate(&opts).unwrap_err(),
            "pq-doctor http only speaks HTTPS"
        );
        let mut bad = opts.clone();
        bad.url = "https://example.com/".into();
        bad.groups = Some("X25519".into());
        assert!(validate(&bad)
            .unwrap_err()
            .contains("http only accepts post-quantum groups"));
    }
}
