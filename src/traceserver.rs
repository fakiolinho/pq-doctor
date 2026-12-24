//! `pq-doctor trace-server`: a small HTTPS endpoint for internal networks
//! that answers `GET /cdn-cgi/trace` the way Cloudflare's does, with
//! `kex=<the group this connection negotiated>`, so the outbound checks
//! (`scan --trace-url`) work where pq.cloudflareresearch.com can't be
//! reached. It is the only part of pq-doctor that listens, and only on the
//! address it is given. It offers X25519MLKEM768 first, then the classical
//! groups, so a client's `kex=` shows what that client can do.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};

pub const PATH: &str = "/cdn-cgi/trace";

/// At most this many connections at once; more are closed straight away.
const MAX_CONNECTIONS: usize = 64;
/// A client gets this long to finish its handshake and send its request.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(10);
/// The most of a request it reads (the request line and headers).
const MAX_REQUEST: usize = 8 * 1024;

pub struct Options {
    pub listen: SocketAddr,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    /// Extra names (DNS names or IPs) for a generated certificate.
    pub names: Vec<String>,
    /// Write a generated certificate (PEM) here instead of printing it.
    pub cert_out: Option<PathBuf>,
}

/// A certificate chain and its key.
pub struct Identity {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
    /// The PEM of a generated certificate, to hand to clients.
    pub generated_pem: Option<String>,
}

/// The names a generated certificate covers: localhost, the loopback
/// addresses, the listen address (unless it is 0.0.0.0 or ::) and `extra`.
pub fn cert_names(listen: &SocketAddr, extra: &[String]) -> Vec<String> {
    let mut v = vec!["localhost".to_string(), "127.0.0.1".into(), "::1".into()];
    if !listen.ip().is_unspecified() {
        v.push(listen.ip().to_string());
    }
    v.extend(extra.iter().cloned());
    let mut seen = std::collections::HashSet::new();
    v.retain(|n| seen.insert(n.clone()));
    v
}

/// Load `--cert`/`--key`, or generate a self-signed certificate.
pub fn identity(opts: &Options) -> Result<Identity> {
    match (&opts.cert, &opts.key) {
        (Some(c), Some(k)) => {
            let chain = CertificateDer::pem_file_iter(c)
                .with_context(|| format!("reading {}", c.display()))?
                .collect::<Result<Vec<_>, _>>()
                .with_context(|| format!("parsing {}", c.display()))?;
            if chain.is_empty() {
                bail!("{} holds no certificate", c.display());
            }
            let key = PrivateKeyDer::from_pem_file(k)
                .with_context(|| format!("reading the private key in {}", k.display()))?;
            Ok(Identity {
                chain,
                key,
                generated_pem: None,
            })
        }
        (None, None) => {
            let names = cert_names(&opts.listen, &opts.names);
            let made = rcgen::generate_simple_self_signed(names)
                .context("generating a self-signed certificate")?;
            Ok(Identity {
                chain: vec![CertificateDer::from(made.cert.der().to_vec())],
                key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    made.signing_key.serialize_der(),
                )),
                generated_pem: Some(made.cert.pem()),
            })
        }
        _ => {
            bail!("give both --cert and --key, or neither (a self-signed certificate is generated)")
        }
    }
}

/// The server's TLS config: TLS 1.3 and 1.2, X25519MLKEM768 first.
pub fn config(id: Identity) -> Result<Arc<ServerConfig>> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ];
    let cfg = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .context("building the TLS config")?
        .with_no_client_auth()
        .with_single_cert(id.chain, id.key)
        .context("the certificate and key don't match, or the key type isn't supported")?;
    Ok(Arc::new(cfg))
}

/// SHA-256 of a DER certificate, as `AB:CD:...`.
pub fn fingerprint(der: &[u8]) -> String {
    ::aws_lc_rs::digest::digest(&::aws_lc_rs::digest::SHA256, der)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// What one request learned about its connection.
#[derive(Debug, Default)]
pub struct Seen {
    pub kex: String,
    pub tls: String,
    pub sni: Option<String>,
    pub host: Option<String>,
    pub ip: String,
    pub user_agent: Option<String>,
    pub http: String,
}

/// Cloudflare's trace format: `key=value` lines. pq-doctor's outbound
/// checks read `kex=`; the rest is there for people and other tools.
pub fn trace_body(s: &Seen, now_ms: u128) -> String {
    let mut lines = vec![
        "fl=pq-doctor-trace-server".to_string(),
        format!("h={}", s.host.as_deref().or(s.sni.as_deref()).unwrap_or("")),
        format!("ip={}", s.ip),
        format!("ts={}.{:03}", now_ms / 1000, now_ms % 1000),
        "visit_scheme=https".into(),
        format!("uag={}", s.user_agent.as_deref().unwrap_or("")),
        "colo=self-hosted".into(),
        format!("http={}", s.http),
        format!("tls={}", s.tls),
        format!("sni={}", if s.sni.is_some() { "plaintext" } else { "off" }),
        format!("kex={}", s.kex),
    ];
    lines.push(String::new());
    lines.join("\n")
}

fn tls_name(v: Option<rustls::ProtocolVersion>) -> String {
    match v {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLSv1.3".into(),
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLSv1.2".into(),
        Some(other) => format!("{other:?}"),
        None => "unknown".into(),
    }
}

/// Header value, case-insensitive name.
fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// Strip anything that could break a `key=value` line.
fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(256).collect()
}

/// One connection: handshake, one request, one answer, close.
fn serve(mut sock: TcpStream, cfg: Arc<ServerConfig>) -> Result<String> {
    sock.set_read_timeout(Some(CLIENT_TIMEOUT))?;
    sock.set_write_timeout(Some(CLIENT_TIMEOUT))?;
    let peer = sock.peer_addr()?;
    let mut conn = ServerConnection::new(cfg)?;
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tls.read(&mut chunk)?;
        if n == 0 {
            bail!("closed before a full request");
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_REQUEST {
            bail!("request too large");
        }
    }
    let head = String::from_utf8_lossy(&buf).into_owned();
    let mut parts = head.lines().next().unwrap_or("").split_whitespace();
    let (method, target, version) = (
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
        parts.next().unwrap_or("HTTP/1.0"),
    );
    let path = clean(target.split(['?', '#']).next().unwrap_or(""));
    let method = clean(method);
    let seen = Seen {
        kex: tls
            .conn
            .negotiated_key_exchange_group()
            .map(|g| crate::tls::group_name(u16::from(g.name())))
            .unwrap_or_else(|| "unknown".into()),
        tls: tls_name(tls.conn.protocol_version()),
        sni: tls.conn.server_name().map(clean),
        host: header(&head, "host").map(clean),
        ip: peer.ip().to_string(),
        user_agent: header(&head, "user-agent").map(clean),
        http: clean(&version.to_ascii_lowercase()),
    };
    let (status, body) = match (method.as_str(), path.as_str()) {
        ("GET" | "HEAD", PATH) => {
            let ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0);
            ("200 OK", trace_body(&seen, ms))
        }
        ("GET" | "HEAD", _) => ("404 Not Found", format!("only {PATH} is served here\n")),
        _ => ("405 Method Not Allowed", "GET only\n".to_string()),
    };
    let mut resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    if method != "HEAD" {
        resp.push_str(&body);
    }
    tls.write_all(resp.as_bytes())?;
    tls.flush()?;
    tls.conn.send_close_notify();
    let _ = tls.conn.complete_io(tls.sock);
    Ok(format!(
        "{} {method} {path} -> {} (kex={}, {})",
        peer.ip(),
        &status[..3],
        seen.kex,
        seen.tls
    ))
}

/// Accept connections until the process is stopped. Each runs on a thread
/// of its own; `log` gets a line per request.
pub fn serve_forever(
    listener: TcpListener,
    cfg: Arc<ServerConfig>,
    log: impl Fn(&str) + Send + Sync + 'static,
) {
    let active = Arc::new(AtomicUsize::new(0));
    let log = Arc::new(log);
    for stream in listener.incoming() {
        let Ok(sock) = stream else { continue };
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let (cfg, active, log) = (cfg.clone(), active.clone(), log.clone());
        std::thread::spawn(move || {
            match serve(sock, cfg) {
                Ok(line) => log(&line),
                Err(e) => log(&format!("connection dropped: {e:#}")),
            }
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

/// `pq-doctor trace-server`.
pub fn run(
    opts: &Options,
    write_file: impl Fn(&std::path::Path, &[u8]) -> Result<()>,
) -> Result<()> {
    let id = identity(opts)?;
    let leaf = id.chain[0].clone();
    let generated = id.generated_pem.clone();
    let cfg = config(id)?;
    let listener =
        TcpListener::bind(opts.listen).with_context(|| format!("listening on {}", opts.listen))?;
    let addr = listener.local_addr()?;
    let host = match addr.ip() {
        ip if ip.is_unspecified() => "<this host's address>".to_string(),
        ip => crate::net::endpoint(&ip.to_string(), addr.port()),
    };
    let url = if addr.ip().is_unspecified() {
        format!("https://{host}:{}{PATH}", addr.port())
    } else {
        format!("https://{host}{PATH}")
    };
    eprintln!("pq-doctor trace-server: listening on {addr} (Ctrl-C stops it)");
    eprintln!("  Trace URL: {url}");
    eprintln!("  Certificate SHA-256: {}", fingerprint(&leaf));
    if let Some(pem) = generated {
        let names = cert_names(&opts.listen, &opts.names).join(", ");
        match &opts.cert_out {
            Some(p) => {
                write_file(p, pem.as_bytes())?;
                eprintln!(
                    "  Self-signed certificate for {names} written to {}.",
                    p.display()
                );
            }
            None => {
                eprintln!("  Self-signed certificate for {names} (save it to a file; --cert-out writes it):");
                print!("{pem}");
                let _ = std::io::stdout().flush();
            }
        }
        eprintln!("  Clients must trust it for the outbound checks to work: add it to the system trust store, or");
        eprintln!("  run the scan with SSL_CERT_FILE=<that file> (and NODE_EXTRA_CA_CERTS=<that file> for Node.js).");
        eprintln!("  For a server other machines use, prefer --cert/--key from your internal CA.");
    }
    eprintln!("  On each client: pq-doctor scan --trace-url {url}");
    serve_forever(listener, cfg, |line| eprintln!("{line}"));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{ClientConfig, ClientConnection, RootCertStore};

    fn start(names: &[String]) -> (u16, CertificateDer<'static>) {
        let opts = Options {
            listen: "127.0.0.1:0".parse().unwrap(),
            cert: None,
            key: None,
            names: names.to_vec(),
            cert_out: None,
        };
        let id = identity(&opts).unwrap();
        assert!(id
            .generated_pem
            .as_deref()
            .unwrap()
            .contains("BEGIN CERTIFICATE"));
        let leaf = id.chain[0].clone();
        let cfg = config(id).unwrap();
        let listener = TcpListener::bind(opts.listen).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || serve_forever(listener, cfg, |_| {}));
        (port, leaf)
    }

    /// A verified HTTPS GET with only `groups` offered.
    fn get(
        port: u16,
        root: &CertificateDer<'static>,
        groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
        path: &str,
    ) -> String {
        let mut roots = RootCertStore::empty();
        roots.add(root.clone()).unwrap();
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = groups;
        let cfg = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut conn =
            ClientConnection::new(Arc::new(cfg), "localhost".try_into().unwrap()).unwrap();
        let mut sock = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let mut tls = rustls::Stream::new(&mut conn, &mut sock);
        write!(
            tls,
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: test\r\n\r\n"
        )
        .unwrap();
        let mut out = String::new();
        let _ = tls.read_to_string(&mut out);
        out
    }

    #[test]
    fn answers_like_cloudflare() {
        let (port, root) = start(&[]);
        let pq = get(
            port,
            &root,
            vec![kx_group::X25519MLKEM768, kx_group::X25519],
            "/cdn-cgi/trace",
        );
        assert!(pq.starts_with("HTTP/1.1 200 OK"), "{pq}");
        let body = pq.split("\r\n\r\n").nth(1).unwrap();
        // What the outbound checks read.
        assert_eq!(
            crate::host::trace_kex(body).as_deref(),
            Some("X25519MLKEM768")
        );
        assert!(body.contains("tls=TLSv1.3\n"));
        assert!(body.contains("uag=test\n"));
        assert!(body.contains("http=http/1.1\n"));
        let f = crate::host::outbound_finding("curl outbound", None, Some(body));
        assert_eq!(f.status, crate::report::Status::Pq);

        let classical = get(port, &root, vec![kx_group::X25519], "/cdn-cgi/trace?x=1");
        let body = classical.split("\r\n\r\n").nth(1).unwrap();
        assert_eq!(crate::host::trace_kex(body).as_deref(), Some("X25519"));
        let f = crate::host::outbound_finding("curl outbound", None, Some(body));
        assert_eq!(f.status, crate::report::Status::NotPq);

        let other = get(port, &root, vec![kx_group::X25519], "/");
        assert!(other.starts_with("HTTP/1.1 404"), "{other}");
    }

    #[test]
    fn names_and_fingerprints() {
        let n = cert_names(&"0.0.0.0:8443".parse().unwrap(), &["trace.internal".into()]);
        assert_eq!(n, ["localhost", "127.0.0.1", "::1", "trace.internal"]);
        let n = cert_names(&"10.0.0.7:8443".parse().unwrap(), &["127.0.0.1".into()]);
        assert_eq!(n, ["localhost", "127.0.0.1", "::1", "10.0.0.7"]);
        assert_eq!(fingerprint(b"").len(), 32 * 3 - 1);
        let s = Seen {
            kex: "X25519MLKEM768".into(),
            tls: "TLSv1.3".into(),
            sni: Some("localhost".into()),
            ip: "127.0.0.1".into(),
            http: "http/1.1".into(),
            ..Default::default()
        };
        let body = trace_body(&s, 1_700_000_000_123);
        assert!(body.contains("ts=1700000000.123\n"));
        assert!(body.contains("h=localhost\n"));
        assert!(body.ends_with("kex=X25519MLKEM768\n"));
        assert_eq!(clean("a\r\nb"), "ab");
    }

    #[test]
    fn cert_and_key_go_together() {
        let opts = Options {
            listen: "127.0.0.1:0".parse().unwrap(),
            cert: Some("/nonexistent.pem".into()),
            key: None,
            names: vec![],
            cert_out: None,
        };
        assert!(identity(&opts).is_err());
    }
}
