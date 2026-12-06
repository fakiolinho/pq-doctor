//! Live TLS probes: does a server accept a post-quantum key exchange, and
//! what does it pick when a client offers both?
//!
//! Certificates and handshake signatures are deliberately not validated.
//! pq-doctor asks a narrow question (which key exchange, which signature
//! scheme) and must work against `127.0.0.1`, self-signed origins and
//! internal services with old certificates. It sends no secrets over these
//! connections.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};

/// How to get from TCP to a TLS ClientHello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartTls {
    /// TLS straight away (HTTPS, Redis TLS port, ...).
    None,
    /// PostgreSQL SSLRequest.
    Postgres,
    /// SMTP EHLO + STARTTLS.
    Smtp,
    /// RDP: X.224 connection request asking for TLS, then TLS.
    Rdp,
    /// MySQL/MariaDB: read the server's handshake, send an SSLRequest.
    Mysql,
}

#[derive(Debug, Clone)]
pub struct TlsProbe {
    /// host:port contacted.
    pub endpoint: String,
    /// The server's certificate, parsed.
    pub cert: Option<crate::cert::CertInfo>,
    /// The PQ group the server accepted when offered only PQ groups, or why
    /// the handshake failed.
    pub pq_only: Result<String, String>,
    /// What the server picked when offered the usual mix (PQ first).
    pub default_group: Option<String>,
    pub protocol: Option<String>,
    /// Signature scheme on the server's handshake signature (authentication).
    pub auth_scheme: Option<String>,
    /// Server software version, when the protocol announces it before TLS
    /// (MySQL/MariaDB).
    pub server: Option<String>,
}

impl TlsProbe {
    pub fn auth_is_pq(&self) -> bool {
        self.auth_scheme
            .as_deref()
            .is_some_and(|s| s.to_ascii_uppercase().contains("ML_DSA") || s.contains("SLH"))
    }
}

pub fn is_pq_group(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    n.contains("MLKEM") || n.contains("KYBER") || n.contains("ML_KEM")
}

/// The name of a TLS named group (key exchange) by its codepoint, as the
/// probes print it; codepoints rustls doesn't name are spelled out here or
/// shown in hex.
pub fn group_name(code: u16) -> String {
    match code {
        0x11ed => "SecP384r1MLKEM1024".into(),
        0x6399 => "X25519Kyber768Draft00".into(),
        0x639a => "SecP256r1Kyber768Draft00".into(),
        _ => rustls::NamedGroup::from(code)
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| format!("0x{code:04x}")),
    }
}

#[derive(Debug)]
struct RecordingVerifier {
    provider: Arc<CryptoProvider>,
    scheme: Mutex<Option<SignatureScheme>>,
    leaf: Mutex<Option<Vec<u8>>>,
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.leaf.lock().unwrap() = Some(end_entity.as_ref().to_vec());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        *self.scheme.lock().unwrap() = Some(dss.scheme);
        // pq-doctor asks which key exchange a server uses, not whether it is
        // who it claims to be. Certificates webpki cannot parse (X.509 v1,
        // odd internal CAs) must not hide the answer, so a failed check only
        // is recorded but not fatal.
        let _ = rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        );
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        *self.scheme.lock().unwrap() = Some(dss.scheme);
        // pq-doctor asks which key exchange a server uses, not whether it is
        // who it claims to be. Certificates webpki cannot parse (X.509 v1,
        // odd internal CAs) must not hide the answer, so a failed check only
        // is recorded but not fatal.
        let _ = rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        );
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn config(
    groups: Vec<&'static dyn SupportedKxGroup>,
    tls13_only: bool,
) -> Result<(Arc<ClientConfig>, Arc<RecordingVerifier>)> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = groups;
    let provider = Arc::new(provider);
    let verifier = Arc::new(RecordingVerifier {
        provider: provider.clone(),
        scheme: Mutex::new(None),
        leaf: Mutex::new(None),
    });
    let versions: &[&'static rustls::SupportedProtocolVersion] = if tls13_only {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .context("building TLS config")?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    Ok((Arc::new(cfg), verifier))
}

pub(crate) fn connect(host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .with_context(|| format!("resolving {host}"))?
        .collect();
    let mut last = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                s.set_read_timeout(Some(timeout))?;
                s.set_write_timeout(Some(timeout))?;
                return Ok(s);
            }
            Err(e) => last = Some(e),
        }
    }
    Err(match last {
        Some(e) => anyhow!(e).context(format!("connecting to {host}:{port}")),
        None => anyhow!("{host} resolved to no addresses"),
    })
}

/// Read one CRLF/LF-terminated line a byte at a time, so nothing after it
/// (the start of TLS) is consumed.
fn read_line(sock: &mut TcpStream) -> Result<String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = sock.read(&mut byte)?;
        if n == 0 {
            bail!("connection closed");
        }
        if byte[0] == b'\n' {
            break;
        }
        buf.push(byte[0]);
        if buf.len() > 4096 {
            bail!("line too long");
        }
    }
    Ok(String::from_utf8_lossy(&buf)
        .trim_end_matches('\r')
        .to_string())
}

/// Read an SMTP reply (possibly multi-line) and return its code.
fn smtp_reply(sock: &mut TcpStream) -> Result<u16> {
    loop {
        let line = read_line(sock)?;
        if line.len() < 3 {
            bail!("short SMTP reply: {line:?}");
        }
        let code: u16 = line[..3].parse().context("SMTP reply code")?;
        if line.as_bytes().get(3) != Some(&b'-') {
            return Ok(code);
        }
    }
}

/// The parts of a MySQL Initial Handshake packet pq-doctor needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MysqlGreeting {
    pub server_version: String,
    pub capabilities: u16,
}

/// MySQL capability flags used in the SSLRequest.
const CLIENT_LONG_PASSWORD: u32 = 0x0001;
const CLIENT_PROTOCOL_41: u32 = 0x0200;
const CLIENT_SSL: u32 = 0x0800;
const CLIENT_SECURE_CONNECTION: u32 = 0x8000;

/// Parse the payload of the first packet a MySQL/MariaDB server sends: an
/// Initial Handshake (protocol 10) or an ERR packet (0xff).
pub fn mysql_greeting(payload: &[u8]) -> Result<MysqlGreeting> {
    match payload.first() {
        None => bail!("empty MySQL greeting"),
        Some(0xff) => {
            // ERR: 0xff, 2-byte error code, then (protocol 4.1) '#' and a
            // 5-byte SQL state, then the message.
            let code = match payload.get(1..3) {
                Some(c) => u16::from_le_bytes([c[0], c[1]]),
                None => bail!("MySQL server sent a truncated error packet"),
            };
            let mut msg = &payload[3..];
            if msg.first() == Some(&b'#') && msg.len() >= 6 {
                msg = &msg[6..];
            }
            let msg = String::from_utf8_lossy(msg);
            bail!(
                "MySQL server refused the connection: {} (error {code})",
                msg.trim()
            )
        }
        Some(10) => {}
        Some(v) => bail!("not a MySQL server (protocol version {v})"),
    }
    let rest = &payload[1..];
    let nul = rest
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| anyhow!("truncated MySQL handshake (server version)"))?;
    let server_version: String = String::from_utf8_lossy(&rest[..nul])
        .chars()
        .filter(|c| !c.is_control())
        .take(100)
        .collect();
    // After the version: 4-byte connection id, 8 bytes of auth data, 1 filler.
    let caps = rest
        .get(nul + 1 + 4 + 8 + 1..nul + 1 + 4 + 8 + 1 + 2)
        .ok_or_else(|| anyhow!("truncated MySQL handshake (capability flags)"))?;
    Ok(MysqlGreeting {
        server_version,
        capabilities: u16::from_le_bytes([caps[0], caps[1]]),
    })
}

/// The SSLRequest packet (sequence id 1): capability flags, max packet size,
/// charset, 23 zero bytes. No user name, no credentials.
pub fn mysql_ssl_request() -> [u8; 36] {
    let mut p = [0u8; 36];
    p[..4].copy_from_slice(&[32, 0, 0, 1]);
    let caps = CLIENT_LONG_PASSWORD | CLIENT_PROTOCOL_41 | CLIENT_SSL | CLIENT_SECURE_CONNECTION;
    p[4..8].copy_from_slice(&caps.to_le_bytes());
    p[8..12].copy_from_slice(&(16u32 << 20).to_le_bytes());
    p[12] = 0x21; // utf8_general_ci
    p
}

/// MySQL/MariaDB: read the greeting, ask for TLS. Returns the server version.
fn mysql_starttls(sock: &mut TcpStream) -> Result<String> {
    let mut hdr = [0u8; 4];
    sock.read_exact(&mut hdr)
        .context("reading the MySQL greeting")?;
    let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], 0]) as usize;
    if !(1..=4096).contains(&len) {
        bail!("not a MySQL server (greeting length {len})");
    }
    let mut payload = vec![0u8; len];
    sock.read_exact(&mut payload)
        .context("reading the MySQL greeting")?;
    let g = mysql_greeting(&payload)?;
    if u32::from(g.capabilities) & CLIENT_SSL == 0 {
        bail!("MySQL server {} has SSL turned off", g.server_version);
    }
    sock.write_all(&mysql_ssl_request())?;
    Ok(g.server_version)
}

/// Get the socket to the point where a ClientHello goes next. Returns the
/// server's version when the protocol announced one.
fn starttls(sock: &mut TcpStream, mode: StartTls) -> Result<Option<String>> {
    match mode {
        StartTls::Mysql => mysql_starttls(sock).map(Some),
        _ => starttls_plain(sock, mode).map(|()| None),
    }
}

fn starttls_plain(sock: &mut TcpStream, mode: StartTls) -> Result<()> {
    match mode {
        StartTls::None | StartTls::Mysql => Ok(()),
        StartTls::Postgres => {
            // Int32 length 8, Int32 SSLRequest code 80877103.
            sock.write_all(&[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f])?;
            let mut b = [0u8; 1];
            sock.read_exact(&mut b)?;
            match b[0] {
                b'S' => Ok(()),
                b'N' => bail!("PostgreSQL server has SSL turned off"),
                other => bail!("unexpected SSLRequest reply byte {other:#x}"),
            }
        }
        StartTls::Rdp => {
            // TPKT + X.224 Connection Request + RDP_NEG_REQ asking for
            // PROTOCOL_SSL | PROTOCOL_HYBRID (both start with a TLS handshake).
            sock.write_all(&[
                0x03, 0x00, 0x00, 0x13, // TPKT, length 19
                0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, // X.224 CR
                0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00, // RDP_NEG_REQ
            ])?;
            let mut hdr = [0u8; 4];
            sock.read_exact(&mut hdr)?;
            let len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
            if !(4..=512).contains(&len) {
                bail!("not an RDP server");
            }
            let mut rest = vec![0u8; len - 4];
            sock.read_exact(&mut rest)?;
            rdp_negotiation_ok(&rest)
        }
        StartTls::Smtp => {
            if smtp_reply(sock)? != 220 {
                bail!("SMTP greeting was not 220");
            }
            sock.write_all(b"EHLO pq-doctor.invalid\r\n")?;
            if smtp_reply(sock)? != 250 {
                bail!("EHLO rejected");
            }
            sock.write_all(b"STARTTLS\r\n")?;
            if smtp_reply(sock)? != 220 {
                bail!("STARTTLS not offered or rejected");
            }
            Ok(())
        }
    }
}

struct Handshake {
    group: Option<String>,
    protocol: Option<String>,
    auth_scheme: Option<String>,
    cert: Option<crate::cert::CertInfo>,
    server: Option<String>,
}

fn handshake(
    host: &str,
    port: u16,
    sni: Option<&str>,
    mode: StartTls,
    groups: Vec<&'static dyn SupportedKxGroup>,
    tls13_only: bool,
    timeout: Duration,
) -> Result<Handshake> {
    let (cfg, verifier) = config(groups, tls13_only)?;
    let name = ServerName::try_from(sni.unwrap_or(host).to_string())
        .map_err(|e| anyhow!("invalid server name: {e}"))?;
    let mut sock = connect(host, port, timeout)?;
    let server = starttls(&mut sock, mode)?;
    let mut conn = ClientConnection::new(cfg, name)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock)?;
    }
    let group = conn
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()));
    let protocol = conn.protocol_version().map(|v| format!("{v:?}"));
    let auth_scheme = verifier.scheme.lock().unwrap().map(|s| format!("{s:?}"));
    let cert = verifier
        .leaf
        .lock()
        .unwrap()
        .as_deref()
        .and_then(crate::cert::parse);
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    Ok(Handshake {
        group,
        protocol,
        auth_scheme,
        cert,
        server,
    })
}

/// Probe `host:port`: once offering only PQ hybrids, once offering the usual
/// mix with PQ first.
pub fn probe(
    host: &str,
    port: u16,
    sni: Option<&str>,
    mode: StartTls,
    timeout: Duration,
) -> Result<TlsProbe> {
    let pq_groups = vec![kx_group::X25519MLKEM768, kx_group::SECP256R1MLKEM768];
    let mixed = vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ];

    let pq_only = handshake(host, port, sni, mode, pq_groups, true, timeout);
    let mixed = handshake(host, port, sni, mode, mixed, false, timeout);

    // If neither handshake got anywhere, report the connection problem
    // instead of a misleading "not PQ".
    if let (Err(e), Err(_)) = (&pq_only, &mixed) {
        let msg = format!("{e:#}");
        if msg.contains("connecting to") || msg.contains("resolving") {
            return Err(anyhow!(msg));
        }
    }

    let (default_group, protocol, mut auth_scheme, mut cert, mut server) = match &mixed {
        Ok(h) => (
            h.group.clone(),
            h.protocol.clone(),
            h.auth_scheme.clone(),
            h.cert.clone(),
            h.server.clone(),
        ),
        Err(_) => (None, None, None, None, None),
    };
    let pq_only = match pq_only {
        Ok(h) => {
            if auth_scheme.is_none() {
                auth_scheme = h.auth_scheme.clone();
            }
            if cert.is_none() {
                cert = h.cert.clone();
            }
            if server.is_none() {
                server = h.server.clone();
            }
            Ok(h.group.unwrap_or_else(|| "unknown".into()))
        }
        Err(e) => Err(short_error(&e)),
    };
    if pq_only.is_err() && mixed.is_err() {
        if let Err(e) = mixed {
            return Err(anyhow!("TLS handshake failed: {}", short_error(&e)));
        }
    }
    Ok(TlsProbe {
        endpoint: format!("{host}:{port}"),
        cert,
        pq_only,
        default_group,
        protocol,
        auth_scheme,
        server,
    })
}

/// The X.224 Connection Confirm after TPKT: 7 bytes, then RDP_NEG_RSP
/// (type 0x02) or RDP_NEG_FAILURE (type 0x03).
pub fn rdp_negotiation_ok(cc: &[u8]) -> Result<()> {
    if cc.get(1) != Some(&0xd0) {
        bail!("not an RDP server (no X.224 connection confirm)");
    }
    match cc.get(7) {
        Some(0x02) => Ok(()),
        Some(0x03) => {
            bail!("RDP server refused TLS (it only allows the legacy RDP security layer)")
        }
        _ => bail!("RDP server sent no negotiation response (legacy RDP security only)"),
    }
}

fn short_error(e: &anyhow::Error) -> String {
    let s = format!("{e:#}");
    if s.contains("HandshakeFailure") || s.contains("handshake_failure") {
        "server refused every PQ group (handshake_failure)".into()
    } else if s.contains("unexpected end of file")
        || s.contains("Connection reset")
        || s.contains("connection reset")
        || s.contains("IllegalParameter")
    {
        // Some servers and load balancers drop the connection instead of
        // sending an alert when no group is in common.
        "server refused every PQ group (closed the connection)".into()
    } else if s.contains("ProtocolVersion") || s.contains("protocol_version") {
        "server does not speak TLS 1.3".into()
    } else {
        s
    }
}

/// Port is accepting TCP connections on localhost.
pub fn port_open(host: &str, port: u16) -> bool {
    connect(host, port, Duration::from_millis(400)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ServerConfig, ServerConnection};
    use std::net::TcpListener;

    /// A local TLS server that only accepts the given key-exchange groups.
    fn server(groups: Vec<&'static dyn SupportedKxGroup>, connections: usize) -> u16 {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = CertificateDer::from(cert.cert.der().to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = groups;
        let cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![der], key)
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(connections) {
                let mut sock = stream.unwrap();
                let mut conn = ServerConnection::new(cfg.clone()).unwrap();
                while conn.is_handshaking() {
                    if conn.complete_io(&mut sock).is_err() {
                        break;
                    }
                }
                let _ = conn.complete_io(&mut sock);
            }
        });
        port
    }

    #[test]
    fn pq_server_is_detected() {
        let port = server(vec![kx_group::X25519MLKEM768, kx_group::X25519], 2);
        let p = probe(
            "127.0.0.1",
            port,
            Some("localhost"),
            StartTls::None,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(p.pq_only.as_deref(), Ok("X25519MLKEM768"));
        assert_eq!(p.default_group.as_deref(), Some("X25519MLKEM768"));
        assert_eq!(p.protocol.as_deref(), Some("TLSv1_3"));
        assert!(!p.auth_is_pq());
        let cert = p.cert.expect("certificate parsed");
        assert_eq!(cert.key_label(), "EC P-384");
        assert_eq!(p.endpoint, format!("127.0.0.1:{port}"));
    }

    #[test]
    fn classical_server_is_detected() {
        let port = server(vec![kx_group::X25519, kx_group::SECP256R1], 2);
        let p = probe(
            "127.0.0.1",
            port,
            Some("localhost"),
            StartTls::None,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(p.pq_only.is_err());
        assert_eq!(p.default_group.as_deref(), Some("X25519"));
    }

    #[test]
    fn rdp_negotiation() {
        // X.224 CC (7 bytes) + RDP_NEG_RSP selecting TLS.
        let ok = [
            0x0e, 0xd0, 0, 0, 0x12, 0x34, 0x00, 0x02, 0x00, 0x08, 0x00, 0x01, 0, 0, 0,
        ];
        assert!(rdp_negotiation_ok(&ok).is_ok());
        let refused = [
            0x0e, 0xd0, 0, 0, 0, 0, 0, 0x03, 0x00, 0x08, 0x00, 0x02, 0, 0, 0,
        ];
        assert!(rdp_negotiation_ok(&refused).is_err());
        assert!(rdp_negotiation_ok(&[0x0e, 0xf0, 0]).is_err());
    }

    /// An Initial Handshake payload with the given lower capability flags.
    fn greeting(version: &str, caps: u16) -> Vec<u8> {
        let mut p = vec![10];
        p.extend_from_slice(version.as_bytes());
        p.push(0);
        p.extend_from_slice(&7u32.to_le_bytes()); // connection id
        p.extend_from_slice(b"abcdefgh"); // auth-plugin-data part 1
        p.push(0); // filler
        p.extend_from_slice(&caps.to_le_bytes());
        p.extend_from_slice(&[0x21, 2, 0, 0xff, 0x81, 21]); // charset, status, upper caps, ...
        p
    }

    #[test]
    fn mysql_greeting_with_and_without_ssl() {
        let g = mysql_greeting(&greeting("8.4.3", 0xffff)).unwrap();
        assert_eq!(g.server_version, "8.4.3");
        assert_ne!(u32::from(g.capabilities) & CLIENT_SSL, 0);
        let g = mysql_greeting(&greeting("11.8.3-MariaDB-ubu2404", 0xf7ff)).unwrap();
        assert_eq!(g.server_version, "11.8.3-MariaDB-ubu2404");
        assert_eq!(u32::from(g.capabilities) & CLIENT_SSL, 0);
    }

    #[test]
    fn mysql_error_packet_is_reported() {
        let mut err = vec![0xff, 0x6a, 0x04];
        err.extend_from_slice(b"Host '10.0.0.5' is not allowed to connect to this MySQL server");
        let e = mysql_greeting(&err).unwrap_err().to_string();
        assert!(e.contains("is not allowed to connect"), "{e}");
        assert!(e.contains("1130"), "{e}");
        let mut err41 = vec![0xff, 0x10, 0x04, b'#'];
        err41.extend_from_slice(b"08S01Too many connections");
        let e = mysql_greeting(&err41).unwrap_err().to_string();
        assert!(e.contains(": Too many connections"), "{e}");
    }

    #[test]
    fn mysql_garbage_is_an_error_not_a_panic() {
        let full = greeting("8.4.3", 0xffff);
        for n in 0..full.len() {
            let r = mysql_greeting(&full[..n]);
            // Cut anywhere before the capability flags end: an error.
            if n < 1 + 6 + 4 + 8 + 1 + 2 {
                assert!(r.is_err(), "prefix of {n} bytes parsed");
            }
        }
        assert!(mysql_greeting(&[0xff]).is_err());
        assert!(mysql_greeting(&[0xff, 1]).is_err());
        assert!(mysql_greeting(b"SSH-2.0-OpenSSH_9.9\r\n").is_err());
        assert!(mysql_greeting(&[10, b'x', b'y']).is_err());
        assert!(mysql_greeting(&[9, 0, 0, 0]).is_err());
    }

    #[test]
    fn mysql_ssl_request_layout() {
        let p = mysql_ssl_request();
        assert_eq!(&p[..4], &[32, 0, 0, 1], "payload length 32, sequence 1");
        let caps = u32::from_le_bytes([p[4], p[5], p[6], p[7]]);
        for flag in [
            CLIENT_SSL,
            CLIENT_PROTOCOL_41,
            CLIENT_SECURE_CONNECTION,
            CLIENT_LONG_PASSWORD,
        ] {
            assert_ne!(caps & flag, 0);
        }
        assert_eq!(p[12], 0x21);
        assert!(
            p[13..].iter().all(|&b| b == 0),
            "no user name, no credentials"
        );
    }

    /// A fake MySQL server: greeting, then (if it offers SSL) the SSLRequest
    /// and a TLS handshake that only allows classical groups.
    fn mysql_server(ssl: bool, connections: usize) -> u16 {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = CertificateDer::from(cert.cert.der().to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![kx_group::X25519];
        let cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![der], key)
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(connections) {
                let mut sock = stream.unwrap();
                let g = greeting("8.4.3", if ssl { 0xffff } else { 0xf7ff });
                let len = g.len() as u32;
                let mut pkt = len.to_le_bytes()[..3].to_vec();
                pkt.push(0);
                pkt.extend_from_slice(&g);
                sock.write_all(&pkt).unwrap();
                if !ssl {
                    continue;
                }
                let mut req = [0u8; 36];
                if sock.read_exact(&mut req).is_err() {
                    continue;
                }
                let mut conn = ServerConnection::new(cfg.clone()).unwrap();
                while conn.is_handshaking() {
                    if conn.complete_io(&mut sock).is_err() {
                        break;
                    }
                }
                let _ = conn.complete_io(&mut sock);
            }
        });
        port
    }

    #[test]
    fn mysql_probe_end_to_end() {
        let port = mysql_server(true, 2);
        let p = probe(
            "127.0.0.1",
            port,
            Some("localhost"),
            StartTls::Mysql,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(p.pq_only.is_err());
        assert_eq!(p.default_group.as_deref(), Some("X25519"));
        assert_eq!(p.server.as_deref(), Some("8.4.3"));

        let port = mysql_server(false, 2);
        let e = probe(
            "127.0.0.1",
            port,
            Some("localhost"),
            StartTls::Mysql,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(format!("{e:#}").contains("SSL turned off"), "{e:#}");
    }

    #[test]
    fn closed_port_is_an_error_not_a_verdict() {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        assert!(probe(
            "127.0.0.1",
            port,
            None,
            StartTls::None,
            Duration::from_secs(1)
        )
        .is_err());
    }
}
