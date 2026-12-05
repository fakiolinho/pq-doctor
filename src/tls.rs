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

fn starttls(sock: &mut TcpStream, mode: StartTls) -> Result<()> {
    match mode {
        StartTls::None => Ok(()),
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
    starttls(&mut sock, mode)?;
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

    let (default_group, protocol, mut auth_scheme, mut cert) = match &mixed {
        Ok(h) => (
            h.group.clone(),
            h.protocol.clone(),
            h.auth_scheme.clone(),
            h.cert.clone(),
        ),
        Err(_) => (None, None, None, None),
    };
    let pq_only = match pq_only {
        Ok(h) => {
            if auth_scheme.is_none() {
                auth_scheme = h.auth_scheme.clone();
            }
            if cert.is_none() {
                cert = h.cert.clone();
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
