//! Live TLS probes: does a server accept a post-quantum key exchange, and
//! what does it pick when a client offers both?
//!
//! Certificates and handshake signatures are recorded rather than used to
//! refuse a connection: pq-doctor asks which key exchange and signature
//! scheme a server uses and must work against `127.0.0.1`, self-signed
//! origins and internal services with old certificates. The presented chain
//! is inspected (linkage, signatures, validity, hostname) when certificates
//! are recorded. It sends no secrets over these connections.

use std::error::Error as _;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::ResolvesClientCert;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, NamedGroup, ProtocolVersion,
    RootCertStore, SignatureScheme,
};

static ENUMERATE_GROUPS: AtomicBool = AtomicBool::new(false);

/// Enable the slower, independent per-group TLS enumeration (CLI `--enumerate-groups`).
pub fn set_enumerate_groups(enabled: bool) {
    ENUMERATE_GROUPS.store(enabled, Ordering::Relaxed);
}

pub fn enumerate_groups() -> bool {
    ENUMERATE_GROUPS.load(Ordering::Relaxed)
}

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
    /// Microsoft SQL Server: TDS 8.0 strict (TLS first), or a TDS PRELOGIN
    /// asking for encryption with the TLS handshake carried in PRELOGIN
    /// packets (TDS 7.x).
    Mssql,
    /// NATS: read the server's `INFO {...}` line, then TLS (or TLS first,
    /// when the server is set to `handshake_first`).
    Nats,
    /// LDAP: ExtendedRequest StartTLS (OID 1.3.6.1.4.1.1466.20037), then TLS.
    Ldap,
}

/// What the captured bytes and rustls error show about a failed handshake.
/// No cause is inferred beyond the evidence: an alert by name, a close or
/// reset seen on the socket, non-TLS bytes, a timeout, or another error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeOutcome {
    /// The peer sent this TLS alert (snake_case name).
    Alert(String),
    /// The same TLS alert came back to both the PQ-only and the mixed hello.
    AlertEveryHello(String),
    /// EOF with zero TLS bytes received.
    ClosedBeforeReply,
    /// RST/connection abort with zero TLS bytes received.
    ResetBeforeReply,
    /// Some bytes received, then EOF.
    ClosedAfterBytes(usize),
    /// Some bytes received, then reset.
    ResetAfterBytes(usize),
    /// The reply is not a TLS record; the captured first bytes are kept.
    NotTls(Vec<u8>),
    /// No reply before the read timeout, in seconds.
    TimedOut(u64),
    /// The peer sent protocol_version (it does not speak the requested TLS version).
    WrongVersion,
    /// Anything else: the sanitized error text.
    Other(String),
}

impl HandshakeOutcome {
    /// Statement of what the captured bytes show, with no inferred cause.
    /// `tls_version` is 12 or 13, for WrongVersion.
    pub fn message(&self, tls_version: u8) -> String {
        match self {
            HandshakeOutcome::Alert(name) if name == "handshake_failure" => {
                "server sent handshake_failure to a hello offering only PQ groups".into()
            }
            HandshakeOutcome::Alert(name) => format!("server sent {name}"),
            HandshakeOutcome::AlertEveryHello(name) => {
                format!("server sent {name} to every hello, classical included")
            }
            HandshakeOutcome::ClosedBeforeReply => "connection closed before any TLS reply".into(),
            HandshakeOutcome::ResetBeforeReply => "connection reset before any TLS reply".into(),
            HandshakeOutcome::ClosedAfterBytes(n) => {
                format!("connection closed mid-handshake after {n} bytes")
            }
            HandshakeOutcome::ResetAfterBytes(n) => {
                format!("connection reset mid-handshake after {n} bytes")
            }
            HandshakeOutcome::NotTls(bytes) => format!(
                "the port answered, but not with TLS (first bytes: '{}')",
                printable_prefix(bytes, 16)
            ),
            HandshakeOutcome::TimedOut(secs) => format!("no reply within {secs} s (timeout)"),
            HandshakeOutcome::WrongVersion => {
                if tls_version == 12 {
                    "server does not speak TLS 1.2".into()
                } else {
                    "server does not speak TLS 1.3".into()
                }
            }
            HandshakeOutcome::Other(text) => strip_os_error(text),
        }
    }

    /// Gate reason code: dns, refused, timeout, closed, reset, not_tls,
    /// tls_alert or other.
    pub fn reason_code(&self) -> &'static str {
        match self {
            HandshakeOutcome::Alert(_)
            | HandshakeOutcome::AlertEveryHello(_)
            | HandshakeOutcome::WrongVersion => "tls_alert",
            HandshakeOutcome::ClosedBeforeReply | HandshakeOutcome::ClosedAfterBytes(_) => "closed",
            HandshakeOutcome::ResetBeforeReply | HandshakeOutcome::ResetAfterBytes(_) => "reset",
            HandshakeOutcome::NotTls(_) => "not_tls",
            HandshakeOutcome::TimedOut(_) => "timeout",
            HandshakeOutcome::Other(_) => "other",
        }
    }

    /// Only handshake_failure and insufficient_security are refusals.
    pub fn is_refusal(&self) -> bool {
        matches!(
            self,
            HandshakeOutcome::Alert(name)
                if name == "handshake_failure" || name == "insufficient_security"
        )
    }
}

/// A failed TLS handshake, carrying the structured outcome to callers.
#[derive(Debug, Clone)]
pub struct HandshakeFailure {
    pub outcome: HandshakeOutcome,
    /// 12 or 13, for WrongVersion text.
    pub tls_version: u8,
}

impl std::fmt::Display for HandshakeFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "TLS handshake failed: {}",
            self.outcome.message(self.tls_version)
        )
    }
}

impl std::error::Error for HandshakeFailure {}

/// The structured failure in an error chain, if this was a TLS handshake failure.
pub fn handshake_failure(e: &anyhow::Error) -> Option<&HandshakeFailure> {
    e.chain().find_map(|c| c.downcast_ref::<HandshakeFailure>())
}

fn alert_name(d: rustls::AlertDescription) -> String {
    let s = format!("{d:?}");
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// First `max` bytes as printable ASCII, control and non-ASCII bytes as '.'.
fn printable_prefix(bytes: &[u8], max: usize) -> String {
    bytes
        .iter()
        .take(max)
        .map(|&b| {
            if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}

/// Remove OS errno suffixes such as " (os error 111)" from displayed text.
fn strip_os_error(s: &str) -> String {
    let mut out = s.to_string();
    while let Some(i) = out.find("os error") {
        let start = if i > 0 && out.as_bytes()[i - 1] == b'(' {
            i - 1
        } else {
            i
        };
        let end = out[i..].find(')').map(|j| i + j + 1).unwrap_or_else(|| {
            let rest = &out[i..];
            let k = rest.find([',', '.', ';']).unwrap_or(rest.len());
            i + k
        });
        out.replace_range(start..end, "");
    }
    out.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim()
        .to_string()
}

fn io_is_timeout(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ) {
        return true;
    }
    // Some platforms surface EAGAIN/EWOULDBLOCK as an unmapped raw errno.
    if matches!(err.raw_os_error(), Some(11 | 35 | 10035)) {
        return true;
    }
    if let Some(inner) = err.get_ref() {
        let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(inner);
        while let Some(e) = cur {
            if let Some(io) = e.downcast_ref::<std::io::Error>() {
                if io_is_timeout(io) {
                    return true;
                }
            }
            cur = e.source();
        }
    }
    false
}

fn io_is_reset(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
    ) {
        return true;
    }
    if let Some(inner) = err.get_ref() {
        let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(inner);
        while let Some(e) = cur {
            if let Some(io) = e.downcast_ref::<std::io::Error>() {
                if io_is_reset(io) {
                    return true;
                }
            }
            cur = e.source();
        }
    }
    false
}

fn find_rustls_error(err: &std::io::Error) -> Option<&rustls::Error> {
    if let Some(inner) = err.get_ref() {
        let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(inner);
        while let Some(e) = cur {
            if let Some(r) = e.downcast_ref::<rustls::Error>() {
                return Some(r);
            }
            cur = e.source();
        }
    }
    err.source().and_then(|e| e.downcast_ref::<rustls::Error>())
}

fn duration_secs(d: Duration) -> u64 {
    if d.as_millis().is_multiple_of(1000) {
        d.as_secs()
    } else {
        ((d.as_secs_f64() * 10.0).round() / 10.0) as u64
    }
}

#[derive(Debug, Clone)]
pub struct TlsProbe {
    /// host:port contacted.
    pub endpoint: String,
    /// The server's certificate, parsed.
    pub cert: Option<crate::cert::CertInfo>,
    /// The presented certificate chain's linkage, signatures, validity and
    /// hostname check (leaf first; no trust-anchor lookup).
    pub chain: crate::cert::ChainReport,
    /// The signature schemes the server accepts for client certificates when
    /// it sends a TLS `CertificateRequest`. `None` when the server did not
    /// request a client certificate; the probe sends no client certificate.
    pub client_auth_schemes: Option<Vec<String>>,
    /// The PQ group the server accepted when offered only PQ groups, or the
    /// captured outcome of the failed handshake.
    pub pq_only: Result<String, HandshakeOutcome>,
    /// What the server picked when offered the usual mix (PQ first).
    pub default_group: Option<String>,
    pub protocol: Option<String>,
    /// Signature scheme on the server's handshake signature (authentication).
    pub auth_scheme: Option<String>,
    /// Server software version, when the protocol announces it before TLS
    /// (MySQL/MariaDB).
    pub server: Option<String>,
    /// `--profile cnsa2` only: the group the server accepted when offered
    /// only pure MLKEM1024, or why the handshake failed (and whether it
    /// would take the hybrid SecP384r1MLKEM1024). `None` when not tried.
    pub mlkem1024: Option<Result<String, String>>,
    /// `--profile cnsa2`, when pure MLKEM1024 was accepted: the group the
    /// server selected when offered ML-KEM-1024 first among other groups.
    /// The CNSA 2.0 TLS profile says it MUST be ML-KEM-1024. `None` when
    /// not tried or the handshake failed.
    pub mlkem1024_preferred: Option<String>,
    /// Pure ML-KEM-768 handshake (TLS 1.3, group MLKEM768 only): the group
    /// accepted, or why it failed. `None` when the endpoint was unreachable.
    pub mlkem768: Option<Result<String, String>>,
    /// TLS 1.2-only handshake result: the negotiated group, or why it failed.
    /// `None` when the endpoint was unreachable.
    pub tls12: Option<Result<String, String>>,
    /// `--enumerate-groups`: one independent handshake per named group.
    pub group_probes: Vec<crate::report::GroupProbe>,
    /// HTTPS on 443: the response headers from a `HEAD /` after the mixed
    /// handshake, lower-cased names. Never serialized: they identify an
    /// appliance in front (F5, Citrix), not the service's crypto.
    pub headers: Vec<(String, String)>,
    /// This came from a QUIC probe rather than a TCP TLS handshake.
    pub quic: bool,
}

impl TlsProbe {
    pub fn auth_is_pq(&self) -> bool {
        self.auth_scheme
            .as_deref()
            .is_some_and(crate::signatures::is_pq_auth_scheme)
    }

    /// Whether the server sent a `CertificateRequest` and which signature
    /// schemes it accepts for client certificates.
    pub fn client_auth_note(&self) -> Option<String> {
        let schemes = self.client_auth_schemes.as_ref()?;
        if schemes.is_empty() {
            return Some(
                "server requested a client certificate (no signature schemes listed)".into(),
            );
        }
        let shown: Vec<String> = schemes
            .iter()
            .take(4)
            .map(|s| {
                format!(
                    "{s} ({})",
                    if crate::signatures::is_pq_auth_scheme(s) {
                        "PQ"
                    } else {
                        "classical"
                    }
                )
            })
            .collect();
        let more = schemes.len().saturating_sub(shown.len());
        Some(format!(
            "server requested a client certificate (acceptable signatures: {}{})",
            shown.join(", "),
            if more > 0 {
                format!(", +{more} more")
            } else {
                String::new()
            }
        ))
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
        // GREASE (RFC 8701): values clients add so servers keep ignoring
        // unknown ones. Never a real group.
        c if c & 0x0f0f == 0x0a0a && c >> 8 == c & 0xff => "GREASE".into(),
        _ => rustls::NamedGroup::from(code)
            .as_str()
            .map(String::from)
            .or_else(|| registered_group(code).map(String::from))
            .unwrap_or_else(|| format!("0x{code:04x}")),
    }
}

/// The rest of the IANA TLS Supported Groups registry: names rustls doesn't
/// know (deprecated binary and prime curves, brainpool, GOST, SM2,
/// standalone ML-KEM). rustls's own names win where it has one.
fn registered_group(code: u16) -> Option<&'static str> {
    const RFC8422: [&str; 25] = [
        "sect163k1",
        "sect163r1",
        "sect163r2",
        "sect193r1",
        "sect193r2",
        "sect233k1",
        "sect233r1",
        "sect239k1",
        "sect283k1",
        "sect283r1",
        "sect409k1",
        "sect409r1",
        "sect571k1",
        "sect571r1",
        "secp160k1",
        "secp160r1",
        "secp160r2",
        "secp192k1",
        "secp192r1",
        "secp224k1",
        "secp224r1",
        "secp256k1",
        "secp256r1",
        "secp384r1",
        "secp521r1",
    ];
    Some(match code {
        1..=25 => RFC8422[code as usize - 1],
        0x001a => "brainpoolP256r1",
        0x001b => "brainpoolP384r1",
        0x001c => "brainpoolP512r1",
        0x001d => "X25519",
        0x001e => "X448",
        0x001f => "brainpoolP256r1tls13",
        0x0020 => "brainpoolP384r1tls13",
        0x0021 => "brainpoolP512r1tls13",
        0x0022 => "GC256A",
        0x0023 => "GC256B",
        0x0024 => "GC256C",
        0x0025 => "GC256D",
        0x0026 => "GC512A",
        0x0027 => "GC512B",
        0x0028 => "GC512C",
        0x0029 => "curveSM2",
        0x0100 => "FFDHE2048",
        0x0101 => "FFDHE3072",
        0x0102 => "FFDHE4096",
        0x0103 => "FFDHE6144",
        0x0104 => "FFDHE8192",
        0x0200 => "MLKEM512",
        0x0201 => "MLKEM768",
        0x0202 => "MLKEM1024",
        0x11eb => "SecP256r1MLKEM768",
        0x11ec => "X25519MLKEM768",
        0x11ed => "SecP384r1MLKEM1024",
        0x11ee => "curveSM2MLKEM768",
        0xff01 => "arbitrary_explicit_prime_curves",
        0xff02 => "arbitrary_explicit_char2_curves",
        _ => return None,
    })
}

/// Records a TLS `CertificateRequest` from the server (mutual TLS) without
/// sending any client certificate: client authentication is being observed,
/// not performed. `has_certs` is false so no certificate is sent.
#[derive(Debug, Default)]
struct RecordingClientAuth {
    schemes: Mutex<Option<Vec<String>>>,
}

impl ResolvesClientCert for RecordingClientAuth {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        *self.schemes.lock().unwrap() = Some(
            sigschemes
                .iter()
                .map(|s| format!("{s:?}"))
                .collect::<Vec<_>>(),
        );
        None
    }

    fn has_certs(&self) -> bool {
        false
    }
}

#[derive(Debug)]
struct RecordingVerifier {
    provider: Arc<CryptoProvider>,
    scheme: Mutex<Option<SignatureScheme>>,
    leaf: Mutex<Option<Vec<u8>>>,
    intermediates: Mutex<Vec<Vec<u8>>>,
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.leaf.lock().unwrap() = Some(end_entity.as_ref().to_vec());
        *self.intermediates.lock().unwrap() =
            intermediates.iter().map(|c| c.as_ref().to_vec()).collect();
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TlsVersions {
    Tls13Only,
    Tls13And12,
    Tls12Only,
}

fn config(
    groups: Vec<&'static dyn SupportedKxGroup>,
    tls13_only: bool,
    alpn: Option<&[u8]>,
) -> Result<(
    Arc<ClientConfig>,
    Arc<RecordingVerifier>,
    Arc<RecordingClientAuth>,
)> {
    config_versions(
        groups,
        if tls13_only {
            TlsVersions::Tls13Only
        } else {
            TlsVersions::Tls13And12
        },
        alpn,
    )
}

/// The one place a rustls client provider with an explicit group list is
/// built. `probe --enumerate-groups`, the HTTP command and the other TLS
/// probes all go through this, so their group ordering never diverges.
fn provider_for(groups: Vec<&'static dyn SupportedKxGroup>) -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = groups;
    Arc::new(provider)
}

/// The allowed post-quantum group names for `pq-doctor http`, in the order
/// the probe enumerates them.
pub(crate) const HTTP_GROUPS: [&str; 5] = [
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "MLKEM768",
    "MLKEM1024",
];

/// Resolve allowed HTTP group names through the same table the probe's
/// per-group enumeration uses. `None` for anything classical or unknown.
pub(crate) fn http_group(name: &str) -> Option<&'static dyn SupportedKxGroup> {
    enumeration_group_sets()
        .into_iter()
        .find(|(n, _)| *n == name)
        .map(|(_, groups)| groups[0])
}

/// `pq-doctor http`'s TLS 1.3-only, verified client config. It reuses
/// [`provider_for`] with the same group table as `--enumerate-groups`; with
/// `ca` the PEM anchors replace the web roots instead of adding to them.
pub(crate) fn http_client_config(
    groups: Vec<&'static dyn SupportedKxGroup>,
    ca: Option<&std::path::Path>,
) -> Result<Arc<ClientConfig>> {
    let roots = if let Some(ca) = ca {
        let mut roots = RootCertStore::empty();
        let certs = CertificateDer::pem_file_iter(ca)
            .with_context(|| format!("reading {}", ca.display()))?
            .collect::<Result<Vec<_>, _>>()
            .with_context(|| format!("parsing {}", ca.display()))?;
        if certs.is_empty() {
            bail!("{} holds no PEM certificate", ca.display());
        }
        for cert in certs {
            roots
                .add(cert)
                .with_context(|| format!("a certificate in {}", ca.display()))?;
        }
        roots
    } else {
        RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
    };
    let mut cfg = ClientConfig::builder_with_provider(provider_for(groups))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("building the TLS 1.3 config")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

fn config_versions(
    groups: Vec<&'static dyn SupportedKxGroup>,
    tls_versions: TlsVersions,
    alpn: Option<&[u8]>,
) -> Result<(
    Arc<ClientConfig>,
    Arc<RecordingVerifier>,
    Arc<RecordingClientAuth>,
)> {
    let provider = provider_for(groups);
    let verifier = Arc::new(RecordingVerifier {
        provider: provider.clone(),
        scheme: Mutex::new(None),
        leaf: Mutex::new(None),
        intermediates: Mutex::new(Vec::new()),
    });
    let client_auth = Arc::new(RecordingClientAuth::default());
    let versions: &[&'static rustls::SupportedProtocolVersion] = match tls_versions {
        TlsVersions::Tls13Only => &[&rustls::version::TLS13],
        TlsVersions::Tls13And12 => &[&rustls::version::TLS13, &rustls::version::TLS12],
        TlsVersions::Tls12Only => &[&rustls::version::TLS12],
    };
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .context("building TLS config")?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_client_cert_resolver(client_auth.clone());
    if let Some(p) = alpn {
        cfg.alpn_protocols = vec![p.to_vec()];
    }
    Ok((Arc::new(cfg), verifier, client_auth))
}

/// The TLS configuration for a QUIC ClientHello (`probe quic://`). QUIC needs
/// TLS 1.3 and advertises `h3`; the certificate verifier is never reached
/// because only the ServerHello is read before the probe closes the attempt.
pub(crate) fn quic_config(pq_only: bool) -> Result<Arc<ClientConfig>> {
    let groups = match (crate::profile::current(), pq_only) {
        (crate::profile::Profile::Cnsa2, true) => vec![kx_group::MLKEM1024],
        (_, true) => pq_only_groups(),
        _ => mixed_groups(),
    };
    Ok(config(groups, true, Some(b"h3"))?.0)
}

/// Every TCP connection pq-doctor makes starts here, and asks the network
/// gate first: before a name is looked up. `localhost` and IP literals are
/// never sent to the resolver.
pub(crate) fn connect(host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    crate::net::allow_connect(host, port)?;
    crate::net::pace();
    let addrs: Vec<_> = match crate::net::literal_addrs(host, port) {
        Some(a) => a,
        None => (host, port)
            .to_socket_addrs()
            .with_context(|| format!("resolving {host}"))?
            .collect(),
    };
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
/// A socket whose reads and writes retry when a signal interrupts them
/// (EINTR). Checks run in parallel and start child processes, so a signal
/// (SIGCHLD, for one) can land on a thread blocked in a read; without the
/// retry the handshake fails with "Interrupted system call".
pub(crate) struct NoIntr<'a, S: Read + Write>(pub &'a mut S);

impl<S: Read + Write> Read for NoIntr<'_, S> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        loop {
            match self.0.read(b) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                r => return r,
            }
        }
    }
}

impl<S: Read + Write> Write for NoIntr<'_, S> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        loop {
            match self.0.write(b) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                r => return r,
            }
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

fn read_line(sock: &mut TcpStream, max: usize) -> Result<String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = NoIntr(&mut *sock).read(&mut byte)?;
        if n == 0 {
            bail!("connection closed");
        }
        if byte[0] == b'\n' {
            break;
        }
        buf.push(byte[0]);
        if buf.len() > max {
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
        let line = read_line(sock, 4096)?;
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

/// TDS packet types (MS-TDS 2.2.3.1.1).
const TDS_TABULAR_RESULT: u8 = 0x04;
const TDS_PRELOGIN: u8 = 0x12;
/// PRELOGIN ENCRYPTION option values (MS-TDS 2.2.6.5).
#[cfg(test)]
pub const ENCRYPT_OFF: u8 = 0x00;
pub const ENCRYPT_ON: u8 = 0x01;
pub const ENCRYPT_NOT_SUP: u8 = 0x02;
#[cfg(test)]
pub const ENCRYPT_REQ: u8 = 0x03;
/// The largest TDS packet pq-doctor sends (the default negotiated size
/// before login is 4096).
const TDS_PACKET: usize = 4096;
/// The ALPN protocol id a TDS 8.0 client offers.
const TDS8_ALPN: &[u8] = b"tds/8.0";

/// One TDS packet: 8-byte header (type, status, length, SPID, packet id,
/// window), then the payload.
fn tds_packet(kind: u8, last: bool, id: u8, payload: &[u8]) -> Vec<u8> {
    let len = (payload.len() + 8) as u16;
    let mut p = vec![kind, u8::from(last)];
    p.extend_from_slice(&len.to_be_bytes());
    p.extend_from_slice(&[0, 0, id, 0]);
    p.extend_from_slice(payload);
    p
}

/// The PRELOGIN message pq-doctor sends: VERSION (zero), ENCRYPTION=ON,
/// INSTOPT (default instance), THREADID (zero), MARS off. No login, no
/// user name, no credentials.
pub fn tds_prelogin_request() -> Vec<u8> {
    // (token, data)
    let opts: [(u8, &[u8]); 5] = [
        (0x00, &[0, 0, 0, 0, 0, 0]),
        (0x01, &[ENCRYPT_ON]),
        (0x02, &[0]),
        (0x03, &[0, 0, 0, 0]),
        (0x04, &[0]),
    ];
    let mut header = Vec::new();
    let mut data = Vec::new();
    let mut offset = (opts.len() * 5 + 1) as u16;
    for (token, d) in opts {
        header.push(token);
        header.extend_from_slice(&offset.to_be_bytes());
        header.extend_from_slice(&(d.len() as u16).to_be_bytes());
        data.extend_from_slice(d);
        offset += d.len() as u16;
    }
    header.push(0xff);
    header.extend_from_slice(&data);
    tds_packet(TDS_PRELOGIN, true, 1, &header)
}

/// What a SQL Server's PRELOGIN response says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TdsPrelogin {
    /// ENCRYPTION option (client-certificate bits masked off).
    pub encryption: u8,
    /// Server version from the VERSION option, e.g. "16.0.4135".
    pub version: Option<String>,
}

/// Parse the payload of a PRELOGIN response: option tokens (type, offset,
/// length) up to 0xFF, then their data.
pub fn tds_prelogin_response(payload: &[u8]) -> Result<TdsPrelogin> {
    let mut i = 0;
    let mut encryption = None;
    let mut version = None;
    loop {
        let token = *payload
            .get(i)
            .ok_or_else(|| anyhow!("not a SQL Server (truncated PRELOGIN response)"))?;
        if token == 0xff {
            break;
        }
        let t = payload
            .get(i + 1..i + 5)
            .ok_or_else(|| anyhow!("not a SQL Server (truncated PRELOGIN option)"))?;
        let off = u16::from_be_bytes([t[0], t[1]]) as usize;
        let len = u16::from_be_bytes([t[2], t[3]]) as usize;
        let data = payload
            .get(off..off.saturating_add(len))
            .ok_or_else(|| anyhow!("not a SQL Server (PRELOGIN option out of bounds)"))?;
        match token {
            0x00 if len >= 4 => {
                version = Some(format!(
                    "{}.{}.{}",
                    data[0],
                    data[1],
                    u16::from_be_bytes([data[2], data[3]])
                ))
            }
            0x01 if len >= 1 => encryption = Some(data[0] & 0x0f),
            _ => {}
        }
        i += 5;
        if i > 5 * 64 {
            bail!("not a SQL Server (too many PRELOGIN options)");
        }
    }
    Ok(TdsPrelogin {
        encryption: encryption
            .ok_or_else(|| anyhow!("not a SQL Server (no ENCRYPTION in PRELOGIN response)"))?,
        version,
    })
}

/// Read one TDS packet: (type, last-packet flag, payload).
fn read_tds_packet(sock: &mut impl Read) -> std::io::Result<(u8, bool, Vec<u8>)> {
    let mut hdr = [0u8; 8];
    sock.read_exact(&mut hdr)?;
    let len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
    if !(8..=32768).contains(&len) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("not a TDS packet (length {len})"),
        ));
    }
    let mut payload = vec![0u8; len - 8];
    sock.read_exact(&mut payload)?;
    Ok((hdr[0], hdr[1] & 0x01 != 0, payload))
}

/// SQL Server TDS 7.x: send PRELOGIN, read the answer. Returns the server
/// version (if it said) once the server agreed to TLS.
fn mssql_prelogin(sock: &mut TcpStream) -> Result<Option<String>> {
    sock.write_all(&tds_prelogin_request())?;
    let mut payload = Vec::new();
    loop {
        let (kind, last, p) = read_tds_packet(sock).context("reading the PRELOGIN response")?;
        if kind != TDS_TABULAR_RESULT && kind != TDS_PRELOGIN {
            bail!("not a SQL Server (TDS packet type {kind:#x})");
        }
        payload.extend_from_slice(&p);
        if last || payload.len() > 65536 {
            break;
        }
    }
    let r = tds_prelogin_response(&payload)?;
    if r.encryption == ENCRYPT_NOT_SUP {
        bail!(
            "SQL Server {} has SSL turned off (encryption not supported)",
            r.version.as_deref().unwrap_or("")
        );
    }
    Ok(r.version)
}

/// TLS over TDS 7.x: the handshake travels as the payload of PRELOGIN
/// packets. Writes are buffered and sent as one TDS message on flush (rustls
/// flushes after each flight); reads unwrap the server's packets.
struct TdsTls<'a> {
    sock: &'a mut TcpStream,
    out: Vec<u8>,
    inbuf: Vec<u8>,
    pos: usize,
    id: u8,
}

impl<'a> TdsTls<'a> {
    fn new(sock: &'a mut TcpStream) -> Self {
        TdsTls {
            sock,
            out: Vec::new(),
            inbuf: Vec::new(),
            pos: 0,
            id: 1,
        }
    }
}

impl Read for TdsTls<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.flush()?;
        while self.pos == self.inbuf.len() {
            let (kind, _, p) = read_tds_packet(self.sock)?;
            if kind != TDS_PRELOGIN && kind != TDS_TABULAR_RESULT {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("unexpected TDS packet type {kind:#x} during the TLS handshake"),
                ));
            }
            self.inbuf = p;
            self.pos = 0;
        }
        let n = buf.len().min(self.inbuf.len() - self.pos);
        buf[..n].copy_from_slice(&self.inbuf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl Write for TdsTls<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.out.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.out.is_empty() {
            return Ok(());
        }
        let out = std::mem::take(&mut self.out);
        let chunks: Vec<&[u8]> = out.chunks(TDS_PACKET - 8).collect();
        let mut wire = Vec::with_capacity(out.len() + 8 * chunks.len());
        for (k, c) in chunks.iter().enumerate() {
            self.id = self.id.wrapping_add(1);
            wire.extend_from_slice(&tds_packet(TDS_PRELOGIN, k + 1 == chunks.len(), self.id, c));
        }
        self.sock.write_all(&wire)?;
        self.sock.flush()
    }
}

/// The NATS `INFO` fields pq-doctor reads.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NatsInfo {
    pub version: Option<String>,
    pub tls_required: bool,
    pub tls_available: bool,
}

/// Parse a NATS `INFO {...}` line.
pub fn nats_info(line: &str) -> Result<NatsInfo> {
    let json = line
        .trim()
        .strip_prefix("INFO")
        .ok_or_else(|| anyhow!("not a NATS server (no INFO line)"))?;
    let v: serde_json::Value =
        serde_json::from_str(json.trim()).map_err(|_| anyhow!("not a NATS server (bad INFO)"))?;
    let flag = |k: &str| v.get(k).and_then(serde_json::Value::as_bool) == Some(true);
    Ok(NatsInfo {
        version: v
            .get("version")
            .and_then(serde_json::Value::as_str)
            .map(|s| s.chars().filter(|c| !c.is_control()).take(40).collect()),
        tls_required: flag("tls_required"),
        tls_available: flag("tls_available"),
    })
}

/// NATS: the server speaks first with `INFO`, unless it's set to
/// `handshake_first`, in which case it waits for a ClientHello. Returns
/// the server version when the INFO line gave one.
fn nats_starttls(sock: &mut TcpStream, timeout: Duration) -> Result<Option<String>> {
    // A handshake_first server says nothing; "auto" mode sends INFO after
    // 50 ms. Wait a little, then assume TLS first.
    sock.set_read_timeout(Some(timeout.min(Duration::from_millis(1500))))?;
    let mut b = [0u8; 1];
    let first = sock.peek(&mut b);
    sock.set_read_timeout(Some(timeout))?;
    match first {
        Ok(0) => bail!("connection closed"),
        Ok(_) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            return Ok(Some("nats-server (handshake_first)".into()));
        }
        Err(e) => return Err(e.into()),
    }
    let info = nats_info(&read_line(sock, 64 * 1024)?)?;
    let version = info.version.map(|v| format!("nats-server {v}"));
    if !info.tls_required && !info.tls_available {
        bail!(
            "NATS server {} has SSL turned off",
            version.as_deref().unwrap_or("")
        );
    }
    Ok(version)
}

/// Get the socket to the point where a ClientHello goes next. Returns the
/// server's version when the protocol announced one.
fn starttls(sock: &mut TcpStream, mode: StartTls, timeout: Duration) -> Result<Option<String>> {
    match mode {
        StartTls::Mysql => mysql_starttls(sock).map(Some),
        StartTls::Nats => nats_starttls(sock, timeout),
        _ => starttls_plain(sock, mode).map(|()| None),
    }
}

/// LDAP ExtendedRequest StartTLS (RFC 4511): message ID 1, requestName
/// 1.3.6.1.4.1.1466.20037. No bind, no credentials, no search.
const LDAP_STARTTLS_REQUEST: &[u8] = b"\x30\x1d\x02\x01\x01\x77\x18\x80\x16\x31\x2e\x33\x2e\x36\x2e\x31\x2e\x34\x2e\x31\x2e\x31\x34\x36\x36\x2e\x32\x30\x30\x33\x37";
const LDAP_MAX_REPLY: usize = 64 * 1024;

/// One BER TLV from `buf` at `at`.
fn ldap_tlv<'a>(buf: &'a [u8], at: &mut usize) -> Result<(u8, &'a [u8])> {
    let tag = *buf
        .get(*at)
        .ok_or_else(|| anyhow!("truncated LDAP reply"))?;
    *at += 1;
    let first = *buf
        .get(*at)
        .ok_or_else(|| anyhow!("truncated LDAP reply"))?;
    *at += 1;
    let len = if first & 0x80 == 0 {
        first as usize
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 {
            bail!("invalid LDAP reply length");
        }
        let mut l = 0usize;
        for _ in 0..n {
            let b = *buf
                .get(*at)
                .ok_or_else(|| anyhow!("truncated LDAP reply"))?;
            *at += 1;
            l = (l << 8) | b as usize;
        }
        l
    };
    let end = (*at)
        .checked_add(len)
        .filter(|e| *e <= buf.len())
        .ok_or_else(|| anyhow!("truncated LDAP reply"))?;
    let val = &buf[*at..end];
    *at = end;
    Ok((tag, val))
}

/// Read one LDAPMessage envelope from the socket (tag + length + body).
fn ldap_read_reply(sock: &mut TcpStream) -> Result<(u8, Vec<u8>)> {
    let mut one = [0u8; 1];
    sock.read_exact(&mut one)
        .context("reading the LDAP StartTLS reply")?;
    let tag = one[0];
    sock.read_exact(&mut one)
        .context("reading the LDAP StartTLS reply")?;
    let first = one[0];
    let len = if first & 0x80 == 0 {
        first as usize
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 {
            bail!("invalid LDAP reply length");
        }
        let mut l = 0usize;
        for _ in 0..n {
            sock.read_exact(&mut one)
                .context("reading the LDAP StartTLS reply")?;
            l = (l << 8) | one[0] as usize;
        }
        l
    };
    if len > LDAP_MAX_REPLY {
        bail!("LDAP reply too large ({len} bytes)");
    }
    let mut body = vec![0u8; len];
    sock.read_exact(&mut body)
        .context("reading the LDAP StartTLS reply")?;
    Ok((tag, body))
}

fn ldap_starttls(sock: &mut TcpStream) -> Result<()> {
    sock.write_all(LDAP_STARTTLS_REQUEST)?;
    let (tag, body) = ldap_read_reply(sock)?;
    if tag != 0x30 {
        bail!("not an LDAP server (reply tag {tag:#x})");
    }
    let mut at = 0;
    let (id_tag, _) = ldap_tlv(&body, &mut at)?;
    if id_tag != 0x02 {
        bail!("not an LDAP server (no message id)");
    }
    let (op_tag, op) = ldap_tlv(&body, &mut at).context("malformed LDAP StartTLS reply")?;
    if op_tag != 0x78 {
        bail!("LDAP server did not answer StartTLS (reply type {op_tag:#x})");
    }
    let mut o = 0;
    let (rc_tag, rc) = ldap_tlv(op, &mut o).context("malformed LDAP StartTLS reply")?;
    if rc_tag != 0x0a || rc.len() != 1 {
        bail!("malformed LDAP StartTLS reply");
    }
    let code = rc[0];
    let mut diag = String::new();
    if let Ok((t, v)) = ldap_tlv(op, &mut o) {
        if t == 0x04 {
            if let Ok((t2, v2)) = ldap_tlv(op, &mut o) {
                if t2 == 0x04 {
                    diag = String::from_utf8_lossy(v2)
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(200)
                        .collect();
                }
            }
        }
        let _ = v;
    }
    if code != 0 {
        if diag.is_empty() {
            bail!("LDAP StartTLS rejected (resultCode {code})");
        }
        bail!("LDAP StartTLS rejected: {diag} (resultCode {code})");
    }
    Ok(())
}

fn starttls_plain(sock: &mut TcpStream, mode: StartTls) -> Result<()> {
    match mode {
        StartTls::None | StartTls::Mysql | StartTls::Nats => Ok(()),
        StartTls::Mssql => bail!("SQL Server is reached through handshake()"),
        StartTls::Ldap => ldap_starttls(sock),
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
    chain: crate::cert::ChainReport,
    client_auth_schemes: Option<Vec<String>>,
    server: Option<String>,
    headers: Vec<(String, String)>,
}

/// How a handshake reaches TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Path {
    /// TLS on the socket, after this protocol's preamble.
    Direct(StartTls),
    /// SQL Server TDS 8.0 strict: TLS first, ALPN `tds/8.0`.
    TdsStrict,
    /// SQL Server TDS 7.x: PRELOGIN, then TLS inside PRELOGIN packets.
    TdsPrelogin,
}

fn handshake(
    host: &str,
    port: u16,
    sni: Option<&str>,
    path: Path,
    groups: Vec<&'static dyn SupportedKxGroup>,
    tls13_only: bool,
    timeout: Duration,
) -> Result<Handshake> {
    handshake_capture(host, port, sni, path, groups, tls13_only, timeout, false)
}

fn handshake_versions(
    host: &str,
    port: u16,
    sni: Option<&str>,
    path: Path,
    groups: Vec<&'static dyn SupportedKxGroup>,
    tls_versions: TlsVersions,
    timeout: Duration,
) -> Result<Handshake> {
    handshake_capture_versions(host, port, sni, path, groups, tls_versions, timeout, false)
}

#[allow(clippy::too_many_arguments)]
fn handshake_capture(
    host: &str,
    port: u16,
    sni: Option<&str>,
    path: Path,
    groups: Vec<&'static dyn SupportedKxGroup>,
    tls13_only: bool,
    timeout: Duration,
    capture_http: bool,
) -> Result<Handshake> {
    handshake_capture_versions(
        host,
        port,
        sni,
        path,
        groups,
        if tls13_only {
            TlsVersions::Tls13Only
        } else {
            TlsVersions::Tls13And12
        },
        timeout,
        capture_http,
    )
}

/// A stream wrapper that records what the peer actually sent during the
/// handshake: byte count, first bytes, EOF, reset and read timeout. This is
/// the evidence `HandshakeOutcome` is built from.
struct ObservedIo<'a, S: Read + Write> {
    inner: &'a mut S,
    read: usize,
    first: Vec<u8>,
    eof: bool,
    reset: bool,
    timed_out: bool,
}

impl<'a, S: Read + Write> ObservedIo<'a, S> {
    fn new(inner: &'a mut S) -> Self {
        ObservedIo {
            inner,
            read: 0,
            first: Vec::new(),
            eof: false,
            reset: false,
            timed_out: false,
        }
    }
}

impl<S: Read + Write> Read for ObservedIo<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            match self.inner.read(buf) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Ok(0) => {
                    self.eof = true;
                    return Ok(0);
                }
                Ok(n) => {
                    self.read += n;
                    let room = 64usize.saturating_sub(self.first.len());
                    if room > 0 {
                        self.first.extend_from_slice(&buf[..n.min(room)]);
                    }
                    return Ok(n);
                }
                Err(e) => {
                    if io_is_timeout(&e) {
                        self.timed_out = true;
                    }
                    if io_is_reset(&e) {
                        self.reset = true;
                    }
                    return Err(e);
                }
            }
        }
    }
}

impl<S: Read + Write> Write for ObservedIo<'_, S> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        loop {
            match self.inner.write(buf) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    if io_is_timeout(&e) {
                        self.timed_out = true;
                    }
                    if io_is_reset(&e) {
                        self.reset = true;
                    }
                    return Err(e);
                }
                r => return r,
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn drive_tls_handshake<S: Read + Write>(
    conn: &mut ClientConnection,
    io: &mut S,
) -> std::io::Result<()> {
    while conn.is_handshaking() {
        conn.complete_io(io)?;
    }
    Ok(())
}

fn looks_like_tls_prefix(bytes: &[u8]) -> bool {
    matches!(bytes.first(), Some(0x14..=0x18))
}

fn classify_handshake_io_error<S: Read + Write>(
    err: &std::io::Error,
    obs: &ObservedIo<'_, S>,
    timeout: Duration,
) -> HandshakeOutcome {
    if let Some(re) = find_rustls_error(err) {
        if let rustls::Error::AlertReceived(alert) = re {
            if *alert == rustls::AlertDescription::ProtocolVersion {
                return HandshakeOutcome::WrongVersion;
            }
            return HandshakeOutcome::Alert(alert_name(*alert));
        }
        if !obs.first.is_empty() && !looks_like_tls_prefix(&obs.first) {
            return HandshakeOutcome::NotTls(obs.first.clone());
        }
    }
    if obs.timed_out || io_is_timeout(err) {
        return HandshakeOutcome::TimedOut(duration_secs(timeout));
    }
    if obs.reset || io_is_reset(err) {
        return if obs.read == 0 {
            HandshakeOutcome::ResetBeforeReply
        } else {
            HandshakeOutcome::ResetAfterBytes(obs.read)
        };
    }
    if !obs.first.is_empty() && !looks_like_tls_prefix(&obs.first) {
        return HandshakeOutcome::NotTls(obs.first.clone());
    }
    if obs.eof || err.kind() == std::io::ErrorKind::UnexpectedEof {
        return if obs.read == 0 {
            HandshakeOutcome::ClosedBeforeReply
        } else {
            HandshakeOutcome::ClosedAfterBytes(obs.read)
        };
    }
    HandshakeOutcome::Other(strip_os_error(&err.to_string()))
}

#[allow(clippy::too_many_arguments)]
fn handshake_capture_versions(
    host: &str,
    port: u16,
    sni: Option<&str>,
    path: Path,
    groups: Vec<&'static dyn SupportedKxGroup>,
    tls_versions: TlsVersions,
    timeout: Duration,
    capture_http: bool,
) -> Result<Handshake> {
    let alpn = (path == Path::TdsStrict).then_some(TDS8_ALPN);
    let (cfg, verifier, client_auth) = config_versions(groups, tls_versions, alpn)?;
    let name = ServerName::try_from(sni.unwrap_or(host).to_string())
        .map_err(|e| anyhow!("invalid server name: {e}"))?;
    let mut sock = connect(host, port, timeout)?;
    let mut conn = ClientConnection::new(cfg, name)?;
    let mut headers = Vec::new();
    let tls_version = if tls_versions == TlsVersions::Tls12Only {
        12
    } else {
        13
    };
    let server = match path {
        Path::Direct(mode) => {
            let server = starttls(&mut sock, mode, timeout)?;
            {
                let mut obs = ObservedIo::new(&mut sock);
                if let Err(e) = drive_tls_handshake(&mut conn, &mut obs) {
                    let outcome = classify_handshake_io_error(&e, &obs, timeout);
                    return Err(anyhow::Error::new(HandshakeFailure {
                        outcome,
                        tls_version,
                    }));
                }
            }
            if capture_http {
                headers = read_http_headers(&mut conn, &mut sock, host, sni);
            } else {
                conn.send_close_notify();
                let _ = conn.complete_io(&mut NoIntr(&mut sock));
            }
            server
        }
        Path::TdsStrict => {
            {
                let mut obs = ObservedIo::new(&mut sock);
                if let Err(e) = drive_tls_handshake(&mut conn, &mut obs) {
                    let outcome = classify_handshake_io_error(&e, &obs, timeout);
                    return Err(anyhow::Error::new(HandshakeFailure {
                        outcome,
                        tls_version,
                    }));
                }
            }
            conn.send_close_notify();
            let _ = conn.complete_io(&mut NoIntr(&mut sock));
            Some("TDS 8.0 strict encryption".into())
        }
        Path::TdsPrelogin => {
            let version = mssql_prelogin(&mut sock)?;
            {
                let mut wrapped = TdsTls::new(&mut sock);
                let mut obs = ObservedIo::new(&mut wrapped);
                if let Err(e) = drive_tls_handshake(&mut conn, &mut obs) {
                    let outcome = classify_handshake_io_error(&e, &obs, timeout);
                    return Err(anyhow::Error::new(HandshakeFailure {
                        outcome,
                        tls_version,
                    }));
                }
            }
            // Stop here: after the handshake TDS 7.x switches to bare TLS
            // records for the login, which pq-doctor never sends.
            Some(format!(
                "{} (TDS 7.x)",
                version.unwrap_or_else(|| "SQL Server".into())
            ))
        }
    };
    let group = conn
        .negotiated_key_exchange_group()
        .map(|g| match g.name() {
            NamedGroup::Unknown(c) => group_name(c),
            n => format!("{n:?}"),
        });
    let protocol = conn.protocol_version().map(|v| format!("{v:?}"));
    let auth_scheme = verifier.scheme.lock().unwrap().map(|s| format!("{s:?}"));
    let leaf = verifier.leaf.lock().unwrap().clone();
    let intermediates = verifier.intermediates.lock().unwrap().clone();
    let client_auth_schemes = client_auth.schemes.lock().unwrap().clone();
    let cert = leaf.as_deref().and_then(crate::cert::parse);
    let chain = match &leaf {
        Some(l) => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let mut presented = Vec::with_capacity(1 + intermediates.len());
            presented.push(l.clone());
            presented.extend(intermediates);
            crate::cert::chain_report(&presented, Some(sni.unwrap_or(host)), now)
        }
        None => crate::cert::ChainReport::default(),
    };
    Ok(Handshake {
        group,
        protocol,
        auth_scheme,
        cert,
        chain,
        client_auth_schemes,
        server,
        headers,
    })
}

/// A `HEAD /` over the established TLS connection, for the appliance
/// headers a proxy or load balancer adds. Best effort: a non-HTTP service
/// on 443, a timeout or a malformed response returns no headers.
fn read_http_headers(
    conn: &mut ClientConnection,
    sock: &mut TcpStream,
    host: &str,
    sni: Option<&str>,
) -> Vec<(String, String)> {
    let name = sni.unwrap_or(host);
    let host_header = if name.contains(':') && !name.starts_with('[') {
        format!("[{name}]")
    } else {
        name.to_string()
    };
    let request = format!(
        "HEAD / HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: pq-doctor/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    if conn.writer().write_all(request.as_bytes()).is_err() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    for _ in 0..8 {
        if out.windows(4).any(|w| w == b"\r\n\r\n") || out.len() >= 16 * 1024 {
            break;
        }
        match conn.complete_io(&mut NoIntr(sock)) {
            Ok(_) => {}
            Err(_) => break,
        }
        loop {
            match conn.reader().read(&mut buf) {
                Ok(0) => return parse_http_headers(&out),
                Ok(n) => {
                    out.extend_from_slice(&buf[..n]);
                    if out.len() >= 16 * 1024 || out.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    break
                }
                Err(_) => return parse_http_headers(&out),
            }
        }
    }
    parse_http_headers(&out)
}

fn parse_http_headers(bytes: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(bytes);
    let normalized = text.replace("\r\n", "\n");
    normalized
        .lines()
        .skip(1)
        .take_while(|line| !line.is_empty())
        .filter_map(|line| {
            line.split_once(':')
                .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_string()))
        })
        .collect()
}

fn is_connect_error(e: &anyhow::Error) -> bool {
    let msg = format!("{e:#}");
    msg.contains("connecting to") || msg.contains("resolving")
}

/// SecP384r1MLKEM1024 (RFC 10024, codepoint 0x11ED): ECDH on P-384 and
/// ML-KEM-1024, the hybrid CNSA 2.0 systems can use. rustls 0.23 ships
/// the pieces (`SECP384R1`, `MLKEM1024`, both aws-lc-rs) but not the
/// combination, so it is put together here. Unlike X25519MLKEM768, the
/// classical part comes first: the client share is the P-384 point (97
/// bytes) then the ML-KEM-1024 encapsulation key (1568), the server share
/// the point then the ciphertext (1568), the secret the ECDH secret then
/// the ML-KEM one.
#[derive(Debug)]
pub(crate) struct Secp384r1Mlkem1024;

pub(crate) static SECP384R1MLKEM1024: &dyn SupportedKxGroup = &Secp384r1Mlkem1024;

const P384_SHARE: usize = 97;
const MLKEM1024_SHARE: usize = 1568;

fn bad_share() -> rustls::Error {
    rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::InvalidKeyShare)
}

fn split_share(share: &[u8]) -> Result<(&[u8], &[u8]), rustls::Error> {
    if share.len() != P384_SHARE + MLKEM1024_SHARE {
        return Err(bad_share());
    }
    Ok(share.split_at(P384_SHARE))
}

impl SupportedKxGroup for Secp384r1Mlkem1024 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let ecdh = kx_group::SECP384R1.start()?;
        let kem = kx_group::MLKEM1024.start()?;
        let share = [ecdh.pub_key(), kem.pub_key()].concat();
        Ok(Box::new(ActiveSecp384r1Mlkem1024 { ecdh, kem, share }))
    }

    /// The server side (pq-doctor's own tests run a server with it).
    fn start_and_complete(&self, client: &[u8]) -> Result<CompletedKeyExchange, rustls::Error> {
        let (ec, kem) = split_share(client)?;
        let ec = kx_group::SECP384R1.start_and_complete(ec)?;
        let kem = kx_group::MLKEM1024.start_and_complete(kem)?;
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: [ec.pub_key, kem.pub_key].concat(),
            secret: SharedSecret::from(
                [ec.secret.secret_bytes(), kem.secret.secret_bytes()].concat(),
            ),
        })
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::from(0x11ed)
    }

    fn usable_for_version(&self, v: ProtocolVersion) -> bool {
        v == ProtocolVersion::TLSv1_3
    }
}

struct ActiveSecp384r1Mlkem1024 {
    ecdh: Box<dyn ActiveKeyExchange>,
    kem: Box<dyn ActiveKeyExchange>,
    share: Vec<u8>,
}

impl ActiveKeyExchange for ActiveSecp384r1Mlkem1024 {
    fn complete(self: Box<Self>, server: &[u8]) -> Result<SharedSecret, rustls::Error> {
        let (ec, kem) = split_share(server)?;
        let ec = self.ecdh.complete(ec)?;
        let kem = self.kem.complete(kem)?;
        Ok(SharedSecret::from(
            [ec.secret_bytes(), kem.secret_bytes()].concat(),
        ))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::from(0x11ed)
    }
}

/// `--profile cnsa2`'s extra handshake: ML-KEM-1024 only (TLS 1.3), the
/// hybrid first, then pure ML-KEM-1024 (what NSA's draft CNSA 2.0 TLS
/// profile names).
/// `--profile cnsa2`: NSA's CNSA 2.0 TLS profile (draft-becker-cnsa2-tls-profile)
/// asks for pure ML-KEM-1024, so that's the only group offered.
fn mlkem1024_groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![kx_group::MLKEM1024]
}

/// Asked only after a server refused pure ML-KEM-1024, to say how close it is:
/// the hybrid SecP384r1MLKEM1024 is ML-KEM-1024 too, but not what the profile
/// asks for.
/// ML-KEM-1024 first, then what a typical client also offers: a CNSA 2.0
/// server MUST select ML-KEM-1024 from this list.
fn mlkem1024_first_groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![
        kx_group::MLKEM1024,
        kx_group::X25519MLKEM768,
        SECP384R1MLKEM1024,
        kx_group::X25519,
        kx_group::SECP384R1,
    ]
}

fn hybrid1024_groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![SECP384R1MLKEM1024]
}

fn mlkem768_groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![kx_group::MLKEM768]
}

fn tls12_groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1]
}

fn enumeration_group_sets() -> Vec<(&'static str, Vec<&'static dyn SupportedKxGroup>)> {
    vec![
        ("X25519MLKEM768", vec![kx_group::X25519MLKEM768]),
        ("SecP256r1MLKEM768", vec![kx_group::SECP256R1MLKEM768]),
        ("SecP384r1MLKEM1024", vec![SECP384R1MLKEM1024]),
        ("MLKEM768", vec![kx_group::MLKEM768]),
        ("MLKEM1024", vec![kx_group::MLKEM1024]),
    ]
}

/// The first handshake's groups: post-quantum hybrids only (TLS 1.3).
fn pq_only_groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![kx_group::X25519MLKEM768, kx_group::SECP256R1MLKEM768]
}

/// The second handshake's groups: what a typical client offers, PQ first
/// (TLS 1.3 and 1.2).
fn mixed_groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ]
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
    probe_impl(host, port, sni, mode, timeout, true, enumerate_groups())
}

/// Like [`probe`], but never sends the `HEAD /` appliance fingerprint
/// request: `signatures` needs only the certificate and handshake signature.
pub fn probe_auth(
    host: &str,
    port: u16,
    sni: Option<&str>,
    mode: StartTls,
    timeout: Duration,
) -> Result<TlsProbe> {
    probe_impl(host, port, sni, mode, timeout, false, enumerate_groups())
}

fn probe_impl(
    host: &str,
    port: u16,
    sni: Option<&str>,
    mode: StartTls,
    timeout: Duration,
    capture_appliance: bool,
    enumerate: bool,
) -> Result<TlsProbe> {
    let pq_groups = pq_only_groups();
    let mixed = mixed_groups();
    let cnsa2 = crate::profile::current() == crate::profile::Profile::Cnsa2;
    // A HEAD after the mixed handshake identifies an appliance in front
    // (BIG-IP's BIGipServer cookie, NetScaler's NSC_ cookies). Only HTTPS
    // on 443: other TLS ports don't speak HTTP.
    let capture_http = capture_appliance && port == 443 && mode == StartTls::None;
    // The path TLS 1.3 handshakes take (SQL Server: TDS 8.0 strict only).
    let mut tls13_path = Some(Path::Direct(mode));

    let (pq_only, mixed) = if mode == StartTls::Mssql {
        // SQL Server 2022+ takes TLS first (TDS 8.0 strict), and only that
        // path can reach TLS 1.3, which every PQ group needs. Older servers
        // close the connection on a ClientHello: fall back to TDS 7.x.
        match handshake(
            host,
            port,
            sni,
            Path::TdsStrict,
            mixed.clone(),
            false,
            timeout,
        ) {
            Ok(h) => {
                tls13_path = Some(Path::TdsStrict);
                (
                    handshake(host, port, sni, Path::TdsStrict, pq_groups, true, timeout),
                    Ok(h),
                )
            }
            Err(e) if is_connect_error(&e) => return Err(anyhow!("{e:#}")),
            Err(_) => {
                tls13_path = None;
                let mixed = handshake(host, port, sni, Path::TdsPrelogin, mixed, false, timeout);
                let pq = handshake(host, port, sni, Path::TdsPrelogin, pq_groups, true, timeout);
                // TDS 7.x tops out at TLS 1.2, which has no PQ groups; say so
                // rather than "closed the connection".
                let pq = match (pq, &mixed) {
                    (Err(_), Ok(_)) => Err(anyhow!(
                        "TDS 7.x encryption stops at TLS 1.2; PQ needs TDS 8.0 strict"
                    )),
                    (pq, _) => pq,
                };
                (pq, mixed)
            }
        }
    } else if enumerate {
        let mixed = handshake_capture(
            host,
            port,
            sni,
            Path::Direct(mode),
            mixed,
            false,
            timeout,
            capture_http,
        );
        (Err(anyhow!("enumerating groups")), mixed)
    } else {
        let pq = handshake(
            host,
            port,
            sni,
            Path::Direct(mode),
            pq_groups,
            true,
            timeout,
        );
        // No answer at all to the first ClientHello: the second would wait
        // just as long, so don't make it.
        let mixed = match &pq {
            Err(e) if timed_out(e) => Err(anyhow!("{e:#}")),
            _ => handshake_capture(
                host,
                port,
                sni,
                Path::Direct(mode),
                mixed,
                false,
                timeout,
                // Only a classical endpoint needs an appliance hint.
                capture_http && pq.is_err(),
            ),
        };
        (pq, mixed)
    };

    // If neither handshake got anywhere, report the connection problem
    // instead of a misleading "not PQ".
    if let (Err(e), Err(_)) = (&pq_only, &mixed) {
        if is_connect_error(e) {
            return Err(anyhow!("{e:#}"));
        }
    }

    let (
        default_group,
        mut protocol,
        mut auth_scheme,
        mut cert,
        mut chain,
        mut client_auth,
        mut server,
    ) = match &mixed {
        Ok(h) => (
            h.group.clone(),
            h.protocol.clone(),
            h.auth_scheme.clone(),
            h.cert.clone(),
            h.chain.clone(),
            h.client_auth_schemes.clone(),
            h.server.clone(),
        ),
        Err(_) => (
            None,
            None,
            None,
            None,
            crate::cert::ChainReport::default(),
            None,
            None,
        ),
    };
    let mut group_probes: Vec<crate::report::GroupProbe> = Vec::new();
    let mut enum_mlkem768: Option<Result<String, String>> = None;
    let mut enum_mlkem1024: Option<Result<String, String>> = None;
    let mut enum_pq_only: Option<Result<String, HandshakeOutcome>> = None;
    if enumerate {
        let enum_path = tls13_path.unwrap_or(Path::Direct(mode));
        for (group, groups) in enumeration_group_sets() {
            match handshake_versions(
                host,
                port,
                sni,
                enum_path,
                groups,
                TlsVersions::Tls13Only,
                timeout,
            ) {
                Ok(h) => {
                    if mixed.is_err() {
                        if protocol.is_none() {
                            protocol = h.protocol.clone();
                        }
                        if auth_scheme.is_none() {
                            auth_scheme = h.auth_scheme.clone();
                        }
                        if cert.is_none() {
                            cert = h.cert.clone();
                            chain = h.chain.clone();
                            client_auth = h.client_auth_schemes.clone();
                        }
                        if server.is_none() {
                            server = h.server.clone();
                        }
                    }
                    group_probes.push(crate::report::GroupProbe {
                        group: group.into(),
                        result: "accepted".into(),
                        reason: None,
                    });
                }
                Err(e) => {
                    let (result, reason) = classify_group_failure(&e);
                    group_probes.push(crate::report::GroupProbe {
                        group: group.into(),
                        result: result.into(),
                        reason: Some(reason),
                    });
                }
            }
        }
        let probe_for = |name: &str| group_probes.iter().find(|p| p.group == name);
        let to_result = |name: &str| -> Result<String, String> {
            match probe_for(name).map(|p| p.result.as_str()) {
                Some("accepted") => Ok(name.to_string()),
                Some("refused") => Err(probe_for(name)
                    .and_then(|p| p.reason.clone())
                    .unwrap_or_else(|| "refused".into())),
                Some("unknown") => Err(format!(
                    "unknown: {}",
                    probe_for(name)
                        .and_then(|p| p.reason.clone())
                        .unwrap_or_else(|| "no answer".into())
                )),
                _ => Err("not probed".into()),
            }
        };
        enum_mlkem768 = Some(to_result("MLKEM768"));
        enum_mlkem1024 = Some(to_result("MLKEM1024"));
        let accepted = |name: &str| probe_for(name).is_some_and(|p| p.result == "accepted");
        enum_pq_only = Some(if accepted("X25519MLKEM768") {
            Ok("X25519MLKEM768".into())
        } else if accepted("SecP256r1MLKEM768") {
            Ok("SecP256r1MLKEM768".into())
        } else if accepted("SecP384r1MLKEM1024") {
            Ok("SecP384r1MLKEM1024".into())
        } else if accepted("MLKEM768") {
            Ok("MLKEM768".into())
        } else if accepted("MLKEM1024") {
            Ok("MLKEM1024".into())
        } else if group_probes.iter().all(|p| p.result == "refused") {
            Err(HandshakeOutcome::Alert("handshake_failure".into()))
        } else {
            Err(HandshakeOutcome::Other(
                "no PQ group accepted (some probes were unknown)".into(),
            ))
        });
    }
    // `--profile cnsa2`: does it take ML-KEM-1024? Only asked of a server
    // that answered at all.
    // Asked even when both default handshakes failed: a CNSA 2.0 server
    // refuses everything but ML-KEM-1024. Not after a connection error.
    let unreachable = matches!((&pq_only, &mixed), (Err(a), Err(_)) if is_connect_error(a));
    let no_answer =
        matches!(&pq_only, Err(e) if timed_out(e)) || matches!(&mixed, Err(e) if timed_out(e));
    let mlkem768 = if enumerate {
        enum_mlkem768
    } else if unreachable || no_answer {
        None
    } else {
        match tls13_path {
            None => Some(Err(
                "TDS 7.x encryption stops at TLS 1.2; ML-KEM needs TDS 8.0 strict".to_string(),
            )),
            Some(path) => Some(
                match handshake_versions(
                    host,
                    port,
                    sni,
                    path,
                    mlkem768_groups(),
                    TlsVersions::Tls13Only,
                    timeout,
                ) {
                    Ok(h) => Ok(h.group.unwrap_or_else(|| "unknown".into())),
                    Err(e) => Err(outcome_of_error(&e, timeout).message(13)),
                },
            ),
        }
    };
    let tls12 = if enumerate {
        let tls12_path = match mode {
            StartTls::Mssql => Path::TdsPrelogin,
            _ => Path::Direct(mode),
        };
        Some(
            match handshake_versions(
                host,
                port,
                sni,
                tls12_path,
                tls12_groups(),
                TlsVersions::Tls12Only,
                timeout,
            ) {
                Ok(h) => Ok(h.group.unwrap_or_else(|| "unknown".into())),
                Err(e) => Err(outcome_of_error(&e, timeout).message(12)),
            },
        )
    } else if unreachable || no_answer {
        None
    } else if protocol.as_deref() == Some("TLSv1_2") && default_group.is_some() {
        Some(Ok(default_group
            .clone()
            .unwrap_or_else(|| "unknown".into())))
    } else {
        let tls12_path = match mode {
            StartTls::Mssql => Path::TdsPrelogin,
            _ => Path::Direct(mode),
        };
        Some(
            match handshake_versions(
                host,
                port,
                sni,
                tls12_path,
                tls12_groups(),
                TlsVersions::Tls12Only,
                timeout,
            ) {
                Ok(h) => Ok(h.group.unwrap_or_else(|| "unknown".into())),
                Err(e) => Err(outcome_of_error(&e, timeout).message(12)),
            },
        )
    };
    let mlkem1024 = if enumerate {
        let pure = enum_mlkem1024.unwrap_or_else(|| Err("not probed".into()));
        match pure {
            Ok(g) => Some(Ok(g)),
            Err(why) => {
                let secp = group_probes
                    .iter()
                    .find(|p| p.group == "SecP384r1MLKEM1024");
                let msg = match secp.map(|p| p.result.as_str()) {
                    Some("accepted") => format!(
                        "{why} when offered only pure MLKEM1024; it accepts only the hybrid SecP384r1MLKEM1024"
                    ),
                    Some("refused") => format!(
                        "{why} when offered only pure MLKEM1024, and a SecP384r1MLKEM1024-only hello got handshake_failure too"
                    ),
                    _ => format!(
                        "{why} when offered only pure MLKEM1024 (whether it takes SecP384r1MLKEM1024 is unknown: {})",
                        secp.and_then(|p| p.reason.clone())
                            .unwrap_or_else(|| "not probed".into())
                    ),
                };
                Some(Err(msg))
            }
        }
    } else {
        match (cnsa2, tls13_path) {
            (false, _) => None,
            _ if unreachable => None,
            (true, None) => Some(Err(
                "TDS 7.x encryption stops at TLS 1.2; ML-KEM-1024 needs TDS 8.0 strict".to_string(),
            )),
            (true, Some(path)) => Some(
                match handshake(host, port, sni, path, mlkem1024_groups(), true, timeout) {
                    Ok(h) => {
                        // A server that takes only ML-KEM-1024 refused the
                        // default handshakes: this one shows its certificate.
                        if mixed.is_err() {
                            protocol = protocol.or(h.protocol.clone());
                            auth_scheme = auth_scheme.or(h.auth_scheme.clone());
                            if cert.is_none() {
                                cert = h.cert.clone();
                                chain = h.chain.clone();
                                client_auth = h.client_auth_schemes.clone();
                            }
                            server = server.or(h.server.clone());
                        }
                        Ok(h.group.unwrap_or_else(|| "unknown".into()))
                    }
                    Err(e) => {
                        let outcome = outcome_of_error(&e, timeout);
                        let why = outcome.message(13);
                        let refused = outcome.is_refusal();
                        // How close: does it take the hybrid form?
                        let hybrid =
                            handshake(host, port, sni, path, hybrid1024_groups(), true, timeout);
                        Err(match hybrid {
                            Ok(_) if refused => format!(
                                "{why} when offered only pure MLKEM1024; it accepts only the hybrid SecP384r1MLKEM1024"
                            ),
                            Err(h) if refused && outcome_of_error(&h, timeout).is_refusal() => format!(
                                "{why} when offered only pure MLKEM1024, and {} too when offered only SecP384r1MLKEM1024",
                                outcome_of_error(&h, timeout).message(13)
                            ),
                            Err(h) if refused => format!(
                                "{why} when offered only pure MLKEM1024 (whether it takes SecP384r1MLKEM1024 is unknown: {})",
                                outcome_of_error(&h, timeout).message(13)
                            ),
                            _ => why,
                        })
                    }
                },
            ),
        }
    };
    let pq_only = if enumerate {
        enum_pq_only.unwrap_or_else(|| Err(HandshakeOutcome::Other("no PQ group accepted".into())))
    } else {
        match pq_only {
            Ok(h) => {
                if auth_scheme.is_none() {
                    auth_scheme = h.auth_scheme.clone();
                }
                if cert.is_none() {
                    cert = h.cert.clone();
                    chain = h.chain.clone();
                    client_auth = h.client_auth_schemes.clone();
                }
                if server.is_none() {
                    server = h.server.clone();
                }
                Ok(h.group.unwrap_or_else(|| "unknown".into()))
            }
            Err(e) => Err(outcome_of_error(&e, timeout)),
        }
    };
    let mlkem1024_preferred = if enumerate {
        if cnsa2 && matches!(mlkem1024, Some(Ok(_))) {
            match tls13_path {
                Some(path) => handshake(
                    host,
                    port,
                    sni,
                    path,
                    mlkem1024_first_groups(),
                    true,
                    timeout,
                )
                .ok()
                .and_then(|h| h.group),
                None => None,
            }
        } else {
            None
        }
    } else {
        match (&mlkem1024, tls13_path) {
            (Some(Ok(_)), Some(path)) => handshake(
                host,
                port,
                sni,
                path,
                mlkem1024_first_groups(),
                true,
                timeout,
            )
            .ok()
            .and_then(|h| h.group),
            _ => None,
        }
    };
    // Neither default handshake worked: an error, unless pure ML-KEM-1024
    // did (a CNSA 2.0 server refuses every other group, as it should).
    if pq_only.is_err()
        && mixed.is_err()
        && !matches!(mlkem1024, Some(Ok(_)))
        && !matches!(mlkem768, Some(Ok(_)))
    {
        if let Err(e) = mixed {
            let mut outcome = outcome_of_error(&e, timeout);
            if let Err(pq_out) = &pq_only {
                if let (HandshakeOutcome::Alert(a), HandshakeOutcome::Alert(b)) = (pq_out, &outcome)
                {
                    if a == b {
                        outcome = HandshakeOutcome::AlertEveryHello(a.clone());
                    }
                }
            }
            return Err(anyhow::Error::new(HandshakeFailure {
                outcome,
                tls_version: 13,
            }));
        }
    }
    Ok(TlsProbe {
        endpoint: format!("{host}:{port}"),
        cert,
        chain,
        client_auth_schemes: client_auth,
        pq_only,
        default_group,
        protocol,
        auth_scheme,
        server,
        mlkem1024,
        mlkem1024_preferred,
        mlkem768,
        tls12,
        group_probes,
        headers: mixed
            .as_ref()
            .map(|h| h.headers.clone())
            .unwrap_or_default(),
        quic: false,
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

fn outcome_from_rustls(re: &rustls::Error) -> Option<HandshakeOutcome> {
    if let rustls::Error::AlertReceived(alert) = re {
        Some(if *alert == rustls::AlertDescription::ProtocolVersion {
            HandshakeOutcome::WrongVersion
        } else {
            HandshakeOutcome::Alert(alert_name(*alert))
        })
    } else {
        None
    }
}

fn outcome_of_error(e: &anyhow::Error, timeout: Duration) -> HandshakeOutcome {
    if let Some(hf) = handshake_failure(e) {
        return hf.outcome.clone();
    }
    for c in e.chain() {
        if let Some(re) = c.downcast_ref::<rustls::Error>() {
            if let Some(o) = outcome_from_rustls(re) {
                return o;
            }
        }
        if let Some(io) = c.downcast_ref::<std::io::Error>() {
            if io_is_timeout(io) {
                return HandshakeOutcome::TimedOut(duration_secs(timeout));
            }
            if io_is_reset(io) {
                return HandshakeOutcome::ResetBeforeReply;
            }
            if let Some(re) = find_rustls_error(io) {
                if let Some(o) = outcome_from_rustls(re) {
                    return o;
                }
            }
            if io.kind() == std::io::ErrorKind::UnexpectedEof {
                return HandshakeOutcome::ClosedBeforeReply;
            }
            let text = io.to_string();
            let lower = text.to_ascii_lowercase();
            if lower.contains("unexpected end of file") {
                return HandshakeOutcome::ClosedBeforeReply;
            }
            if lower.contains("connection reset") {
                return HandshakeOutcome::ResetBeforeReply;
            }
            return HandshakeOutcome::Other(strip_os_error(&text));
        }
    }
    let s = format!("{e:#}");
    let lower = s.to_ascii_lowercase();
    if lower.contains("handshake_failure") || lower.contains("handshakefailure") {
        return HandshakeOutcome::Alert("handshake_failure".into());
    }
    if lower.contains("illegal_parameter") || lower.contains("illegalparameter") {
        return HandshakeOutcome::Alert("illegal_parameter".into());
    }
    if lower.contains("protocol_version") || lower.contains("protocolversion") {
        return HandshakeOutcome::WrongVersion;
    }
    if lower.contains("unexpected end of file") || lower.contains("connection closed") {
        return HandshakeOutcome::ClosedBeforeReply;
    }
    if lower.contains("connection reset") {
        return HandshakeOutcome::ResetBeforeReply;
    }
    if lower.contains("timed out") || lower.contains("timeout") {
        return HandshakeOutcome::TimedOut(duration_secs(timeout));
    }
    HandshakeOutcome::Other(strip_os_error(&s))
}

/// In enumeration mode only a handshake_failure or insufficient_security
/// alert counts as "refused". Timeouts, resets, closes, other alerts and a
/// protocol_version mismatch stay "unknown" and never become a no.
fn classify_group_failure(e: &anyhow::Error) -> (&'static str, String) {
    let outcome = outcome_of_error(e, Duration::from_secs(5));
    match &outcome {
        HandshakeOutcome::TimedOut(secs) => {
            ("unknown", format!("no reply within {secs} s (timeout)"))
        }
        HandshakeOutcome::Alert(name) if outcome.is_refusal() => {
            ("refused", format!("refused ({name})"))
        }
        HandshakeOutcome::WrongVersion => ("unknown", "server does not speak TLS 1.3".into()),
        _ => ("unknown", outcome.message(13)),
    }
}

/// Port is accepting TCP connections on localhost.
pub fn port_open(host: &str, port: u16) -> bool {
    connect(host, port, Duration::from_millis(400)).is_ok()
}

/// Does a plaintext Redis (or Valkey) answer `PING` on this port? Any RESP
/// reply (`+PONG`, `-NOAUTH ...`) means no TLS. A TLS port waits for a
/// ClientHello and says nothing, so this returns false after a short wait.
pub fn answers_redis_ping(host: &str, port: u16) -> bool {
    let Ok(mut sock) = connect(host, port, Duration::from_millis(400)) else {
        return false;
    };
    if sock
        .set_read_timeout(Some(Duration::from_millis(500)))
        .is_err()
        || sock.write_all(b"PING\r\n").is_err()
    {
        return false;
    }
    let mut b = [0u8; 1];
    matches!(NoIntr(&mut sock).read(&mut b), Ok(1) if b[0] == b'+' || b[0] == b'-')
}

/// A handshake that got no answer before the timeout: the port doesn't speak
/// TLS (or this mode), and a second attempt would only wait again.
fn timed_out(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        if let Some(hf) = c.downcast_ref::<HandshakeFailure>() {
            return matches!(hf.outcome, HandshakeOutcome::TimedOut(_));
        }
        c.downcast_ref::<std::io::Error>()
            .is_some_and(io_is_timeout)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ServerConfig, ServerConnection};
    use std::net::TcpListener;

    /// pq-doctor's own ClientHello for one of its two handshakes, and its
    /// JA4 (as `pcap` computes it).
    fn own_ja4(pq_only: bool, server: &str, alpn: Option<&[u8]>) -> String {
        let groups = if pq_only {
            pq_only_groups()
        } else {
            mixed_groups()
        };
        let (cfg, _, _) = config(groups, pq_only, alpn).unwrap();
        let name = ServerName::try_from(server.to_string()).unwrap();
        let mut conn = ClientConnection::new(cfg, name).unwrap();
        let mut out = Vec::new();
        conn.write_tls(&mut out).unwrap();
        assert_eq!(out[0], 22, "a handshake record");
        let hs = &out[5..];
        assert_eq!(hs[0], 1, "a ClientHello");
        let len = u32::from_be_bytes([0, hs[1], hs[2], hs[3]]) as usize;
        crate::pcap::ja4_of(&hs[4..4 + len]).unwrap()
    }

    /// The fingerprints the probing guide publishes for allow-lists: they
    /// change only when rustls or the groups pq-doctor offers change, and
    /// then this test says so.
    #[test]
    fn published_ja4_fingerprints() {
        let cases = [
            ("PQ-only, by name", own_ja4(true, "db.example.com", None)),
            ("mixed, by name", own_ja4(false, "db.example.com", None)),
            ("PQ-only, by IP", own_ja4(true, "192.0.2.10", None)),
            ("mixed, by IP", own_ja4(false, "192.0.2.10", None)),
            (
                "SQL Server TDS 8.0, mixed",
                own_ja4(false, "db.example.com", Some(TDS8_ALPN)),
            ),
            (
                "SQL Server TDS 8.0, PQ-only",
                own_ja4(true, "db.example.com", Some(TDS8_ALPN)),
            ),
        ];
        // The same every time: no GREASE, no shuffled extensions.
        assert_eq!(cases[0].1, own_ja4(true, "other.example.org", None));
        let doc = include_str!("../docs/guides/probing.md");
        let missing: Vec<String> = cases
            .iter()
            .filter(|(_, ja4)| !doc.contains(&format!("`{ja4}`")))
            .map(|(what, ja4)| format!("{what}: {ja4}"))
            .collect();
        assert!(
            missing.is_empty(),
            "docs/guides/probing.md doesn't list:\n{}",
            missing.join("\n")
        );
    }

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
                    if conn.complete_io(&mut NoIntr(&mut sock)).is_err() {
                        break;
                    }
                }
                let _ = conn.complete_io(&mut NoIntr(&mut sock));
            }
        });
        port
    }

    /// A TLS 1.3-only server for testing the TLS 1.2 probe.
    fn server_tls13_only(groups: Vec<&'static dyn SupportedKxGroup>, connections: usize) -> u16 {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = CertificateDer::from(cert.cert.der().to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = groups;
        let cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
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
                    if conn.complete_io(&mut NoIntr(&mut sock)).is_err() {
                        break;
                    }
                }
                let _ = conn.complete_io(&mut NoIntr(&mut sock));
            }
        });
        port
    }

    /// A TLS server that answers the HEAD request with an HTTP response.
    fn http_server(response: &'static [u8]) -> u16 {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = CertificateDer::from(cert.cert.der().to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
        let cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![der], key)
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut conn = ServerConnection::new(cfg).unwrap();
            while conn.is_handshaking() {
                if conn.complete_io(&mut NoIntr(&mut sock)).is_err() {
                    return;
                }
            }
            let mut request = [0u8; 2048];
            for _ in 0..4 {
                if conn.complete_io(&mut NoIntr(&mut sock)).is_err() {
                    return;
                }
                if conn.reader().read(&mut request).is_ok_and(|n| n > 0) {
                    break;
                }
            }
            let _ = conn.writer().write_all(response);
            for _ in 0..4 {
                if conn.complete_io(&mut NoIntr(&mut sock)).is_err() {
                    return;
                }
            }
        });
        port
    }

    #[test]
    fn http_headers_are_captured_for_appliances() {
        let port = http_server(
            b"HTTP/1.1 200 OK\r\nServer: BigIP\r\nSet-Cookie: BIGipServerpool=1; path=/\r\n\r\n",
        );
        let h = handshake_capture(
            "127.0.0.1",
            port,
            Some("localhost"),
            Path::Direct(StartTls::None),
            vec![kx_group::X25519],
            false,
            Duration::from_secs(5),
            true,
        )
        .unwrap();
        assert_eq!(h.headers[0], ("server".into(), "BigIP".into()));
        assert!(h
            .headers
            .iter()
            .any(|(n, v)| n == "set-cookie" && v.contains("BIGipServerpool")));
    }

    /// `--profile cnsa2`'s handshake: SecP384r1MLKEM1024 against a server
    /// that has it (pq-doctor's own server side; interop with OpenSSL 3.6's
    /// `s_server -groups SecP384r1MLKEM1024` was checked by hand), pure
    /// MLKEM1024, and a server with neither.
    #[test]
    fn mlkem1024_handshake() {
        let t = Duration::from_secs(5);
        let run = |groups: Vec<&'static dyn SupportedKxGroup>| {
            let port = server(groups, 1);
            handshake(
                "127.0.0.1",
                port,
                Some("localhost"),
                Path::Direct(StartTls::None),
                mlkem1024_groups(),
                true,
                t,
            )
        };
        // Only pure ML-KEM-1024 is offered: a hybrid-only server refuses it.
        assert!(run(vec![SECP384R1MLKEM1024, kx_group::X25519]).is_err());
        let h = run(vec![kx_group::MLKEM1024, kx_group::SECP384R1]).unwrap();
        assert_eq!(h.group.as_deref(), Some("MLKEM1024"));
        let Err(e) = run(vec![kx_group::X25519MLKEM768, kx_group::X25519]) else {
            panic!("an ML-KEM-768 server took ML-KEM-1024");
        };
        assert!(
            outcome_of_error(&e, t)
                .message(13)
                .starts_with("server sent handshake_failure"),
            "{e:#}"
        );
    }

    #[test]
    fn secp384r1mlkem1024_rejects_a_short_share() {
        assert!(SECP384R1MLKEM1024.start_and_complete(&[4u8; 97]).is_err());
        let kx = SECP384R1MLKEM1024.start().unwrap();
        assert_eq!(kx.pub_key().len(), 97 + 1568);
        assert_eq!(u16::from(kx.group()), 0x11ed);
        assert!(kx.complete(&[0u8; 10]).is_err());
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
    fn pure_mlkem768_and_tls12_are_probed() {
        let port = server(
            vec![
                kx_group::MLKEM768,
                kx_group::X25519MLKEM768,
                kx_group::X25519,
                kx_group::SECP256R1,
            ],
            8,
        );
        let p = probe(
            "127.0.0.1",
            port,
            Some("localhost"),
            StartTls::None,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(p.pq_only.is_ok());
        assert_eq!(
            p.mlkem768.as_ref().unwrap().as_deref(),
            Ok("MLKEM768"),
            "{:?}",
            p.mlkem768
        );
        assert_eq!(
            p.tls12.as_ref().unwrap().as_deref(),
            Ok("X25519"),
            "{:?}",
            p.tls12
        );
    }

    #[test]
    fn tls13_only_server_refuses_tls12_probe() {
        let port = server_tls13_only(vec![kx_group::X25519MLKEM768, kx_group::X25519], 8);
        let p = probe(
            "127.0.0.1",
            port,
            Some("localhost"),
            StartTls::None,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(p.mlkem768.as_ref().unwrap().is_err());
        let err = p.tls12.as_ref().unwrap().as_ref().unwrap_err();
        assert!(err.contains("does not speak TLS 1.2"), "{err}");
    }

    #[test]
    fn enumeration_probes_every_group_without_gating() {
        let port = server(vec![SECP384R1MLKEM1024], 10);
        let p = probe_impl(
            "127.0.0.1",
            port,
            Some("localhost"),
            StartTls::None,
            Duration::from_secs(5),
            true,
            true,
        )
        .unwrap();
        let results: std::collections::BTreeMap<_, _> = p
            .group_probes
            .iter()
            .map(|probe| (probe.group.as_str(), probe.result.as_str()))
            .collect();
        assert_eq!(results.get("SecP384r1MLKEM1024"), Some(&"accepted"));
        for group in [
            "X25519MLKEM768",
            "SecP256r1MLKEM768",
            "MLKEM768",
            "MLKEM1024",
        ] {
            assert_eq!(results.get(group), Some(&"refused"), "{group}: {results:?}");
        }
        assert!(p.mlkem1024.as_ref().unwrap().is_err());
        assert!(p
            .mlkem1024
            .as_ref()
            .unwrap()
            .as_ref()
            .unwrap_err()
            .contains("accepts only the hybrid SecP384r1MLKEM1024"));
        assert!(p.tls12.as_ref().unwrap().is_err());
    }

    #[test]
    fn enumeration_classifies_only_alerts_as_refused() {
        let closed = anyhow!("unexpected end of file");
        assert_eq!(classify_group_failure(&closed).0, "unknown");
        let reset = anyhow!("Connection reset by peer");
        assert_eq!(classify_group_failure(&reset).0, "unknown");
        let alert = anyhow!("received fatal alert: HandshakeFailure");
        assert_eq!(classify_group_failure(&alert).0, "refused");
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
                    if conn.complete_io(&mut NoIntr(&mut sock)).is_err() {
                        break;
                    }
                }
                let _ = conn.complete_io(&mut NoIntr(&mut sock));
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
    fn tds_prelogin_request_layout() {
        let p = tds_prelogin_request();
        assert_eq!(p[0], TDS_PRELOGIN);
        assert_eq!(p[1], 1, "one packet, end of message");
        assert_eq!(u16::from_be_bytes([p[2], p[3]]) as usize, p.len());
        let payload = &p[8..];
        // Our own request parses as a PRELOGIN: it asks for encryption.
        let r = tds_prelogin_response(payload).unwrap();
        assert_eq!(r.encryption, ENCRYPT_ON);
        assert_eq!(r.version.as_deref(), Some("0.0.0"));
        // ENCRYPTION is the second option, at the offset its token says.
        let off = u16::from_be_bytes([payload[6], payload[7]]) as usize;
        assert_eq!(payload[5], 0x01);
        assert_eq!(payload[off], ENCRYPT_ON);
    }

    /// A PRELOGIN response payload: VERSION and ENCRYPTION.
    fn prelogin_reply(encryption: u8) -> Vec<u8> {
        let mut p = vec![0x00, 0, 11, 0, 6, 0x01, 0, 17, 0, 1, 0xff];
        p.extend_from_slice(&[16, 0, 0x10, 0x27, 0, 0]); // 16.0.4135
        p.push(encryption);
        p
    }

    #[test]
    fn tds_prelogin_responses() {
        for (enc, want) in [
            (ENCRYPT_OFF, ENCRYPT_OFF),
            (ENCRYPT_ON, ENCRYPT_ON),
            (ENCRYPT_NOT_SUP, ENCRYPT_NOT_SUP),
            (ENCRYPT_REQ, ENCRYPT_REQ),
            (0x81, ENCRYPT_ON), // ENCRYPT_CLIENT_CERT | ON
        ] {
            let r = tds_prelogin_response(&prelogin_reply(enc)).unwrap();
            assert_eq!(r.encryption, want);
            assert_eq!(r.version.as_deref(), Some("16.0.4135"));
        }
    }

    #[test]
    fn tds_garbage_is_an_error_not_a_panic() {
        let full = prelogin_reply(ENCRYPT_ON);
        for n in 0..full.len() {
            assert!(tds_prelogin_response(&full[..n]).is_err(), "{n} bytes");
        }
        // Offsets past the end, huge lengths, no ENCRYPTION, no terminator.
        assert!(tds_prelogin_response(&[0x01, 0xff, 0xff, 0xff, 0xff, 0xff]).is_err());
        assert!(tds_prelogin_response(&[0x00, 0, 6, 0, 1, 0xff, 9]).is_err());
        assert!(tds_prelogin_response(&[0x05; 400]).is_err());
        assert!(tds_prelogin_response(b"SSH-2.0-OpenSSH_9.9\r\n").is_err());
        let mut r = &[0x04u8, 1, 0, 3, 0, 0, 1, 0][..];
        assert!(read_tds_packet(&mut r).is_err(), "length below the header");
        let mut r = &[0x04u8, 1, 0, 20, 0, 0, 1, 0, 1, 2][..];
        assert!(read_tds_packet(&mut r).is_err(), "truncated payload");
    }

    fn server_config(
        groups: Vec<&'static dyn SupportedKxGroup>,
        tls12_only: bool,
    ) -> Arc<ServerConfig> {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = CertificateDer::from(cert.cert.der().to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = groups;
        let versions: &[&'static rustls::SupportedProtocolVersion] = if tls12_only {
            &[&rustls::version::TLS12]
        } else {
            &[&rustls::version::TLS13, &rustls::version::TLS12]
        };
        Arc::new(
            ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(versions)
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![der], key)
                .unwrap(),
        )
    }

    /// A fake SQL Server. `strict`: TDS 8.0, TLS first (TLS 1.3, PQ).
    /// Otherwise TDS 7.x: a ClientHello first is dropped (like a pre-2022
    /// server), PRELOGIN is answered with `encryption`, then TLS 1.2 inside
    /// PRELOGIN packets.
    fn mssql_server(strict: bool, encryption: u8, connections: usize) -> u16 {
        let cfg = if strict {
            server_config(vec![kx_group::X25519MLKEM768, kx_group::X25519], false)
        } else {
            server_config(vec![kx_group::X25519, kx_group::SECP256R1], true)
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(connections) {
                let mut sock = stream.unwrap();
                let mut conn = ServerConnection::new(cfg.clone()).unwrap();
                if strict {
                    while conn.is_handshaking() {
                        if conn.complete_io(&mut NoIntr(&mut sock)).is_err() {
                            break;
                        }
                    }
                    let _ = conn.complete_io(&mut NoIntr(&mut sock));
                    continue;
                }
                let mut first = [0u8; 1];
                if sock.peek(&mut first).is_err() || first[0] == 0x16 {
                    continue;
                }
                if read_tds_packet(&mut sock).is_err() {
                    continue;
                }
                let reply = tds_packet(TDS_TABULAR_RESULT, true, 1, &prelogin_reply(encryption));
                sock.write_all(&reply).unwrap();
                if encryption == ENCRYPT_NOT_SUP {
                    continue;
                }
                let mut wrapped = TdsTls::new(&mut sock);
                while conn.is_handshaking() {
                    if conn.complete_io(&mut NoIntr(&mut wrapped)).is_err() {
                        break;
                    }
                }
            }
        });
        port
    }

    #[test]
    fn mssql_strict_tds8() {
        let port = mssql_server(true, ENCRYPT_ON, 2);
        let p = probe(
            "127.0.0.1",
            port,
            Some("localhost"),
            StartTls::Mssql,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(p.pq_only.as_deref(), Ok("X25519MLKEM768"));
        assert_eq!(p.protocol.as_deref(), Some("TLSv1_3"));
        assert_eq!(p.server.as_deref(), Some("TDS 8.0 strict encryption"));
    }

    #[test]
    fn mssql_tds7_tls_inside_prelogin() {
        let port = mssql_server(false, ENCRYPT_ON, 3);
        let p = probe(
            "127.0.0.1",
            port,
            Some("localhost"),
            StartTls::Mssql,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(p.pq_only.is_err());
        assert_eq!(p.default_group.as_deref(), Some("X25519"));
        assert_eq!(p.protocol.as_deref(), Some("TLSv1_2"));
        assert_eq!(p.server.as_deref(), Some("16.0.4135 (TDS 7.x)"));
        assert!(p.cert.is_some());

        let port = mssql_server(false, ENCRYPT_NOT_SUP, 3);
        let e = probe(
            "127.0.0.1",
            port,
            Some("localhost"),
            StartTls::Mssql,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(format!("{e:#}").contains("SSL turned off"), "{e:#}");
    }

    #[test]
    fn nats_info_lines() {
        let i = nats_info(r#"INFO {"server_id":"N1","version":"2.10.29","go":"go1.24.9","tls_required":true,"max_payload":1048576}"#).unwrap();
        assert_eq!(i.version.as_deref(), Some("2.10.29"));
        assert!(i.tls_required && !i.tls_available);
        let i = nats_info(r#"INFO {"version":"2.12.1","tls_available":true}"#).unwrap();
        assert!(i.tls_available);
        let i = nats_info(r#"INFO {"version":"2.12.1"}"#).unwrap();
        assert!(!i.tls_required && !i.tls_available);
        for bad in [
            "",
            "INFO",
            "INFO {",
            "+OK",
            "-ERR 'x'",
            "INFO [1,2]x",
            "SSH-2.0-x",
        ] {
            assert!(nats_info(bad).is_err(), "{bad:?}");
        }
    }

    /// A fake NATS server: INFO (TLS required or not), then TLS; or, with
    /// `first`, TLS straight away like `handshake_first`.
    fn nats_server(tls: bool, first: bool, connections: usize) -> u16 {
        let cfg = server_config(vec![kx_group::X25519], false);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(connections) {
                let mut sock = stream.unwrap();
                if !first {
                    let info = format!(
                        "INFO {{\"server_id\":\"N\",\"version\":\"2.10.29\",\"tls_required\":{tls}}}\r\n"
                    );
                    sock.write_all(info.as_bytes()).unwrap();
                    if !tls {
                        continue;
                    }
                }
                let mut conn = ServerConnection::new(cfg.clone()).unwrap();
                while conn.is_handshaking() {
                    if conn.complete_io(&mut NoIntr(&mut sock)).is_err() {
                        break;
                    }
                }
                let _ = conn.complete_io(&mut NoIntr(&mut sock));
            }
        });
        port
    }

    #[test]
    fn nats_probe_end_to_end() {
        let t = Duration::from_secs(5);
        let p = probe(
            "127.0.0.1",
            nats_server(true, false, 2),
            Some("localhost"),
            StartTls::Nats,
            t,
        )
        .unwrap();
        assert!(p.pq_only.is_err());
        assert_eq!(p.default_group.as_deref(), Some("X25519"));
        assert_eq!(p.server.as_deref(), Some("nats-server 2.10.29"));

        let p = probe(
            "127.0.0.1",
            nats_server(true, true, 2),
            Some("localhost"),
            StartTls::Nats,
            t,
        )
        .unwrap();
        assert_eq!(p.default_group.as_deref(), Some("X25519"));
        assert_eq!(p.server.as_deref(), Some("nats-server (handshake_first)"));

        let e = probe(
            "127.0.0.1",
            nats_server(false, false, 2),
            Some("localhost"),
            StartTls::Nats,
            t,
        )
        .unwrap_err();
        assert!(format!("{e:#}").contains("SSL turned off"), "{e:#}");
    }

    #[test]
    fn ldap_starttls_request_is_a_starttls_extended_request() {
        let req = LDAP_STARTTLS_REQUEST;
        assert_eq!(req.len(), 31);
        assert_eq!(req[0], 0x30);
        assert_eq!(req[1] as usize, req.len() - 2);
        let mut at = 2;
        let (tag, id) = ldap_tlv(req, &mut at).unwrap();
        assert_eq!((tag, id), (0x02, &[1u8][..]));
        let (tag, op) = ldap_tlv(req, &mut at).unwrap();
        assert_eq!(tag, 0x77);
        let mut o = 0;
        let (tag, oid) = ldap_tlv(op, &mut o).unwrap();
        assert_eq!(tag, 0x80);
        assert_eq!(oid, b"1.3.6.1.4.1.1466.20037");
        assert_eq!(o, op.len());
        assert_eq!(at, req.len());
        // A short body is rejected, not read past.
        let mut i = 0;
        assert!(ldap_tlv(&[0x30, 0x05, 0x02], &mut i).is_err());
    }

    /// A fake LDAP server: reads the StartTLS ExtendedRequest, answers with
    /// success (resultCode 0) or protocolError (resultCode 2, "error"), then
    /// speaks TLS with classical groups only.
    fn ldap_server(ok: bool, connections: usize) -> u16 {
        let cfg = server_config(vec![kx_group::X25519], false);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(connections) {
                let mut sock = stream.unwrap();
                let mut req = [0u8; 31];
                if sock.read_exact(&mut req).is_err() {
                    continue;
                }
                if req[0] != 0x30 || req.get(9..31) != Some(b"1.3.6.1.4.1.1466.20037".as_slice()) {
                    let _ = sock.write_all(b"garbage");
                    continue;
                }
                if ok {
                    let _ =
                        sock.write_all(b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00");
                } else {
                    let _ = sock.write_all(
                        b"\x30\x11\x02\x01\x01\x78\x0c\x0a\x01\x02\x04\x00\x04\x05error",
                    );
                    continue;
                }
                let mut conn = ServerConnection::new(cfg.clone()).unwrap();
                while conn.is_handshaking() {
                    if conn.complete_io(&mut NoIntr(&mut sock)).is_err() {
                        break;
                    }
                }
                let _ = conn.complete_io(&mut NoIntr(&mut sock));
            }
        });
        port
    }

    #[test]
    fn ldap_probe_end_to_end() {
        let t = Duration::from_secs(5);
        let p = probe(
            "127.0.0.1",
            ldap_server(true, 2),
            Some("localhost"),
            StartTls::Ldap,
            t,
        )
        .unwrap();
        assert!(p.pq_only.is_err());
        assert_eq!(p.default_group.as_deref(), Some("X25519"));
        assert_eq!(p.protocol.as_deref(), Some("TLSv1_3"));
        assert!(p.cert.is_some());

        let e = probe(
            "127.0.0.1",
            ldap_server(false, 2),
            Some("localhost"),
            StartTls::Ldap,
            t,
        )
        .unwrap_err();
        assert!(
            format!("{e:#}").contains("LDAP StartTLS rejected: error (resultCode 2)"),
            "{e:#}"
        );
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

    #[test]
    fn silent_port_costs_one_timeout_not_two() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        // Accept and hold connections without ever answering.
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for c in l.incoming().flatten() {
                held.push(c);
            }
        });
        let start = std::time::Instant::now();
        let r = probe(
            "127.0.0.1",
            port,
            Some("localhost"),
            StartTls::None,
            Duration::from_millis(600),
        );
        assert!(r.is_err());
        assert!(
            start.elapsed() < Duration::from_millis(1100),
            "took {:?}: the second handshake waited again",
            start.elapsed()
        );
    }

    #[test]
    fn redis_ping_tells_plaintext_from_tls() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let mut b = [0u8; 16];
                let _ = c.read(&mut b);
                let _ = c.write_all(b"+PONG\r\n");
            }
        });
        assert!(answers_redis_ping("127.0.0.1", port));
        // A silent port (TLS waiting for a ClientHello) doesn't answer.
        let quiet = TcpListener::bind("127.0.0.1:0").unwrap();
        let qport = quiet.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for c in quiet.incoming().flatten() {
                held.push(c);
            }
        });
        assert!(!answers_redis_ping("127.0.0.1", qport));
    }

    #[test]
    fn interrupted_reads_and_writes_are_retried() {
        struct Flaky {
            left: u8,
            out: Vec<u8>,
        }
        impl Read for Flaky {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                if self.left > 0 {
                    self.left -= 1;
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                b[0] = b'x';
                Ok(1)
            }
        }
        impl Write for Flaky {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                if self.left > 0 {
                    self.left -= 1;
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                self.out.extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut f = Flaky {
            left: 3,
            out: vec![],
        };
        let mut b = [0u8; 1];
        assert_eq!(NoIntr(&mut f).read(&mut b).unwrap(), 1);
        assert_eq!(b[0], b'x');
        f.left = 2;
        assert_eq!(NoIntr(&mut f).write(b"hi").unwrap(), 2);
        assert_eq!(f.out, b"hi");
    }

    #[test]
    fn parses_appliance_headers() {
        let h = parse_http_headers(
            b"HTTP/1.1 200 OK
Server: BigIP
Set-Cookie: BIGipServerpool=1; path=/
Set-Cookie: NSC_AAAC=2

body",
        );
        assert_eq!(
            h,
            [
                ("server".into(), "BigIP".into()),
                ("set-cookie".into(), "BIGipServerpool=1; path=/".into()),
                ("set-cookie".into(), "NSC_AAAC=2".into()),
            ]
        );
        assert!(parse_http_headers(b"not http").is_empty());
    }
}
