//! The TLS stack boundary. All OpenSSL code lives here so a second stack
//! could be added behind the same small surface later.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::SystemTime;

use anyhow::{bail, Context as _, Result};
use chrono::{DateTime, NaiveDateTime, Utc};
use openssl::nid::Nid;
use openssl::pkey::{KeyType, PKey};
use openssl::sha::sha256;
use openssl::ssl::{
    AlpnError, Ssl, SslAlert, SslContext, SslContextBuilder, SslFiletype, SslMethod, SslOptions,
    SslVerifyMode, SslVersion,
};
use openssl::x509::X509;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::config::Config;
use crate::shared;

/// TLS alert record: fatal handshake_failure (40). Used for unknown or
/// missing SNI before a handshake starts, and never followed by a certificate.
pub const HANDSHAKE_FAILURE_ALERT: &[u8] = &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];

/// The fixed HelloRetryRequest random from RFC 8446 section 4.1.3.
pub const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

pub fn openssl_version_string() -> String {
    openssl::version::version().to_string()
}

/// Numeric OpenSSL version as major.minor.patch.
pub fn openssl_version_number() -> (u32, u32, u32) {
    let n = openssl::version::number();
    // OpenSSL 3.x: 0xMNN00PP0L (M=major, NN=minor, PP=patch); 4.x keeps the
    // same layout for the values we check.
    let major = ((n >> 28) & 0xf) as u32;
    let minor = ((n >> 20) & 0xff) as u32;
    let patch = ((n >> 4) & 0xff) as u32;
    if major >= 3 {
        (major, minor, patch)
    } else {
        // Older layout: 0xMNNFFPPS
        (
            ((n >> 28) & 0xf) as u32,
            ((n >> 20) & 0xf) as u32,
            ((n >> 12) & 0xf) as u32,
        )
    }
}

pub fn openssl_version_ok() -> bool {
    let (maj, min, _) = openssl_version_number();
    maj > 3 || (maj == 3 && min >= 5)
}

pub fn openssl_version_text() -> String {
    let (maj, min, patch) = openssl_version_number();
    format!("OpenSSL {maj}.{min}.{patch}")
}

#[derive(Debug)]
pub struct EndpointTls {
    /// Context with all groups of this hostname (used when no group matches).
    pub ctx: Arc<SslContext>,
    /// One single-group context per allowed group, so the server's group
    /// preference is enforced (OpenSSL otherwise follows the client's order).
    pub group_ctxs: HashMap<String, Arc<SslContext>>,
    pub sigalg_code: u16,
    pub sigalg_name: String,
    /// SHA-256 hex fingerprints of the served chain, leaf first.
    pub fingerprints: Vec<String>,
    pub leaf_not_after: String,
    pub leaf_days_remaining: i64,
    pub chain_min_days_remaining: i64,
    /// Public key size of the leaf certificate in bits (EC P-384 = 384).
    pub leaf_key_bits: u32,
    /// Leaf EC curve name when the leaf key is EC (P-256, P-384, P-521).
    pub leaf_key_curve: Option<String>,
}

#[derive(Debug)]
pub struct TlsState {
    pub by_id: HashMap<String, Arc<EndpointTls>>,
    pub stamp: Vec<(std::path::PathBuf, SystemTime, u64)>,
}

fn cert_stamp(cfg: &Config) -> Vec<(std::path::PathBuf, SystemTime, u64)> {
    let mut out = Vec::new();
    for (_, cert, key) in cfg.cert_pairs() {
        for p in [cert, key] {
            if let Ok(meta) = std::fs::metadata(p) {
                out.push((
                    p.to_path_buf(),
                    meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                    meta.len(),
                ));
            }
        }
    }
    out
}

fn parse_asn1_time(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    // "Dec 31 13:36:22 2026 GMT"
    let trimmed = s.trim_end_matches(" GMT");
    NaiveDateTime::parse_from_str(trimmed, "%b %e %H:%M:%S %Y")
        .ok()
        .map(|n| n.and_utc())
}

fn format_asn1_time(s: &str) -> String {
    match parse_asn1_time(s) {
        Some(dt) => dt.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        None => s.to_string(),
    }
}

fn days_until(s: &str) -> i64 {
    match parse_asn1_time(s) {
        Some(dt) => (dt - Utc::now()).num_days(),
        None => 0,
    }
}

fn sigalg_for_key(key: &PKey<openssl::pkey::Public>) -> Result<(&'static str, u16, &'static str)> {
    if key.is_a(KeyType::ML_DSA_44) {
        return Ok(("ML-DSA-44", 0x0904, "ML-DSA-44"));
    }
    if key.is_a(KeyType::ML_DSA_65) {
        return Ok(("ML-DSA-65", 0x0905, "ML-DSA-65"));
    }
    if key.is_a(KeyType::ML_DSA_87) {
        return Ok(("ML-DSA-87", 0x0906, "ML-DSA-87"));
    }
    if key.is_a(KeyType::EC) {
        let ec = key.ec_key().context("reading EC public key")?;
        let curve = ec.group().curve_name();
        return match curve {
            Some(Nid::X9_62_PRIME256V1) => {
                Ok(("ecdsa_secp256r1_sha256", 0x0403, "ecdsa_secp256r1_sha256"))
            }
            Some(Nid::SECP384R1) => {
                Ok(("ecdsa_secp384r1_sha384", 0x0503, "ecdsa_secp384r1_sha384"))
            }
            Some(Nid::SECP521R1) => {
                Ok(("ecdsa_secp521r1_sha512", 0x0603, "ecdsa_secp521r1_sha512"))
            }
            _ => bail!("unsupported EC curve for a TLS server certificate"),
        };
    }
    if key.is_a(KeyType::RSA) {
        return Ok(("rsa_pss_rsae_sha256", 0x0804, "rsa_pss_rsae_sha256"));
    }
    if key.is_a(KeyType::ED25519) {
        return Ok(("ed25519", 0x0807, "ed25519"));
    }
    bail!("unsupported TLS server certificate key type")
}

fn make_context(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
    groups: &str,
    sigalg_list: &str,
) -> Result<SslContext> {
    let mut b = SslContextBuilder::new(SslMethod::tls_server()).context("creating TLS context")?;
    b.set_min_proto_version(Some(SslVersion::TLS1_3))
        .context("setting minimum TLS version")?;
    b.set_max_proto_version(Some(SslVersion::TLS1_3))
        .context("setting maximum TLS version")?;
    b.set_ciphersuites(
        "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256",
    )
    .context("setting TLS 1.3 cipher suites")?;
    b.set_groups_list(groups)
        .with_context(|| format!("setting groups {groups}"))?;
    b.set_sigalgs_list(sigalg_list)
        .with_context(|| format!("setting signature algorithms {sigalg_list}"))?;
    b.set_certificate_chain_file(cert_path)
        .with_context(|| format!("loading certificate chain {}", cert_path.display()))?;
    b.set_private_key_file(key_path, SslFiletype::PEM)
        .with_context(|| format!("loading private key {}", key_path.display()))?;
    b.check_private_key()
        .with_context(|| format!("checking private key for {}", cert_path.display()))?;
    b.set_verify(SslVerifyMode::NONE);
    b.set_options(
        SslOptions::NO_COMPRESSION
            | SslOptions::NO_RENEGOTIATION
            | SslOptions::CIPHER_SERVER_PREFERENCE,
    );
    let _ = b.set_num_tickets(2);
    b.set_alpn_select_callback(|_, client| {
        // We speak HTTP/1.1 only. Choose it when offered; if the client
        // offers only something else, continue without ALPN rather than
        // pretending to speak h2.
        let mut rest = client;
        while !rest.is_empty() {
            let n = rest[0] as usize;
            if rest.len() < 1 + n {
                break;
            }
            let proto = &rest[1..1 + n];
            if proto == b"http/1.1" {
                return Ok(b"http/1.1");
            }
            rest = &rest[1 + n..];
        }
        Err(AlpnError::NOACK)
    });
    Ok(b.build())
}

fn build_one(
    host: &shared::Host,
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> Result<EndpointTls> {
    let pem = std::fs::read(cert_path)
        .with_context(|| format!("reading certificate {}", cert_path.display()))?;
    let chain = X509::stack_from_pem(&pem)
        .with_context(|| format!("parsing certificate {}", cert_path.display()))?;
    let leaf = chain
        .first()
        .with_context(|| format!("no certificate in {}", cert_path.display()))?;
    let key_pem = std::fs::read(key_path)
        .with_context(|| format!("reading private key {}", key_path.display()))?;
    let pkey = PKey::private_key_from_pem(&key_pem)
        .with_context(|| format!("parsing private key {}", key_path.display()))?;
    let pubkey = leaf.public_key().context("reading leaf public key")?;
    if !pubkey.public_eq(&pkey) {
        bail!(
            "private key {} does not match certificate {}",
            key_path.display(),
            cert_path.display()
        );
    }
    let (sigalg_list, sigalg_code, sigalg_name) = sigalg_for_key(&pubkey)
        .with_context(|| format!("choosing signature algorithm for {}", cert_path.display()))?;
    let override_sigalgs = host
        .signature_algorithms
        .as_ref()
        .filter(|list| !list.is_empty())
        .map(|list| list.join(":"));
    let sigalg_list = override_sigalgs.as_deref().unwrap_or(sigalg_list);
    let leaf_key_bits = pubkey.bits();
    let leaf_key_curve = if pubkey.is_a(KeyType::EC) {
        pubkey
            .ec_key()
            .ok()
            .and_then(|ec| ec.group().curve_name())
            .map(|nid| match nid {
                Nid::X9_62_PRIME256V1 => "P-256".to_string(),
                Nid::SECP384R1 => "P-384".to_string(),
                Nid::SECP521R1 => "P-521".to_string(),
                _ => "unknown".to_string(),
            })
    } else {
        None
    };

    let all_groups = shared::openssl_groups(&host.groups);
    let ctx = Arc::new(make_context(cert_path, key_path, &all_groups, sigalg_list)?);
    let mut group_ctxs = HashMap::new();
    for g in &host.groups {
        let og = shared::openssl_group(g);
        let c = make_context(cert_path, key_path, og, sigalg_list)
            .with_context(|| format!("building context for {} group {}", host.id, g))?;
        group_ctxs.insert(g.clone(), Arc::new(c));
    }

    let mut fingerprints = Vec::new();
    let mut chain_min_days = i64::MAX;
    for cert in &chain {
        let der = cert.to_der()?;
        fingerprints.push(der_to_hex(&sha256(&der)));
        let not_after = cert.not_after().to_string();
        chain_min_days = chain_min_days.min(days_until(&not_after));
    }
    let leaf_not_after = leaf.not_after().to_string();
    let leaf_days = days_until(&leaf_not_after);

    Ok(EndpointTls {
        ctx,
        group_ctxs,
        sigalg_code,
        sigalg_name: sigalg_name.to_string(),
        fingerprints,
        leaf_not_after: format_asn1_time(&leaf_not_after),
        leaf_days_remaining: leaf_days,
        chain_min_days_remaining: chain_min_days,
        leaf_key_bits,
        leaf_key_curve,
    })
}

/// The first group in the host's server-preference order that the client's
/// supported_groups contains.
pub fn select_group<'a>(host: &'a shared::Host, client_groups: &[u16]) -> Option<&'a str> {
    let offered: Vec<String> = client_groups
        .iter()
        .map(|g| pq_doctor::parser::group_name(*g))
        .collect();
    if host.id == "classical" {
        // The classical control host measures the client's own fallback
        // preference (C4): honor the client's supported_groups order.
        return offered
            .iter()
            .find_map(|o| host.groups.iter().find(|g| *g == o))
            .map(String::as_str);
    }
    host.groups
        .iter()
        .find(|g| offered.iter().any(|o| o == *g))
        .map(String::as_str)
}

/// Human-readable public-key type for certificate/root tables.
pub fn key_type_label(key: &PKey<openssl::pkey::Public>) -> String {
    if key.is_a(KeyType::ML_DSA_44) {
        return "ML-DSA-44".to_string();
    }
    if key.is_a(KeyType::ML_DSA_65) {
        return "ML-DSA-65".to_string();
    }
    if key.is_a(KeyType::ML_DSA_87) {
        return "ML-DSA-87".to_string();
    }
    if key.is_a(KeyType::EC) {
        if let Ok(ec) = key.ec_key() {
            if let Some(nid) = ec.group().curve_name() {
                let curve = match nid {
                    Nid::X9_62_PRIME256V1 => "P-256",
                    Nid::SECP384R1 => "P-384",
                    Nid::SECP521R1 => "P-521",
                    _ => "unknown curve",
                };
                return format!(
                    "EC {curve} ({})",
                    if curve == "P-384" { "secp384r1" } else { curve }
                );
            }
        }
        return format!("EC ({} bits)", key.bits());
    }
    if key.is_a(KeyType::RSA) {
        return format!("RSA-{}", key.bits());
    }
    if key.is_a(KeyType::ED25519) {
        return "Ed25519".to_string();
    }
    format!("{:?} ({} bits)", key.id(), key.bits())
}

pub fn der_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Load and validate every endpoint certificate, and build the per-hostname
/// TLS contexts. Any missing or bad certificate refuses the whole load.
pub fn load_tls(cfg: &Config) -> Result<TlsState> {
    if !openssl_version_ok() {
        bail!(
            "OpenSSL 3.5+ is required, linked library is {}",
            openssl_version_string()
        );
    }
    let shared = shared::shared();
    let mut by_id = HashMap::new();
    for host in &shared.hostnames {
        let (cert, key) = cfg
            .cert_pair(&host.certificate)
            .with_context(|| format!("no certificate configured for {}", host.id))?;
        let tls = build_one(host, cert, key)?;
        by_id.insert(host.id.clone(), Arc::new(tls));
    }
    Ok(TlsState {
        by_id,
        stamp: cert_stamp(cfg),
    })
}

pub fn stamp_changed(cfg: &Config, state: &TlsState) -> bool {
    cert_stamp(cfg) != state.stamp
}

// ---------------------------------------------------------------------------
// Stream tap: replay the bytes already read, record plaintext handshake bytes
// in both directions so we can read the ServerHello (group, cipher, HRR).

pub type TapSeen = Arc<Mutex<Vec<u8>>>;

const CLIENT_CAP: usize = 32 * 1024;
const SERVER_CAP: usize = 64 * 1024;

pub struct TapStream {
    inner: TcpStream,
    prefix: Vec<u8>,
    pos: usize,
    client_seen: Arc<Mutex<Vec<u8>>>,
    server_seen: Arc<Mutex<Vec<u8>>>,
}

impl TapStream {
    pub fn new(inner: TcpStream, prefix: Vec<u8>) -> (Self, TapSeen, TapSeen) {
        let client_seen = Arc::new(Mutex::new(Vec::new()));
        let server_seen = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                inner,
                prefix,
                pos: 0,
                client_seen: client_seen.clone(),
                server_seen: server_seen.clone(),
            },
            client_seen,
            server_seen,
        )
    }

    fn tap(buf: &Mutex<Vec<u8>>, bytes: &[u8], cap: usize) {
        if let Ok(mut b) = buf.lock() {
            if b.len() < cap {
                let take = (cap - b.len()).min(bytes.len());
                b.extend_from_slice(&bytes[..take]);
            }
        }
    }
}

impl AsyncRead for TapStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            let start = self.pos;
            let bytes = &self.prefix[start..start + n];
            buf.put_slice(bytes);
            Self::tap(&self.client_seen, bytes, CLIENT_CAP);
            self.pos += n;
            if self.pos == self.prefix.len() {
                self.prefix.clear();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let filled = buf.filled();
            if filled.len() > before {
                Self::tap(&self.client_seen, &filled[before..], CLIENT_CAP);
            }
        }
        res
    }
}

impl AsyncWrite for TapStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            Self::tap(&self.server_seen, &buf[..*n], SERVER_CAP);
        }
        res
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Debug, Clone, Default)]
pub struct WireSummary {
    pub group: Option<u16>,
    pub cipher_suite: Option<u16>,
    pub version: Option<u16>,
    pub hrr: bool,
    pub client_hellos: usize,
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn handshake_messages(payload: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    let mut hs = payload.to_vec();
    let mut pos = 0;
    while pos + 4 <= hs.len() {
        let typ = hs[pos];
        let len =
            ((hs[pos + 1] as usize) << 16) | ((hs[pos + 2] as usize) << 8) | hs[pos + 3] as usize;
        if pos + 4 + len > hs.len() {
            break;
        }
        out.push((typ, hs[pos + 4..pos + 4 + len].to_vec()));
        pos += 4 + len;
        if out.len() > 16 {
            break;
        }
    }
    let _ = &mut hs;
    out
}

struct ServerHelloInfo {
    cipher: u16,
    random: [u8; 32],
    group: Option<u16>,
    version: Option<u16>,
}

fn parse_server_hello_body(b: &[u8]) -> Option<ServerHelloInfo> {
    if b.len() < 2 + 32 + 1 {
        return None;
    }
    let mut pos = 2;
    let mut random = [0u8; 32];
    random.copy_from_slice(&b[pos..pos + 32]);
    pos += 32;
    let sid_len = b[pos] as usize;
    pos += 1;
    if pos + sid_len + 2 + 1 > b.len() {
        return None;
    }
    pos += sid_len;
    let cipher = be16(&b[pos..pos + 2]);
    pos += 2;
    pos += 1; // compression
    let mut version = Some(be16(&b[..2]));
    let mut group = None;
    if pos + 2 <= b.len() {
        let ext_len = be16(&b[pos..pos + 2]) as usize;
        pos += 2;
        let end = (pos + ext_len).min(b.len());
        while pos + 4 <= end {
            let typ = be16(&b[pos..pos + 2]);
            let len = be16(&b[pos + 2..pos + 4]) as usize;
            pos += 4;
            if pos + len > end {
                break;
            }
            let ext = &b[pos..pos + len];
            pos += len;
            match typ {
                43 if len == 2 => version = Some(be16(ext)),
                51 if len >= 2 => group = Some(be16(&ext[..2])),
                _ => {}
            }
        }
    }
    Some(ServerHelloInfo {
        cipher,
        random,
        group,
        version,
    })
}

pub fn analyze_wire(client_bytes: &[u8], server_bytes: &[u8]) -> WireSummary {
    let mut out = WireSummary::default();

    // Count plaintext ClientHello handshake messages from the client.
    let mut pos = 0;
    while pos + 5 <= client_bytes.len() {
        let typ = client_bytes[pos];
        let len = be16(&client_bytes[pos + 3..pos + 5]) as usize;
        if pos + 5 + len > client_bytes.len() {
            break;
        }
        let payload = &client_bytes[pos + 5..pos + 5 + len];
        pos += 5 + len;
        match typ {
            22 => {
                for (mt, body) in handshake_messages(payload) {
                    if mt == 1 {
                        out.client_hellos += 1;
                        let _ = body;
                    }
                }
            }
            20 => {}
            _ => break,
        }
    }

    // Read ServerHello(s) from the server's plaintext handshake records.
    let mut hrr_seen = false;
    let mut pos = 0;
    while pos + 5 <= server_bytes.len() {
        let typ = server_bytes[pos];
        let len = be16(&server_bytes[pos + 3..pos + 5]) as usize;
        if pos + 5 + len > server_bytes.len() {
            break;
        }
        let payload = &server_bytes[pos + 5..pos + 5 + len];
        pos += 5 + len;
        match typ {
            22 => {
                for (mt, body) in handshake_messages(payload) {
                    if mt == 2 {
                        if let Some(sh) = parse_server_hello_body(&body) {
                            if sh.random == HRR_RANDOM {
                                hrr_seen = true;
                            } else {
                                out.group = sh.group;
                                out.cipher_suite = Some(sh.cipher);
                                out.version = sh.version;
                            }
                        }
                    }
                }
            }
            20 => {}
            _ => break,
        }
    }
    out.hrr = out.client_hellos >= 2 || hrr_seen;
    out
}

pub fn make_ssl(ctx: &SslContext) -> Result<Ssl, openssl::error::ErrorStack> {
    Ssl::new(ctx)
}

/// Read the first TLS record from a fresh connection: 5-byte header, then
/// its payload. Returns None when it is not a TLS handshake record, is over
/// the 16 KB cap, or closes early. The bytes are returned untouched.
pub async fn read_first_record<R: tokio::io::AsyncRead + Unpin>(stream: &mut R) -> Option<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).await.ok()?;
    // TLS handshake record, legacy record version 0x03 0x01..0x04.
    if header[0] != 0x16 || header[1] != 0x03 || header[2] > 0x04 {
        return None;
    }
    let len = be16(&header[3..5]) as usize;
    if len == 0 || len > 16 * 1024 {
        return None;
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await.ok()?;
    let mut raw = Vec::with_capacity(5 + len);
    raw.extend_from_slice(&header);
    raw.extend_from_slice(&body);
    Some(raw)
}

/// Extract the ClientHello from the first TLS record and parse it with
/// pq-doctor's parser. Returns None when the record is not a ClientHello.
pub fn client_hello_from_record(record: &[u8]) -> Option<pq_doctor::parser::ClientHello> {
    if record.len() < 5 + 4 || record[0] != 0x16 {
        return None;
    }
    let payload = &record[5..];
    if payload[0] != 1 {
        return None;
    }
    let len = ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | payload[3] as usize;
    let body = payload.get(4..4 + len)?;
    pq_doctor::parser::parse_client_hello(body)
}

#[allow(dead_code)]
pub fn alert_from_ssl_error(_e: &openssl::ssl::Error) -> Option<&'static str> {
    // OpenSSL's error codes are not a stable alert enum; the client sees the
    // documented alert. Keep this hook for logging without guessing names.
    None
}

#[allow(dead_code)]
fn _assert_alert_type(_: SslAlert) {}

#[cfg(test)]
mod tests {
    use super::*;

    const HELLOS: &[(&str, &[u8])] = &[
        ("openssl", include_bytes!("../testdata/hellos/openssl.bin")),
        ("go", include_bytes!("../testdata/hellos/go.bin")),
        ("rustls", include_bytes!("../testdata/hellos/rustls.bin")),
        (
            "boringssl",
            include_bytes!("../testdata/hellos/boringssl.bin"),
        ),
        ("browser", include_bytes!("../testdata/hellos/browser.bin")),
    ];

    #[test]
    fn version_number_parsing() {
        let (maj, min, _) = openssl_version_number();
        assert!(maj >= 3, "OpenSSL 3+ expected, got {maj}.{min}");
        assert!(openssl_version_ok(), "OpenSSL 3.5+ required for tests");
    }

    #[test]
    fn parses_captured_client_hellos() {
        for (name, raw) in HELLOS {
            assert_eq!(raw[0], 0x16, "{name}: handshake record");
            let ch = client_hello_from_record(raw).unwrap_or_else(|| panic!("{name}: parse"));
            assert_eq!(
                ch.sni.as_deref(),
                Some("hello.lab.postquantumindex.org"),
                "{name}: SNI"
            );
            assert!(
                ch.groups.contains(&0x11ec),
                "{name}: X25519MLKEM768 in supported_groups"
            );
            assert!(
                ch.versions.contains(&0x0304),
                "{name}: TLS 1.3 in supported_versions"
            );
            assert!(!ch.ciphers.is_empty(), "{name}: cipher suites");
            assert!(!ch.sig_algs.is_empty(), "{name}: signature algorithms");
        }
    }

    #[test]
    fn captured_hellos_have_expected_shapes() {
        let openssl = client_hello_from_record(HELLOS[0].1).unwrap();
        assert!(openssl
            .sig_algs
            .iter()
            .any(|s| matches!(s, 0x0904..=0x0906)));
        let go = client_hello_from_record(HELLOS[1].1).unwrap();
        assert!(go.sig_algs_cert.is_some());
        let bog = client_hello_from_record(HELLOS[3].1).unwrap();
        assert!(
            bog.ciphers
                .iter()
                .chain(&bog.exts)
                .chain(&bog.raw_groups)
                .any(|v| pq_doctor::parser::is_grease(*v)),
            "BoringSSL sends GREASE"
        );
    }

    #[tokio::test]
    async fn hello_spanning_two_tcp_segments() {
        let raw = HELLOS[0].1;
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let split = 100;
        let first = raw[..split].to_vec();
        let rest = raw[split..].to_vec();
        let writer = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            client.write_all(&first).await.unwrap();
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            client.write_all(&rest).await.unwrap();
            // Keep the writer open until the reader finishes.
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        });
        let record = read_first_record(&mut server).await.expect("record");
        assert_eq!(record, raw);
        assert!(client_hello_from_record(&record).is_some());
        writer.abort();
    }

    #[tokio::test]
    async fn record_above_16k_is_rejected() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let writer = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            // TLS handshake header claiming 16 KB + 1 byte.
            let mut header = vec![0x16, 0x03, 0x03, 0x40, 0x01];
            header.extend(std::iter::repeat_n(0u8, 16 * 1024 + 1));
            let _ = client.write_all(&header).await;
        });
        assert!(read_first_record(&mut server).await.is_none());
        writer.abort();
    }

    #[tokio::test]
    async fn non_handshake_first_record_is_rejected_without_reply() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let writer = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            // Application data record, not a TLS handshake.
            let _ = client
                .write_all(&[0x17, 0x03, 0x03, 0x00, 0x02, 0xaa, 0xbb])
                .await;
        });
        assert!(read_first_record(&mut server).await.is_none());
        writer.abort();
    }

    #[test]
    fn hrr_wire_analysis() {
        // Minimal ServerHello with HRR random, then no final ServerHello yet.
        let mut hrr = Vec::new();
        hrr.extend_from_slice(&[0x03, 0x03]);
        hrr.extend_from_slice(&HRR_RANDOM);
        hrr.push(0); // session id length
        hrr.extend_from_slice(&[0x13, 0x02]); // cipher
        hrr.push(0); // compression
        hrr.extend_from_slice(&[0x00, 0x00]); // extensions
        let mut hs = vec![0x02, 0, 0, hrr.len() as u8];
        hs.extend_from_slice(&hrr);
        let mut rec = vec![0x16, 0x03, 0x03, 0x00, hs.len() as u8];
        rec.extend_from_slice(&hs);
        let w = analyze_wire(&[], &rec);
        assert!(w.hrr);
        assert!(w.version.is_none());
    }
}
