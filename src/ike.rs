//! `probe ike://host[:500]`: which key exchange an IKEv2 responder (an
//! IPsec VPN gateway) picks, and whether it adds ML-KEM.
//!
//! One IKE_SA_INIT request (RFC 7296 §1.2) over UDP, offering classical
//! groups plus ML-KEM through RFC 9370 additional key exchanges (ADDKE1..3,
//! transform types 6..8). The responder's IKE_SA_INIT answer says what it
//! chose. pq-doctor never sends IKE_AUTH and never finishes an SA: the
//! responder's half-open state times out on its own.
//!
//! Values from the IANA IKEv2 registry
//! (<https://www.iana.org/assignments/ikev2-parameters/ikev2-parameters.xhtml>):
//! ML-KEM-512/768/1024 are Key Exchange Method IDs 35/36/37
//! (draft-ietf-ipsecme-ikev2-mlkem), ADDKE1..7 are transform types 6..12
//! (RFC 9370), and RFC 9370 §2.2.1 requires INTERMEDIATE_EXCHANGE_SUPPORTED
//! (RFC 9242) in the same message as ADDKE transforms.

use std::net::UdpSocket;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Result};

pub const PORT: u16 = 500;
/// NAT traversal (RFC 3948): IKE behind a four-zero-byte non-ESP marker.
pub const NAT_T_PORT: u16 = 4500;

// Exchange and payload types (RFC 7296 §3.1, §3.2).
const IKE_SA_INIT: u8 = 34;
const P_SA: u8 = 33;
const P_KE: u8 = 34;
const P_NONCE: u8 = 40;
const P_NOTIFY: u8 = 41;
const P_VENDOR: u8 = 43;
const P_SK: u8 = 46;
const P_SKF: u8 = 53;
const FLAG_INITIATOR: u8 = 0x08;
const FLAG_RESPONSE: u8 = 0x20;

// Transform types (RFC 7296 §3.3.2, RFC 9370 §2.2.1).
const T_ENCR: u8 = 1;
const T_PRF: u8 = 2;
const T_INTEG: u8 = 3;
const T_KE: u8 = 4;
const T_ADDKE1: u8 = 6;
const T_ADDKE7: u8 = 12;

// Notify types (RFC 7296 §3.10.1, RFC 9242, RFC 9370).
pub const N_INVALID_SYNTAX: u16 = 7;
pub const N_NO_PROPOSAL_CHOSEN: u16 = 14;
pub const N_INVALID_KE_PAYLOAD: u16 = 17;
pub const N_COOKIE: u16 = 16390;
pub const N_INTERMEDIATE_EXCHANGE_SUPPORTED: u16 = 16438;

const ATTR_KEY_LENGTH: u16 = 14;

// Algorithms offered.
const ENCR_AES_CBC: u16 = 12;
const ENCR_AES_GCM_16: u16 = 20;
const ENCR_CHACHA20_POLY1305: u16 = 28;
const PRF_HMAC_SHA1: u16 = 2;
const PRF_HMAC_SHA2_256: u16 = 5;
const PRF_HMAC_SHA2_384: u16 = 6;
const PRF_HMAC_SHA2_512: u16 = 7;
const AUTH_HMAC_SHA1_96: u16 = 2;
const AUTH_HMAC_SHA2_256_128: u16 = 12;
const AUTH_HMAC_SHA2_384_192: u16 = 13;
const AUTH_HMAC_SHA2_512_256: u16 = 14;

pub const MLKEM512: u16 = 35;
pub const MLKEM768: u16 = 36;
pub const MLKEM1024: u16 = 37;

/// Classical groups offered, in pq-doctor's order: ones it can make a key
/// share for (a real ephemeral key, or the generator 2 for MODP groups).
pub const CLASSICAL: &[u16] = &[31, 19, 20, 21, 14, 15, 16];
/// ML-KEM offered in each additional key exchange slot, then NONE (0) so a
/// responder with no ML-KEM can still answer and say so.
const ADDKE_OFFER: &[u16] = &[MLKEM768, MLKEM1024, MLKEM512, 0];
/// Additional key exchange slots offered (ADDKE1..ADDKE3).
const ADDKE_SLOTS: u8 = 3;

pub fn is_mlkem(id: u16) -> bool {
    matches!(id, MLKEM512..=MLKEM1024)
}

/// Key Exchange Method names, as strongSwan spells them (`x25519`,
/// `ecp256`, `modp2048`, `mlkem768`).
pub fn ke_name(id: u16) -> String {
    match id {
        0 => "none".into(),
        1 => "modp768".into(),
        2 => "modp1024".into(),
        5 => "modp1536".into(),
        14 => "modp2048".into(),
        15 => "modp3072".into(),
        16 => "modp4096".into(),
        17 => "modp6144".into(),
        18 => "modp8192".into(),
        19 => "ecp256".into(),
        20 => "ecp384".into(),
        21 => "ecp521".into(),
        31 => "x25519".into(),
        32 => "x448".into(),
        MLKEM512 => "mlkem512".into(),
        MLKEM768 => "mlkem768".into(),
        MLKEM1024 => "mlkem1024".into(),
        n => format!("group {n}"),
    }
}

/// "ML-KEM-768" for the human-readable text.
pub fn ke_label(id: u16) -> String {
    match id {
        MLKEM512 => "ML-KEM-512".into(),
        MLKEM768 => "ML-KEM-768".into(),
        MLKEM1024 => "ML-KEM-1024".into(),
        n => ke_name(n),
    }
}

/// MODP group sizes in bytes (RFC 2409, RFC 3526).
fn modp_len(id: u16) -> Option<usize> {
    Some(match id {
        1 => 96,
        2 => 128,
        5 => 192,
        14 => 256,
        15 => 384,
        16 => 512,
        17 => 768,
        18 => 1024,
        _ => return None,
    })
}

/// Can pq-doctor make a key share for this group?
pub fn can_offer(id: u16) -> bool {
    matches!(id, 19 | 20 | 21 | 31) || modp_len(id).is_some()
}

/// A KE payload's key data for `group`: a fresh ephemeral public key for
/// the curves, the generator (2) for MODP groups. The private half is
/// dropped: no key is ever derived.
pub fn key_share(group: u16) -> Result<Vec<u8>> {
    use aws_lc_rs::agreement;
    if let Some(n) = modp_len(group) {
        let mut v = vec![0u8; n];
        v[n - 1] = 2;
        return Ok(v);
    }
    let alg = match group {
        19 => &agreement::ECDH_P256,
        20 => &agreement::ECDH_P384,
        21 => &agreement::ECDH_P521,
        31 => &agreement::X25519,
        _ => bail!("no key share for {}", ke_name(group)),
    };
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let k = agreement::EphemeralPrivateKey::generate(alg, &rng)
        .map_err(|_| anyhow!("generating a key share"))?;
    let public = k
        .compute_public_key()
        .map_err(|_| anyhow!("generating a key share"))?;
    let bytes = public.as_ref();
    // RFC 5903 §7: ECP key data is x || y, without SEC1's 0x04 prefix.
    Ok(match group {
        19..=21 => bytes.get(1..).unwrap_or_default().to_vec(),
        _ => bytes.to_vec(),
    })
}

/// One IKE_SA_INIT request.
#[derive(Debug, Clone)]
pub struct Request {
    pub spi: [u8; 8],
    pub group: u16,
    pub key_data: Vec<u8>,
    pub nonce: Vec<u8>,
    pub cookie: Option<Vec<u8>>,
}

fn u16be(v: u16) -> [u8; 2] {
    v.to_be_bytes()
}

fn transform(ttype: u8, id: u16, key_len: Option<u16>, last: bool) -> Vec<u8> {
    let mut t = vec![if last { 0 } else { 3 }, 0, 0, 0, ttype, 0];
    t.extend(u16be(id));
    if let Some(bits) = key_len {
        t.extend(u16be(0x8000 | ATTR_KEY_LENGTH));
        t.extend(u16be(bits));
    }
    let len = t.len() as u16;
    t[2..4].copy_from_slice(&u16be(len));
    t
}

/// A proposal: AEAD (no INTEG) or AES-CBC with HMAC; with or without the
/// ML-KEM additional key exchanges.
fn proposal(num: u8, last: bool, aead: bool, addke: bool) -> Vec<u8> {
    let mut ts: Vec<(u8, u16, Option<u16>)> = Vec::new();
    if aead {
        ts.push((T_ENCR, ENCR_AES_GCM_16, Some(256)));
        ts.push((T_ENCR, ENCR_AES_GCM_16, Some(128)));
        ts.push((T_ENCR, ENCR_CHACHA20_POLY1305, None));
    } else {
        ts.push((T_ENCR, ENCR_AES_CBC, Some(256)));
        ts.push((T_ENCR, ENCR_AES_CBC, Some(128)));
    }
    for p in [
        PRF_HMAC_SHA2_256,
        PRF_HMAC_SHA2_384,
        PRF_HMAC_SHA2_512,
        PRF_HMAC_SHA1,
    ] {
        ts.push((T_PRF, p, None));
    }
    if !aead {
        for i in [
            AUTH_HMAC_SHA2_256_128,
            AUTH_HMAC_SHA2_384_192,
            AUTH_HMAC_SHA2_512_256,
            AUTH_HMAC_SHA1_96,
        ] {
            ts.push((T_INTEG, i, None));
        }
    }
    for g in CLASSICAL {
        ts.push((T_KE, *g, None));
    }
    if addke {
        for slot in 0..ADDKE_SLOTS {
            for k in ADDKE_OFFER {
                ts.push((T_ADDKE1 + slot, *k, None));
            }
        }
    }
    let n = ts.len();
    let mut body = Vec::new();
    for (i, (tt, id, kl)) in ts.into_iter().enumerate() {
        body.extend(transform(tt, id, kl, i + 1 == n));
    }
    // Proposal substructure (RFC 7296 §3.3.1): protocol 1 (IKE), no SPI
    // in an initial IKE_SA_INIT.
    let mut p = vec![if last { 0 } else { 2 }, 0, 0, 0, num, 1, 0, n as u8];
    p.extend(body);
    let len = p.len() as u16;
    p[2..4].copy_from_slice(&u16be(len));
    p
}

fn notify(ntype: u16, data: &[u8]) -> Vec<u8> {
    let mut b = vec![0, 0];
    b.extend(u16be(ntype));
    b.extend(data);
    b
}

/// The SA payload's body: proposals 1-2 add ML-KEM (AEAD, then CBC),
/// 3-4 are the same without it, for responders that don't know RFC 9370
/// (an unknown transform type makes a proposal unacceptable, RFC 7296
/// §3.3.6).
pub fn sa_body() -> Vec<u8> {
    let mut b = proposal(1, false, true, true);
    b.extend(proposal(2, false, false, true));
    b.extend(proposal(3, false, true, false));
    b.extend(proposal(4, true, false, false));
    b
}

/// Encode an IKE_SA_INIT request (RFC 7296 §1.2; a COOKIE first when
/// retrying with one, §2.6).
pub fn encode(r: &Request) -> Vec<u8> {
    let mut payloads: Vec<(u8, Vec<u8>)> = Vec::new();
    if let Some(c) = &r.cookie {
        payloads.push((P_NOTIFY, notify(N_COOKIE, c)));
    }
    payloads.push((P_SA, sa_body()));
    let mut ke = u16be(r.group).to_vec();
    ke.extend([0, 0]);
    ke.extend(&r.key_data);
    payloads.push((P_KE, ke));
    payloads.push((P_NONCE, r.nonce.clone()));
    payloads.push((P_NOTIFY, notify(N_INTERMEDIATE_EXCHANGE_SUPPORTED, &[])));

    let mut out = Vec::with_capacity(1024);
    out.extend(r.spi);
    out.extend([0u8; 8]);
    out.push(payloads[0].0);
    out.push(0x20); // IKEv2
    out.push(IKE_SA_INIT);
    out.push(FLAG_INITIATOR);
    out.extend([0u8; 4]); // Message ID 0
    out.extend([0u8; 4]); // length, below
    for (i, (_, body)) in payloads.iter().enumerate() {
        let next = payloads.get(i + 1).map_or(0, |p| p.0);
        out.push(next);
        out.push(0);
        out.extend(u16be((body.len() + 4) as u16));
        out.extend(body);
    }
    let len = out.len() as u32;
    out[24..28].copy_from_slice(&len.to_be_bytes());
    out
}

/// The proposal the responder chose.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Chosen {
    pub encr: Option<(u16, Option<u16>)>,
    pub prf: Option<u16>,
    pub integ: Option<u16>,
    pub ke: Option<u16>,
    /// ADDKE1..ADDKE7: the chosen method, `Some(0)` for NONE.
    pub addke: [Option<u16>; 7],
}

impl Chosen {
    /// The ML-KEM methods among the additional key exchanges.
    pub fn mlkem(&self) -> Vec<u16> {
        self.addke
            .iter()
            .flatten()
            .copied()
            .filter(|k| is_mlkem(*k))
            .collect()
    }
    /// Did the responder fill in an ADDKE slot (NONE counts)? Then it
    /// knows RFC 9370.
    pub fn knows_addke(&self) -> bool {
        self.addke.iter().any(Option::is_some)
    }
}

/// What a datagram said, as far as pq-doctor reads it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Response {
    pub spi_i: [u8; 8],
    pub spi_r: [u8; 8],
    /// Major version (2 for IKEv2, 1 for an IKEv1 answer).
    pub major: u8,
    pub exchange: u8,
    pub flags: u8,
    pub chosen: Option<Chosen>,
    pub ke_group: Option<u16>,
    pub notifies: Vec<(u16, Vec<u8>)>,
    pub vendor_ids: Vec<Vec<u8>>,
}

impl Response {
    pub fn notify(&self, t: u16) -> Option<&[u8]> {
        self.notifies
            .iter()
            .find(|(n, _)| *n == t)
            .map(|(_, d)| d.as_slice())
    }
    /// Error notifications are types 1..16383 (RFC 7296 §3.10.1).
    pub fn error(&self) -> Option<u16> {
        self.notifies
            .iter()
            .map(|(t, _)| *t)
            .find(|t| (1..16384).contains(t))
    }
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

/// The first proposal in an SA payload (a response has exactly one).
fn parse_sa(body: &[u8]) -> Result<Chosen, String> {
    if body.len() < 8 {
        return Err("short proposal".into());
    }
    let plen = usize::from(be16(body, 2).unwrap_or(0));
    if plen < 8 || plen > body.len() {
        return Err("bad proposal length".into());
    }
    let spi_size = usize::from(body[6]);
    let ntrans = usize::from(body[7]);
    let p = &body[..plen];
    let mut at = 8 + spi_size;
    let mut c = Chosen::default();
    for _ in 0..ntrans {
        if at + 8 > p.len() {
            return Err("truncated transform".into());
        }
        let tlen = usize::from(be16(p, at + 2).unwrap_or(0));
        if tlen < 8 || at + tlen > p.len() {
            return Err("bad transform length".into());
        }
        let ttype = p[at + 4];
        let id = be16(p, at + 6).unwrap_or(0);
        let mut key_len = None;
        let mut a = at + 8;
        while a + 4 <= at + tlen {
            let atype = be16(p, a).unwrap_or(0);
            let val = be16(p, a + 2).unwrap_or(0);
            if atype & 0x8000 != 0 {
                if atype & 0x7fff == ATTR_KEY_LENGTH {
                    key_len = Some(val);
                }
                a += 4;
            } else {
                a += 4 + usize::from(val);
            }
        }
        match ttype {
            T_ENCR => c.encr = c.encr.or(Some((id, key_len))),
            T_PRF => c.prf = c.prf.or(Some(id)),
            T_INTEG => c.integ = c.integ.or(Some(id)),
            T_KE => c.ke = c.ke.or(Some(id)),
            T_ADDKE1..=T_ADDKE7 => {
                let slot = &mut c.addke[usize::from(ttype - T_ADDKE1)];
                *slot = slot.or(Some(id));
            }
            _ => {}
        }
        at += tlen;
    }
    Ok(c)
}

/// Decode an IKE message far enough to read an IKE_SA_INIT answer. Never
/// panics: anything malformed is an error.
pub fn decode(buf: &[u8]) -> Result<Response, String> {
    if buf.len() < 28 {
        return Err("shorter than an IKE header".into());
    }
    let mut r = Response::default();
    r.spi_i.copy_from_slice(&buf[0..8]);
    r.spi_r.copy_from_slice(&buf[8..16]);
    r.major = buf[17] >> 4;
    r.exchange = buf[18];
    r.flags = buf[19];
    if r.major != 2 {
        return Ok(r);
    }
    let len = u32::from_be_bytes([buf[24], buf[25], buf[26], buf[27]]) as usize;
    if len < 28 || len > buf.len() {
        return Err("bad IKE message length".into());
    }
    let msg = &buf[..len];
    let mut next = buf[16];
    let mut at = 28;
    while next != 0 {
        if at + 4 > msg.len() {
            return Err("truncated payload header".into());
        }
        let plen = usize::from(be16(msg, at + 2).unwrap_or(0));
        if plen < 4 || at + plen > msg.len() {
            return Err("bad payload length".into());
        }
        let body = &msg[at + 4..at + plen];
        match next {
            P_SA => r.chosen = Some(parse_sa(body)?),
            P_KE => r.ke_group = be16(body, 0),
            P_NOTIFY => {
                if body.len() < 4 {
                    return Err("short notify".into());
                }
                let spi = usize::from(body[1]);
                let t = be16(body, 2).unwrap_or(0);
                let data = body.get(4 + spi..).ok_or("short notify")?;
                r.notifies.push((t, data.to_vec()));
            }
            P_VENDOR => r.vendor_ids.push(body.to_vec()),
            // Encrypted payloads end the readable part.
            P_SK | P_SKF => break,
            _ => {}
        }
        next = msg[at];
        at += plen;
    }
    Ok(r)
}

/// What the responder said, in the end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// It chose a proposal. `intermediate`: it agreed to IKE_INTERMEDIATE.
    Chosen {
        chosen: Chosen,
        intermediate: bool,
    },
    /// INVALID_KE_PAYLOAD naming a group pq-doctor didn't (or can't) send.
    AsksFor(u16),
    NoProposal,
    /// Another error notification.
    Error(u16),
    /// It answered in IKEv1.
    IkeV1,
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    if aws_lc_rs::rand::fill(&mut b).is_err() {
        // Uniqueness is all that matters here.
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1)
            .to_be_bytes();
        for (i, x) in b.iter_mut().enumerate() {
            *x = t[i % t.len()] ^ (i as u8);
        }
    }
    b
}

/// Send one request and wait for its answer: two tries, each half the
/// timeout (at least a second). Datagrams that aren't the answer to this
/// request are ignored.
fn exchange(
    sock: &UdpSocket,
    req: &[u8],
    spi: &[u8; 8],
    nat_t: bool,
    timeout: Duration,
) -> Result<Response> {
    let per_try = (timeout / 2).max(Duration::from_secs(1));
    let mut wire = Vec::with_capacity(req.len() + 4);
    if nat_t {
        wire.extend([0u8; 4]);
    }
    wire.extend(req);
    let mut buf = vec![0u8; 65536];
    for _ in 0..2 {
        crate::net::pace();
        sock.send(&wire)?;
        let deadline = Instant::now() + per_try;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            sock.set_read_timeout(Some(left))?;
            let n = match sock.recv(&mut buf) {
                Ok(n) => n,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    continue
                }
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    bail!("refused: nothing listens there (ICMP port unreachable after connecting to it)")
                }
                Err(e) => return Err(e.into()),
            };
            let mut d = &buf[..n];
            if nat_t {
                match d.strip_prefix(&[0u8; 4]) {
                    Some(rest) => d = rest,
                    None => continue,
                }
            }
            let Ok(r) = decode(d) else { continue };
            if &r.spi_i != spi {
                continue;
            }
            if r.major == 1 || (r.exchange == IKE_SA_INIT && r.flags & FLAG_RESPONSE != 0) {
                return Ok(r);
            }
        }
    }
    bail!("timed out: no IKE answer after 2 tries")
}

/// Ask an IKEv2 responder which key exchanges it would use. At most four
/// requests: the first, once more with a COOKIE if it asks (RFC 7296 §2.6),
/// once more with the group it asks for in INVALID_KE_PAYLOAD (§1.3), and a
/// COOKIE after that.
pub fn probe(host: &str, port: u16, timeout: Duration) -> Result<Outcome> {
    let sock = crate::net::udp_connect(host, port)?;
    let nat_t = port == NAT_T_PORT;
    let spi = loop {
        let s: [u8; 8] = random();
        if s != [0; 8] {
            break s;
        }
    };
    let nonce: [u8; 32] = random();
    let mut group = CLASSICAL[0];
    let mut cookie: Option<Vec<u8>> = None;
    let mut cookies = 0;
    let mut regrouped = false;
    for _ in 0..4 {
        let req = Request {
            spi,
            group,
            key_data: key_share(group)?,
            nonce: nonce.to_vec(),
            cookie: cookie.clone(),
        };
        let r = exchange(&sock, &encode(&req), &spi, nat_t, timeout)?;
        if r.major == 1 {
            return Ok(Outcome::IkeV1);
        }
        if let Some(c) = r.notify(N_COOKIE) {
            if cookies < 2 && !c.is_empty() && c.len() <= 64 {
                cookies += 1;
                cookie = Some(c.to_vec());
                continue;
            }
            bail!("the responder keeps asking for a cookie");
        }
        if let Some(d) = r.notify(N_INVALID_KE_PAYLOAD) {
            let want = be16(d, 0).unwrap_or(0);
            if !regrouped && want != group && can_offer(want) {
                regrouped = true;
                group = want;
                continue;
            }
            return Ok(Outcome::AsksFor(want));
        }
        if r.notify(N_NO_PROPOSAL_CHOSEN).is_some() {
            return Ok(Outcome::NoProposal);
        }
        if let Some(e) = r.error() {
            return Ok(Outcome::Error(e));
        }
        let intermediate = r.notify(N_INTERMEDIATE_EXCHANGE_SUPPORTED).is_some();
        if let Some(chosen) = r.chosen {
            return Ok(Outcome::Chosen {
                chosen,
                intermediate,
            });
        }
        bail!("the IKE_SA_INIT answer had no SA payload");
    }
    bail!("gave up after 4 requests")
}

fn encr_name(id: u16, bits: Option<u16>) -> String {
    let b = bits.map(|b| b.to_string()).unwrap_or_default();
    match id {
        ENCR_AES_CBC => format!("aes{b}"),
        ENCR_AES_GCM_16 => format!("aes{b}gcm16"),
        ENCR_CHACHA20_POLY1305 => "chacha20poly1305".into(),
        n => format!("encr {n}"),
    }
}

fn prf_name(id: u16) -> String {
    match id {
        PRF_HMAC_SHA1 => "prfsha1".into(),
        PRF_HMAC_SHA2_256 => "prfsha256".into(),
        PRF_HMAC_SHA2_384 => "prfsha384".into(),
        PRF_HMAC_SHA2_512 => "prfsha512".into(),
        n => format!("prf {n}"),
    }
}

/// The finding for an `ike://` target.
pub fn finding(layer: &str, endpoint: &str, r: Result<Outcome>) -> crate::report::Finding {
    use crate::report::{Evidence, Finding, Status};
    let outcome = match r {
        Ok(o) => o,
        Err(e) => {
            return Finding::new(
                layer,
                Status::Unknown,
                format!("IKEv2 probe of {endpoint}/udp: {e:#}"),
            )
        }
    };
    let evidence = |ke: Option<u16>, pq: Option<u16>| Evidence {
        protocol: "ike".into(),
        endpoint: Some(endpoint.to_string()),
        version: Some("2".into()),
        key_exchange: ke.map(ke_name),
        pq_key_exchange: pq.map(ke_name),
        ..Default::default()
    };
    match outcome {
        Outcome::Chosen {
            chosen,
            intermediate,
        } => {
            let suite = [
                chosen.encr.map(|(id, b)| encr_name(id, b)),
                chosen.prf.map(prf_name),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(", ");
            let ke = chosen.ke;
            let ke_text = ke.map(ke_label).unwrap_or_else(|| "no KE transform".into());
            let mlkem = chosen.mlkem();
            if let Some(k) = ke.filter(|k| is_mlkem(*k)) {
                return Finding::new(
                    layer,
                    Status::Pq,
                    format!("IKEv2 key exchange {} (post-quantum only); {suite}", ke_label(k)),
                )
                .with_evidence(evidence(Some(k), Some(k)));
            }
            if let Some(first) = mlkem.first() {
                let added: Vec<String> = mlkem.iter().map(|k| ke_label(*k)).collect();
                return Finding::new(
                    layer,
                    Status::Pq,
                    format!(
                        "IKEv2 key exchange {ke_text} + {} (RFC 9370 additional key exchange{}); {suite}",
                        added.join(" + "),
                        if intermediate { ", IKE_INTERMEDIATE agreed" } else { "" }
                    ),
                )
                .with_evidence(evidence(ke, Some(*first)));
            }
            let why = if chosen.knows_addke() {
                "it supports additional key exchanges (RFC 9370) but chose none of the ML-KEM ones offered"
            } else {
                "it chose a proposal without the ML-KEM additional key exchanges pq-doctor offered (RFC 9370)"
            };
            Finding::new(
                layer,
                Status::NotPq,
                format!("IKEv2 key exchange {ke_text} only: {why}; {suite}"),
            )
            .with_evidence(evidence(ke, None))
        }
        Outcome::AsksFor(g) if is_mlkem(g) => Finding::new(
            layer,
            Status::Pq,
            format!(
                "the responder asks for {} as its IKEv2 key exchange (INVALID_KE_PAYLOAD)",
                ke_label(g)
            ),
        )
        .with_evidence(evidence(Some(g), Some(g))),
        Outcome::AsksFor(g) => Finding::new(
            layer,
            Status::Unknown,
            format!(
                "the responder asks for {} (INVALID_KE_PAYLOAD), which pq-doctor doesn't offer: no verdict",
                ke_label(g)
            ),
        ),
        Outcome::NoProposal => Finding::new(
            layer,
            Status::Unknown,
            "the responder accepted none of pq-doctor's IKEv2 proposals (NO_PROPOSAL_CHOSEN): its algorithms differ, or it answers only known peers; check its config",
        ),
        Outcome::Error(n) => Finding::new(
            layer,
            Status::Unknown,
            format!(
                "the responder answered with IKEv2 error notification {}: no verdict",
                if n == N_INVALID_SYNTAX { "INVALID_SYNTAX".to_string() } else { n.to_string() }
            ),
        ),
        Outcome::IkeV1 => Finding::new(
            layer,
            Status::NotPq,
            "the responder answered in IKEv1, which has no post-quantum key exchange: move to IKEv2 with ML-KEM (RFC 9370)",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(cookie: Option<Vec<u8>>) -> Request {
        Request {
            spi: [1, 2, 3, 4, 5, 6, 7, 8],
            group: 31,
            key_data: vec![9; 32],
            nonce: vec![7; 32],
            cookie,
        }
    }

    /// Walk the payload chain of an encoded request: (type, body).
    fn payloads(m: &[u8]) -> Vec<(u8, Vec<u8>)> {
        let mut v = Vec::new();
        let mut next = m[16];
        let mut at = 28;
        while next != 0 {
            let len = usize::from(be16(m, at + 2).unwrap());
            v.push((next, m[at + 4..at + len].to_vec()));
            next = m[at];
            at += len;
        }
        assert_eq!(at, m.len(), "payload lengths add up to the message");
        v
    }

    #[test]
    fn encodes_an_ike_sa_init_request() {
        let m = encode(&req(None));
        // Header (RFC 7296 §3.1).
        assert_eq!(&m[0..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&m[8..16], &[0; 8]);
        assert_eq!(m[17], 0x20);
        assert_eq!(m[18], IKE_SA_INIT);
        assert_eq!(m[19], FLAG_INITIATOR);
        assert_eq!(&m[20..24], &[0; 4]);
        assert_eq!(
            u32::from_be_bytes([m[24], m[25], m[26], m[27]]) as usize,
            m.len()
        );
        let p = payloads(&m);
        let types: Vec<u8> = p.iter().map(|x| x.0).collect();
        assert_eq!(types, [P_SA, P_KE, P_NONCE, P_NOTIFY]);
        // KE: group 31, reserved, key data.
        assert_eq!(&p[1].1[..4], &[0, 31, 0, 0]);
        assert_eq!(p[1].1.len(), 4 + 32);
        // INTERMEDIATE_EXCHANGE_SUPPORTED: protocol 0, no SPI, no data.
        assert_eq!(p[3].1, [0, 0, 0x40, 0x36]);
        // Well under a typical path MTU.
        assert!(m.len() < 1200, "{}", m.len());
    }

    #[test]
    fn sa_proposals_offer_mlkem_as_additional_key_exchanges() {
        let sa = sa_body();
        let mut at = 0;
        let mut seen = Vec::new();
        loop {
            let last = sa[at];
            let len = usize::from(be16(&sa, at + 2).unwrap());
            let num = sa[at + 4];
            assert_eq!(sa[at + 5], 1, "protocol IKE");
            let c = parse_sa(&sa[at..]).unwrap();
            seen.push((num, c));
            at += len;
            if last == 0 {
                break;
            }
            assert_eq!(last, 2);
        }
        assert_eq!(at, sa.len());
        assert_eq!(seen.len(), 4);
        // parse_sa keeps the first of each type: ADDKE1 offers ML-KEM-768 first.
        assert_eq!(seen[0].1.addke[0], Some(MLKEM768));
        assert_eq!(seen[0].1.addke[2], Some(MLKEM768));
        assert_eq!(seen[0].1.addke[3], None);
        assert_eq!(seen[0].1.integ, None, "AEAD has no INTEG");
        assert_eq!(seen[1].1.integ, Some(AUTH_HMAC_SHA2_256_128));
        assert_eq!(seen[1].1.encr, Some((ENCR_AES_CBC, Some(256))));
        assert!(!seen[2].1.knows_addke() && !seen[3].1.knows_addke());
        assert_eq!(seen[3].1.ke, Some(31));
    }

    #[test]
    fn cookie_comes_first() {
        let m = encode(&req(Some(vec![0xAB; 16])));
        let p = payloads(&m);
        assert_eq!(p[0].0, P_NOTIFY);
        assert_eq!(&p[0].1[..4], &[0, 0, 0x40, 0x06]);
        assert_eq!(&p[0].1[4..], &[0xAB; 16]);
        assert_eq!(p[1].0, P_SA);
    }

    /// A responder's IKE_SA_INIT answer (RFC 7296 §1.2: HDR, SAr1, KEr,
    /// Nr, [CERTREQ]; here with RFC 9370's ADDKE1 and the RFC 9242 notify).
    fn answer(addke: Option<u16>, notifies: &[(u16, &[u8])], with_sa: bool) -> Vec<u8> {
        let mut ts = vec![
            transform(T_ENCR, ENCR_AES_GCM_16, Some(256), false),
            transform(T_PRF, PRF_HMAC_SHA2_256, None, false),
        ];
        let ke_last = addke.is_none();
        ts.push(transform(T_KE, 31, None, ke_last));
        if let Some(a) = addke {
            ts.push(transform(T_ADDKE1, a, None, true));
        }
        let mut prop = vec![0, 0, 0, 0, 1, 1, 0, ts.len() as u8];
        for t in ts {
            prop.extend(t);
        }
        let l = prop.len() as u16;
        prop[2..4].copy_from_slice(&l.to_be_bytes());
        let mut payloads: Vec<(u8, Vec<u8>)> = Vec::new();
        for (t, d) in notifies {
            payloads.push((P_NOTIFY, notify(*t, d)));
        }
        if with_sa {
            payloads.push((P_SA, prop));
            payloads.push((P_KE, [vec![0, 31, 0, 0], vec![5; 32]].concat()));
            payloads.push((P_NONCE, vec![6; 32]));
            payloads.push((P_VENDOR, b"strongSwan".to_vec()));
        }
        let mut m = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 9, 9, 9, 9, 9, 9, 9];
        m.push(payloads.first().map_or(0, |p| p.0));
        m.extend([0x20, IKE_SA_INIT, FLAG_RESPONSE, 0, 0, 0, 0, 0, 0, 0, 0]);
        for (i, (_, b)) in payloads.iter().enumerate() {
            m.push(payloads.get(i + 1).map_or(0, |p| p.0));
            m.push(0);
            m.extend(((b.len() + 4) as u16).to_be_bytes());
            m.extend(b);
        }
        let l = m.len() as u32;
        m[24..28].copy_from_slice(&l.to_be_bytes());
        m
    }

    #[test]
    fn decodes_a_hybrid_answer() {
        let m = answer(
            Some(MLKEM768),
            &[(N_INTERMEDIATE_EXCHANGE_SUPPORTED, &[])],
            true,
        );
        let r = decode(&m).unwrap();
        assert_eq!(r.major, 2);
        assert_eq!(r.spi_r, [9; 8]);
        let c = r.chosen.clone().unwrap();
        assert_eq!(c.ke, Some(31));
        assert_eq!(c.mlkem(), [MLKEM768]);
        assert_eq!(c.encr, Some((ENCR_AES_GCM_16, Some(256))));
        assert_eq!(r.ke_group, Some(31));
        assert_eq!(r.vendor_ids, [b"strongSwan".to_vec()]);
        assert!(r.notify(N_INTERMEDIATE_EXCHANGE_SUPPORTED).is_some());
        let f = finding(
            "ike vpn:500",
            "vpn:500",
            Ok(Outcome::Chosen {
                chosen: c,
                intermediate: true,
            }),
        );
        assert_eq!(f.status, crate::report::Status::Pq);
        assert!(f.detail.contains("x25519 + ML-KEM-768"), "{}", f.detail);
        let e = f.evidence.unwrap();
        assert_eq!(e.protocol, "ike");
        assert_eq!(e.pq_key_exchange.as_deref(), Some("mlkem768"));
    }

    #[test]
    fn classical_answers() {
        for addke in [Some(0), None] {
            let r = decode(&answer(addke, &[], true)).unwrap();
            let c = r.chosen.unwrap();
            assert!(c.mlkem().is_empty());
            assert_eq!(c.knows_addke(), addke.is_some());
            let f = finding(
                "ike vpn:500",
                "vpn:500",
                Ok(Outcome::Chosen {
                    chosen: c,
                    intermediate: false,
                }),
            );
            assert_eq!(f.status, crate::report::Status::NotPq);
            assert!(
                f.detail.starts_with("IKEv2 key exchange x25519 only"),
                "{}",
                f.detail
            );
        }
    }

    #[test]
    fn decodes_error_notifications() {
        let r = decode(&answer(None, &[(N_INVALID_KE_PAYLOAD, &[0, 19])], false)).unwrap();
        assert_eq!(r.notify(N_INVALID_KE_PAYLOAD), Some(&[0u8, 19][..]));
        assert_eq!(r.error(), Some(N_INVALID_KE_PAYLOAD));
        assert!(r.chosen.is_none());
        let r = decode(&answer(None, &[(N_COOKIE, &[1; 20])], false)).unwrap();
        assert_eq!(r.notify(N_COOKIE).unwrap().len(), 20);
        assert_eq!(r.error(), None);
        let r = decode(&answer(None, &[(N_NO_PROPOSAL_CHOSEN, &[])], false)).unwrap();
        assert_eq!(r.error(), Some(N_NO_PROPOSAL_CHOSEN));
    }

    #[test]
    fn verdicts_without_a_proposal() {
        use crate::report::Status;
        let s = |o| finding("ike h:500", "h:500", Ok(o)).status;
        assert_eq!(s(Outcome::AsksFor(MLKEM1024)), Status::Pq);
        assert_eq!(s(Outcome::AsksFor(28)), Status::Unknown);
        assert_eq!(s(Outcome::NoProposal), Status::Unknown);
        assert_eq!(s(Outcome::IkeV1), Status::NotPq);
        let f = finding(
            "ike h:500",
            "h:500",
            Err(anyhow!("timed out: no IKE answer after 2 tries")),
        );
        assert_eq!(f.status, Status::Unknown);
        assert!(f.detail.contains("timed out"));
    }

    #[test]
    fn ikev1_answers_are_recognised() {
        let mut m = answer(None, &[], false);
        m[17] = 0x10;
        assert_eq!(decode(&m).unwrap().major, 1);
    }

    #[test]
    fn key_shares_have_the_rfc_sizes() {
        // RFC 5903 §7 (ECP x||y), RFC 8031 (Curve25519), RFC 3526 (MODP).
        for (g, n) in [
            (19, 64),
            (20, 96),
            (21, 132),
            (31, 32),
            (14, 256),
            (16, 512),
        ] {
            assert_eq!(key_share(g).unwrap().len(), n, "group {g}");
        }
        assert!(key_share(MLKEM768).is_err());
        assert!(CLASSICAL.iter().all(|g| can_offer(*g)));
    }

    #[test]
    fn names() {
        assert_eq!(ke_name(36), "mlkem768");
        assert_eq!(ke_label(37), "ML-KEM-1024");
        assert_eq!(ke_name(19), "ecp256");
        assert_eq!(ke_name(99), "group 99");
        assert!(is_mlkem(35) && !is_mlkem(34) && !is_mlkem(38));
    }

    /// Fuzz-style: truncations, bit flips and random bytes never panic.
    #[test]
    fn garbage_never_panics() {
        let good = answer(Some(MLKEM768), &[(N_COOKIE, &[1; 8])], true);
        for cut in 0..good.len() {
            let _ = decode(&good[..cut]);
        }
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut rnd = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..20_000 {
            let mut m = good.clone();
            for _ in 0..(rnd() % 6 + 1) {
                let i = (rnd() as usize) % m.len();
                m[i] = rnd() as u8;
            }
            let _ = decode(&m);
            let len = (rnd() % 300) as usize;
            let junk: Vec<u8> = (0..len).map(|_| rnd() as u8).collect();
            let _ = decode(&junk);
            let mut hdr = good[..28].to_vec();
            hdr.extend(&junk);
            let l = hdr.len() as u32;
            hdr[24..28].copy_from_slice(&l.to_be_bytes());
            let _ = decode(&hdr);
        }
        // Zero-length payloads and transforms are errors, not loops.
        let mut m = good.clone();
        m[30] = 0;
        m[31] = 0;
        assert!(decode(&m).is_err());
    }
}
