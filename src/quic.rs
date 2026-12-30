//! QUIC in `pq-doctor pcap`: read the TLS handshake out of Initial packets.
//!
//! QUIC encrypts even its first packets, but the Initial keys are derived
//! from the Destination Connection ID the client chose for its first Initial
//! and a salt published in the RFC, so any observer can compute them (RFC
//! 9001 §5.2: "Initial packets are not protected against eavesdropping").
//! This module decrypts the client's and the server's Initial packets,
//! reassembles their CRYPTO frames (the TLS ClientHello and ServerHello), and
//! hands the two handshake streams to the same verdict code as TLS over TCP
//! (`pcap::quic_conn`).
//!
//! Supported: QUIC version 1 (RFC 9000, RFC 9001) and version 2 (RFC 9369),
//! Retry (keys derived again from the Retry's Source Connection ID), and
//! coalesced packets (only the Initial ones are decrypted; the others are
//! skipped by their Length). Capture files are untrusted input: every length
//! is checked, nothing panics on garbage, and buffers are capped (per
//! direction of a connection, and in total).

use std::collections::{BTreeMap, HashMap};
use std::net::UdpSocket;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Result};
use aws_lc_rs::aead::{self, quic as hp, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf;
use rustls::pki_types::ServerName;

use crate::pcap::{self, Conn, Ep};
use crate::tls::TlsProbe;

/// QUIC version 1 (RFC 9000 §15).
const V1: u32 = 0x0000_0001;
/// QUIC version 2 (RFC 9369 §3.1).
const V2: u32 = 0x6b33_43cf;

/// RFC 9001 §5.2.
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
/// RFC 9369 §3.3.1.
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];
/// Retry Integrity Tag key and nonce: RFC 9001 §5.8 (v1), RFC 9369 §3.3.3 (v2).
const RETRY_V1: ([u8; 16], [u8; 12]) = (
    [
        0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8,
        0x4e,
    ],
    [
        0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
    ],
);
const RETRY_V2: ([u8; 16], [u8; 12]) = (
    [
        0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2, 0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc,
        0x92,
    ],
    [
        0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a,
    ],
);

/// CRYPTO bytes kept per direction of a connection, like the TCP path.
const CRYPTO_CAP: usize = 64 * 1024;
/// CRYPTO bytes kept across all QUIC connections.
const TOTAL_CAP: usize = 64 * 1024 * 1024;
const MAX_CONNS: usize = 100_000;
const MAX_TUPLES: usize = 1_000_000;
/// RFC 9000 §17.2: connection IDs are at most 20 bytes in versions 1 and 2.
const MAX_CID: usize = 20;
/// Port QUIC connections are recognised on.
const PORT: u16 = 443;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Version {
    V1,
    V2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
}

impl Version {
    fn from_wire(v: u32) -> Option<Version> {
        match v {
            V1 => Some(Version::V1),
            V2 => Some(Version::V2),
            _ => None,
        }
    }

    fn wire(self) -> u32 {
        match self {
            Version::V1 => V1,
            Version::V2 => V2,
        }
    }

    fn salt(self) -> &'static [u8] {
        match self {
            Version::V1 => &SALT_V1,
            Version::V2 => &SALT_V2,
        }
    }

    /// Prefix of the packet protection labels: "quic key" (RFC 9001 §5.1),
    /// "quicv2 key" (RFC 9369 §3.3.2).
    fn label(self) -> &'static str {
        match self {
            Version::V1 => "quic",
            Version::V2 => "quicv2",
        }
    }

    fn retry_key(self) -> &'static ([u8; 16], [u8; 12]) {
        match self {
            Version::V1 => &RETRY_V1,
            Version::V2 => &RETRY_V2,
        }
    }

    /// Long Header Packet Type, bits 0x30 of the first byte: RFC 9000
    /// §17.2 (v1), RFC 9369 §3.2 (v2).
    fn kind(self, first: u8) -> Kind {
        let t = (first >> 4) & 0x03;
        match (self, t) {
            (Version::V1, 0) | (Version::V2, 1) => Kind::Initial,
            (Version::V1, 1) | (Version::V2, 2) => Kind::ZeroRtt,
            (Version::V1, 2) | (Version::V2, 3) => Kind::Handshake,
            _ => Kind::Retry,
        }
    }
}

// ---------------------------------------------------------------------------
// Keys (RFC 9001 §5.1, §5.2)

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-Expand-Label (RFC 8446 §7.1) with an empty context, as QUIC uses it
/// (RFC 9001 §5.1): the label gets the "tls13 " prefix.
fn expand_label(prk: &hkdf::Prk, label: &str, out: &mut [u8]) {
    let full = format!("tls13 {label}");
    let len = (out.len() as u16).to_be_bytes();
    let label_len = [full.len() as u8];
    let info: [&[u8]; 4] = [&len, &label_len, full.as_bytes(), &[0]];
    // Lengths here are 12 to 32 bytes, far below HKDF's 255 * 32 limit.
    if let Ok(okm) = prk.expand(&info, Len(out.len())) {
        let _ = okm.fill(out);
    }
}

fn prk(secret: &[u8]) -> hkdf::Prk {
    hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, secret)
}

/// client_initial_secret and server_initial_secret (RFC 9001 §5.2):
/// initial_secret = HKDF-Extract(initial_salt, client_dst_connection_id),
/// then HKDF-Expand-Label with "client in" / "server in".
fn initial_secrets(v: Version, dcid: &[u8]) -> ([u8; 32], [u8; 32]) {
    let initial = hkdf::Salt::new(hkdf::HKDF_SHA256, v.salt()).extract(dcid);
    let (mut c, mut s) = ([0u8; 32], [0u8; 32]);
    expand_label(&initial, "client in", &mut c);
    expand_label(&initial, "server in", &mut s);
    (c, s)
}

/// Raw key material for one direction: (key, iv, hp), RFC 9001 §5.1.
fn key_material(v: Version, secret: &[u8]) -> ([u8; 16], [u8; 12], [u8; 16]) {
    let (mut key, mut iv, mut hpk) = ([0u8; 16], [0u8; 12], [0u8; 16]);
    let secret = prk(secret);
    expand_label(&secret, &format!("{} key", v.label()), &mut key);
    expand_label(&secret, &format!("{} iv", v.label()), &mut iv);
    expand_label(&secret, &format!("{} hp", v.label()), &mut hpk);
    (key, iv, hpk)
}

/// Packet protection for one direction. Initial packets always use
/// AEAD_AES_128_GCM (RFC 9001 §5.2) and AES header protection (§5.4.3).
struct Keys {
    key: LessSafeKey,
    iv: [u8; 12],
    hp: hp::HeaderProtectionKey,
}

impl Keys {
    fn new(v: Version, secret: &[u8]) -> Option<Keys> {
        let (key, iv, hpk) = key_material(v, secret);
        Some(Keys {
            key: LessSafeKey::new(UnboundKey::new(&aead::AES_128_GCM, &key).ok()?),
            iv,
            hp: hp::HeaderProtectionKey::new(&hp::AES_128, &hpk).ok()?,
        })
    }

    /// [client, server] keys for a connection whose client chose `dcid`.
    fn pair(v: Version, dcid: &[u8]) -> Option<[Keys; 2]> {
        let (c, s) = initial_secrets(v, dcid);
        Some([Keys::new(v, &c)?, Keys::new(v, &s)?])
    }

    /// RFC 9001 §5.3: the packet number, left-padded to the IV's size,
    /// XORed with the IV.
    fn nonce(&self, pn: u64) -> [u8; 12] {
        let mut n = self.iv;
        for (a, b) in n[4..].iter_mut().zip(pn.to_be_bytes()) {
            *a ^= b;
        }
        n
    }
}

// ---------------------------------------------------------------------------
// Packets

/// A variable-length integer (RFC 9000 §16).
fn varint(r: &mut &[u8]) -> Option<u64> {
    let first = *r.first()?;
    let len = 1usize << (first >> 6);
    let b = r.get(..len)?;
    let mut v = u64::from(first & 0x3f);
    for &x in &b[1..] {
        v = v << 8 | u64::from(x);
    }
    *r = &r[len..];
    Some(v)
}

fn take<'a>(r: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let b = r.get(..n)?;
    *r = &r[n..];
    Some(b)
}

/// Packet number decoding (RFC 9000 §17.1, Appendix A.3).
fn decode_pn(largest: Option<u64>, truncated: u64, bits: u32) -> u64 {
    let expected = largest.map_or(0, |l| l + 1);
    let win = 1u64 << bits;
    let hwin = win / 2;
    let mask = win - 1;
    let candidate = (expected & !mask) | truncated;
    if candidate + hwin <= expected && candidate < (1 << 62) - win {
        candidate + win
    } else if candidate > expected + hwin && candidate >= win {
        candidate - win
    } else {
        candidate
    }
}

/// Remove header protection (RFC 9001 §5.4.1, sample per §5.4.2) and the
/// AEAD (§5.3) from a long-header packet: `packet` runs from the first byte
/// to the end of its Length, and the packet number starts at `pn_offset`.
/// Returns the packet number and the plaintext frames.
fn open(k: &Keys, packet: &[u8], pn_offset: usize, largest: Option<u64>) -> Option<(u64, Vec<u8>)> {
    let sample = packet.get(pn_offset + 4..pn_offset + 4 + 16)?;
    let mask = k.hp.new_mask(sample).ok()?;
    // Long header: the low 4 bits of the first byte are protected.
    let first = packet[0] ^ (mask[0] & 0x0f);
    let pn_len = usize::from(first & 0x03) + 1;
    let mut header = packet.get(..pn_offset + pn_len)?.to_vec();
    header[0] = first;
    let mut truncated = 0u64;
    for i in 0..pn_len {
        header[pn_offset + i] ^= mask[1 + i];
        truncated = truncated << 8 | u64::from(header[pn_offset + i]);
    }
    let pn = decode_pn(largest, truncated, 8 * pn_len as u32);
    let mut payload = packet[pn_offset + pn_len..].to_vec();
    if payload.len() < 16 {
        return None;
    }
    let plain = k
        .key
        .open_in_place(
            Nonce::assume_unique_for_key(k.nonce(pn)),
            Aad::from(&header),
            &mut payload,
        )
        .ok()?
        .len();
    payload.truncate(plain);
    Some((pn, payload))
}

/// CRYPTO frames (offset, data) in a decrypted Initial packet. Initial
/// packets may carry only PADDING, PING, ACK, CRYPTO and CONNECTION_CLOSE
/// (RFC 9000 §12.4, Table 3); anything else ends the walk.
fn crypto_frames(mut p: &[u8]) -> Vec<(u64, &[u8])> {
    let mut out = Vec::new();
    let mut walk = || -> Option<()> {
        while let Some(&t) = p.first() {
            p = &p[1..];
            match t {
                // PADDING (§19.1), PING (§19.2).
                0x00 | 0x01 => {}
                // ACK, ACK with ECN counts (§19.3).
                0x02 | 0x03 => {
                    varint(&mut p)?; // Largest Acknowledged
                    varint(&mut p)?; // ACK Delay
                    let ranges = varint(&mut p)?;
                    varint(&mut p)?; // First ACK Range
                                     // Each range is two varints (at least two bytes), so a
                                     // count larger than what's left is garbage.
                    if ranges > p.len() as u64 {
                        return None;
                    }
                    for _ in 0..ranges {
                        varint(&mut p)?; // Gap
                        varint(&mut p)?; // ACK Range Length
                    }
                    if t == 0x03 {
                        for _ in 0..3 {
                            varint(&mut p)?; // ECT0, ECT1, ECN-CE
                        }
                    }
                }
                // CRYPTO (§19.6).
                0x06 => {
                    let off = varint(&mut p)?;
                    let len = usize::try_from(varint(&mut p)?).ok()?;
                    out.push((off, take(&mut p, len)?));
                }
                // CONNECTION_CLOSE (§19.19): 0x1c has a Frame Type, 0x1d not.
                0x1c | 0x1d => {
                    varint(&mut p)?; // Error Code
                    if t == 0x1c {
                        varint(&mut p)?;
                    }
                    let len = usize::try_from(varint(&mut p)?).ok()?;
                    take(&mut p, len)?;
                }
                _ => return None,
            }
        }
        Some(())
    };
    let _ = walk();
    out
}

/// The parts of a long-header packet (RFC 9000 §17.2) that matter here.
struct Long<'a> {
    kind: Kind,
    dcid: &'a [u8],
    scid: &'a [u8],
    /// The whole packet: to the end of its Length field's span, or of the
    /// datagram for Retry.
    packet: &'a [u8],
    /// Initial: where the packet number starts in `packet`.
    pn_offset: usize,
}

/// One long-header packet at the start of `d`, or why the walk stops.
enum Next<'a> {
    Packet(Long<'a>),
    /// Version Negotiation (RFC 9000 §17.2.1).
    VersionNegotiation,
    Unsupported(u32),
    /// Short header, padding, or garbage: nothing more to read.
    Stop,
}

fn parse_long(v_wire: u32, d: &[u8]) -> Next<'_> {
    let Some(v) = Version::from_wire(v_wire) else {
        return if v_wire == 0 {
            Next::VersionNegotiation
        } else {
            Next::Unsupported(v_wire)
        };
    };
    let parse = || -> Option<Long<'_>> {
        let mut r = &d[5..];
        let dl = usize::from(*r.first()?);
        r = &r[1..];
        if dl > MAX_CID {
            return None;
        }
        let dcid = take(&mut r, dl)?;
        let sl = usize::from(*r.first()?);
        r = &r[1..];
        if sl > MAX_CID {
            return None;
        }
        let scid = take(&mut r, sl)?;
        let kind = v.kind(d[0]);
        if kind == Kind::Retry {
            // Retry (§17.2.5): token and a 16-byte integrity tag to the end.
            return Some(Long {
                kind,
                dcid,
                scid,
                packet: d,
                pn_offset: 0,
            });
        }
        if kind == Kind::Initial {
            // Initial (§17.2.2): Token Length and Token.
            let tl = usize::try_from(varint(&mut r)?).ok()?;
            take(&mut r, tl)?;
        }
        let len = usize::try_from(varint(&mut r)?).ok()?;
        let pn_offset = d.len() - r.len();
        let end = pn_offset.checked_add(len)?;
        Some(Long {
            kind,
            dcid,
            scid,
            packet: d.get(..end)?,
            pn_offset,
        })
    };
    parse().map_or(Next::Stop, Next::Packet)
}

/// RFC 9001 §5.8: check a Retry's integrity tag against the Original
/// Destination Connection ID.
fn retry_valid(v: Version, odcid: &[u8], retry: &[u8]) -> bool {
    if retry.len() < 16 || odcid.len() > MAX_CID {
        return false;
    }
    let (body, tag) = retry.split_at(retry.len() - 16);
    let mut pseudo = vec![odcid.len() as u8];
    pseudo.extend_from_slice(odcid);
    pseudo.extend_from_slice(body);
    let (key, nonce) = v.retry_key();
    let Ok(k) = UnboundKey::new(&aead::AES_128_GCM, key) else {
        return false;
    };
    let mut t = tag.to_vec();
    LessSafeKey::new(k)
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(&pseudo),
            &mut t,
        )
        .is_ok()
}

// ---------------------------------------------------------------------------
// CRYPTO stream reassembly

#[derive(Default)]
struct Stream {
    /// The stream from offset 0, contiguous.
    data: Vec<u8>,
    /// Frames that arrived ahead of a gap, by offset.
    pending: BTreeMap<usize, Vec<u8>>,
    pending_bytes: usize,
}

impl Stream {
    fn held(&self) -> usize {
        self.data.len() + self.pending_bytes
    }

    /// Add a CRYPTO frame. Duplicates, overlaps and frames in any order are
    /// fine; anything past `CRYPTO_CAP` is dropped.
    fn add(&mut self, off: u64, bytes: &[u8]) {
        if off >= CRYPTO_CAP as u64 || bytes.is_empty() {
            return;
        }
        let off = off as usize;
        let bytes = &bytes[..bytes.len().min(CRYPTO_CAP - off)];
        if off <= self.data.len() {
            let have = self.data.len() - off;
            if have < bytes.len() {
                self.data.extend_from_slice(&bytes[have..]);
            }
            while let Some((&o, _)) = self.pending.first_key_value() {
                if o > self.data.len() {
                    break;
                }
                let seg = self.pending.remove(&o).unwrap_or_default();
                self.pending_bytes -= seg.len();
                let have = self.data.len() - o;
                if have < seg.len() {
                    self.data.extend_from_slice(&seg[have..]);
                }
            }
        } else {
            let old = self.pending.get(&off).map_or(0, Vec::len);
            if bytes.len() > old && self.pending_bytes - old + bytes.len() <= CRYPTO_CAP {
                self.pending_bytes = self.pending_bytes - old + bytes.len();
                self.pending.insert(off, bytes.to_vec());
            }
        }
    }

    /// The stream holds a whole handshake message of type `typ` (1
    /// ClientHello, 2 ServerHello).
    fn has(&self, typ: u8) -> bool {
        let d = &self.data;
        let mut pos = 0;
        while let Some(h) = d.get(pos..pos + 4) {
            let len = (h[1] as usize) << 16 | (h[2] as usize) << 8 | h[3] as usize;
            if d.len() < pos + 4 + len {
                return false;
            }
            if h[0] == typ {
                return true;
            }
            pos += 4 + len;
        }
        false
    }
}

// ---------------------------------------------------------------------------
// Connections

struct QConn {
    version: Version,
    client: Ep,
    server: Ep,
    /// The Destination Connection ID the Initial keys come from: the
    /// client's first one, or the Retry's Source Connection ID.
    key_dcid: Vec<u8>,
    keys: [Keys; 2],
    retried: bool,
    /// Largest packet number seen, [client, server].
    largest: [Option<u64>; 2],
    /// CRYPTO streams, [client, server].
    streams: [Stream; 2],
}

/// What the capture shows on one (client, server) pair of addresses.
#[derive(Default)]
struct Seen {
    /// An Initial packet [from the client, from the server].
    initial: [bool; 2],
    /// An Initial that didn't decrypt.
    failed: bool,
    version_negotiation: bool,
    unsupported: Option<u32>,
    conn: Option<usize>,
}

/// QUIC connections in a capture, fed one UDP datagram at a time.
#[derive(Default)]
pub struct Tracker {
    conns: Vec<QConn>,
    /// Client-chosen Destination Connection IDs (the first one, and after a
    /// Retry the Retry's Source Connection ID) → connection.
    by_dcid: HashMap<Vec<u8>, usize>,
    /// (client, server) → the latest connection on it. The server switches
    /// to its own connection IDs, so its packets are found by address.
    by_addr: HashMap<(Ep, Ep), usize>,
    seen: HashMap<(Ep, Ep), Seen>,
    /// Order in which address pairs first showed a long header.
    order: Vec<(Ep, Ep)>,
    held: usize,
}

/// QUIC connections with a verdict, and the ones without, by reason.
pub struct Outcome {
    pub conns: Vec<Conn>,
    pub undecoded: Vec<(String, usize)>,
}

impl Tracker {
    /// One UDP datagram (the payload after the UDP header) to or from port
    /// 443.
    pub fn datagram(&mut self, src: Ep, dst: Ep, d: &[u8]) {
        let from_client = dst.port == PORT;
        if !from_client && src.port != PORT {
            return;
        }
        let pair = if from_client { (src, dst) } else { (dst, src) };
        let mut rest = d;
        // Coalesced packets (RFC 9000 §12.2): walk them by Length.
        while rest.len() >= 7 && rest[0] & 0x80 != 0 {
            let v_wire = u32::from_be_bytes([rest[1], rest[2], rest[3], rest[4]]);
            if !self.seen.contains_key(&pair) {
                if self.seen.len() >= MAX_TUPLES {
                    return;
                }
                self.order.push(pair);
            }
            let next = parse_long(v_wire, rest);
            let seen = self.seen.entry(pair).or_default();
            let p = match next {
                Next::Packet(p) => p,
                Next::VersionNegotiation => {
                    seen.version_negotiation = true;
                    return;
                }
                Next::Unsupported(v) => {
                    seen.unsupported = Some(v);
                    return;
                }
                Next::Stop => return,
            };
            let v = Version::from_wire(v_wire).unwrap_or(Version::V1);
            match p.kind {
                Kind::Initial => self.initial(v, pair, from_client, &p),
                Kind::Retry => {
                    if !from_client {
                        self.retry(v, pair, &p);
                    }
                    return;
                }
                Kind::ZeroRtt | Kind::Handshake => {}
            }
            rest = &rest[p.packet.len()..];
        }
    }

    fn initial(&mut self, v: Version, pair: (Ep, Ep), from_client: bool, p: &Long) {
        let side = usize::from(!from_client);
        let mut cands = Vec::new();
        if from_client {
            cands.extend(self.by_dcid.get(p.dcid).copied());
        }
        cands.extend(self.by_addr.get(&pair).copied());
        cands.dedup();
        let mut hit = None;
        for i in cands {
            if self.conns[i].version == v && self.open_into(i, side, p) {
                hit = Some(i);
                break;
            }
        }
        // A client Initial no known connection decrypts: a new connection,
        // keyed by its Destination Connection ID (RFC 9001 §5.2).
        if hit.is_none() && from_client && self.conns.len() < MAX_CONNS {
            if let Some(keys) = Keys::pair(v, p.dcid) {
                self.conns.push(QConn {
                    version: v,
                    client: pair.0,
                    server: pair.1,
                    key_dcid: p.dcid.to_vec(),
                    keys,
                    retried: false,
                    largest: [None, None],
                    streams: [Stream::default(), Stream::default()],
                });
                let i = self.conns.len() - 1;
                if self.open_into(i, side, p) {
                    self.by_dcid.insert(p.dcid.to_vec(), i);
                    hit = Some(i);
                } else {
                    self.conns.pop();
                }
            }
        }
        let seen = self.seen.entry(pair).or_default();
        seen.initial[side] = true;
        match hit {
            Some(i) => {
                seen.conn = Some(i);
                self.by_addr.insert(pair, i);
            }
            None => seen.failed = true,
        }
    }

    /// Decrypt an Initial with connection `i`'s keys and keep its CRYPTO
    /// frames. False if it doesn't decrypt.
    fn open_into(&mut self, i: usize, side: usize, p: &Long) -> bool {
        let c = &mut self.conns[i];
        let Some((pn, plain)) = open(&c.keys[side], p.packet, p.pn_offset, c.largest[side]) else {
            return false;
        };
        c.largest[side] = Some(c.largest[side].map_or(pn, |l| l.max(pn)));
        let s = &mut c.streams[side];
        for (off, data) in crypto_frames(&plain) {
            let before = s.held();
            if self.held + data.len() > TOTAL_CAP {
                break;
            }
            s.add(off, data);
            self.held = self.held + s.held() - before;
        }
        true
    }

    /// A Retry from the server (RFC 9000 §17.2.5): the client's next
    /// Initial goes to the Retry's Source Connection ID, and both sides'
    /// Initial keys are derived from it (RFC 9001 §5.2).
    fn retry(&mut self, v: Version, pair: (Ep, Ep), p: &Long) {
        let Some(&i) = self.by_addr.get(&pair) else {
            return;
        };
        let c = &mut self.conns[i];
        if c.retried || c.version != v || !retry_valid(v, &c.key_dcid, p.packet) {
            return;
        }
        let Some(keys) = Keys::pair(v, p.scid) else {
            return;
        };
        c.keys = keys;
        c.key_dcid = p.scid.to_vec();
        c.retried = true;
        c.largest = [None, None];
        self.by_dcid.insert(p.scid.to_vec(), i);
    }

    pub fn finish(self) -> Outcome {
        let mut conns = Vec::new();
        let mut judged = vec![false; self.conns.len()];
        for (i, c) in self.conns.iter().enumerate() {
            if c.streams[0].has(1) || c.streams[1].has(2) {
                judged[i] = true;
                conns.push(pcap::quic_conn(
                    c.client,
                    c.server,
                    &c.streams[0].data,
                    &c.streams[1].data,
                ));
            }
        }
        // Connections without a verdict, counted once per connection (or
        // per address pair when no Initial decrypted), with the reason.
        let mut why: Vec<(String, usize)> = Vec::new();
        let mut counted = vec![false; self.conns.len()];
        for pair in &self.order {
            let Some(s) = self.seen.get(pair) else {
                continue;
            };
            let reason = match s.conn {
                Some(i) if judged[i] => continue,
                Some(i) if counted[i] => continue,
                Some(i) => {
                    counted[i] = true;
                    "the ClientHello is incomplete (an Initial packet is missing from the capture)"
                        .to_string()
                }
                None if s.initial[0] && s.failed => {
                    "its Initial packets didn't decrypt".to_string()
                }
                None if s.initial[1] => {
                    "the client's first Initial packet isn't in the capture".to_string()
                }
                None => match (s.unsupported, s.version_negotiation) {
                    (Some(v), _) => format!("QUIC version {v:#010x}, which pq-doctor doesn't read"),
                    (None, true) => "only a Version Negotiation packet in the capture".to_string(),
                    (None, false) => {
                        "no Initial packet in the capture (it started before the capture did)"
                            .to_string()
                    }
                },
            };
            match why.iter_mut().find(|(r, _)| *r == reason) {
                Some((_, n)) => *n += 1,
                None => why.push((reason, 1)),
            }
        }
        Outcome {
            conns,
            undecoded: why,
        }
    }
}

// ---------------------------------------------------------------------------
// Active probe (`probe quic://host[:port]`)

fn put_varint(out: &mut Vec<u8>, v: u64) {
    if v < 64 {
        out.push(v as u8);
    } else if v < 16_384 {
        out.push(0x40 | (v >> 8) as u8);
        out.push(v as u8);
    } else if v < (1 << 30) {
        out.extend((0x8000_0000u32 | v as u32).to_be_bytes());
    } else {
        out.extend((0xc000_0000_0000_0000u64 | v).to_be_bytes());
    }
}

fn varint_size(v: u64) -> usize {
    if v < 64 {
        1
    } else if v < 16_384 {
        2
    } else if v < (1 << 30) {
        4
    } else {
        8
    }
}

fn tp_num(out: &mut Vec<u8>, id: u64, v: u64) {
    let mut b = Vec::new();
    put_varint(&mut b, v);
    put_varint(out, id);
    put_varint(out, b.len() as u64);
    out.extend(b);
}

/// Minimal client QUIC transport parameters (RFC 9000 §18.2), including the
/// mandatory initial_source_connection_id.
fn transport_params(scid: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    tp_num(&mut p, 0x01, 5_000); // max_idle_timeout
    tp_num(&mut p, 0x03, 1_200); // max_udp_payload_size
    tp_num(&mut p, 0x04, 1_000_000); // initial_max_data
    tp_num(&mut p, 0x05, 1_000_000); // initial_max_stream_data_bidi_local
    tp_num(&mut p, 0x06, 1_000_000); // initial_max_stream_data_bidi_remote
    tp_num(&mut p, 0x07, 1_000_000); // initial_max_stream_data_uni
    tp_num(&mut p, 0x08, 100); // initial_max_streams_bidi
    tp_num(&mut p, 0x09, 100); // initial_max_streams_uni
    put_varint(&mut p, 0x0f); // initial_source_connection_id
    put_varint(&mut p, scid.len() as u64);
    p.extend_from_slice(scid);
    p
}

fn make_client_hello(
    host: &str,
    sni: Option<&str>,
    pq_only: bool,
    version: Version,
    scid: &[u8],
) -> Result<Vec<u8>> {
    let cfg = crate::tls::quic_config(pq_only)?;
    let qv = match version {
        Version::V1 => rustls::quic::Version::V1,
        Version::V2 => rustls::quic::Version::V2,
    };
    let name = ServerName::try_from(sni.unwrap_or(host).to_string())
        .map_err(|e| anyhow!("invalid server name: {e}"))?;
    let mut conn = rustls::quic::ClientConnection::new(cfg, qv, name, transport_params(scid))
        .map_err(|e| anyhow!("building a QUIC ClientHello: {e}"))?;
    let mut out = Vec::new();
    let _ = conn.write_hs(&mut out);
    if out.is_empty() {
        bail!("could not build a QUIC ClientHello");
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn seal_initial(
    v: Version,
    key_dcid: &[u8],
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    pn: u32,
    frames: &[u8],
    pad_to: usize,
) -> Option<Vec<u8>> {
    let keys = Keys::pair(v, key_dcid)?;
    let k = &keys[0];
    let token_len = varint_size(token.len() as u64);
    let fixed = 1 + 4 + 1 + dcid.len() + 1 + scid.len() + token_len + token.len() + 2 + 4 + 16;
    let mut payload = frames.to_vec();
    if payload.len() < 20 {
        payload.resize(20, 0);
    }
    if pad_to > fixed && payload.len() < pad_to - fixed {
        payload.resize(pad_to - fixed, 0);
    }
    let ty = match v {
        Version::V1 => 0,
        Version::V2 => 1,
    };
    let mut h = vec![0xc0 | ty << 4 | 0x03];
    h.extend(v.wire().to_be_bytes());
    h.push(dcid.len() as u8);
    h.extend(dcid);
    h.push(scid.len() as u8);
    h.extend(scid);
    put_varint(&mut h, token.len() as u64);
    h.extend_from_slice(token);
    let len = 4 + payload.len() + 16;
    if len >= 0x4000 {
        return None;
    }
    h.extend((0x4000u16 | len as u16).to_be_bytes());
    let pn_offset = h.len();
    h.extend(pn.to_be_bytes());
    k.key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(k.nonce(u64::from(pn))),
            Aad::from(&h),
            &mut payload,
        )
        .ok()?;
    let mask = k.hp.new_mask(payload.get(..16)?).ok()?;
    h[0] ^= mask[0] & 0x0f;
    for i in 0..4 {
        h[pn_offset + i] ^= mask[1 + i];
    }
    h.extend(payload);
    Some(h)
}

fn send_initial(
    sock: &UdpSocket,
    v: Version,
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    ch: &[u8],
) -> Result<()> {
    let mut off = 0usize;
    let mut pn = 0u32;
    while off < ch.len() {
        let n = (ch.len() - off).min(900);
        let mut frames = Vec::new();
        frames.push(0x06); // CRYPTO frame
        put_varint(&mut frames, off as u64);
        put_varint(&mut frames, n as u64);
        frames.extend_from_slice(&ch[off..off + n]);
        let pkt = seal_initial(v, dcid, dcid, scid, token, pn, &frames, 1_200)
            .ok_or_else(|| anyhow!("could not seal the QUIC Initial packet"))?;
        sock.send(&pkt)
            .map_err(|e| anyhow!("sending the QUIC Initial: {e}"))?;
        off += n;
        pn += 1;
    }
    Ok(())
}

fn server_hello_group(stream: &[u8]) -> Result<Option<String>> {
    let mut pos = 0;
    while pos + 4 <= stream.len() {
        let typ = stream[pos];
        let len = (usize::from(stream[pos + 1]) << 16)
            | (usize::from(stream[pos + 2]) << 8)
            | usize::from(stream[pos + 3]);
        let Some(body) = stream.get(pos + 4..pos + 4 + len) else {
            break;
        };
        if typ == 2 {
            if let Some(sh) = pcap::parse_server_hello(body) {
                if let Some(g) = sh.group {
                    return Ok(Some(crate::tls::group_name(g)));
                }
                if sh.hrr {
                    bail!("QUIC server sent a HelloRetryRequest without selecting a group");
                }
            }
        }
        pos += 4 + len;
    }
    Ok(None)
}

enum Attempt {
    Hello(String),
    Negotiate(Vec<u32>),
}

fn attempt(
    host: &str,
    port: u16,
    sni: Option<&str>,
    pq_only: bool,
    version: Version,
    timeout: Duration,
) -> Result<Attempt> {
    let mut rand = [0u8; 16];
    aws_lc_rs::rand::fill(&mut rand).map_err(|_| anyhow!("no system randomness"))?;
    let mut dcid = rand[..8].to_vec();
    let scid = rand[8..].to_vec();
    let original_dcid = dcid.clone();
    let ch = make_client_hello(host, sni, pq_only, version, &scid)?;
    let sock = crate::net::udp_connect(host, port)?;
    sock.set_read_timeout(Some(timeout))?;
    sock.set_write_timeout(Some(timeout))?;
    let deadline = Instant::now() + timeout;
    let mut token = Vec::new();
    send_initial(&sock, version, &dcid, &scid, &token, &ch)?;
    let mut stream = Stream::default();
    let mut largest: Option<u64> = None;
    let mut retried = false;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            bail!("timed out waiting for a QUIC ServerHello");
        }
        sock.set_read_timeout(Some(rem))?;
        let n = match sock.recv(&mut buf) {
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                bail!("timed out waiting for a QUIC ServerHello")
            }
            Err(e) => return Err(anyhow!("reading the QUIC reply: {e}")),
        };
        let datagram = &buf[..n];
        let mut rest = datagram;
        while rest.len() >= 7 && rest[0] & 0x80 != 0 {
            let vw = u32::from_be_bytes([rest[1], rest[2], rest[3], rest[4]]);
            if vw == 0 {
                let mut r = &rest[5..];
                let dl = usize::from(*r.first().unwrap_or(&255));
                if dl > MAX_CID || r.len() < 1 + dl + 1 {
                    return Ok(Attempt::Negotiate(Vec::new()));
                }
                r = &r[1 + dl..];
                let sl = usize::from(*r.first().unwrap_or(&255));
                if sl > MAX_CID || r.len() < 1 + sl {
                    return Ok(Attempt::Negotiate(Vec::new()));
                }
                r = &r[1 + sl..];
                let vs: Vec<u32> = r
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| u32::from_be_bytes(*c))
                    .collect();
                return Ok(Attempt::Negotiate(vs));
            }
            if Version::from_wire(vw) != Some(version) {
                return Ok(Attempt::Negotiate(vec![vw]));
            }
            let p = match parse_long(vw, rest) {
                Next::Packet(p) => p,
                Next::VersionNegotiation => return Ok(Attempt::Negotiate(Vec::new())),
                Next::Unsupported(v) => return Ok(Attempt::Negotiate(vec![v])),
                Next::Stop => break,
            };
            match p.kind {
                Kind::Retry => {
                    if retried {
                        bail!("QUIC server sent another Retry");
                    }
                    if !retry_valid(version, &original_dcid, p.packet) {
                        bail!("QUIC Retry failed integrity check");
                    }
                    let start = 1 + 4 + 1 + p.dcid.len() + 1 + p.scid.len();
                    if p.packet.len() < start + 16 {
                        bail!("malformed QUIC Retry");
                    }
                    token = p.packet[start..p.packet.len() - 16].to_vec();
                    dcid = p.scid.to_vec();
                    retried = true;
                    stream = Stream::default();
                    largest = None;
                    send_initial(&sock, version, &dcid, &scid, &token, &ch)?;
                    break;
                }
                Kind::Initial => {
                    let Some(keys) = Keys::pair(version, &dcid) else {
                        bail!("could not derive QUIC Initial keys");
                    };
                    if let Some((pn, plain)) = open(&keys[1], p.packet, p.pn_offset, largest) {
                        largest = Some(largest.map_or(pn, |l| l.max(pn)));
                        for (off, data) in crypto_frames(&plain) {
                            stream.add(off, data);
                        }
                        if let Some(g) = server_hello_group(&stream.data)? {
                            return Ok(Attempt::Hello(g));
                        }
                    }
                }
                _ => {}
            }
            if p.packet.is_empty() {
                break;
            }
            rest = &rest[p.packet.len().min(rest.len())..];
        }
    }
}

fn version_negotiation_text(vs: &[u32]) -> String {
    if vs.is_empty() {
        return "no usable version".into();
    }
    vs.iter()
        .map(|v| format!("{v:#010x}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn probe_handshake(
    host: &str,
    port: u16,
    sni: Option<&str>,
    pq_only: bool,
    timeout: Duration,
) -> Result<String> {
    let first = attempt(host, port, sni, pq_only, Version::V1, timeout)?;
    let group = match first {
        Attempt::Hello(g) => g,
        Attempt::Negotiate(vs) if vs.contains(&V2) && !vs.contains(&V1) => {
            match attempt(host, port, sni, pq_only, Version::V2, timeout)? {
                Attempt::Hello(g) => g,
                Attempt::Negotiate(vs) => {
                    bail!(
                        "QUIC version negotiation: server offered {}",
                        version_negotiation_text(&vs)
                    )
                }
            }
        }
        Attempt::Negotiate(vs) => {
            bail!(
                "QUIC version negotiation: server offered {}",
                version_negotiation_text(&vs)
            )
        }
    };
    if pq_only && !crate::tls::is_pq_group(&group) {
        bail!("server selected {group}, a classical group, when offered only PQ groups");
    }
    Ok(group)
}

fn no_answer(e: &anyhow::Error) -> bool {
    let s = format!("{e:#}");
    s.contains("connecting to")
        || s.contains("resolving")
        || s.contains("Connection refused")
        || s.contains("Permission denied")
        || s.contains("Network is unreachable")
}

/// Probe a QUIC/HTTP/3 endpoint: one handshake offering only PQ groups, then
/// one offering the usual mix, and read the selected TLS key-exchange group
/// from the server's Initial packet.
pub(crate) fn probe(
    host: &str,
    port: u16,
    sni: Option<&str>,
    timeout: Duration,
) -> Result<TlsProbe> {
    let pq = probe_handshake(host, port, sni, true, timeout);
    if let Err(e) = &pq {
        if no_answer(e) {
            return Err(anyhow!("{e:#}"));
        }
    }
    let mixed = probe_handshake(host, port, sni, false, timeout);
    if pq.is_err() && mixed.is_err() {
        let e = mixed.err().unwrap();
        return Err(anyhow!("QUIC handshake failed: {e:#}"));
    }
    Ok(TlsProbe {
        endpoint: format!("{host}:{port}"),
        cert: None,
        chain: Default::default(),
        client_auth_schemes: None,
        pq_only: match pq {
            Ok(g) => Ok(g),
            Err(e) => Err(crate::tls::HandshakeOutcome::Other(format!("{e:#}"))),
        },
        default_group: mixed.as_ref().ok().cloned(),
        protocol: Some("TLSv1_3".into()),
        auth_scheme: None,
        server: None,
        mlkem1024: None,
        mlkem1024_preferred: None,
        mlkem768: None,
        tls12: None,
        group_probes: Vec::new(),
        headers: Vec::new(),
        quic: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Status;
    use std::net::{IpAddr, Ipv4Addr};

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    const DCID: &str = "8394c8f03e515708";

    // RFC 9001 Appendix A.2: the client's CRYPTO frame (padded to 1162
    // bytes of frames in the packet).
    const A2_CRYPTO: &str = "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868\
        04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578\
        616d706c652e636f6dff01000100000a00080006001d00170018001000070005\
        04616c706e0005000501000000000033002600240\
        01d00209370b2c9caa47fbabaf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400\
        0d0010000e0403050306030203080408050806002d00020101001c0002400100\
        3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000\
        75300901100f088394c8f03e51570806048000ffff";

    // RFC 9001 Appendix A.2: the protected client Initial.
    const A2_PACKET: &str = "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11\
        d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f399\
        1c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c\
        8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df6212\
        30c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5\
        457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c208\
        4dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec\
        4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3\
        485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db\
        059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c\
        7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f8\
        9937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556\
        be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c74\
        68449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663a\
        c69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00\
        f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632\
        291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe58964\
        25c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd\
        14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ff\
        ef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198\
        e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009dd\
        c324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73\
        203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77f\
        cb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450e\
        fc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03ade\
        a2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e724047\
        90a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2\
        162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f4\
        40591f355e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca0\
        6948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e\
        8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0\
        be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263ff8f09400\
        54da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab\
        760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9\
        f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4\
        056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064\
        7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241\
        e221af44860018ab0856972e194cd934";

    // RFC 9001 Appendix A.3: the server's payload and protected Initial.
    const A3_PAYLOAD: &str = "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739\
        88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94\
        0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00\
        020304";
    const A3_PACKET: &str = "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a\
        5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3\
        dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84\
        022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4\
        2158407dd074ee";
    // RFC 9001 Appendix A.4.
    const A4_RETRY: &str = "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f\
        0f2496ba";

    // RFC 9369 Appendix A.2-A.4 (QUIC v2), same payloads.
    const V2_A2_PACKET: &str = "d76b3343cf088394c8f03e5157080000449ea0c95e82ffe67b6abcdb4298b485\
        dd04de806071bf03dceebfa162e75d6c96058bdbfb127cdfcbf903388e99ad04\
        9f9a3dd4425ae4d0992cfff18ecf0fdb5a842d09747052f17ac2053d21f57c5d\
        250f2c4f0e0202b70785b7946e992e58a59ac52dea6774d4f03b55545243cf1a\
        12834e3f249a78d395e0d18f4d766004f1a2674802a747eaa901c3f10cda5500\
        cb9122faa9f1df66c392079a1b40f0de1c6054196a11cbea40afb6ef5253cd68\
        18f6625efce3b6def6ba7e4b37a40f7732e093daa7d52190935b8da58976ff33\
        12ae50b187c1433c0f028edcc4c2838b6a9bfc226ca4b4530e7a4ccee1bfa2a3\
        d396ae5a3fb512384b2fdd851f784a65e03f2c4fbe11a53c7777c023462239dd\
        6f7521a3f6c7d5dd3ec9b3f233773d4b46d23cc375eb198c63301c21801f6520\
        bcfb7966fc49b393f0061d974a2706df8c4a9449f11d7f3d2dcbb90c6b877045\
        636e7c0c0fe4eb0f697545460c806910d2c355f1d253bc9d2452aaa549e27a1f\
        ac7cf4ed77f322e8fa894b6a83810a34b361901751a6f5eb65a0326e07de7c12\
        16ccce2d0193f958bb3850a833f7ae432b65bc5a53975c155aa4bcb4f7b2c4e5\
        4df16efaf6ddea94e2c50b4cd1dfe06017e0e9d02900cffe1935e0491d77ffb4\
        fdf85290fdd893d577b1131a610ef6a5c32b2ee0293617a37cbb08b847741c3b\
        8017c25ca9052ca1079d8b78aebd47876d330a30f6a8c6d61dd1ab5589329de7\
        14d19d61370f8149748c72f132f0fc99f34d766c6938597040d8f9e2bb522ff9\
        9c63a344d6a2ae8aa8e51b7b90a4a806105fcbca31506c446151adfeceb51b91\
        abfe43960977c87471cf9ad4074d30e10d6a7f03c63bd5d4317f68ff325ba3bd\
        80bf4dc8b52a0ba031758022eb025cdd770b44d6d6cf0670f4e990b22347a7db\
        848265e3e5eb72dfe8299ad7481a408322cac55786e52f633b2fb6b614eaed18\
        d703dd84045a274ae8bfa73379661388d6991fe39b0d93debb41700b41f90a15\
        c4d526250235ddcd6776fc77bc97e7a417ebcb31600d01e57f32162a8560cacc\
        7e27a096d37a1a86952ec71bd89a3e9a30a2a26162984d7740f81193e8238e61\
        f6b5b984d4d3dfa033c1bb7e4f0037febf406d91c0dccf32acf423cfa1e70710\
        10d3f270121b493ce85054ef58bada42310138fe081adb04e2bd901f2f13458b\
        3d6758158197107c14ebb193230cd1157380aa79cae1374a7c1e5bbcb80ee23e\
        06ebfde206bfb0fcbc0edc4ebec309661bdd908d532eb0c6adc38b7ca7331dce\
        8dfce39ab71e7c32d318d136b6100671a1ae6a6600e3899f31f0eed19e3417d1\
        34b90c9058f8632c798d4490da4987307cba922d61c39805d072b589bd52fdf1\
        e86215c2d54e6670e07383a27bbffb5addf47d66aa85a0c6f9f32e59d85a44dd\
        5d3b22dc2be80919b490437ae4f36a0ae55edf1d0b5cb4e9a3ecabee93dfc6e3\
        8d209d0fa6536d27a5d6fbb17641cde27525d61093f1b28072d111b2b4ae5f89\
        d5974ee12e5cf7d5da4d6a31123041f33e61407e76cffcdcfd7e19ba58cf4b53\
        6f4c4938ae79324dc402894b44faf8afbab35282ab659d13c93f70412e85cb19\
        9a37ddec600545473cfb5a05e08d0b209973b2172b4d21fb69745a262ccde96b\
        a18b2faa745b6fe189cf772a9f84cbfc";
    const V2_A3_PACKET: &str = "dc6b3343cf0008f067a5502a4262b5004075d92faaf16f05d8a4398c47089698\
        baeea26b91eb761d9b89237bbf87263017915358230035f7fd3945d88965cf17\
        f9af6e16886c61bfc703106fbaf3cb4cfa52382dd16a393e42757507698075b2\
        c984c707f0a0812d8cd5a6881eaf21ceda98f4bd23f6fe1a3e2c43edd9ce7ca8\
        4bed8521e2e140";
    const V2_A4_RETRY: &str = "cf6b3343cf0008f067a5502a4262b5746f6b656ec8646ce8bfe33952d9555436\
        65dcc7b6";

    fn padded_a2() -> Vec<u8> {
        let mut p = hex(A2_CRYPTO);
        p.resize(1162, 0);
        p
    }

    fn long(d: &[u8]) -> Long<'_> {
        let v = u32::from_be_bytes([d[1], d[2], d[3], d[4]]);
        match parse_long(v, d) {
            Next::Packet(p) => p,
            _ => panic!("not a long-header packet"),
        }
    }

    #[test]
    fn rfc9001_keys() {
        let mut initial = [0u8; 32];
        initial.copy_from_slice(
            aws_lc_rs::hmac::sign(
                &aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &SALT_V1),
                &hex(DCID),
            )
            .as_ref(),
        );
        assert_eq!(
            initial.to_vec(),
            hex("7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44")
        );
        let (c, s) = initial_secrets(Version::V1, &hex(DCID));
        assert_eq!(
            c.to_vec(),
            hex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")
        );
        assert_eq!(
            s.to_vec(),
            hex("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b")
        );
        let (k, iv, hpk) = key_material(Version::V1, &c);
        assert_eq!(k.to_vec(), hex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(iv.to_vec(), hex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(hpk.to_vec(), hex("9f50449e04a0e810283a1e9933adedd2"));
        let (k, iv, hpk) = key_material(Version::V1, &s);
        assert_eq!(k.to_vec(), hex("cf3a5331653c364c88f0f379b6067e37"));
        assert_eq!(iv.to_vec(), hex("0ac1493ca1905853b0bba03e"));
        assert_eq!(hpk.to_vec(), hex("c206b8d9b9f0f37644430b490eeaa314"));
    }

    #[test]
    fn rfc9369_keys() {
        let (c, s) = initial_secrets(Version::V2, &hex(DCID));
        assert_eq!(
            c.to_vec(),
            hex("14ec9d6eb9fd7af83bf5a668bc17a7e283766aade7ecd0891f70f9ff7f4bf47b")
        );
        assert_eq!(
            s.to_vec(),
            hex("0263db1782731bf4588e7e4d93b7463907cb8cd8200b5da55a8bd488eafc37c1")
        );
        let (k, iv, hpk) = key_material(Version::V2, &c);
        assert_eq!(k.to_vec(), hex("8b1a0bc121284290a29e0971b5cd045d"));
        assert_eq!(iv.to_vec(), hex("91f73e2351d8fa91660e909f"));
        assert_eq!(hpk.to_vec(), hex("45b95e15235d6f45a6b19cbcb0294ba9"));
        let (k, iv, hpk) = key_material(Version::V2, &s);
        assert_eq!(k.to_vec(), hex("82db637861d55e1d011f19ea71d5d2a7"));
        assert_eq!(iv.to_vec(), hex("dd13c276499c0249d3310652"));
        assert_eq!(hpk.to_vec(), hex("edf6d05c83121201b436e16877593c3a"));
    }

    #[test]
    fn rfc_initial_packets_decrypt() {
        for (v, client, server) in [
            (Version::V1, A2_PACKET, A3_PACKET),
            (Version::V2, V2_A2_PACKET, V2_A3_PACKET),
        ] {
            let keys = Keys::pair(v, &hex(DCID)).unwrap();
            let c = hex(client);
            assert_eq!(c.len(), 1200);
            let p = long(&c);
            assert_eq!(p.kind, Kind::Initial);
            assert_eq!(p.dcid, hex(DCID).as_slice());
            let (pn, plain) = open(&keys[0], p.packet, p.pn_offset, None).unwrap();
            assert_eq!(pn, 2);
            assert_eq!(plain, padded_a2());
            let frames = crypto_frames(&plain);
            assert_eq!(frames.len(), 1);
            assert_eq!(frames[0].0, 0);
            assert_eq!(frames[0].1.len(), 0xf1);
            // The client's keys don't open the server's packet, and back.
            assert!(open(&keys[1], p.packet, p.pn_offset, None).is_none());

            let s = hex(server);
            let p = long(&s);
            assert_eq!(p.kind, Kind::Initial);
            assert!(p.dcid.is_empty());
            let (pn, plain) = open(&keys[1], p.packet, p.pn_offset, None).unwrap();
            assert_eq!(pn, 1);
            assert_eq!(plain, hex(A3_PAYLOAD));
            let frames = crypto_frames(&plain);
            assert_eq!(frames.len(), 1, "the ACK frame is skipped");
            assert_eq!(frames[0].1[0], 2, "a ServerHello");
        }
    }

    #[test]
    fn rfc_retry_integrity() {
        for (v, retry) in [(Version::V1, A4_RETRY), (Version::V2, V2_A4_RETRY)] {
            let r = hex(retry);
            let p = long(&r);
            assert_eq!(p.kind, Kind::Retry);
            assert_eq!(p.scid, hex("f067a5502a4262b5").as_slice());
            assert!(retry_valid(v, &hex(DCID), &r));
            assert!(!retry_valid(v, &hex("0000000000000000"), &r));
        }
    }

    #[test]
    fn packet_number_decoding() {
        // RFC 9000 Appendix A.3's example.
        assert_eq!(decode_pn(Some(0xa82f30ea), 0x9b32, 16), 0xa82f9b32);
        assert_eq!(decode_pn(None, 0, 8), 0);
        assert_eq!(decode_pn(Some(0xff), 0x01, 8), 0x101);
        assert_eq!(decode_pn(Some(0x101), 0xff, 8), 0xff);
    }

    /// Receive one datagram for a mock server. On Windows a UDP socket can
    /// report `ConnectionReset` (WSAECONNRESET) after an earlier reply hit the
    /// port of a client socket that had already closed; the socket is still
    /// valid and must keep listening for the next handshake.
    fn mock_recv(sock: &UdpSocket, buf: &mut [u8]) -> Option<(usize, std::net::SocketAddr)> {
        loop {
            match sock.recv_from(buf) {
                Ok(v) => return Some(v),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(_) => return None,
            }
        }
    }

    /// A minimal UDP QUIC responder: decrypt the client Initial just enough
    /// to learn its Connection IDs, then answer with a ServerHello naming
    /// `group`. No full TLS state machine; enough to exercise the active probe.
    fn mock_quic_server(group: u16) -> u16 {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = sock.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65_535];
            for _ in 0..32 {
                let Some((n, peer)) = mock_recv(&sock, &mut buf) else {
                    break;
                };
                let d = &buf[..n];
                if d.len() < 7 || d[0] & 0x80 == 0 {
                    continue;
                }
                let vw = u32::from_be_bytes([d[1], d[2], d[3], d[4]]);
                let Some(v) = Version::from_wire(vw) else {
                    continue;
                };
                let Next::Packet(p) = parse_long(vw, d) else {
                    continue;
                };
                if p.kind != Kind::Initial {
                    continue;
                }
                let mut sf = vec![0x02, 0, 0, 0, 0];
                sf.extend(crypto(0, &server_hello(group)));
                let pkt = seal(v, 1, p.dcid, p.scid, &SSCID, 0, &sf);
                let _ = sock.send_to(&pkt, peer);
            }
        });
        port
    }

    #[test]
    fn active_quic_probe_reports_the_selected_group() {
        use crate::report::Status;
        let pq = probe(
            "127.0.0.1",
            mock_quic_server(0x11ec),
            Some("localhost"),
            Duration::from_secs(2),
        )
        .unwrap();
        assert!(pq.quic);
        assert_eq!(pq.pq_only.as_deref(), Ok("X25519MLKEM768"));
        assert_eq!(pq.default_group.as_deref(), Some("X25519MLKEM768"));
        assert_eq!(pq.protocol.as_deref(), Some("TLSv1_3"));
        let f = crate::host::tls_finding("quic 127.0.0.1:443", Ok(pq));
        assert_eq!(f.status, Status::Pq);
        assert!(
            f.detail
                .contains("QUIC (TLS 1.3), negotiates X25519MLKEM768"),
            "{}",
            f.detail
        );

        let classical = probe(
            "127.0.0.1",
            mock_quic_server(0x001d),
            Some("localhost"),
            Duration::from_secs(2),
        )
        .unwrap();
        assert!(classical.pq_only.is_err());
        assert_eq!(classical.default_group.as_deref(), Some("X25519"));
        let f = crate::host::tls_finding("quic 127.0.0.1:443", Ok(classical));
        assert_eq!(f.status, Status::NotPq);
        assert!(
            f.detail.contains("QUIC (TLS 1.3), classical only: X25519"),
            "{}",
            f.detail
        );
    }

    fn mock_quic_v2_server(group: u16) -> u16 {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = sock.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65_535];
            for _ in 0..64 {
                let Some((n, peer)) = mock_recv(&sock, &mut buf) else {
                    break;
                };
                let d = &buf[..n];
                if d.len() < 7 || d[0] & 0x80 == 0 {
                    continue;
                }
                let vw = u32::from_be_bytes([d[1], d[2], d[3], d[4]]);
                let Some(v) = Version::from_wire(vw) else {
                    continue;
                };
                let Next::Packet(p) = parse_long(vw, d) else {
                    continue;
                };
                if p.kind != Kind::Initial {
                    continue;
                }
                if v == Version::V1 {
                    let mut vn = vec![0x80, 0, 0, 0, 0, p.scid.len() as u8];
                    vn.extend_from_slice(p.scid);
                    vn.push(SSCID.len() as u8);
                    vn.extend_from_slice(&SSCID);
                    vn.extend_from_slice(&V2.to_be_bytes());
                    let _ = sock.send_to(&vn, peer);
                } else {
                    let mut sf = vec![0x02, 0, 0, 0, 0];
                    sf.extend(crypto(0, &server_hello(group)));
                    let pkt = seal(v, 1, p.dcid, p.scid, &SSCID, 0, &sf);
                    let _ = sock.send_to(&pkt, peer);
                }
            }
        });
        port
    }

    #[test]
    fn active_quic_probe_falls_back_to_v2_after_version_negotiation() {
        let port = mock_quic_v2_server(0x001d);
        let group = probe_handshake(
            "127.0.0.1",
            port,
            Some("localhost"),
            false,
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(group, "X25519");
    }

    #[test]
    fn active_quic_probe_unknown_when_nothing_answers() {
        use crate::report::Status;
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = s.local_addr().unwrap().port();
        drop(s);
        let r = probe("127.0.0.1", port, None, Duration::from_millis(250));
        assert!(r.is_err());
        let f = crate::host::tls_finding("quic 127.0.0.1:443", r);
        assert_eq!(f.status, Status::Unknown);
    }

    #[test]
    fn rfc_vectors_through_the_tracker() {
        // A.2 and A.3 as one connection: the ClientHello and ServerHello
        // come out, and the server chose X25519.
        let c = Ep {
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            port: 50000,
        };
        let s = Ep {
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            port: 443,
        };
        let mut t = Tracker::default();
        t.datagram(c, s, &hex(A2_PACKET));
        t.datagram(s, c, &hex(A3_PACKET));
        let o = t.finish();
        assert!(o.undecoded.is_empty(), "{:?}", o.undecoded);
        assert_eq!(o.conns.len(), 1);
        let conn = &o.conns[0];
        assert_eq!(conn.proto, "quic");
        assert_eq!(conn.name.as_deref(), Some("example.com"));
        assert_eq!(conn.status, Status::NotPq);
        assert_eq!(conn.chosen.as_deref(), Some("X25519"));
        assert_eq!(conn.server, s);
    }

    // -----------------------------------------------------------------------
    // Synthetic connections through the pcap reader.

    const X25519MLKEM768: u16 = 0x11ec;
    const X25519: u16 = 0x001d;

    fn ext(typ: u16, body: &[u8]) -> Vec<u8> {
        let mut e = typ.to_be_bytes().to_vec();
        e.extend((body.len() as u16).to_be_bytes());
        e.extend(body);
        e
    }

    fn hs(typ: u8, body: &[u8]) -> Vec<u8> {
        let mut h = vec![typ];
        h.extend(&(body.len() as u32).to_be_bytes()[1..]);
        h.extend(body);
        h
    }

    /// A ClientHello offering `share` (with a key share of ML-KEM size when
    /// it's X25519MLKEM768, so it spans two Initial packets).
    fn client_hello(sni: &str, share: u16) -> Vec<u8> {
        let mut b = vec![3, 3];
        b.extend([7u8; 32]);
        b.push(0);
        b.extend([0, 2, 0x13, 0x01, 1, 0]);
        let mut exts = Vec::new();
        let mut name = vec![0];
        name.extend((sni.len() as u16).to_be_bytes());
        name.extend(sni.as_bytes());
        let mut list = (name.len() as u16).to_be_bytes().to_vec();
        list.extend(name);
        exts.extend(ext(0, &list));
        let groups = [share, X25519];
        let mut g = ((groups.len() * 2) as u16).to_be_bytes().to_vec();
        for x in groups {
            g.extend(x.to_be_bytes());
        }
        exts.extend(ext(10, &g));
        let klen = if share == X25519MLKEM768 { 1216 } else { 32 };
        let mut ks = share.to_be_bytes().to_vec();
        ks.extend((klen as u16).to_be_bytes());
        ks.extend(vec![0x42; klen]);
        let mut kl = (ks.len() as u16).to_be_bytes().to_vec();
        kl.extend(ks);
        exts.extend(ext(51, &kl));
        exts.extend(ext(43, &[2, 3, 4]));
        b.extend((exts.len() as u16).to_be_bytes());
        b.extend(exts);
        hs(1, &b)
    }

    fn server_hello(group: u16) -> Vec<u8> {
        let mut b = vec![3, 3];
        b.extend([9u8; 32]);
        b.push(0);
        b.extend([0x13, 0x01, 0]);
        let mut exts = ext(43, &[3, 4]);
        let mut ks = group.to_be_bytes().to_vec();
        ks.extend([0, 32]);
        ks.extend([0x24; 32]);
        exts.extend(ext(51, &ks));
        b.extend((exts.len() as u16).to_be_bytes());
        b.extend(exts);
        hs(2, &b)
    }

    fn crypto(off: u64, data: &[u8]) -> Vec<u8> {
        // CRYPTO frame with 4-byte varints for offset and length.
        let mut f = vec![0x06];
        f.extend((0x8000_0000u32 | off as u32).to_be_bytes());
        f.extend((0x8000_0000u32 | data.len() as u32).to_be_bytes());
        f.extend(data);
        f
    }

    /// Protect an Initial packet: RFC 9001 §5.3 and §5.4 the other way.
    fn seal(
        v: Version,
        secret_side: usize,
        key_dcid: &[u8],
        dcid: &[u8],
        scid: &[u8],
        pn: u32,
        frames: &[u8],
    ) -> Vec<u8> {
        let keys = Keys::pair(v, key_dcid).unwrap();
        let k = &keys[secret_side];
        let ty = match v {
            Version::V1 => 0,
            Version::V2 => 1,
        };
        let mut h = vec![0xc0 | ty << 4 | 0x03];
        h.extend(v.wire().to_be_bytes());
        h.push(dcid.len() as u8);
        h.extend(dcid);
        h.push(scid.len() as u8);
        h.extend(scid);
        h.push(0); // no token
        let mut payload = frames.to_vec();
        if payload.len() < 20 {
            payload.resize(20, 0);
        }
        let len = 4 + payload.len() + 16;
        h.extend((0x4000u16 | len as u16).to_be_bytes());
        let pn_offset = h.len();
        h.extend(pn.to_be_bytes());
        k.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(k.nonce(u64::from(pn))),
                Aad::from(&h),
                &mut payload,
            )
            .unwrap();
        let mask = k.hp.new_mask(&payload[..16]).unwrap();
        h[0] ^= mask[0] & 0x0f;
        for i in 0..4 {
            h[pn_offset + i] ^= mask[1 + i];
        }
        h.extend(payload);
        h
    }

    fn udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut u = sport.to_be_bytes().to_vec();
        u.extend(dport.to_be_bytes());
        u.extend(((8 + payload.len()) as u16).to_be_bytes());
        u.extend([0, 0]);
        u.extend(payload);
        u
    }

    fn frame(from_client: bool, cport: u16, payload: &[u8]) -> Vec<u8> {
        let (c, s) = ([10u8, 0, 0, 5], [192u8, 0, 2, 1]);
        let (src, dst, sp, dp) = if from_client {
            (c, s, cport, 443)
        } else {
            (s, c, 443, cport)
        };
        let u = udp(sp, dp, payload);
        let mut ip = vec![0x45, 0];
        ip.extend(((20 + u.len()) as u16).to_be_bytes());
        ip.extend([0, 0, 0x40, 0, 64, 17, 0, 0]);
        ip.extend(src);
        ip.extend(dst);
        ip.extend(u);
        let mut f = vec![0x02; 6];
        f.extend([0x04; 6]);
        f.extend([0x08, 0x00]);
        f.extend(ip);
        f
    }

    fn pcap(frames: &[Vec<u8>]) -> Vec<u8> {
        let mut f = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
        f.extend([0u8; 8]);
        f.extend(65535u32.to_le_bytes());
        f.extend(1u32.to_le_bytes());
        for fr in frames {
            f.extend([0u8; 8]);
            f.extend((fr.len() as u32).to_le_bytes());
            f.extend((fr.len() as u32).to_le_bytes());
            f.extend(fr);
        }
        f
    }

    const ODCID: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
    const CSCID: [u8; 4] = [0xc1, 0xc2, 0xc3, 0xc4];
    const SSCID: [u8; 5] = [0x51, 0x52, 0x53, 0x54, 0x55];

    /// A whole QUIC handshake start: the ClientHello in two Initials (the
    /// second half first when `reorder`), then the server's Initial.
    fn handshake(
        v: Version,
        cport: u16,
        sni: &str,
        client_group: u16,
        server_group: u16,
        reorder: bool,
    ) -> Vec<Vec<u8>> {
        let ch = client_hello(sni, client_group);
        let cut = ch.len() / 2;
        let mut p1 = crypto(0, &ch[..cut]);
        p1.resize(1100, 0);
        let mut p2 = crypto(cut as u64, &ch[cut..]);
        p2.resize(1100, 0);
        let mut c = vec![
            frame(true, cport, &seal(v, 0, &ODCID, &ODCID, &CSCID, 0, &p1)),
            frame(true, cport, &seal(v, 0, &ODCID, &ODCID, &CSCID, 1, &p2)),
        ];
        if reorder {
            c.swap(0, 1);
        }
        let mut sf = vec![0x02, 0, 0, 0, 0]; // ACK
        sf.extend(crypto(0, &server_hello(server_group)));
        c.push(frame(
            false,
            cport,
            &seal(v, 1, &ODCID, &CSCID, &SSCID, 0, &sf),
        ));
        c
    }

    fn scan(frames: &[Vec<u8>]) -> pcap::Analysis {
        pcap::scan_bytes(&pcap(frames)).unwrap()
    }

    #[test]
    fn pq_client_hello_split_across_two_initials() {
        for v in [Version::V1, Version::V2] {
            let a = scan(&handshake(
                v,
                50001,
                "pq.example",
                X25519MLKEM768,
                X25519MLKEM768,
                false,
            ));
            assert!(a.quic.is_empty(), "{:?}", a.quic);
            assert_eq!(a.conns.len(), 1);
            let c = &a.conns[0];
            assert_eq!(c.proto, "quic");
            assert_eq!(c.status, Status::Pq);
            assert_eq!(c.detail, "server chose X25519MLKEM768");
            let (rows, footer) = pcap::findings(&a);
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].layer, "quic pq.example:443");
            assert!(
                footer.contains("1 QUIC handshake, 1 post-quantum"),
                "{footer}"
            );
        }
    }

    #[test]
    fn reordered_and_duplicated_crypto_frames() {
        let mut f = handshake(
            Version::V1,
            50002,
            "re.example",
            X25519MLKEM768,
            X25519,
            true,
        );
        let dup = f[0].clone();
        f.insert(1, dup);
        let a = scan(&f);
        assert_eq!(a.conns.len(), 1);
        assert_eq!(a.conns[0].status, Status::NotPq);
        assert_eq!(
            a.conns[0].detail,
            "client offered X25519MLKEM768 but server chose X25519"
        );
    }

    #[test]
    fn coalesced_initial_and_handshake() {
        let mut f = handshake(
            Version::V1,
            50003,
            "co.example",
            X25519MLKEM768,
            X25519MLKEM768,
            false,
        );
        // The server's Initial followed by a Handshake packet (skipped by
        // Length) and padding in the same datagram.
        let mut s = seal(Version::V1, 1, &ODCID, &CSCID, &SSCID, 0, &{
            let mut sf = vec![0x03, 0, 0, 0, 0, 1, 2, 3]; // ACK_ECN
            sf.extend(crypto(0, &server_hello(X25519MLKEM768)));
            sf
        });
        let mut hsk = vec![0xe0];
        hsk.extend(V1.to_be_bytes());
        hsk.push(CSCID.len() as u8);
        hsk.extend(CSCID);
        hsk.push(0);
        hsk.extend([0x40, 30]);
        hsk.extend([0xaa; 30]);
        s.extend(hsk);
        s.extend([0u8; 40]);
        f[2] = frame(false, 50003, &s);
        let a = scan(&f);
        assert_eq!(a.conns.len(), 1);
        assert_eq!(a.conns[0].status, Status::Pq);
    }

    #[test]
    fn retry_rekeys_the_next_initial() {
        let ch = client_hello("retry.example", X25519MLKEM768);
        let mut p = crypto(0, &ch);
        p.resize(1500, 0);
        let first = seal(Version::V1, 0, &ODCID, &ODCID, &CSCID, 0, &[0x01]); // PING only
                                                                              // The Retry: new SCID, a token, and the integrity tag over ODCID.
        let new_cid = [9u8, 9, 9, 9, 9, 9, 9, 9];
        let mut r = vec![0xf0];
        r.extend(V1.to_be_bytes());
        r.push(CSCID.len() as u8);
        r.extend(CSCID);
        r.push(new_cid.len() as u8);
        r.extend(new_cid);
        r.extend(b"token");
        let mut pseudo = vec![ODCID.len() as u8];
        pseudo.extend(ODCID);
        pseudo.extend(&r);
        let mut tag = Vec::new();
        LessSafeKey::new(UnboundKey::new(&aead::AES_128_GCM, &RETRY_V1.0).unwrap())
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(RETRY_V1.1),
                Aad::from(&pseudo),
                &mut tag,
            )
            .unwrap();
        r.extend(tag);
        let second = seal(Version::V1, 0, &new_cid, &new_cid, &CSCID, 1, &p);
        let sf = crypto(0, &server_hello(X25519MLKEM768));
        let server = seal(Version::V1, 1, &new_cid, &CSCID, &SSCID, 0, &sf);
        let a = scan(&[
            frame(true, 50004, &first),
            frame(false, 50004, &r),
            frame(true, 50004, &second),
            frame(false, 50004, &server),
        ]);
        assert!(a.quic.is_empty(), "{:?}", a.quic);
        assert_eq!(a.conns.len(), 1);
        assert_eq!(a.conns[0].status, Status::Pq);
        assert_eq!(a.conns[0].name.as_deref(), Some("retry.example"));
    }

    #[test]
    fn undecodable_connections_say_why() {
        // Only the first half of the ClientHello, and no server reply.
        let f = handshake(
            Version::V1,
            50005,
            "half.example",
            X25519MLKEM768,
            X25519,
            false,
        );
        // A server Initial whose client Initial isn't in the capture.
        let other = handshake(Version::V1, 50006, "late.example", X25519, X25519, false);
        // An unknown version.
        let mut unk = vec![0xc0, 0xfa, 0xce, 0xb0, 0x0c, 0, 0];
        unk.extend([0u8; 1200]);
        let a = scan(&[f[0].clone(), other[2].clone(), frame(true, 50007, &unk)]);
        assert!(a.conns.is_empty());
        let total: usize = a.quic.iter().map(|(_, n)| n).sum();
        assert_eq!(total, 3, "{:?}", a.quic);
        let (rows, _) = pcap::findings(&a);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, Status::Info);
        assert!(
            rows[0].detail.contains("Initial packet is missing"),
            "{}",
            rows[0].detail
        );
        assert!(
            rows[0].detail.contains("client's first Initial"),
            "{}",
            rows[0].detail
        );
        assert!(rows[0].detail.contains("0xfaceb00c"), "{}", rows[0].detail);
    }

    #[test]
    fn truncated_and_corrupted_initials_never_panic() {
        let f = handshake(
            Version::V1,
            50008,
            "x.example",
            X25519MLKEM768,
            X25519MLKEM768,
            false,
        );
        // Every truncation of every datagram, and every single-byte flip
        // in the headers.
        for fr in &f {
            let hdr = 14 + 20 + 8;
            for cut in hdr..fr.len() {
                let _ = scan(&[fr[..cut].to_vec()]);
            }
            for i in hdr..(hdr + 60).min(fr.len()) {
                for x in [0x01, 0x40, 0x80, 0xff] {
                    let mut g = fr.clone();
                    g[i] ^= x;
                    let _ = scan(&[g]);
                }
            }
        }
        // Corrupted ciphertext doesn't decrypt.
        let mut g = f.clone();
        let n = g[0].len();
        g[0][n - 20] ^= 1;
        let a = scan(&g);
        assert_eq!(a.conns.len(), 1);
        // Garbage frames inside a valid packet.
        let mut t = Tracker::default();
        for junk in [
            vec![0x02, 0xff],
            vec![0x06, 0x40],
            vec![0x1c, 0xc0],
            vec![
                0x02, 0, 0, 0xbf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0,
            ],
        ] {
            let p = seal(Version::V1, 0, &ODCID, &ODCID, &CSCID, 0, &junk);
            let c = Ep {
                ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 1,
            };
            let s = Ep {
                ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 443,
            };
            t.datagram(c, s, &p);
        }
        let _ = t.finish();
        for b in [
            &[][..],
            &[0x06, 0xff],
            &[0x03, 1, 1, 1, 1, 1, 1],
            &[0x06, 0x80, 0, 0xff, 0xff, 0x01],
        ] {
            let _ = crypto_frames(b);
        }
    }

    #[test]
    fn crypto_stream_is_capped() {
        let mut s = Stream::default();
        s.add(0, &vec![1u8; CRYPTO_CAP + 100]);
        assert_eq!(s.data.len(), CRYPTO_CAP);
        let mut s = Stream::default();
        for i in 1..200u64 {
            s.add(i * 1000, &[1u8; 900]);
        }
        assert!(s.held() <= CRYPTO_CAP);
        s.add(u64::MAX, &[1]);
        s.add((1 << 62) - 1, &[1, 2, 3]);
    }
}
