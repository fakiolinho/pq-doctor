//! `pcap`: what each connection in a packet capture negotiated.
//!
//! pq-doctor can't run on a phone, a smart TV, an IoT device or a payment
//! terminal, but a capture taken next to one (tcpdump, Wireshark) shows every
//! TLS ClientHello/ServerHello and SSH KEXINIT in the clear. This module reads
//! those, and nothing else, and gives one verdict per connection.
//!
//! The reader is hand-written and has no system dependency: classic pcap
//! (both byte orders, micro- and nanosecond) and pcapng; Ethernet (with VLAN
//! tags), Linux cooked capture (SLL, SLL2), raw IP and BSD loopback; IPv4 and
//! IPv6; TCP, and QUIC over UDP/443 (Initial packets, in `quic.rs`). DNS
//! answers (UDP and TCP port 53) name the servers of connections that show
//! no server name, and macOS pktap captures (pcapng) say which process made
//! each connection. Capture files are untrusted input: every length is
//! checked, nothing panics on garbage, and buffers are capped (per direction
//! of a connection, and in total).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::io::{BufReader, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::Serialize;

use crate::quic;
use crate::report::{Evidence, Finding, Item, Status};
use crate::ssh;
use crate::tls;

/// Bytes kept from the start of each direction of a TCP connection: plenty
/// for the handshake, which is all pq-doctor reads.
const DIR_CAP: usize = 64 * 1024;
/// Bytes kept across all connections at once.
const TOTAL_CAP: usize = 256 * 1024 * 1024;
const MAX_FLOWS: usize = 200_000;
/// Largest packet record accepted in a capture file.
const MAX_PACKET: usize = 1 << 20;
/// Largest pcapng block accepted.
const MAX_BLOCK: usize = 16 << 20;
/// Ports where a connection without a visible handshake is probably TLS.
const TLS_PORTS: &[u16] = &[443, 465, 636, 853, 993, 995, 4433, 5061, 5223, 8443, 8883];
const SSH_PORT: u16 = 22;
const DNS_PORT: u16 = 53;

const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

// ---------------------------------------------------------------------------
// Capture files

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Link {
    Ethernet,
    Sll,
    Sll2,
    Raw,
    /// BSD loopback / OpenBSD loop: a 4-byte address family, then IP.
    Null,
}

fn link(t: u32) -> Option<Link> {
    match t & 0xffff {
        1 => Some(Link::Ethernet),
        113 => Some(Link::Sll),
        276 => Some(Link::Sll2),
        101 | 228 | 229 => Some(Link::Raw),
        0 | 108 => Some(Link::Null),
        _ => None,
    }
}

#[derive(Clone, Copy)]
struct Endian {
    big: bool,
}

impl Endian {
    fn u16(self, b: &[u8]) -> u16 {
        let a = [b[0], b[1]];
        if self.big {
            u16::from_be_bytes(a)
        } else {
            u16::from_le_bytes(a)
        }
    }
    fn u32(self, b: &[u8]) -> u32 {
        let a = [b[0], b[1], b[2], b[3]];
        if self.big {
            u32::from_be_bytes(a)
        } else {
            u32::from_le_bytes(a)
        }
    }
}

/// Read until `buf` is full or the input ends; returns how much was read.
fn fill(r: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// Read one capture file (pcap or pcapng) into `a`. Returns false when the
/// file ends in the middle of a packet (a capture cut short).
fn read_capture(mut r: impl Read, a: &mut Analyzer) -> Result<bool> {
    let mut magic = [0u8; 4];
    if fill(&mut r, &mut magic)? < 4 {
        bail!("too short to be a capture file");
    }
    match magic {
        [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => classic(r, Endian { big: false }, a),
        [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => classic(r, Endian { big: true }, a),
        [0x0a, 0x0d, 0x0d, 0x0a] => pcapng(r, a),
        [0x1f, 0x8b, ..] => bail!("this file is gzip-compressed: gunzip it first"),
        _ => bail!("not a pcap or pcapng capture file"),
    }
}

fn classic(mut r: impl Read, e: Endian, a: &mut Analyzer) -> Result<bool> {
    let mut h = [0u8; 20];
    if fill(&mut r, &mut h)? < 20 {
        bail!("pcap header is cut short");
    }
    let lt = e.u32(&h[16..20]);
    let Some(l) = link(lt) else {
        bail!(
            "link type {} isn't supported (Ethernet, Linux cooked capture, raw IP and loopback are)",
            lt & 0xffff
        );
    };
    let mut rec = [0u8; 16];
    let mut buf = Vec::new();
    loop {
        match fill(&mut r, &mut rec)? {
            0 => return Ok(true),
            16 => {}
            _ => return Ok(false),
        }
        let incl = e.u32(&rec[8..12]) as usize;
        if incl > MAX_PACKET {
            bail!("corrupt pcap record ({incl} bytes)");
        }
        buf.resize(incl, 0);
        if fill(&mut r, &mut buf)? < incl {
            return Ok(false);
        }
        a.packet(l, &buf);
    }
}

fn pcapng(mut r: impl Read, a: &mut Analyzer) -> Result<bool> {
    let mut endian: Option<Endian> = None;
    let mut ifaces: Vec<Option<Link>> = Vec::new();
    // Apple's Process Information Blocks in this section, in order: EPB
    // options refer to them by index.
    let mut procs: Vec<usize> = Vec::new();
    let mut first = true;
    let mut body = Vec::new();
    loop {
        let mut hdr = [0u8; 8];
        let n = if first {
            first = false;
            hdr[..4].copy_from_slice(&[0x0a, 0x0d, 0x0d, 0x0a]);
            4 + fill(&mut r, &mut hdr[4..])?
        } else {
            fill(&mut r, &mut hdr)?
        };
        if n == 0 {
            return Ok(true);
        }
        if n < 8 {
            return Ok(false);
        }
        if hdr[..4] == [0x0a, 0x0d, 0x0d, 0x0a] {
            // Section header: its byte-order magic decides how to read the rest.
            let mut bom = [0u8; 4];
            if fill(&mut r, &mut bom)? < 4 {
                return Ok(false);
            }
            let e = match bom {
                [0x1a, 0x2b, 0x3c, 0x4d] => Endian { big: true },
                [0x4d, 0x3c, 0x2b, 0x1a] => Endian { big: false },
                _ => bail!("corrupt pcapng section header"),
            };
            endian = Some(e);
            ifaces.clear();
            procs.clear();
            let len = e.u32(&hdr[4..8]) as usize;
            if len < 28 || !len.is_multiple_of(4) || len > MAX_BLOCK {
                bail!("corrupt pcapng section header");
            }
            body.resize(len - 12, 0);
            if fill(&mut r, &mut body)? < len - 12 {
                return Ok(false);
            }
            continue;
        }
        let Some(e) = endian else {
            bail!("corrupt pcapng file (block before the section header)");
        };
        let typ = e.u32(&hdr[0..4]);
        let len = e.u32(&hdr[4..8]) as usize;
        if len < 12 || !len.is_multiple_of(4) || len > MAX_BLOCK {
            bail!("corrupt pcapng block ({len} bytes)");
        }
        body.resize(len - 8, 0);
        if fill(&mut r, &mut body)? < len - 8 {
            return Ok(false);
        }
        let b = &body[..len - 12];
        let iface_link = |i: usize, a: &mut Analyzer| -> Option<Link> {
            match ifaces.get(i) {
                Some(Some(l)) => Some(*l),
                _ => {
                    a.skipped_packets += 1;
                    None
                }
            }
        };
        match typ {
            // Interface description
            1 if b.len() >= 2 => {
                let lt = e.u16(&b[0..2]) as u32;
                if link(lt).is_none() {
                    a.unsupported_links.insert(lt);
                }
                ifaces.push(link(lt));
            }
            // Enhanced packet
            6 if b.len() >= 20 => {
                let i = e.u32(&b[0..4]) as usize;
                let cap = e.u32(&b[12..16]) as usize;
                if let (Some(l), Some(d)) =
                    (iface_link(i, a), b.get(20..20usize.saturating_add(cap)))
                {
                    let opts = b
                        .get(20usize.saturating_add(cap.div_ceil(4).saturating_mul(4))..)
                        .unwrap_or(&[]);
                    a.cur_proc = epb_process(e, opts, &procs, &mut a.proc_names);
                    a.packet(l, d);
                    a.cur_proc = None;
                }
            }
            // Apple's Process Information Block (macOS pktap captures): a
            // process ID, then options; option 2 is the process name.
            PIB if b.len() >= 4 => {
                let name = options(e, &b[4..])
                    .find(|(code, _)| *code == 2)
                    .map(|(_, v)| {
                        let v = v.split(|&c| c == 0).next().unwrap_or(&[]);
                        String::from_utf8_lossy(v).trim().to_string()
                    })
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| format!("pid {}", e.u32(&b[0..4])));
                let idx = intern(&mut a.proc_names, name);
                if procs.len() < 1_000_000 {
                    procs.push(idx);
                }
            }
            // Simple packet: interface 0
            3 if b.len() >= 4 => {
                let orig = e.u32(&b[0..4]) as usize;
                let d = &b[4..];
                if let Some(l) = iface_link(0, a) {
                    a.packet(l, &d[..orig.min(d.len())]);
                }
            }
            // Obsolete packet block
            2 if b.len() >= 20 => {
                let i = e.u16(&b[0..2]) as usize;
                let cap = e.u32(&b[12..16]) as usize;
                if let (Some(l), Some(d)) =
                    (iface_link(i, a), b.get(20..20usize.saturating_add(cap)))
                {
                    a.packet(l, d);
                }
            }
            _ => {}
        }
    }
}

/// Apple's experimental pcapng block type for process information
/// (libpcap's PCAPNG_BT_PIB).
const PIB: u32 = 0x8000_0001;

/// pcapng options: (code, value) until opt_endofopt or the end.
fn options(e: Endian, mut b: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        if b.len() < 4 {
            return None;
        }
        let (code, len) = (e.u16(&b[0..2]), e.u16(&b[2..4]) as usize);
        if code == 0 {
            return None;
        }
        let v = b.get(4..4 + len)?;
        b = b.get(4 + len.div_ceil(4) * 4..).unwrap_or(&[]);
        Some((code, v))
    })
}

/// The process behind a packet in a macOS pktap capture: the EPB options
/// 0x8001 (process) and 0x8003 (effective process: the app a daemon such as
/// nsurlsessiond works for) hold the index of a Process Information Block.
fn epb_process(e: Endian, opts: &[u8], procs: &[usize], names: &mut Vec<String>) -> Option<usize> {
    if procs.is_empty() {
        return None;
    }
    let (mut proc, mut eproc) = (None, None);
    for (code, v) in options(e, opts) {
        let idx = || (v.len() == 4).then(|| e.u32(v) as usize);
        match code {
            0x8001 => proc = idx().and_then(|i| procs.get(i).copied()),
            0x8003 => eproc = idx().and_then(|i| procs.get(i).copied()),
            _ => {}
        }
    }
    match (proc, eproc) {
        (Some(p), Some(ep)) if names.get(p) != names.get(ep) => {
            let both = format!("{} (via {})", names[ep], names[p]);
            Some(intern(names, both))
        }
        _ => eproc.or(proc),
    }
}

/// Index of `name` in `names`, adding it (up to a cap).
fn intern(names: &mut Vec<String>, name: String) -> usize {
    if let Some(i) = names.iter().position(|n| *n == name) {
        return i;
    }
    if names.len() >= 100_000 {
        return 0;
    }
    names.push(name);
    names.len() - 1
}

// ---------------------------------------------------------------------------
// Link, IP, TCP/UDP

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// (source, destination, IP protocol, transport payload).
fn ip_packet(l: Link, d: &[u8]) -> Option<(IpAddr, IpAddr, u8, &[u8])> {
    let is_ip = |et: u16| matches!(et, 0x0800 | 0x86dd);
    let p = match l {
        Link::Ethernet => {
            let mut off = 12;
            let mut et = be16(d.get(off..off + 2)?);
            // 802.1Q / 802.1ad tags: each one is 4 bytes.
            while matches!(et, 0x8100 | 0x88a8 | 0x9100) {
                off += 4;
                et = be16(d.get(off..off + 2)?);
            }
            if !is_ip(et) {
                return None;
            }
            d.get(off + 2..)?
        }
        Link::Sll => {
            if !is_ip(be16(d.get(14..16)?)) {
                return None;
            }
            d.get(16..)?
        }
        Link::Sll2 => {
            if !is_ip(be16(d.get(0..2)?)) {
                return None;
            }
            d.get(20..)?
        }
        Link::Raw => d,
        Link::Null => d.get(4..)?,
    };
    match p.first()? >> 4 {
        4 => ipv4(p),
        6 => ipv6(p),
        _ => None,
    }
}

fn ipv4(p: &[u8]) -> Option<(IpAddr, IpAddr, u8, &[u8])> {
    let ihl = ((p.first()? & 0x0f) as usize) * 4;
    if ihl < 20 || p.len() < ihl {
        return None;
    }
    // Fragments (more-fragments flag or an offset): handshakes don't need them.
    if be16(&p[6..8]) & 0x3fff != 0 {
        return None;
    }
    let total = be16(&p[2..4]) as usize;
    // 0 happens with TCP segmentation offload on the capturing host.
    let end = if total == 0 {
        p.len()
    } else {
        total.min(p.len())
    };
    let src = Ipv4Addr::new(p[12], p[13], p[14], p[15]);
    let dst = Ipv4Addr::new(p[16], p[17], p[18], p[19]);
    Some((src.into(), dst.into(), p[9], p.get(ihl..end)?))
}

fn ipv6(p: &[u8]) -> Option<(IpAddr, IpAddr, u8, &[u8])> {
    if p.len() < 40 {
        return None;
    }
    let plen = be16(&p[4..6]) as usize;
    let mut nh = p[6];
    let src: [u8; 16] = p[8..24].try_into().ok()?;
    let dst: [u8; 16] = p[24..40].try_into().ok()?;
    let mut rest = &p[40..];
    if plen != 0 {
        rest = &rest[..plen.min(rest.len())];
    }
    for _ in 0..8 {
        match nh {
            // Hop-by-hop, routing, destination options.
            0 | 43 | 60 => {
                let next = *rest.first()?;
                let len = (*rest.get(1)? as usize + 1) * 8;
                rest = rest.get(len..)?;
                nh = next;
            }
            // Fragment.
            44 => return None,
            _ => break,
        }
    }
    Some((
        Ipv6Addr::from(src).into(),
        Ipv6Addr::from(dst).into(),
        nh,
        rest,
    ))
}

/// One end of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ep {
    pub ip: IpAddr,
    pub port: u16,
}

impl fmt::Display for Ep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.ip {
            IpAddr::V4(ip) => write!(f, "{ip}:{}", self.port),
            IpAddr::V6(ip) => write!(f, "[{ip}]:{}", self.port),
        }
    }
}

// ---------------------------------------------------------------------------
// TCP reassembly (just the start of each direction)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Start {
    /// Begins with a TLS handshake record.
    Tls,
    /// Begins with an SSH identification string.
    Ssh,
    /// Joined after the handshake; looks like TLS.
    MidTls,
    /// Joined after the handshake; port 22.
    MidSsh,
    /// DNS over TCP (port 53, from the SYN): kept for its answers.
    Dns,
    Other,
}

#[derive(Default)]
struct Dir {
    /// Sequence number of the first byte of the stream.
    base: Option<u32>,
    syn: bool,
    /// The stream from `base`, contiguous.
    data: Vec<u8>,
    /// Segments that arrived ahead of a gap, by offset.
    pending: BTreeMap<usize, Vec<u8>>,
    pending_bytes: usize,
    start: Option<Start>,
    /// Nothing more needed from this direction.
    done: bool,
    /// TLS record walker position in `data`.
    walk: usize,
}

impl Dir {
    fn held(&self) -> usize {
        self.data.len() + self.pending_bytes
    }

    /// Add a segment. `room` is what the global budget still allows; returns
    /// false if the segment was dropped for lack of it.
    fn add(&mut self, seq: u32, syn: bool, payload: &[u8], room: usize, ports: (u16, u16)) -> bool {
        let mut seq = seq;
        if syn {
            seq = seq.wrapping_add(1);
            if self.base.is_none() || self.data.is_empty() {
                self.base = Some(seq);
            }
            self.syn = true;
        }
        if payload.is_empty() || self.done {
            return true;
        }
        let base = *self.base.get_or_insert(seq);
        let diff = seq.wrapping_sub(base) as i32 as i64;
        let (off, payload) = if diff < 0 {
            let skip = (-diff) as usize;
            if skip >= payload.len() {
                return true;
            }
            (0, &payload[skip..])
        } else {
            (diff as usize, payload)
        };
        if off >= DIR_CAP {
            return true;
        }
        let payload = &payload[..payload.len().min(DIR_CAP - off)];
        if payload.len() > room {
            return false;
        }
        if off <= self.data.len() {
            let have = self.data.len() - off;
            if have < payload.len() {
                self.data.extend_from_slice(&payload[have..]);
            }
            // Pull in segments that are now contiguous.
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
        } else if !self.pending.contains_key(&off) && self.pending_bytes + payload.len() <= DIR_CAP
        {
            self.pending_bytes += payload.len();
            self.pending.insert(off, payload.to_vec());
        }
        self.update(ports);
        true
    }

    fn update(&mut self, ports: (u16, u16)) {
        if self.start.is_none() && self.data.len() >= 4 {
            self.start = Some(classify(&self.data, self.syn, ports));
        }
        match self.start {
            None => {}
            Some(Start::Tls) => {
                while let Some(h) = self.data.get(self.walk..self.walk + 5) {
                    if h[1] != 3 || !(20..=23).contains(&h[0]) || matches!(h[0], 21 | 23) {
                        self.done = true;
                        break;
                    }
                    self.walk += 5 + be16(&h[3..5]) as usize;
                }
            }
            Some(Start::Ssh) => {
                if !matches!(ssh_kexinit(&self.data), SshParse::NeedMore) {
                    self.done = true;
                }
            }
            Some(Start::Dns) => {}
            Some(_) => {
                self.done = true;
                self.data = Vec::new();
            }
        }
        if self.done || self.data.len() >= DIR_CAP {
            self.done = true;
            self.pending.clear();
            self.pending_bytes = 0;
        }
    }
}

fn classify(d: &[u8], syn: bool, (p1, p2): (u16, u16)) -> Start {
    if d[0] == 22 && d[1] == 3 && d[2] <= 4 {
        return Start::Tls;
    }
    if d.starts_with(b"SSH-") || (syn && (p1 == SSH_PORT || p2 == SSH_PORT)) {
        // A server may send other lines before its identification string.
        return Start::Ssh;
    }
    if syn && (p1 == DNS_PORT || p2 == DNS_PORT) {
        return Start::Dns;
    }
    if !syn {
        if ((20..=23).contains(&d[0]) && d[1] == 3)
            || TLS_PORTS.contains(&p1)
            || TLS_PORTS.contains(&p2)
        {
            return Start::MidTls;
        }
        if p1 == SSH_PORT || p2 == SSH_PORT {
            return Start::MidSsh;
        }
    }
    Start::Other
}

struct Flow {
    id: u64,
    /// The two ends; `dirs[0]` is data sent by `ends[0]`.
    ends: [Ep; 2],
    dirs: [Dir; 2],
    /// Which end sent the SYN.
    opener: Option<usize>,
    /// The process that sent or received its packets (macOS pktap captures),
    /// as an index into `Analyzer::proc_names`.
    proc: Option<usize>,
}

impl Flow {
    fn held(&self) -> usize {
        self.dirs[0].held() + self.dirs[1].held()
    }
    fn has_data(&self) -> bool {
        self.dirs.iter().any(|d| d.start.is_some() || d.held() > 0)
    }
}

#[derive(Default)]
struct Analyzer {
    packets: u64,
    skipped_packets: u64,
    flows: HashMap<(Ep, Ep), Flow>,
    finished: Vec<Flow>,
    next_id: u64,
    held: usize,
    budget_hit: bool,
    quic: quic::Tracker,
    unsupported_links: BTreeSet<u32>,
    /// Process names from pktap captures, and the one behind the packet
    /// being read.
    proc_names: Vec<String>,
    cur_proc: Option<usize>,
    /// DNS answers: address → names that resolved to it, with counts.
    dns: HashMap<IpAddr, BTreeMap<String, u32>>,
}

impl Analyzer {
    fn packet(&mut self, l: Link, d: &[u8]) {
        self.packets += 1;
        let Some((src, dst, proto, payload)) = ip_packet(l, d) else {
            return;
        };
        match proto {
            6 => self.tcp(src, dst, payload),
            17 => self.udp(src, dst, payload),
            _ => {}
        }
    }

    fn udp(&mut self, s: IpAddr, d: IpAddr, u: &[u8]) {
        if u.len() < 9 {
            return;
        }
        let src = Ep {
            ip: s,
            port: be16(&u[0..2]),
        };
        let dst = Ep {
            ip: d,
            port: be16(&u[2..4]),
        };
        if src.port == DNS_PORT {
            self.dns_answers(&u[8..]);
        }
        // QUIC to or from port 443: src/quic.rs decrypts the Initial packets.
        if src.port == 443 || dst.port == 443 {
            let len = usize::from(be16(&u[4..6]));
            let end = if (8..=u.len()).contains(&len) {
                len
            } else {
                u.len()
            };
            self.quic.datagram(src, dst, &u[8..end]);
        }
    }

    fn tcp(&mut self, s: IpAddr, d: IpAddr, t: &[u8]) {
        if t.len() < 20 {
            return;
        }
        let src = Ep {
            ip: s,
            port: be16(&t[0..2]),
        };
        let dst = Ep {
            ip: d,
            port: be16(&t[2..4]),
        };
        let seq = be32(&t[4..8]);
        let off = ((t[12] >> 4) as usize) * 4;
        let flags = t[13];
        let (syn, ack) = (flags & 0x02 != 0, flags & 0x10 != 0);
        if off < 20 {
            return;
        }
        let payload = t.get(off..).unwrap_or(&[]);
        let key = if src <= dst { (src, dst) } else { (dst, src) };
        let di = usize::from(src != key.0);
        // A new SYN on a 4-tuple that already carried data: a new connection.
        if syn && !ack && self.flows.get(&key).is_some_and(|f| f.has_data()) {
            if let Some(old) = self.flows.remove(&key) {
                self.held -= old.held();
                self.finished.push(old);
            }
        }
        if !syn && payload.is_empty() && !self.flows.contains_key(&key) {
            return;
        }
        if !self.flows.contains_key(&key)
            && self.flows.len().saturating_add(self.finished.len()) >= MAX_FLOWS
        {
            self.budget_hit = true;
            return;
        }
        let id = self.next_id;
        let flow = self.flows.entry(key).or_insert_with(|| Flow {
            id,
            ends: [key.0, key.1],
            dirs: [Dir::default(), Dir::default()],
            opener: None,
            proc: None,
        });
        if flow.id == id {
            self.next_id += 1;
        }
        if flow.proc.is_none() {
            flow.proc = self.cur_proc;
        }
        if syn && !ack {
            flow.opener = Some(di);
        } else if syn && ack && flow.opener.is_none() {
            flow.opener = Some(1 - di);
        }
        let before = flow.dirs[di].held();
        let room = TOTAL_CAP.saturating_sub(self.held);
        if !flow.dirs[di].add(seq, syn, payload, room, (src.port, dst.port)) {
            self.budget_hit = true;
        }
        let after = flow.dirs[di].held();
        self.held = (self.held + after).saturating_sub(before);
    }

    /// Remember the addresses in a DNS response and the names they answer.
    fn dns_answers(&mut self, msg: &[u8]) {
        for (ip, name) in parse_dns(msg).unwrap_or_default() {
            if self.dns.len() >= 200_000 && !self.dns.contains_key(&ip) {
                continue;
            }
            let names = self.dns.entry(ip).or_default();
            if names.len() < 64 || names.contains_key(&name) {
                *names.entry(name).or_default() += 1;
            }
        }
    }

    fn finish(mut self) -> Analysis {
        let mut flows: Vec<Flow> = std::mem::take(&mut self.finished);
        flows.extend(self.flows.drain().map(|(_, f)| f));
        flows.sort_by_key(|f| f.id);
        // DNS over TCP: length-prefixed messages from port 53.
        for f in &flows {
            for (d, end) in f.dirs.iter().zip(&f.ends) {
                if d.start != Some(Start::Dns) || end.port != DNS_PORT {
                    continue;
                }
                let mut rest = &d.data[..];
                while let Some(n) = rest.get(0..2).map(be16) {
                    let Some(m) = rest.get(2..2 + n as usize) else {
                        break;
                    };
                    self.dns_answers(m);
                    rest = &rest[2 + n as usize..];
                }
            }
        }
        let mut conns: Vec<Conn> = flows
            .iter()
            .filter_map(|f| {
                let mut c = conn(f)?;
                c.process = f.proc.and_then(|i| self.proc_names.get(i).cloned());
                Some(c)
            })
            .collect();
        let quic = self.quic.finish();
        conns.extend(quic.conns);
        resolve(&mut conns, &self.dns);
        Analysis {
            packets: self.packets,
            conns,
            quic: quic.undecoded,
            cut_short: Vec::new(),
            budget_hit: self.budget_hit,
            unsupported_links: self.unsupported_links,
            skipped_packets: self.skipped_packets,
            dns_names: self.dns.len(),
            processes: !self.proc_names.is_empty(),
            probed: false,
        }
    }
}

// ---------------------------------------------------------------------------
// DNS

/// A domain name at `pos` (following compression pointers), lowercased,
/// and the position after it.
fn dns_name(msg: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut end = None;
    for _ in 0..128 {
        let len = *msg.get(pos)? as usize;
        match len & 0xc0 {
            0xc0 => {
                end.get_or_insert(pos + 2);
                pos = (len & 0x3f) << 8 | *msg.get(pos + 1)? as usize;
            }
            0 if len == 0 => {
                return Some((name, end.unwrap_or(pos + 1)));
            }
            0 => {
                let label = msg.get(pos + 1..pos + 1 + len)?;
                if !label.iter().all(|c| c.is_ascii_graphic() && *c != b'.') {
                    return None;
                }
                if !name.is_empty() {
                    name.push('.');
                }
                name.extend(label.iter().map(|c| c.to_ascii_lowercase() as char));
                if name.len() > 253 {
                    return None;
                }
                pos += 1 + len;
            }
            _ => return None,
        }
    }
    None
}

/// (address, name) pairs from a DNS response's A and AAAA answers. An
/// address reached through CNAMEs is named by the question that led to it
/// (api.example.com, not the CDN's name for it).
fn parse_dns(m: &[u8]) -> Option<Vec<(IpAddr, String)>> {
    let h = m.get(..12)?;
    let flags = be16(&h[2..4]);
    // A response, without an error.
    if flags & 0x8000 == 0 || flags & 0x000f != 0 {
        return None;
    }
    let (qd, an) = (be16(&h[4..6]), be16(&h[6..8]));
    if qd > 8 {
        return None;
    }
    let mut pos = 12;
    let mut questions = Vec::new();
    for _ in 0..qd {
        let (n, p) = dns_name(m, pos)?;
        pos = p + 4;
        questions.push(n);
    }
    let mut cnames: HashMap<String, String> = HashMap::new();
    let mut addrs = Vec::new();
    for _ in 0..an.min(512) {
        let (owner, p) = dns_name(m, pos)?;
        let rr = m.get(p..p + 10)?;
        let (typ, class, len) = (be16(&rr[0..2]), be16(&rr[2..4]), be16(&rr[8..10]) as usize);
        let rd = m.get(p + 10..p + 10 + len)?;
        pos = p + 10 + len;
        if class & 0x7fff != 1 {
            continue;
        }
        match (typ, rd.len()) {
            (1, 4) => addrs.push((owner, IpAddr::from([rd[0], rd[1], rd[2], rd[3]]))),
            (28, 16) => {
                let a: [u8; 16] = rd.try_into().ok()?;
                addrs.push((owner, IpAddr::from(a)));
            }
            (5, _) => {
                if let Some((target, _)) = dns_name(m, p + 10) {
                    cnames.insert(owner, target);
                }
            }
            _ => {}
        }
    }
    let leads_to = |q: &str, owner: &str| {
        let mut n = q;
        for _ in 0..16 {
            if n == owner {
                return true;
            }
            match cnames.get(n) {
                Some(t) => n = t,
                None => return false,
            }
        }
        false
    };
    Some(
        addrs
            .into_iter()
            .filter(|(o, _)| !o.is_empty())
            .map(|(owner, ip)| {
                let q = questions.iter().find(|q| leads_to(q, &owner));
                (ip, q.cloned().unwrap_or(owner))
            })
            .collect(),
    )
}

// ---------------------------------------------------------------------------
// TLS

/// A cursor over untrusted bytes: every read is checked.
struct Rd<'a>(&'a [u8]);

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(be16)
    }
    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Handshake messages (type, body) from the start of one direction of a TLS
/// connection: the plaintext ones, until encrypted records begin.
fn tls_handshakes(stream: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    let mut hs: Vec<u8> = Vec::new();
    let mut pos = 0;
    let mut after_ccs = false;
    while let Some(h) = stream.get(pos..pos + 5) {
        let (typ, len) = (h[0], be16(&h[3..5]) as usize);
        if h[1] != 3 {
            break;
        }
        let Some(body) = stream.get(pos + 5..pos + 5 + len) else {
            break;
        };
        pos += 5 + len;
        match typ {
            20 => after_ccs = true,
            22 => {
                // After ChangeCipherSpec, handshake records are encrypted,
                // except, in TLS 1.3 middlebox compatibility mode, the
                // ServerHello and second ClientHello after a HelloRetryRequest.
                if after_ccs && hs.is_empty() && !matches!(body.first(), Some(1 | 2)) {
                    break;
                }
                hs.extend_from_slice(body);
                while hs.len() >= 4 {
                    let mlen = (hs[1] as usize) << 16 | (hs[2] as usize) << 8 | hs[3] as usize;
                    if hs.len() < 4 + mlen {
                        break;
                    }
                    out.push((hs[0], hs[4..4 + mlen].to_vec()));
                    hs.drain(..4 + mlen);
                }
                if out.len() > 32 {
                    break;
                }
            }
            _ => break,
        }
    }
    out
}

fn is_grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
}

#[derive(Debug, Default, Clone)]
struct ClientHello {
    sni: Option<String>,
    /// supported_groups and key_share groups, GREASE left out.
    groups: Vec<u16>,
    shares: Vec<u16>,
    /// What JA4 and the stack guess read; these keep GREASE values.
    version: u16,
    ciphers: Vec<u16>,
    exts: Vec<u16>,
    raw_groups: Vec<u16>,
    sig_algs: Vec<u16>,
    versions: Vec<u16>,
    alpn: Option<Vec<u8>>,
}

fn u16s(b: &[u8]) -> Vec<u16> {
    b.as_chunks::<2>().0.iter().map(|w| be16(w)).collect()
}

fn parse_client_hello(b: &[u8]) -> Option<ClientHello> {
    let mut r = Rd(b);
    let mut ch = ClientHello {
        version: r.u16()?,
        ..Default::default()
    };
    r.take(32)?;
    r.vec8()?;
    ch.ciphers = u16s(r.vec16()?);
    r.vec8()?;
    if r.is_empty() {
        return Some(ch);
    }
    let mut ext = Rd(r.vec16()?);
    while !ext.is_empty() {
        let typ = ext.u16()?;
        ch.exts.push(typ);
        let mut body = Rd(ext.vec16()?);
        match typ {
            0 => {
                let mut list = Rd(body.vec16()?);
                while !list.is_empty() {
                    let kind = list.u8()?;
                    let name = list.vec16()?;
                    if kind == 0
                        && !name.is_empty()
                        && name.len() <= 255
                        && name.iter().all(|c| c.is_ascii_graphic())
                    {
                        ch.sni = Some(String::from_utf8_lossy(name).to_ascii_lowercase());
                    }
                }
            }
            10 => {
                let mut list = Rd(body.vec16()?);
                while let Some(g) = list.u16() {
                    ch.raw_groups.push(g);
                    if !is_grease(g) {
                        ch.groups.push(g);
                    }
                }
            }
            13 => ch.sig_algs = u16s(body.vec16()?),
            16 => ch.alpn = Rd(body.vec16()?).vec8().map(<[u8]>::to_vec),
            43 => ch.versions = u16s(body.vec8()?),
            51 => {
                let mut list = Rd(body.vec16()?);
                while !list.is_empty() {
                    let g = list.u16()?;
                    list.vec16()?;
                    if !is_grease(g) {
                        ch.shares.push(g);
                    }
                }
            }
            _ => {}
        }
    }
    Some(ch)
}

fn sha12(s: &str) -> String {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, s.as_bytes());
    d.as_ref()[..6].iter().map(|b| format!("{b:02x}")).collect()
}

/// The JA4 fingerprint of a ClientHello (FoxIO's JA4 for TLS clients,
/// BSD-3-Clause): `t13d1516h2_8daaf6152771_e5627efa2ab1` is TLS over TCP,
/// TLS 1.3, a server name, 15 cipher suites, 16 extensions, ALPN h2, then
/// truncated SHA-256 hashes of the sorted cipher suites and of the sorted
/// extensions (without SNI and ALPN) plus the signature algorithms in order.
/// GREASE values are left out everywhere. The same software gives the same
/// JA4 whichever server it connects to.
fn ja4(ch: &ClientHello) -> String {
    let clean = |v: &[u16]| -> Vec<u16> { v.iter().copied().filter(|x| !is_grease(*x)).collect() };
    let version = clean(&ch.versions).into_iter().max().unwrap_or(ch.version);
    let version = match version {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        0xfeff => "d1",
        0xfefd => "d2",
        0xfefc => "d3",
        _ => "00",
    };
    let sni = if ch.exts.contains(&0) { 'd' } else { 'i' };
    let ciphers = clean(&ch.ciphers);
    let exts = clean(&ch.exts);
    let alpn = match ch.alpn.as_deref() {
        Some([]) | None => "00".to_string(),
        Some(a) => {
            let (f, l) = (a[0], a[a.len() - 1]);
            if f.is_ascii_alphanumeric() && l.is_ascii_alphanumeric() {
                format!("{}{}", f as char, l as char)
            } else {
                let (f, l) = (format!("{f:02x}"), format!("{l:02x}"));
                format!("{}{}", &f[..1], &l[1..])
            }
        }
    };
    let hex = |v: &[u16]| {
        v.iter()
            .map(|x| format!("{x:04x}"))
            .collect::<Vec<_>>()
            .join(",")
    };
    let mut sorted_ciphers = ciphers.clone();
    sorted_ciphers.sort_unstable();
    let b = if ciphers.is_empty() {
        "000000000000".to_string()
    } else {
        sha12(&hex(&sorted_ciphers))
    };
    let mut sorted_exts: Vec<u16> = exts
        .iter()
        .copied()
        .filter(|e| *e != 0 && *e != 16)
        .collect();
    sorted_exts.sort_unstable();
    let c = if sorted_exts.is_empty() {
        "000000000000".to_string()
    } else {
        let sigs = clean(&ch.sig_algs);
        let mut raw = hex(&sorted_exts);
        if !sigs.is_empty() {
            raw.push('_');
            raw.push_str(&hex(&sigs));
        }
        sha12(&raw)
    };
    format!(
        "t{version}{sni}{:02}{:02}{alpn}_{b}_{c}",
        ciphers.len().min(99),
        exts.len().min(99)
    )
}

/// The JA4 of a ClientHello handshake body (after the 4-byte handshake
/// header): what `pcap` shows, for pq-doctor's own ClientHellos too.
#[cfg(test)]
pub(crate) fn ja4_of(hello: &[u8]) -> Option<String> {
    parse_client_hello(hello).map(|ch| ja4(&ch))
}

/// The TLS stack a ClientHello most likely came from, by its group list
/// (each library has its own default order), GREASE and cipher suites. A
/// guess: apps can change their lists.
fn client_stack(ch: &ClientHello) -> Option<&'static str> {
    const X25519: u16 = 0x001d;
    const P256: u16 = 0x0017;
    const P384: u16 = 0x0018;
    const P521: u16 = 0x0019;
    const X448: u16 = 0x001e;
    let grease = ch
        .ciphers
        .iter()
        .chain(&ch.exts)
        .chain(&ch.raw_groups)
        .any(|v| is_grease(*v));
    let classical: Vec<u16> = ch
        .groups
        .iter()
        .copied()
        .filter(|g| !tls::is_pq_group(&tls::group_name(*g)))
        .collect();
    let ffdhe = classical.iter().any(|g| (0x0100..=0x0104).contains(g));
    let has = |g: u16| classical.contains(&g);
    // Legacy CBC and RSA key-transport suites: BoringSSL, OpenSSL, Go and
    // the JDK still offer some; rustls never does.
    let legacy = ch
        .ciphers
        .iter()
        .any(|c| matches!(c, 0x002f | 0x0035 | 0x009c | 0x009d | 0xc013 | 0xc014));
    Some(if grease {
        if classical == [X25519, P256, P384] {
            "Chromium/BoringSSL (Chrome, Edge, Electron apps)"
        } else if classical.starts_with(&[X25519, P256, P384, P521]) {
            "Apple system TLS (Safari, URLSession, Network.framework)"
        } else {
            "a BoringSSL-based client (it sends GREASE)"
        }
    } else if ffdhe && has(X448) && classical.starts_with(&[X25519, P256, P384, P521, X448]) {
        "Java (JDK)"
    } else if classical.starts_with(&[X25519, P256, X448]) {
        "OpenSSL (Node.js, Python, curl, Ruby, PHP)"
    } else if ffdhe && classical.starts_with(&[X25519, P256, P384, P521]) {
        "Firefox/NSS"
    } else if classical == [X25519, P256, P384, P521] {
        "Go (crypto/tls)"
    } else if classical == [X25519, P256, P384] && legacy {
        "BoringSSL without GREASE (e.g. Node.js inside an Electron app)"
    } else if classical == [X25519, P256, P384] {
        "rustls"
    } else {
        return None;
    })
}

#[derive(Debug, Clone)]
pub(crate) struct ServerHello {
    pub(crate) hrr: bool,
    pub(crate) tls13: bool,
    pub(crate) cipher: u16,
    pub(crate) group: Option<u16>,
}

pub(crate) fn parse_server_hello(b: &[u8]) -> Option<ServerHello> {
    let mut r = Rd(b);
    r.u16()?;
    let random = r.take(32)?;
    r.vec8()?;
    let cipher = r.u16()?;
    r.u8()?;
    let mut sh = ServerHello {
        hrr: random == HRR_RANDOM,
        tls13: false,
        cipher,
        group: None,
    };
    if r.is_empty() {
        return Some(sh);
    }
    let mut ext = Rd(r.vec16()?);
    while !ext.is_empty() {
        let typ = ext.u16()?;
        let mut body = Rd(ext.vec16()?);
        match typ {
            43 => sh.tls13 = body.u16()? == 0x0304,
            51 => sh.group = Some(body.u16()?),
            _ => {}
        }
    }
    Some(sh)
}

/// TLS 1.2: the named curve in an ECDHE ServerKeyExchange.
fn ske_group(cipher: u16, ske: &[u8]) -> Option<u16> {
    let name = rustls::CipherSuite::from(cipher).as_str()?;
    if !name.contains("ECDHE") || ske.first() != Some(&3) {
        return None;
    }
    ske.get(1..3).map(be16)
}

fn names(gs: &[u16]) -> Vec<String> {
    gs.iter().map(|g| tls::group_name(*g)).collect()
}

// ---------------------------------------------------------------------------
// SSH

enum SshParse {
    NeedMore,
    Bad,
    /// (identification string, kex algorithms)
    Got(String, Vec<String>),
}

fn ssh_kexinit(d: &[u8]) -> SshParse {
    let mut pos = 0;
    let mut banner = None;
    for _ in 0..32 {
        let Some(nl) = d[pos..].iter().take(1024).position(|&c| c == b'\n') else {
            return if d.len() - pos >= 1024 {
                SshParse::Bad
            } else {
                SshParse::NeedMore
            };
        };
        let line = &d[pos..pos + nl];
        pos += nl + 1;
        if line.starts_with(b"SSH-") {
            let s = String::from_utf8_lossy(line);
            banner = Some(s.trim_end_matches('\r').to_string());
            break;
        }
    }
    let Some(banner) = banner else {
        return SshParse::Bad;
    };
    let Some(len) = d.get(pos..pos + 4).map(be32) else {
        return SshParse::NeedMore;
    };
    let len = len as usize;
    if !(6..DIR_CAP).contains(&len) {
        return SshParse::Bad;
    }
    let Some(packet) = d.get(pos + 4..pos + 4 + len) else {
        return SshParse::NeedMore;
    };
    match ssh::parse_kexinit_packet(packet) {
        Ok((kex, _)) => SshParse::Got(banner, kex),
        Err(_) => SshParse::Bad,
    }
}

fn ssh_kex_is_pq(k: &str) -> bool {
    ssh::PQ_KEX.contains(&k) || k.starts_with("mlkem") || k.starts_with("sntrup")
}

/// Software name from an SSH identification string ("SSH-2.0-OpenSSH_9.6p1 Ubuntu").
fn ssh_software(banner: &str) -> &str {
    banner
        .splitn(3, '-')
        .nth(2)
        .unwrap_or(banner)
        .split(' ')
        .next()
        .unwrap_or(banner)
}

// ---------------------------------------------------------------------------
// Verdicts

/// One connection's verdict.
#[derive(Debug, Clone)]
pub struct Conn {
    /// "tls", "quic" or "ssh".
    pub proto: &'static str,
    pub client: Ep,
    pub server: Ep,
    /// TLS server name (SNI).
    pub name: Option<String>,
    pub status: Status,
    pub detail: String,
    /// The key exchange that was used, when the capture shows it.
    pub chosen: Option<String>,
    pub version: Option<String>,
    /// SSH: the server's key exchanges.
    pub server_kex: Vec<String>,
    /// The connection was already open when the capture started.
    pub started_before: bool,
    /// The server's name when the connection didn't send one (SNI): from
    /// other connections' SNI to the same address, or DNS answers.
    pub derived_name: Option<(String, NameFrom)>,
    /// The process behind the connection (macOS pktap captures).
    pub process: Option<String>,
    /// TLS: the client's JA4 fingerprint and the stack it most likely is.
    pub ja4: Option<String>,
    pub stack: Option<&'static str>,
    /// Whether the client offered a post-quantum key exchange (None: its
    /// hello isn't in the capture).
    pub offered_pq: Option<bool>,
}

/// Where a derived server name comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameFrom {
    /// Other connections to the same address sent it as SNI.
    Sni,
    /// A DNS answer in the capture resolved it to the address.
    Dns,
}

impl Conn {
    fn new(proto: &'static str, client: Ep, server: Ep, status: Status, detail: String) -> Conn {
        Conn {
            proto,
            client,
            server,
            name: None,
            status,
            detail,
            chosen: None,
            version: None,
            server_kex: Vec::new(),
            started_before: false,
            derived_name: None,
            process: None,
            ja4: None,
            stack: None,
            offered_pq: None,
        }
    }

    /// The server name to show: SNI, else a derived one.
    pub fn server_name(&self) -> Option<&str> {
        self.name
            .as_deref()
            .or(self.derived_name.as_ref().map(|(n, _)| n.as_str()))
    }

    /// "tls api.example.com:443", "ssh 192.0.2.1:22". Servers on dynamic
    /// ports (peer-to-peer links between local devices use a new one for
    /// every connection) get one row per address.
    pub fn label(&self) -> String {
        match (self.server_name(), self.server.port >= 49152) {
            (Some(n), false) => format!("{} {n}:{}", self.proto, self.server.port),
            (None, false) => format!("{} {}", self.proto, self.server),
            (Some(n), true) => format!("{} {n} (dynamic ports)", self.proto),
            (None, true) => format!("{} {} (dynamic ports)", self.proto, self.server.ip),
        }
    }

    /// The server chose a classical key exchange although the client
    /// offered a post-quantum one (or, SSH, offers only classical ones).
    fn server_refused(&self) -> bool {
        if self.status != Status::NotPq || self.started_before {
            return false;
        }
        match self.proto {
            "ssh" => {
                self.offered_pq == Some(true)
                    || (self.offered_pq.is_none()
                        && !self.server_kex.is_empty()
                        && !self.server_kex.iter().any(|k| ssh_kex_is_pq(k)))
            }
            _ => self.offered_pq == Some(true),
        }
    }
}

/// Which end is the server when the handshake doesn't say: whoever got the
/// SYN, else a well-known port, else the lower port.
fn guess_server(f: &Flow) -> usize {
    if let Some(o) = f.opener {
        return 1 - o;
    }
    let well_known = |p: u16| TLS_PORTS.contains(&p) || p == SSH_PORT || p == 80 || p < 1024;
    match (well_known(f.ends[0].port), well_known(f.ends[1].port)) {
        (true, false) => 0,
        (false, true) => 1,
        _ => usize::from(f.ends[1].port < f.ends[0].port),
    }
}

fn conn(f: &Flow) -> Option<Conn> {
    let starts = [f.dirs[0].start, f.dirs[1].start];
    let has = |s: Start| starts.contains(&Some(s));
    if has(Start::Tls) {
        return Some(tls_conn(f));
    }
    if has(Start::Ssh) {
        return Some(ssh_conn(f));
    }
    let proto = if has(Start::MidTls) {
        "tls"
    } else if has(Start::MidSsh) {
        "ssh"
    } else {
        return None;
    };
    let s = guess_server(f);
    let mut c = Conn::new(
        proto,
        f.ends[1 - s],
        f.ends[s],
        Status::Unknown,
        "handshake not in the capture (it started before the capture did)".into(),
    );
    c.started_before = true;
    Some(c)
}

fn tls_conn(f: &Flow) -> Conn {
    let msgs = [
        tls_handshakes(&f.dirs[0].data),
        tls_handshakes(&f.dirs[1].data),
    ];
    let with = |t: u8| (0..2).find(|&i| msgs[i].iter().any(|(m, _)| *m == t));
    let si = match (with(1), with(2)) {
        (Some(c), _) => 1 - c,
        (None, Some(s)) => s,
        _ => guess_server(f),
    };
    let ci = 1 - si;
    let ch = msgs[ci]
        .iter()
        .filter(|(t, _)| *t == 1)
        .find_map(|(_, b)| parse_client_hello(b));
    let shs: Vec<ServerHello> = msgs[si]
        .iter()
        .filter(|(t, _)| *t == 2)
        .filter_map(|(_, b)| parse_server_hello(b))
        .collect();
    let hrr = shs.iter().find(|s| s.hrr);
    let sh = shs.iter().find(|s| !s.hrr);

    let offered: Vec<u16> = match &ch {
        Some(c) if !c.groups.is_empty() => c.groups.clone(),
        Some(c) => c.shares.clone(),
        None => Vec::new(),
    };
    let offered_pq: Vec<String> = names(&offered)
        .into_iter()
        .filter(|n| tls::is_pq_group(n))
        .collect();

    let mut version = None;
    // What the server chose, and how to say it.
    let chosen: Option<String> = match sh {
        Some(s) if s.tls13 || s.group.is_some() => {
            version = Some("1.3".to_string());
            s.group.or(hrr.and_then(|h| h.group)).map(tls::group_name)
        }
        Some(s) => {
            version = Some("1.2".to_string());
            msgs[si]
                .iter()
                .find(|(t, _)| *t == 12)
                .and_then(|(_, b)| ske_group(s.cipher, b))
                .map(tls::group_name)
        }
        None => hrr.and_then(|h| h.group).map(tls::group_name),
    };
    let server_seen = sh.is_some() || hrr.is_some();
    let after_hrr = if hrr.is_some() {
        " (after a HelloRetryRequest)"
    } else {
        ""
    };

    let (status, detail) = match (&ch, server_seen) {
        (None, false) => (
            Status::Unknown,
            "TLS, but no ClientHello or ServerHello in the capture".to_string(),
        ),
        (Some(_), false) if offered_pq.is_empty() => (
            Status::NotPq,
            format!(
                "client offered only classical groups ({}); the server's reply isn't in the capture",
                names(&offered).join(", ")
            ),
        ),
        (Some(_), false) => (
            Status::Unknown,
            format!(
                "client offered {}; the server's reply isn't in the capture",
                offered_pq.join(", ")
            ),
        ),
        (_, true) => {
            let tls12 = version.as_deref() == Some("1.2");
            let what = match (&chosen, tls12) {
                (Some(g), false) => g.clone(),
                (Some(g), true) => format!("TLS 1.2 with {g}"),
                (None, true) => {
                    let suite = sh
                        .and_then(|s| rustls::CipherSuite::from(s.cipher).as_str())
                        .unwrap_or("");
                    if suite.contains("_DHE_") {
                        "TLS 1.2 with finite-field DHE".into()
                    } else if suite.starts_with("TLS_RSA_") {
                        "TLS 1.2 with RSA key transport".into()
                    } else {
                        "TLS 1.2 (classical)".into()
                    }
                }
                (None, false) => "no key share (PSK-only resumption)".into(),
            };
            let pq = !tls12 && chosen.as_deref().is_some_and(tls::is_pq_group);
            if pq {
                (Status::Pq, format!("server chose {what}{after_hrr}"))
            } else if chosen.is_none() && !tls12 {
                (Status::Unknown, format!("server used {what}"))
            } else if ch.is_none() {
                (
                    Status::NotPq,
                    format!("server chose {what}{after_hrr} (the ClientHello isn't in the capture)"),
                )
            } else if offered_pq.is_empty() {
                (
                    Status::NotPq,
                    format!(
                        "client offered only classical groups ({}), server chose {what}{after_hrr}",
                        names(&offered).join(", ")
                    ),
                )
            } else {
                (
                    Status::NotPq,
                    format!(
                        "client offered {} but server chose {what}{after_hrr}",
                        offered_pq.join(", ")
                    ),
                )
            }
        }
    };
    let mut c = Conn::new("tls", f.ends[ci], f.ends[si], status, detail);
    c.chosen = chosen;
    c.version = version;
    if let Some(ch) = ch {
        c.ja4 = Some(ja4(&ch));
        c.stack = client_stack(&ch);
        c.offered_pq = Some(!offered_pq.is_empty());
        c.name = ch.sni;
    }
    c
}

/// QUIC (src/quic.rs): judge a handshake read from Initial packets the same
/// way as TLS over TCP. The CRYPTO streams are TLS handshake messages without
/// the record layer, so they're framed as records first.
pub(crate) fn quic_conn(client: Ep, server: Ep, client_hs: &[u8], server_hs: &[u8]) -> Conn {
    let records = |hs: &[u8]| {
        let mut out = Vec::new();
        for chunk in hs.chunks(16384) {
            out.extend([22, 3, 3]);
            out.extend((chunk.len() as u16).to_be_bytes());
            out.extend(chunk);
        }
        out
    };
    let mut f = Flow {
        id: 0,
        ends: [client, server],
        dirs: [Dir::default(), Dir::default()],
        opener: Some(0),
        proc: None,
    };
    f.dirs[0].data = records(client_hs);
    f.dirs[1].data = records(server_hs);
    Conn {
        proto: "quic",
        ..tls_conn(&f)
    }
}

fn ssh_conn(f: &Flow) -> Conn {
    let parsed: Vec<Option<(String, Vec<String>)>> = f
        .dirs
        .iter()
        .map(|d| match ssh_kexinit(&d.data) {
            SshParse::Got(b, k) => Some((b, k)),
            _ => None,
        })
        .collect();
    // OpenSSH marks its lists: ext-info-c / kex-strict-c-... from clients,
    // ext-info-s / kex-strict-s-... from servers.
    let marker = |i: usize| -> Option<bool> {
        let kex = &parsed[i].as_ref()?.1;
        if kex
            .iter()
            .any(|k| k.starts_with("ext-info-s") || k.starts_with("kex-strict-s"))
        {
            Some(true)
        } else if kex
            .iter()
            .any(|k| k.starts_with("ext-info-c") || k.starts_with("kex-strict-c"))
        {
            Some(false)
        } else {
            None
        }
    };
    let si = match (f.opener, marker(0), marker(1)) {
        (Some(o), _, _) => 1 - o,
        (None, Some(true), _) | (None, _, Some(false)) => 0,
        (None, Some(false), _) | (None, _, Some(true)) => 1,
        _ => {
            if f.ends[0].port == SSH_PORT {
                0
            } else if f.ends[1].port == SSH_PORT {
                1
            } else {
                guess_server(f)
            }
        }
    };
    let ci = 1 - si;
    let client = parsed[ci].as_ref();
    let server = parsed[si].as_ref();
    let mut chosen = None;
    let (status, detail) = match (client, server) {
        (Some((cb, ck)), Some((sb, sk))) => {
            let soft = ssh_software(sb);
            match ck.iter().find(|k| sk.contains(k)) {
                Some(k) if ssh_kex_is_pq(k) => {
                    chosen = Some(k.clone());
                    (Status::Pq, format!("negotiated {k} (server {soft})"))
                }
                Some(k) => {
                    chosen = Some(k.clone());
                    let pq: Vec<&str> = ck
                        .iter()
                        .map(String::as_str)
                        .filter(|k| ssh_kex_is_pq(k))
                        .collect();
                    if pq.is_empty() {
                        (
                            Status::NotPq,
                            format!(
                                "client {} offered only classical key exchanges, negotiated {k}",
                                ssh_software(cb)
                            ),
                        )
                    } else {
                        (
                            Status::NotPq,
                            format!("client offered {} but server {soft} chose {k}", pq[0]),
                        )
                    }
                }
                None => (
                    Status::Unknown,
                    format!("no key exchange in common with server {soft}: the connection failed"),
                ),
            }
        }
        (Some((cb, ck)), None) => {
            if ck.iter().any(|k| ssh_kex_is_pq(k)) {
                (
                    Status::Unknown,
                    "client offered a post-quantum key exchange; the server's KEXINIT isn't in the capture"
                        .to_string(),
                )
            } else {
                (
                    Status::NotPq,
                    format!(
                        "client {} offered only classical key exchanges; the server's KEXINIT isn't in the capture",
                        ssh_software(cb)
                    ),
                )
            }
        }
        (None, Some((sb, sk))) => {
            let soft = ssh_software(sb);
            if sk.iter().any(|k| ssh_kex_is_pq(k)) {
                (
                    Status::Unknown,
                    format!("server {soft} offers a post-quantum key exchange; the client's KEXINIT isn't in the capture"),
                )
            } else {
                (
                    Status::NotPq,
                    format!("server {soft} offers only classical key exchanges"),
                )
            }
        }
        (None, None) => (
            Status::Unknown,
            "SSH, but no KEXINIT in the capture".to_string(),
        ),
    };
    let mut c = Conn::new("ssh", f.ends[ci], f.ends[si], status, detail);
    c.chosen = chosen;
    c.version = Some("2.0".into());
    c.server_kex = server.map(|s| s.1.clone()).unwrap_or_default();
    c.offered_pq = client.map(|(_, k)| k.iter().any(|k| ssh_kex_is_pq(k)));
    c
}

// ---------------------------------------------------------------------------
// Connections that started before the capture

/// The detail of a connection with no handshake in the capture and nothing
/// else to judge it by.
const UNJUDGED: &str = "started before the capture: no handshake to judge";

impl Conn {
    /// Started before the capture, and the capture says nothing about its
    /// server.
    pub fn unjudged(&self) -> bool {
        self.started_before && self.detail.starts_with(UNJUDGED)
    }
}

/// The most common name in a count map (ties: alphabetical).
fn most_common(m: &BTreeMap<String, u32>) -> Option<String> {
    m.iter()
        .max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0)))
        .map(|(n, _)| n.clone())
}

/// Name the servers of connections that sent no server name, and give
/// connections that started before the capture what the rest of the capture
/// shows about their server: a handshake with the same address and port,
/// else with the same name on another address. Nothing is invented: with no
/// handshake to go by, the connection is marked unjudged.
fn resolve(conns: &mut [Conn], dns: &HashMap<IpAddr, BTreeMap<String, u32>>) {
    let mut sni: HashMap<IpAddr, BTreeMap<String, u32>> = HashMap::new();
    for c in conns.iter() {
        if let Some(n) = &c.name {
            *sni.entry(c.server.ip)
                .or_default()
                .entry(n.clone())
                .or_default() += 1;
        }
    }
    for c in conns.iter_mut().filter(|c| c.name.is_none()) {
        c.derived_name = sni
            .get(&c.server.ip)
            .and_then(most_common)
            .map(|n| (n, NameFrom::Sni))
            .or_else(|| {
                dns.get(&c.server.ip)
                    .and_then(most_common)
                    .map(|n| (n, NameFrom::Dns))
            });
    }

    // Handshakes that show something about the server.
    let shows_server = |c: &Conn| {
        !c.started_before
            && (matches!(c.status, Status::Pq | Status::NotPq) || !c.server_kex.is_empty())
    };
    let mut by_addr: HashMap<(&str, Ep), Vec<usize>> = HashMap::new();
    let mut by_name: HashMap<(&str, String, u16), Vec<usize>> = HashMap::new();
    for (i, c) in conns.iter().enumerate().filter(|(_, c)| shows_server(c)) {
        by_addr.entry((c.proto, c.server)).or_default().push(i);
        if let Some(n) = c.server_name() {
            by_name
                .entry((c.proto, n.to_string(), c.server.port))
                .or_default()
                .push(i);
        }
    }
    let mut verdicts = Vec::new();
    for (i, c) in conns.iter().enumerate().filter(|(_, c)| c.started_before) {
        let (pool, who) = match by_addr.get(&(c.proto, c.server)) {
            Some(p) => (p, "the same server".to_string()),
            None => match c
                .server_name()
                .and_then(|n| by_name.get(&(c.proto, n.to_string(), c.server.port)))
            {
                Some(p) => (
                    p,
                    format!("{} at another address", c.server_name().unwrap_or_default()),
                ),
                None => {
                    verdicts.push((i, Status::Info, UNJUDGED.to_string()));
                    continue;
                }
            },
        };
        let pool: Vec<&Conn> = pool.iter().map(|&j| &conns[j]).collect();
        let first = |f: &dyn Fn(&&Conn) -> bool| {
            pool.iter().filter(|c| f(c)).find_map(|c| c.chosen.clone())
        };
        let v = if c.proto == "ssh" {
            let kex = pool.iter().map(|c| &c.server_kex).find(|k| !k.is_empty());
            match kex.and_then(|k| k.iter().find(|k| ssh_kex_is_pq(k))) {
                Some(k) => (
                    Status::Info,
                    format!("started before the capture: {who} offers {k} (this connection's client wasn't observed)"),
                ),
                None => (
                    Status::NotPq,
                    format!("started before the capture: {who} offers only classical key exchanges (inferred)"),
                ),
            }
        } else {
            let accepted = first(&|c| c.status == Status::Pq);
            let refused = first(&|c| c.server_refused());
            let classical = first(&|c| c.status == Status::NotPq);
            match (accepted, refused, classical) {
                (Some(pq), None, _) => (
                    Status::Info,
                    format!("started before the capture: {who} chose {pq} for other connections, so it accepts ML-KEM (this connection's client wasn't observed)"),
                ),
                (None, Some(g), _) => (
                    Status::NotPq,
                    format!("started before the capture: {who} chose {g} although other connections offered ML-KEM (inferred)"),
                ),
                (Some(_), Some(g), _) => (
                    Status::Info,
                    format!("started before the capture: {who} chose ML-KEM for some connections and {g} for others that offered it (this connection's client wasn't observed)"),
                ),
                (None, None, Some(g)) => (
                    Status::Info,
                    format!("started before the capture: {who} chose {g} for other connections, but their clients offered only classical groups, so its ML-KEM support is unknown"),
                ),
                (None, None, None) => (Status::Info, UNJUDGED.to_string()),
            }
        };
        verdicts.push((i, v.0, v.1));
    }
    for (i, status, detail) in verdicts {
        conns[i].status = status;
        conns[i].detail = detail;
    }
}

/// What `--probe` found about a server.
#[derive(Debug, Clone)]
pub enum ProbeResult {
    /// It accepted this ML-KEM group when offered only PQ groups.
    Accepts(String),
    /// It refused ML-KEM; the group it chose from the usual mix.
    Refuses(Option<String>),
    /// The probe didn't get a handshake.
    Failed(String),
}

impl From<Result<tls::TlsProbe>> for ProbeResult {
    fn from(r: Result<tls::TlsProbe>) -> Self {
        match r {
            Ok(p) => match p.pq_only {
                Ok(g) => ProbeResult::Accepts(g),
                Err(o) if p.default_group.is_none() && !o.is_refusal() => {
                    ProbeResult::Failed(format!("could not test: {}", o.message(13)))
                }
                Err(_) => ProbeResult::Refuses(p.default_group),
            },
            Err(e) => ProbeResult::Failed(format!("{e:#}")),
        }
    }
}

/// Named TLS servers of unjudged connections: what `--probe` contacts.
pub fn probe_targets(a: &Analysis) -> Vec<(String, u16)> {
    let mut out: Vec<(String, u16)> = Vec::new();
    for c in a.conns.iter().filter(|c| c.unjudged() && c.proto == "tls") {
        if let Some(n) = c.server_name() {
            let t = (n.to_string(), c.server.port);
            if !out.contains(&t) {
                out.push(t);
            }
        }
    }
    out
}

/// Judge unjudged connections by what `--probe` found about their server.
pub fn apply_probes(a: &mut Analysis, results: &[(String, u16, ProbeResult)]) {
    a.probed = true;
    for c in a
        .conns
        .iter_mut()
        .filter(|c| c.unjudged() && c.proto == "tls")
    {
        let Some((_, _, r)) = results
            .iter()
            .find(|(n, p, _)| Some(n.as_str()) == c.server_name() && *p == c.server.port)
        else {
            continue;
        };
        (c.status, c.detail) = match r {
            ProbeResult::Accepts(g) => (
                Status::Info,
                format!("started before the capture: --probe found the server accepts {g} (this connection's client wasn't observed)"),
            ),
            ProbeResult::Refuses(g) => (
                Status::NotPq,
                format!(
                    "started before the capture: --probe found the server refuses ML-KEM{}",
                    g.as_ref().map(|g| format!(" (it chose {g})")).unwrap_or_default()
                ),
            ),
            ProbeResult::Failed(e) => (Status::Info, format!("{UNJUDGED} (--probe: {e})")),
        };
    }
}

// ---------------------------------------------------------------------------
// Public API

#[derive(Debug, Default)]
pub struct Analysis {
    pub packets: u64,
    pub conns: Vec<Conn>,
    /// QUIC connections that couldn't be decoded: (reason, count).
    pub quic: Vec<(String, usize)>,
    /// Files that end in the middle of a packet.
    pub cut_short: Vec<String>,
    /// Stopped keeping data because the total cap was reached.
    pub budget_hit: bool,
    pub unsupported_links: BTreeSet<u32>,
    pub skipped_packets: u64,
    /// Addresses named by DNS answers in the capture.
    pub dns_names: usize,
    /// The capture says which process made each connection (macOS pktap).
    pub processes: bool,
    /// `--probe` ran.
    pub probed: bool,
}

/// Read capture files.
pub fn scan(paths: &[impl AsRef<Path>]) -> Result<Analysis> {
    let mut a = Analyzer::default();
    let mut cut_short = Vec::new();
    for p in paths {
        let p = p.as_ref();
        let f = std::fs::File::open(p).with_context(|| format!("opening {}", p.display()))?;
        let complete = read_capture(BufReader::with_capacity(1 << 20, f), &mut a)
            .with_context(|| format!("reading {}", p.display()))?;
        if !complete {
            cut_short.push(p.display().to_string());
        }
    }
    let mut out = a.finish();
    out.cut_short = cut_short;
    Ok(out)
}

/// Read one capture from memory (tests, fuzzing).
#[cfg(test)]
pub(crate) fn scan_bytes(b: &[u8]) -> Result<Analysis> {
    let mut a = Analyzer::default();
    let complete = read_capture(b, &mut a)?;
    let mut out = a.finish();
    if !complete {
        out.cut_short.push("<memory>".into());
    }
    Ok(out)
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// Loopback, link-local (169.254/16, fe80::/10), RFC 1918 and unique local
/// (fc00::/7) addresses: devices on the local network.
pub fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private() || v.is_link_local() || v.is_loopback(),
        IpAddr::V6(v) => {
            let s = v.segments()[0];
            v.is_loopback() || s & 0xffc0 == 0xfe80 || s & 0xfe00 == 0xfc00
        }
    }
}

/// Rows by server and protocol, plus the summary line under the table.
pub fn findings(a: &Analysis) -> (Vec<Finding>, String) {
    // Rows in order of first appearance; local-network servers after the rest.
    let mut order: Vec<(String, Vec<&Conn>)> = Vec::new();
    for c in a.conns.iter().filter(|c| !c.unjudged()) {
        let label = c.label();
        match order.iter_mut().find(|(l, _)| *l == label) {
            Some((_, v)) => v.push(c),
            None => order.push((label, vec![c])),
        }
    }
    order.sort_by_key(|(_, v)| is_local(v[0].server.ip));
    let mut out: Vec<Finding> = order.iter().map(|(l, v)| row(l, v)).collect();
    let unjudged: Vec<&Conn> = a.conns.iter().filter(|c| c.unjudged()).collect();
    if !unjudged.is_empty() {
        out.push(unjudged_row(&unjudged, a.probed));
    }
    // QUIC connections whose Initial packets couldn't be read, and why.
    let undecoded: usize = a.quic.iter().map(|(_, n)| n).sum();
    if undecoded > 0 {
        let why: Vec<String> = a
            .quic
            .iter()
            .map(|(r, n)| {
                if *n > 1 {
                    format!("{n} × {r}")
                } else {
                    r.clone()
                }
            })
            .collect();
        out.push(
            Finding::new(
                "quic (UDP/443)",
                Status::Info,
                format!(
                    "{} without a verdict: {}",
                    plural(undecoded, "QUIC connection", "QUIC connections"),
                    why.join("; ")
                ),
            )
            .with_check("pcap"),
        );
    }

    let count = |proto: &str, st: Option<Status>| {
        a.conns
            .iter()
            .filter(|c| {
                c.proto == proto
                    && !c.started_before
                    && matches!(c.status, Status::Pq | Status::NotPq)
                    && st.is_none_or(|s| c.status == s)
            })
            .count()
    };
    let mut parts = Vec::new();
    let tls = count("tls", None);
    let ssh = count("ssh", None);
    let quic = count("quic", None);
    if tls > 0 || (ssh == 0 && quic == 0) {
        parts.push(format!(
            "{}, {} post-quantum",
            plural(tls, "TLS handshake", "TLS handshakes"),
            count("tls", Some(Status::Pq))
        ));
    }
    if quic > 0 {
        parts.push(format!(
            "{}, {} post-quantum",
            plural(quic, "QUIC handshake", "QUIC handshakes"),
            count("quic", Some(Status::Pq))
        ));
    }
    if ssh > 0 {
        parts.push(format!(
            "{}, {} post-quantum",
            plural(ssh, "SSH key exchange", "SSH key exchanges"),
            count("ssh", Some(Status::Pq))
        ));
    }
    let before = a.conns.iter().filter(|c| c.started_before).count();
    if before > 0 {
        parts.push(format!(
            "{} started before the capture ({} judged by the same server's other handshakes{})",
            before,
            before - unjudged.len(),
            if a.probed { " or --probe" } else { "" }
        ));
    }
    let unknown = a
        .conns
        .iter()
        .filter(|c| c.status == Status::Unknown)
        .count();
    if unknown > 0 {
        parts.push(format!("{unknown} without a verdict"));
    }
    let mut footer = format!(
        "{} (from {}).",
        parts.join("; "),
        plural(a.packets as usize, "packet", "packets")
    );
    if a.dns_names > 0 {
        footer.push_str(&format!(
            "\nServers that sent no name are named from other connections' SNI and the capture's DNS answers ({}).",
            plural(a.dns_names, "address", "addresses")
        ));
    }
    if !a.cut_short.is_empty() {
        footer.push_str(&format!(
            "\n{} ends mid-packet (capture cut short); everything before that was read.",
            a.cut_short.join(", ")
        ));
    }
    if a.budget_hit {
        footer.push_str(&format!(
            "\nStopped keeping handshake data after {} MiB; later connections may show no verdict. Split the capture (editcap -c) and read the parts separately.",
            TOTAL_CAP >> 20
        ));
    }
    if !a.unsupported_links.is_empty() {
        footer.push_str(&format!(
            "\nSkipped {} on interfaces with unsupported link types ({}).",
            plural(a.skipped_packets as usize, "packet", "packets"),
            a.unsupported_links
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if a.probed {
        footer.push_str("\npq-doctor read the handshakes and, for --probe, did TLS handshakes with the servers named above; it sent no application data.");
    } else {
        footer.push_str("\npq-doctor read only the handshakes; it wrote and sent nothing.");
    }
    (out, footer)
}

/// Connections with the same verdict, detail and process.
fn same<'a>(conns: &[&'a Conn]) -> Vec<(Status, &'a str, Option<&'a str>, usize)> {
    let mut groups: Vec<(Status, &str, Option<&str>, usize)> = Vec::new();
    for c in conns {
        let key = (c.status, c.detail.as_str(), c.process.as_deref());
        match groups.iter_mut().find(|g| (g.0, g.1, g.2) == key) {
            Some(g) => g.3 += 1,
            None => groups.push((key.0, key.1, key.2, 1)),
        }
    }
    groups
}

/// One connection for `--json`: everything the capture showed about it.
fn conn_json(c: &Conn) -> serde_json::Value {
    let mut v = serde_json::json!({
        "proto": c.proto,
        "client": c.client.to_string(),
        "server": c.server.to_string(),
        "status": c.status,
        "detail": c.detail,
    });
    let o = v.as_object_mut().expect("object");
    let mut put = |k: &str, x: serde_json::Value| {
        if !x.is_null() {
            o.insert(k.into(), x);
        }
    };
    put("server_name", serde_json::json!(c.name));
    if let Some((n, from)) = &c.derived_name {
        put("derived_name", serde_json::json!(n));
        put(
            "derived_from",
            serde_json::json!(match from {
                NameFrom::Sni => "sni of other connections",
                NameFrom::Dns => "dns",
            }),
        );
    }
    put("chosen", serde_json::json!(c.chosen));
    put("version", serde_json::json!(c.version));
    put("offered_pq", serde_json::json!(c.offered_pq));
    put("ja4", serde_json::json!(c.ja4));
    put("client_stack", serde_json::json!(c.stack));
    put("process", serde_json::json!(c.process));
    if c.started_before {
        put("started_before_capture", serde_json::json!(true));
    }
    v
}

fn row(layer: &str, conns: &[&Conn]) -> Finding {
    let has = |s: Status| conns.iter().any(|c| c.status == s);
    let status = if has(Status::NotPq) {
        Status::NotPq
    } else if has(Status::Pq) {
        Status::Pq
    } else if has(Status::Unknown) {
        Status::Unknown
    } else {
        Status::Info
    };
    let groups = same(conns);
    // The row's detail goes by verdict only; process names are in the items.
    let mut by_detail: Vec<(&str, usize)> = Vec::new();
    for g in &groups {
        match by_detail.iter_mut().find(|(d, _)| *d == g.1) {
            Some((_, n)) => *n += g.3,
            None => by_detail.push((g.1, g.3)),
        }
    }
    let process = match groups.as_slice() {
        [(_, _, Some(p), _)] => format!(" (client: {p})"),
        _ => String::new(),
    };
    let pq = conns.iter().filter(|c| c.status == Status::Pq).count();
    let detail = match by_detail.as_slice() {
        [(d, 1)] => format!("{d}{process}"),
        [(d, n)] => format!("{n} connections, {pq} post-quantum: {d}{process}"),
        _ => {
            // Same verdicts together: "2 × server chose X25519MLKEM768".
            let mut d = format!("{} connections, {pq} post-quantum", conns.len());
            for (text, n) in &by_detail {
                d.push_str("; ");
                if *n > 1 {
                    d.push_str(&format!("{n} × "));
                }
                d.push_str(text);
            }
            d
        }
    };
    // Items only when the row holds more than one kind of connection; every
    // connection is in `connections` (JSON).
    let items = if groups.len() > 1 {
        groups
            .iter()
            .map(|(st, d, p, n)| Item {
                name: format!(
                    "{}{}",
                    plural(*n, "connection", "connections"),
                    p.map(|p| format!(", client: {p}")).unwrap_or_default()
                ),
                status: Some(*st),
                detail: d.to_string(),
            })
            .collect()
    } else {
        Vec::new()
    };
    // Evidence for the CBOM: the weakest key exchange seen, and a PQ one.
    let classical = conns
        .iter()
        .filter(|c| c.status == Status::NotPq)
        .find_map(|c| c.chosen.clone());
    let pq = conns
        .iter()
        .filter(|c| c.status == Status::Pq)
        .find_map(|c| c.chosen.clone());
    let first = conns[0];
    let versions: BTreeSet<&str> = conns.iter().filter_map(|c| c.version.as_deref()).collect();
    let evidence = Evidence {
        // QUIC carries a TLS 1.3 handshake; CycloneDX has no "quic" protocol type.
        protocol: if first.proto == "quic" {
            "tls"
        } else {
            first.proto
        }
        .to_string(),
        endpoint: Some(layer.split_once(' ').map_or(layer, |x| x.1).to_string()),
        version: (versions.len() == 1)
            .then(|| versions.into_iter().next().unwrap_or_default().to_string()),
        key_exchange: classical.clone().or(pq.clone()),
        pq_key_exchange: if classical.is_some() { pq } else { None },
        ssh_kex: conns
            .iter()
            .map(|c| &c.server_kex)
            .find(|k| !k.is_empty())
            .cloned()
            .unwrap_or_default(),
        ..Default::default()
    };
    let mut f = Finding::new(layer, status, detail)
        .with_check("pcap")
        .with_items(items)
        .with_evidence(evidence);
    f.connections = conns.iter().map(|c| conn_json(c)).collect();
    f
}

/// The one row for connections that started before the capture with
/// nothing to judge them by, listing their servers.
fn unjudged_row(conns: &[&Conn], probed: bool) -> Finding {
    let mut servers: Vec<(String, Vec<&Conn>)> = Vec::new();
    for c in conns {
        let label = c.label();
        match servers.iter_mut().find(|(l, _)| *l == label) {
            Some((_, v)) => v.push(c),
            None => servers.push((label, vec![c])),
        }
    }
    servers.sort_by_key(|s| std::cmp::Reverse(s.1.len()));
    let items: Vec<Item> = servers
        .iter()
        .map(|(label, v)| {
            let c = v[0];
            let mut d = plural(v.len(), "connection", "connections");
            if c.server_name().is_some() {
                d.push_str(&format!(" to {}", c.server));
            }
            if let Some((_, from)) = &c.derived_name {
                d.push_str(match from {
                    NameFrom::Sni => " (named by other connections' SNI)",
                    NameFrom::Dns => " (named by a DNS answer)",
                });
            }
            if let Some(e) = c.detail.strip_prefix(UNJUDGED) {
                d.push_str(e);
            }
            Item {
                name: label.clone(),
                status: None,
                detail: d,
            }
        })
        .collect();
    let mut names: Vec<String> = servers
        .iter()
        .take(4)
        .map(|(l, _)| l.split_once(' ').map_or(l.as_str(), |x| x.1).to_string())
        .collect();
    if servers.len() > 4 {
        names.push(format!("{} more", servers.len() - 4));
    }
    let named = conns
        .iter()
        .any(|c| c.proto == "tls" && c.server_name().is_some());
    let detail = format!(
        "{} started before the capture: no handshake to judge ({}: {}). Start the capture before the apps connect, or restart the app while capturing.{}",
        plural(conns.len(), "connection", "connections"),
        plural(servers.len(), "server", "servers"),
        names.join(", "),
        if named && !probed {
            " `pq-doctor pcap --probe` checks the named servers directly."
        } else {
            ""
        }
    );
    let mut f = Finding::new("started before the capture", Status::Info, detail)
        .with_check("pcap")
        .with_items(items);
    f.connections = conns.iter().map(|c| conn_json(c)).collect();
    f
}

// ---------------------------------------------------------------------------
// Summary: who to fix

/// A connection count by name.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Count {
    pub name: String,
    pub connections: usize,
}

/// Clients that offered only classical key exchange, by process when the
/// capture records it, else by fingerprint.
#[derive(Debug, Clone, Serialize)]
pub struct ClientGroup {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process: Option<String>,
    /// The TLS stack it most likely is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ja4: Vec<String>,
    pub protocol: &'static str,
    pub connections: usize,
    pub servers: Vec<Count>,
}

/// Servers that chose a classical key exchange although the client offered
/// a post-quantum one.
#[derive(Debug, Clone, Serialize)]
pub struct ServerGroup {
    pub server: String,
    pub connections: usize,
    pub chose: Vec<String>,
}

/// A server on the local network.
#[derive(Debug, Clone, Serialize)]
pub struct LocalServer {
    pub server: String,
    pub status: Status,
    pub connections: usize,
}

/// The to-do list on top of `pcap`'s output, and `summary` in its JSON.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Summary {
    pub clients_holding_pq_back: Vec<ClientGroup>,
    pub servers_refusing_mlkem: Vec<ServerGroup>,
    pub local_network: Vec<LocalServer>,
}

fn add(v: &mut Vec<Count>, name: &str) {
    match v.iter_mut().find(|c| c.name == name) {
        Some(c) => c.connections += 1,
        None => v.push(Count {
            name: name.to_string(),
            connections: 1,
        }),
    }
}

/// "api.example.com:443" for TLS (the protocol is implied), "ssh host:22".
fn short(label: &str) -> &str {
    label.strip_prefix("tls ").unwrap_or(label)
}

pub fn summary(a: &Analysis) -> Summary {
    let mut s = Summary::default();
    let observed = a
        .conns
        .iter()
        .filter(|c| !c.started_before && !is_local(c.server.ip));
    for c in observed.clone() {
        if c.status == Status::NotPq && c.offered_pq == Some(false) {
            let key_process = if a.processes {
                Some(
                    c.process
                        .clone()
                        .unwrap_or_else(|| "unknown process".into()),
                )
            } else {
                None
            };
            let ja4 = c.ja4.clone();
            let g = match s.clients_holding_pq_back.iter_mut().find(|g| {
                g.protocol == c.proto
                    && if a.processes {
                        g.process == key_process
                    } else {
                        g.ja4.first() == ja4.as_ref()
                    }
            }) {
                Some(g) => g,
                None => {
                    s.clients_holding_pq_back.push(ClientGroup {
                        process: key_process,
                        stack: None,
                        ja4: Vec::new(),
                        protocol: c.proto,
                        connections: 0,
                        servers: Vec::new(),
                    });
                    s.clients_holding_pq_back.last_mut().expect("pushed")
                }
            };
            g.connections += 1;
            if let Some(j) = ja4 {
                if !g.ja4.contains(&j) {
                    g.ja4.push(j);
                }
            }
            if g.stack.is_none() {
                g.stack = c.stack.map(String::from);
            }
            add(&mut g.servers, short(&c.label()));
        }
        if c.server_refused() {
            let label = c.label();
            let name = short(&label);
            match s
                .servers_refusing_mlkem
                .iter_mut()
                .find(|g| g.server == name)
            {
                Some(g) => g.connections += 1,
                None => s.servers_refusing_mlkem.push(ServerGroup {
                    server: name.to_string(),
                    connections: 1,
                    chose: Vec::new(),
                }),
            }
            let g = s
                .servers_refusing_mlkem
                .iter_mut()
                .find(|g| g.server == name)
                .expect("present");
            if let Some(ch) = &c.chosen {
                if !g.chose.contains(ch) {
                    g.chose.push(ch.clone());
                }
            }
        }
    }
    let (rows, _) = findings(a);
    for r in rows.iter().filter(|r| {
        r.connections
            .first()
            .and_then(|c| c["server"].as_str())
            .and_then(|s| s.parse::<std::net::SocketAddr>().ok())
            .is_some_and(|sa| is_local(sa.ip()))
    }) {
        s.local_network.push(LocalServer {
            server: r.layer.clone(),
            status: r.status,
            connections: r.connections.len(),
        });
    }
    s.clients_holding_pq_back
        .sort_by_key(|g| std::cmp::Reverse(g.connections));
    for g in &mut s.clients_holding_pq_back {
        g.servers.sort_by_key(|g| std::cmp::Reverse(g.connections));
    }
    s.servers_refusing_mlkem
        .sort_by_key(|g| std::cmp::Reverse(g.connections));
    s
}

impl Summary {
    /// The summary as text: headings, and entries starting with "- ".
    pub fn lines(&self) -> Vec<String> {
        let list = |v: &[Count]| {
            let mut s: Vec<String> = v
                .iter()
                .take(6)
                .map(|c| format!("{} ({})", c.name, c.connections))
                .collect();
            if v.len() > 6 {
                s.push(format!("{} more", v.len() - 6));
            }
            s.join(", ")
        };
        let mut out = Vec::new();
        if !self.clients_holding_pq_back.is_empty() {
            out.push("Clients holding PQ back (they offered only classical key exchange; fix the client):".to_string());
            for g in &self.clients_holding_pq_back {
                let who = match (&g.process, &g.stack) {
                    (Some(p), Some(s)) => format!("{p}, likely {s}"),
                    (Some(p), None) => p.clone(),
                    (None, Some(s)) => format!("likely {s}"),
                    (None, None) if g.protocol == "ssh" => "SSH clients".into(),
                    (None, None) => "unrecognised client".into(),
                };
                let ja4 = match g.ja4.as_slice() {
                    [] => String::new(),
                    [j] => format!(", JA4 {j}"),
                    v => format!(", {} JA4 fingerprints", v.len()),
                };
                out.push(format!(
                    "- {who}{ja4}: {} to {}",
                    plural(g.connections, "connection", "connections"),
                    list(&g.servers)
                ));
            }
        }
        if !self.servers_refusing_mlkem.is_empty() {
            out.push(
                "Servers refusing ML-KEM (the client offered it; fix the server):".to_string(),
            );
            for g in &self.servers_refusing_mlkem {
                out.push(format!(
                    "- {}: {}{}",
                    g.server,
                    plural(g.connections, "connection", "connections"),
                    if g.chose.is_empty() {
                        String::new()
                    } else {
                        format!(", chose {}", g.chose.join(", "))
                    }
                ));
            }
        }
        if !self.local_network.is_empty() {
            out.push("Local network:".to_string());
            for g in &self.local_network {
                out.push(format!(
                    "- {}: {}, {}",
                    g.server,
                    g.status.word(),
                    plural(g.connections, "connection", "connections")
                ));
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Tests

#[cfg(test)]
mod tests {
    use super::*;

    const X25519MLKEM768: u16 = 0x11ec;
    const X25519: u16 = 0x001d;
    const P256: u16 = 0x0017;

    // --- TLS messages ---

    fn ext(typ: u16, body: &[u8]) -> Vec<u8> {
        let mut v = typ.to_be_bytes().to_vec();
        v.extend((body.len() as u16).to_be_bytes());
        v.extend(body);
        v
    }

    fn handshake(typ: u8, body: &[u8]) -> Vec<u8> {
        let n = body.len();
        let mut v = vec![typ, (n >> 16) as u8, (n >> 8) as u8, n as u8];
        v.extend(body);
        v
    }

    fn record(typ: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![typ, 3, 1];
        v.extend((body.len() as u16).to_be_bytes());
        v.extend(body);
        v
    }

    fn client_hello(sni: &str, groups: &[u16], shares: &[u16]) -> Vec<u8> {
        let mut b = vec![3, 3];
        b.extend([0x11; 32]);
        b.push(32);
        b.extend([0x22; 32]);
        b.extend([0, 4, 0x13, 0x01, 0x13, 0x02]);
        b.extend([1, 0]);
        let mut exts = Vec::new();
        let mut sn = vec![0];
        sn.extend((sni.len() as u16).to_be_bytes());
        sn.extend(sni.as_bytes());
        let mut snl = (sn.len() as u16).to_be_bytes().to_vec();
        snl.extend(sn);
        exts.extend(ext(0, &snl));
        let mut g = ((groups.len() * 2 + 2) as u16).to_be_bytes().to_vec();
        g.extend(0x0a0au16.to_be_bytes()); // GREASE
        for x in groups {
            g.extend(x.to_be_bytes());
        }
        exts.extend(ext(10, &g));
        let mut ks = Vec::new();
        for x in shares {
            ks.extend(x.to_be_bytes());
            let len = if *x == X25519MLKEM768 { 1216 } else { 32 };
            ks.extend((len as u16).to_be_bytes());
            ks.extend(vec![0x5a; len]);
        }
        let mut ksl = (ks.len() as u16).to_be_bytes().to_vec();
        ksl.extend(ks);
        exts.extend(ext(51, &ksl));
        exts.extend(ext(43, &[2, 3, 4]));
        b.extend((exts.len() as u16).to_be_bytes());
        b.extend(exts);
        record(22, &handshake(1, &b))
    }

    fn server_hello(group: u16, hrr: bool) -> Vec<u8> {
        let mut b = vec![3, 3];
        b.extend(if hrr { HRR_RANDOM } else { [0x33; 32] });
        b.push(32);
        b.extend([0x22; 32]);
        b.extend([0x13, 0x01, 0]);
        let mut exts = ext(43, &[3, 4]);
        let mut ks = group.to_be_bytes().to_vec();
        if !hrr {
            let len = if group == X25519MLKEM768 { 1120 } else { 32 };
            ks.extend((len as u16).to_be_bytes());
            ks.extend(vec![0x6b; len]);
        }
        exts.extend(ext(51, &ks));
        b.extend((exts.len() as u16).to_be_bytes());
        b.extend(exts);
        record(22, &handshake(2, &b))
    }

    fn server_hello_tls12(cipher: u16, curve: Option<u16>) -> Vec<u8> {
        let mut b = vec![3, 3];
        b.extend([0x44; 32]);
        b.push(0);
        b.extend(cipher.to_be_bytes());
        b.push(0);
        let mut out = handshake(2, &b);
        out.extend(handshake(11, &[0, 0, 0]));
        if let Some(c) = curve {
            let mut ske = vec![3];
            ske.extend(c.to_be_bytes());
            ske.push(32);
            ske.extend([0x77; 32]);
            out.extend(handshake(12, &ske));
        }
        out.extend(handshake(14, &[]));
        record(22, &out)
    }

    fn app_data() -> Vec<u8> {
        record(23, &[0xee; 40])
    }

    // --- packets ---

    #[derive(Clone, Copy)]
    enum L3 {
        V4([u8; 4], [u8; 4]),
        V6([u8; 16], [u8; 16]),
    }

    fn tcp_seg(sport: u16, dport: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend(sport.to_be_bytes());
        t.extend(dport.to_be_bytes());
        t.extend(seq.to_be_bytes());
        t.extend(0u32.to_be_bytes());
        t.extend([0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        t.extend(payload);
        t
    }

    fn ip(l3: L3, proto: u8, payload: &[u8]) -> Vec<u8> {
        match l3 {
            L3::V4(s, d) => {
                let mut p = vec![0x45, 0];
                p.extend(((20 + payload.len()) as u16).to_be_bytes());
                p.extend([0, 0, 0x40, 0, 64, proto, 0, 0]);
                p.extend(s);
                p.extend(d);
                p.extend(payload);
                p
            }
            L3::V6(s, d) => {
                let mut p = vec![0x60, 0, 0, 0];
                p.extend((payload.len() as u16).to_be_bytes());
                p.extend([proto, 64]);
                p.extend(s);
                p.extend(d);
                p.extend(payload);
                p
            }
        }
    }

    fn eth(ipp: &[u8]) -> Vec<u8> {
        let mut f = vec![0x02; 6];
        f.extend([0x04; 6]);
        f.extend(if ipp[0] >> 4 == 6 {
            [0x86, 0xdd]
        } else {
            [0x08, 0x00]
        });
        f.extend(ipp);
        f
    }

    fn rev(l3: L3) -> L3 {
        match l3 {
            L3::V4(s, d) => L3::V4(d, s),
            L3::V6(s, d) => L3::V6(d, s),
        }
    }

    const C4: L3 = L3::V4([10, 0, 0, 5], [104, 16, 1, 1]);

    /// A whole TLS connection as Ethernet frames: SYN, SYN-ACK, the client's
    /// bytes split into `split` segments, the server's bytes.
    fn conn_frames(l3: L3, cport: u16, client: &[u8], server: &[u8], split: usize) -> Vec<Vec<u8>> {
        let (cisn, sisn) = (1000u32, 900_000u32);
        let mut out = vec![
            eth(&ip(l3, 6, &tcp_seg(cport, 443, cisn, 0x02, &[]))),
            eth(&ip(rev(l3), 6, &tcp_seg(443, cport, sisn, 0x12, &[]))),
        ];
        let chunk = client.len().div_ceil(split.max(1)).max(1);
        for (i, c) in client.chunks(chunk).enumerate() {
            let seq = cisn + 1 + (i * chunk) as u32;
            out.push(eth(&ip(l3, 6, &tcp_seg(cport, 443, seq, 0x18, c))));
        }
        if !server.is_empty() {
            out.push(eth(&ip(
                rev(l3),
                6,
                &tcp_seg(443, cport, sisn + 1, 0x18, server),
            )));
        }
        out
    }

    fn pcap_le(frames: &[Vec<u8>], linktype: u32) -> Vec<u8> {
        let mut f = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
        f.extend([0u8; 8]);
        f.extend(65535u32.to_le_bytes());
        f.extend(linktype.to_le_bytes());
        for fr in frames {
            f.extend([0u8; 8]);
            f.extend((fr.len() as u32).to_le_bytes());
            f.extend((fr.len() as u32).to_le_bytes());
            f.extend(fr);
        }
        f
    }

    fn pcap_be(frames: &[Vec<u8>]) -> Vec<u8> {
        let mut f = vec![0xa1, 0xb2, 0xc3, 0xd4, 0, 2, 0, 4];
        f.extend([0u8; 8]);
        f.extend(65535u32.to_be_bytes());
        f.extend(1u32.to_be_bytes());
        for fr in frames {
            f.extend([0u8; 8]);
            f.extend((fr.len() as u32).to_be_bytes());
            f.extend((fr.len() as u32).to_be_bytes());
            f.extend(fr);
        }
        f
    }

    fn pcapng(frames: &[Vec<u8>], big: bool) -> Vec<u8> {
        let u32b = |v: u32| {
            if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let u16b = |v: u16| {
            if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let block = |typ: u32, body: &[u8]| {
            let mut body = body.to_vec();
            while !body.len().is_multiple_of(4) {
                body.push(0);
            }
            let len = (body.len() + 12) as u32;
            let mut b = u32b(typ).to_vec();
            b.extend(u32b(len));
            b.extend(&body);
            b.extend(u32b(len));
            b
        };
        let mut shb = u32b(0x1a2b3c4d).to_vec();
        shb.extend(u16b(1));
        shb.extend(u16b(0));
        shb.extend([0xff; 8]);
        let mut f = block(0x0a0d0d0a, &shb);
        let mut idb = u16b(1).to_vec();
        idb.extend([0, 0]);
        idb.extend(u32b(0));
        f.extend(block(1, &idb));
        for fr in frames {
            let mut epb = u32b(0).to_vec();
            epb.extend(u32b(0));
            epb.extend(u32b(0));
            epb.extend(u32b(fr.len() as u32));
            epb.extend(u32b(fr.len() as u32));
            epb.extend(fr);
            f.extend(block(6, &epb));
        }
        f
    }

    fn one(a: &Analysis) -> &Conn {
        assert_eq!(a.conns.len(), 1, "{:?}", a.conns);
        &a.conns[0]
    }

    #[test]
    fn pq_handshake_split_across_segments() {
        let ch = client_hello(
            "api.example.com",
            &[X25519MLKEM768, X25519],
            &[X25519MLKEM768, X25519],
        );
        assert!(ch.len() > 1300, "the ClientHello must span segments");
        let mut s = server_hello(X25519MLKEM768, false);
        s.extend(record(20, &[1]));
        s.extend(app_data());
        let frames = conn_frames(C4, 51234, &ch, &s, 3);
        let a = scan_bytes(&pcap_le(&frames, 1)).unwrap();
        let c = one(&a);
        assert_eq!(c.status, Status::Pq, "{}", c.detail);
        assert_eq!(c.name.as_deref(), Some("api.example.com"));
        assert_eq!(c.chosen.as_deref(), Some("X25519MLKEM768"));
        assert_eq!(c.client.to_string(), "10.0.0.5:51234");
        assert_eq!(c.server.to_string(), "104.16.1.1:443");
        let (rows, footer) = findings(&a);
        assert_eq!(rows[0].layer, "tls api.example.com:443");
        assert_eq!(rows[0].check, "pcap");
        // One connection: the row says it all; JSON lists the connection.
        assert!(rows[0].items.is_empty());
        assert_eq!(rows[0].connections.len(), 1);
        assert_eq!(rows[0].connections[0]["chosen"], "X25519MLKEM768");
        assert!(rows[0].connections[0]["ja4"]
            .as_str()
            .unwrap()
            .starts_with("t13d020400_"));
        assert!(
            footer.starts_with("1 TLS handshake, 1 post-quantum"),
            "{footer}"
        );
    }

    #[test]
    fn client_ready_server_classical() {
        let ch = client_hello(
            "old.example.com",
            &[X25519MLKEM768, X25519],
            &[X25519MLKEM768, X25519],
        );
        let frames = conn_frames(C4, 40000, &ch, &server_hello(X25519, false), 2);
        let a = scan_bytes(&pcap_le(&frames, 1)).unwrap();
        let c = one(&a);
        assert_eq!(c.status, Status::NotPq);
        assert_eq!(
            c.detail,
            "client offered X25519MLKEM768 but server chose X25519"
        );
    }

    #[test]
    fn classical_client() {
        let ch = client_hello("x.example", &[X25519, P256], &[X25519]);
        let frames = conn_frames(C4, 40001, &ch, &server_hello(X25519, false), 1);
        let a = scan_bytes(&pcap_be(&frames)).unwrap();
        let c = one(&a);
        assert_eq!(c.status, Status::NotPq);
        assert_eq!(
            c.detail,
            "client offered only classical groups (X25519, secp256r1), server chose X25519"
        );
    }

    #[test]
    fn hello_retry_request() {
        // Client sends only an X25519 share; server asks for the hybrid.
        let ch1 = client_hello("h.example", &[X25519MLKEM768, X25519], &[X25519]);
        let mut client = ch1.clone();
        client.extend(record(20, &[1]));
        client.extend(client_hello(
            "h.example",
            &[X25519MLKEM768, X25519],
            &[X25519MLKEM768],
        ));
        let mut server = server_hello(X25519MLKEM768, true);
        server.extend(record(20, &[1]));
        server.extend(server_hello(X25519MLKEM768, false));
        server.extend(app_data());
        let frames = conn_frames(C4, 40002, &client, &server, 4);
        let a = scan_bytes(&pcap_le(&frames, 1)).unwrap();
        let c = one(&a);
        assert_eq!(c.status, Status::Pq, "{}", c.detail);
        assert!(c.detail.contains("HelloRetryRequest"));
    }

    #[test]
    fn tls12_named_curve() {
        let ch = client_hello(
            "legacy.example",
            &[X25519MLKEM768, X25519],
            &[X25519MLKEM768],
        );
        // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        let frames = conn_frames(C4, 40003, &ch, &server_hello_tls12(0xc02f, Some(P256)), 2);
        let a = scan_bytes(&pcap_le(&frames, 1)).unwrap();
        let c = one(&a);
        assert_eq!(c.status, Status::NotPq);
        assert_eq!(
            c.detail,
            "client offered X25519MLKEM768 but server chose TLS 1.2 with secp256r1"
        );
        // RSA key transport.
        let frames = conn_frames(C4, 40004, &ch, &server_hello_tls12(0x009c, None), 1);
        let c = scan_bytes(&pcap_le(&frames, 1)).unwrap().conns.remove(0);
        assert!(c.detail.contains("RSA key transport"), "{}", c.detail);
    }

    #[test]
    fn only_client_side_captured() {
        let ch = client_hello("one.example", &[X25519MLKEM768, X25519], &[X25519MLKEM768]);
        let frames = conn_frames(C4, 40005, &ch, &[], 1);
        let c = scan_bytes(&pcap_le(&frames, 1)).unwrap().conns.remove(0);
        assert_eq!(c.status, Status::Unknown);
        assert!(c.detail.contains("reply isn't in the capture"));
    }

    #[test]
    fn mid_connection_is_unjudged_not_unknown() {
        // No SYN, application data only, and nothing else about the server.
        let frames = vec![
            eth(&ip(C4, 6, &tcp_seg(40006, 443, 5, 0x18, &app_data()))),
            eth(&ip(rev(C4), 6, &tcp_seg(443, 40006, 9, 0x18, &app_data()))),
        ];
        let a = scan_bytes(&pcap_le(&frames, 1)).unwrap();
        let c = one(&a);
        assert_eq!(c.status, Status::Info);
        assert_eq!(c.server.port, 443);
        assert!(c.started_before && c.unjudged(), "{}", c.detail);
        let (rows, footer) = findings(&a);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].layer, "started before the capture");
        assert_eq!(rows[0].status, Status::Info);
        assert!(rows[0]
            .detail
            .starts_with("1 connection started before the capture: no handshake to judge (1 server: 104.16.1.1:443)"));
        assert!(rows[0].detail.contains("restart the app"));
        assert_eq!(rows[0].items[0].name, "tls 104.16.1.1:443");
        assert!(
            footer.contains("1 started before the capture (0 judged"),
            "{footer}"
        );
    }

    #[test]
    fn out_of_order_and_retransmitted_segments() {
        let ch = client_hello("ooo.example", &[X25519MLKEM768], &[X25519MLKEM768]);
        let mut frames = conn_frames(C4, 40007, &ch, &server_hello(X25519MLKEM768, false), 3);
        // Swap the 2nd and 3rd client segments and repeat the first one.
        frames.swap(3, 4);
        let dup = frames[2].clone();
        frames.insert(4, dup);
        let c = scan_bytes(&pcap_le(&frames, 1)).unwrap().conns.remove(0);
        assert_eq!(c.status, Status::Pq, "{}", c.detail);
    }

    #[test]
    fn ipv6_and_pcapng_both_byte_orders() {
        let mut s = [0u8; 16];
        s[0] = 0xfd;
        s[15] = 1;
        let mut d = [0u8; 16];
        d[0] = 0x26;
        d[1] = 0x06;
        d[15] = 2;
        let l3 = L3::V6(s, d);
        let ch = client_hello("v6.example", &[X25519MLKEM768, X25519], &[X25519MLKEM768]);
        let frames = conn_frames(l3, 50000, &ch, &server_hello(X25519MLKEM768, false), 2);
        for big in [false, true] {
            let a = scan_bytes(&pcapng(&frames, big)).unwrap();
            let c = one(&a);
            assert_eq!(c.status, Status::Pq);
            assert_eq!(c.server.to_string(), "[2606::2]:443");
        }
    }

    #[test]
    fn linux_cooked_and_raw_ip() {
        let ch = client_hello("sll.example", &[X25519], &[X25519]);
        let frames = conn_frames(C4, 40008, &ch, &server_hello(X25519, false), 1);
        let strip = |f: &Vec<u8>| f[14..].to_vec();
        // SLL: 16-byte header, protocol at 14.
        let sll: Vec<Vec<u8>> = frames
            .iter()
            .map(|f| {
                let mut h = vec![0u8; 14];
                h.extend([0x08, 0x00]);
                h.extend(strip(f));
                h
            })
            .collect();
        assert_eq!(
            one(&scan_bytes(&pcap_le(&sll, 113)).unwrap()).status,
            Status::NotPq
        );
        // SLL2: 20-byte header, protocol first.
        let sll2: Vec<Vec<u8>> = frames
            .iter()
            .map(|f| {
                let mut h = vec![0x08, 0x00];
                h.extend([0u8; 18]);
                h.extend(strip(f));
                h
            })
            .collect();
        assert_eq!(
            one(&scan_bytes(&pcap_le(&sll2, 276)).unwrap()).status,
            Status::NotPq
        );
        let raw: Vec<Vec<u8>> = frames.iter().map(strip).collect();
        assert_eq!(
            one(&scan_bytes(&pcap_le(&raw, 101)).unwrap()).status,
            Status::NotPq
        );
    }

    fn kexinit(kex: &str) -> Vec<u8> {
        let mut p = vec![20u8];
        p.extend([7u8; 16]);
        for s in [kex, "ssh-ed25519", "aes128-ctr", "aes128-ctr"] {
            p.extend((s.len() as u32).to_be_bytes());
            p.extend(s.as_bytes());
        }
        let pad = 8 - (p.len() + 5) % 8 + 8;
        let mut pkt = ((p.len() + pad + 1) as u32).to_be_bytes().to_vec();
        pkt.push(pad as u8);
        pkt.extend(p);
        pkt.extend(vec![0u8; pad]);
        pkt
    }

    fn ssh_frames(client_kex: &str, server_kex: &str, server_banner: &str) -> Vec<Vec<u8>> {
        let mut c = b"SSH-2.0-OpenSSH_10.0\r\n".to_vec();
        c.extend(kexinit(client_kex));
        let mut s = format!("{server_banner}\r\n").into_bytes();
        s.extend(kexinit(server_kex));
        let l3 = C4;
        vec![
            eth(&ip(l3, 6, &tcp_seg(50022, 22, 1, 0x02, &[]))),
            eth(&ip(rev(l3), 6, &tcp_seg(22, 50022, 7, 0x12, &[]))),
            eth(&ip(rev(l3), 6, &tcp_seg(22, 50022, 8, 0x18, &s))),
            eth(&ip(l3, 6, &tcp_seg(50022, 22, 2, 0x18, &c))),
        ]
    }

    #[test]
    fn ssh_kexinit_verdicts() {
        let frames = ssh_frames(
            "mlkem768x25519-sha256,curve25519-sha256,ext-info-c",
            "mlkem768x25519-sha256,curve25519-sha256,kex-strict-s-v00@openssh.com",
            "SSH-2.0-OpenSSH_10.0",
        );
        let a = scan_bytes(&pcap_le(&frames, 1)).unwrap();
        let c = one(&a);
        assert_eq!(c.proto, "ssh");
        assert_eq!(c.status, Status::Pq, "{}", c.detail);
        assert_eq!(c.server.port, 22);
        let frames = ssh_frames(
            "mlkem768x25519-sha256,curve25519-sha256,ext-info-c",
            "curve25519-sha256,diffie-hellman-group14-sha256",
            "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
        );
        let a = scan_bytes(&pcap_le(&frames, 1)).unwrap();
        let c = one(&a);
        assert_eq!(c.status, Status::NotPq);
        assert_eq!(
            c.detail,
            "client offered mlkem768x25519-sha256 but server OpenSSH_8.9p1 chose curve25519-sha256"
        );
        let (rows, footer) = findings(&a);
        assert_eq!(rows[0].layer, "ssh 104.16.1.1:22");
        assert!(
            footer.contains("1 SSH key exchange, 0 post-quantum"),
            "{footer}"
        );
    }

    #[test]
    fn quic_without_an_initial_is_counted() {
        // A Handshake packet only (the connection started before the capture).
        let mut udp = 50001u16.to_be_bytes().to_vec();
        udp.extend(443u16.to_be_bytes());
        udp.extend([0, 30, 0, 0]);
        udp.extend([0xe3, 0, 0, 0, 1, 0, 0, 0x40, 0x0f]);
        udp.extend([0u8; 13]);
        let frames = vec![eth(&ip(C4, 17, &udp)), eth(&ip(C4, 17, &udp))];
        let a = scan_bytes(&pcap_le(&frames, 1)).unwrap();
        assert_eq!(a.quic.len(), 1);
        let (rows, _) = findings(&a);
        assert_eq!(rows[0].status, Status::Info);
        assert_eq!(
            rows[0].detail,
            "1 QUIC connection without a verdict: no Initial packet in the capture (it started before the capture did)"
        );
    }

    #[test]
    fn rows_group_by_server_and_take_the_worst() {
        let pq = client_hello("mix.example", &[X25519MLKEM768, X25519], &[X25519MLKEM768]);
        let old = client_hello("mix.example", &[X25519], &[X25519]);
        let mut frames = conn_frames(C4, 41000, &pq, &server_hello(X25519MLKEM768, false), 1);
        frames.extend(conn_frames(
            C4,
            41001,
            &pq,
            &server_hello(X25519MLKEM768, false),
            1,
        ));
        frames.extend(conn_frames(
            C4,
            41002,
            &old,
            &server_hello(X25519, false),
            1,
        ));
        let a = scan_bytes(&pcap_le(&frames, 1)).unwrap();
        let (rows, footer) = findings(&a);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, Status::NotPq);
        assert_eq!(rows[0].items.len(), 2);
        assert_eq!(rows[0].connections.len(), 3);
        assert!(
            rows[0]
                .detail
                .starts_with("3 connections, 2 post-quantum; 2 × server chose X25519MLKEM768; client offered only"),
            "{}",
            rows[0].detail
        );
        assert!(footer.starts_with("3 TLS handshakes, 2 post-quantum"));
        let e = rows[0].evidence.as_ref().unwrap();
        assert_eq!(e.key_exchange.as_deref(), Some("X25519"));
        assert_eq!(e.pq_key_exchange.as_deref(), Some("X25519MLKEM768"));
    }

    #[test]
    fn truncated_and_garbage_input_never_panics() {
        let ch = client_hello("t.example", &[X25519MLKEM768, X25519], &[X25519MLKEM768]);
        let mut s = server_hello(X25519MLKEM768, false);
        s.extend(app_data());
        let frames = conn_frames(C4, 42000, &ch, &s, 3);
        let file = pcap_le(&frames, 1);
        // Every prefix of the file.
        for n in 0..file.len() {
            let _ = scan_bytes(&file[..n]);
        }
        let file = pcapng(&frames, false);
        for n in (0..file.len()).step_by(7) {
            let _ = scan_bytes(&file[..n]);
        }
        // Cut short: the analysis still runs and says so.
        let whole = pcap_le(&frames, 1);
        let a = scan_bytes(&whole[..whole.len() - 3]).unwrap();
        assert_eq!(a.cut_short.len(), 1);
        // Flipped bytes everywhere.
        let file = pcap_le(&frames, 1);
        let mut seed = 0x9e37_79b9u32;
        for _ in 0..400 {
            let mut f = file.clone();
            for _ in 0..8 {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                let i = 24 + (seed as usize) % (f.len() - 24);
                f[i] = (seed >> 8) as u8;
            }
            let _ = scan_bytes(&f);
        }
        // Parsers on their own.
        for n in 0..ch.len() {
            let _ = tls_handshakes(&ch[..n]);
            let _ = parse_client_hello(&ch[5..n.max(5)]);
        }
        assert!(scan_bytes(b"not a capture").is_err());
        assert!(scan_bytes(&[0x1f, 0x8b, 8, 0]).is_err());
    }

    #[test]
    fn per_direction_buffer_is_capped() {
        let mut d = Dir::default();
        // A handshake record that claims to be huge and keeps going.
        let mut first = vec![22, 3, 3, 0xff, 0xff];
        first.extend([1u8; 1000]);
        assert!(d.add(0, true, &[], usize::MAX, (5000, 443)));
        let mut seq = 1u32;
        assert!(d.add(seq, false, &first, usize::MAX, (5000, 443)));
        seq += first.len() as u32;
        for _ in 0..200 {
            d.add(seq, false, &[0u8; 1400], usize::MAX, (5000, 443));
            seq = seq.wrapping_add(1400);
        }
        assert!(d.data.len() <= DIR_CAP);
        assert!(d.done);
        // Segments far ahead of a gap are capped too.
        let mut d = Dir::default();
        d.add(0, true, &[], usize::MAX, (5000, 443));
        for i in 0..500u32 {
            d.add(
                100_000 + i * 1400,
                false,
                &[0u8; 1400],
                usize::MAX,
                (5000, 443),
            );
        }
        assert!(d.pending_bytes == 0 && d.data.is_empty());
        for i in 0..500u32 {
            d.add(2 + i * 1400, false, &[0u8; 1400], usize::MAX, (5000, 443));
        }
        assert!(d.pending_bytes <= DIR_CAP);
    }

    #[test]
    fn heal_says_which_side_to_fix() {
        use crate::heal::{remedy, Os};
        let fix = |frames: Vec<Vec<u8>>| {
            let (rows, _) = findings(&scan_bytes(&pcap_le(&frames, 1)).unwrap());
            remedy(&rows[0], &Os::Remote).unwrap()
        };
        let ready = client_hello("s.example", &[X25519MLKEM768, X25519], &[X25519MLKEM768]);
        let r = fix(conn_frames(
            C4,
            43000,
            &ready,
            &server_hello(X25519, false),
            1,
        ));
        assert!(
            r.summary.contains("server chose a classical"),
            "{}",
            r.summary
        );
        assert_eq!(r.verify.as_deref(), Some("pq-doctor probe s.example:443"));
        let old = client_hello("s.example", &[X25519], &[X25519]);
        let r = fix(conn_frames(
            C4,
            43001,
            &old,
            &server_hello(X25519, false),
            1,
        ));
        assert!(r.summary.contains("fix is on the device"), "{}", r.summary);
        assert!(r.verify.unwrap().contains("pq-doctor pcap"));
        // SSH server too old: the SSH server remedy, by version.
        let r = fix(ssh_frames(
            "mlkem768x25519-sha256,curve25519-sha256",
            "curve25519-sha256",
            "SSH-2.0-OpenSSH_8.9p1",
        ));
        assert!(r
            .steps
            .iter()
            .any(|s| s.text.contains("OpenSSH 8.9 is too old")));
        // No verdict: how to capture better.
        let ch = client_hello("s.example", &[X25519MLKEM768], &[X25519MLKEM768]);
        let r = fix(conn_frames(C4, 43002, &ch, &[], 1));
        assert!(r.summary.contains("doesn't show"));
        // Started before the capture, nothing known: info, no fix.
        let frames = vec![eth(&ip(C4, 6, &tcp_seg(43003, 443, 5, 0x18, &app_data())))];
        let (rows, _) = findings(&scan_bytes(&pcap_le(&frames, 1)).unwrap());
        assert!(remedy(&rows[0], &Os::Remote).is_none());
    }

    #[test]
    fn group_names() {
        assert_eq!(tls::group_name(0x11ec), "X25519MLKEM768");
        assert_eq!(tls::group_name(0x11ed), "SecP384r1MLKEM1024");
        assert_eq!(tls::group_name(0x001d), "X25519");
        assert_eq!(tls::group_name(0x1234), "0x1234");
        assert!(is_grease(0x0a0a) && is_grease(0xfafa) && !is_grease(0x0a1a));
        // The whole IANA registry, GREASE included.
        for (code, name) in [
            (0x0001, "sect163k1"),
            (0x000d, "sect571k1"),
            (0x000e, "sect571r1"),
            (0x0016, "secp256k1"),
            (0x001a, "brainpoolP256r1"),
            (0x001c, "brainpoolP512r1"),
            (0x001e, "X448"),
            (0x0021, "brainpoolP512r1tls13"),
            (0x0022, "GC256A"),
            (0x0029, "curveSM2"),
            (0x0104, "FFDHE8192"),
            (0x0200, "MLKEM512"),
            (0x0202, "MLKEM1024"),
            (0x11ee, "curveSM2MLKEM768"),
            (0x0a0a, "GREASE"),
            (0xdada, "GREASE"),
        ] {
            assert_eq!(tls::group_name(code), name, "{code:#06x}");
        }
        assert!(tls::is_pq_group(&tls::group_name(0x0201)));
        assert!(!tls::is_pq_group(&tls::group_name(0x0a0a)));
        // Nothing in the registry range is left in hex.
        for code in (1..=0x29u16).chain(0x100..=0x104).chain(0x200..=0x202) {
            assert!(!tls::group_name(code).starts_with("0x"), "{code:#06x}");
        }
    }

    // --- JA4, client stacks ---

    /// A ClientHello with exactly these cipher suites, extensions (in
    /// order), groups, signature algorithms and ALPN.
    fn hello_with(
        ciphers: &[u16],
        exts: &[u16],
        groups: &[u16],
        sigs: &[u16],
        alpn: &str,
    ) -> Vec<u8> {
        let mut b = vec![3, 3];
        b.extend([0x11; 32]);
        b.push(0);
        b.extend(((ciphers.len() * 2) as u16).to_be_bytes());
        for c in ciphers {
            b.extend(c.to_be_bytes());
        }
        b.extend([1, 0]);
        let list16 = |v: &[u16]| {
            let mut l = ((v.len() * 2) as u16).to_be_bytes().to_vec();
            for x in v {
                l.extend(x.to_be_bytes());
            }
            l
        };
        let mut all = Vec::new();
        for &e in exts {
            let body = match e {
                0 => {
                    let mut sn = vec![0, 0, 9];
                    sn.extend(b"a.example");
                    let mut l = (sn.len() as u16).to_be_bytes().to_vec();
                    l.extend(sn);
                    l
                }
                10 => list16(groups),
                13 => list16(sigs),
                16 => {
                    let mut p = vec![alpn.len() as u8];
                    p.extend(alpn.as_bytes());
                    let mut l = (p.len() as u16).to_be_bytes().to_vec();
                    l.extend(p);
                    l
                }
                43 => vec![4, 0x0a, 0x0a, 3, 4],
                51 => {
                    let mut ks = 0x001du16.to_be_bytes().to_vec();
                    ks.extend(32u16.to_be_bytes());
                    ks.extend([9u8; 32]);
                    let mut l = (ks.len() as u16).to_be_bytes().to_vec();
                    l.extend(ks);
                    l
                }
                _ => Vec::new(),
            };
            all.extend(ext(e, &body));
        }
        b.extend((all.len() as u16).to_be_bytes());
        b.extend(all);
        b
    }

    #[test]
    fn ja4_matches_the_published_example() {
        // FoxIO's JA4 README: Chrome's ClientHello, with GREASE added.
        let ciphers = [
            0x2a2a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
            0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ];
        let exts = [
            0x1a1a, 0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023,
            0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015,
        ];
        let sigs = [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ];
        let groups = [0x3a3a, X25519MLKEM768, X25519, P256, 0x0018];
        let ch = parse_client_hello(&hello_with(&ciphers, &exts, &groups, &sigs, "h2")).unwrap();
        assert_eq!(ja4(&ch), "t13d1516h2_8daaf6152771_e5627efa2ab1");
        assert_eq!(
            client_stack(&ch),
            Some("Chromium/BoringSSL (Chrome, Edge, Electron apps)")
        );
        // No signature algorithms: the extension list alone is hashed.
        let exts: Vec<u16> = exts.iter().copied().filter(|e| *e != 13).collect();
        let ch = parse_client_hello(&hello_with(&ciphers, &exts, &groups, &[], "h2")).unwrap();
        let j = ja4(&ch);
        assert!(j.starts_with("t13d1515h2_8daaf6152771_"), "{j}");
        // ALPN that isn't alphanumeric, and none at all.
        let mut ch = ch;
        ch.alpn = Some(vec![0x30, 0xab]);
        assert!(ja4(&ch).starts_with("t13d15153b_"));
        ch.alpn = None;
        assert!(ja4(&ch).starts_with("t13d151500_"));
        ch.ciphers.clear();
        assert!(ja4(&ch).contains("_000000000000_"));
    }

    #[test]
    fn client_stacks_by_their_default_groups() {
        let stack = |groups: &[u16], ciphers: &[u16]| {
            let ch = parse_client_hello(&hello_with(ciphers, &[0, 10, 43, 51], groups, &[], ""))
                .unwrap();
            client_stack(&ch)
        };
        let (p384, p521, x448) = (0x0018, 0x0019, 0x001e);
        let ff = [0x0100, 0x0101, 0x0102];
        let legacy = [0x1301, 0xc02b, 0x002f];
        let modern = [0x1301, 0xc02b];
        let with = |a: &[u16], b: &[u16]| [a, b].concat();
        assert_eq!(
            stack(&with(&[X25519, P256, p384, p521, x448], &ff), &legacy),
            Some("Java (JDK)")
        );
        assert_eq!(
            stack(&with(&[X25519, P256, x448, p521, p384], &ff), &legacy),
            Some("OpenSSL (Node.js, Python, curl, Ruby, PHP)")
        );
        assert_eq!(
            stack(&with(&[X25519, P256, p384, p521], &ff), &modern),
            Some("Firefox/NSS")
        );
        assert_eq!(
            stack(&[X25519MLKEM768, X25519, P256, p384, p521], &legacy),
            Some("Go (crypto/tls)")
        );
        assert_eq!(
            stack(&[X25519, P256, p384], &legacy),
            Some("BoringSSL without GREASE (e.g. Node.js inside an Electron app)")
        );
        assert_eq!(stack(&[X25519, P256, p384], &modern), Some("rustls"));
        assert_eq!(
            stack(&[0x0a0a, X25519, P256, p384, p521], &legacy),
            Some("Apple system TLS (Safari, URLSession, Network.framework)")
        );
        assert_eq!(stack(&[P256], &legacy), None);
    }

    // --- DNS, connections that started before the capture ---

    fn udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut u = sport.to_be_bytes().to_vec();
        u.extend(dport.to_be_bytes());
        u.extend(((payload.len() + 8) as u16).to_be_bytes());
        u.extend([0, 0]);
        u.extend(payload);
        u
    }

    fn dns_name_bytes(n: &str) -> Vec<u8> {
        let mut v = Vec::new();
        for l in n.split('.') {
            v.push(l.len() as u8);
            v.extend(l.as_bytes());
        }
        v.push(0);
        v
    }

    /// A DNS response: `q` → CNAME `cname` (if any) → A `addr`. The answers
    /// use compression pointers to the question, as resolvers do.
    fn dns_response(q: &str, cname: Option<&str>, addr: [u8; 4]) -> Vec<u8> {
        let mut m = vec![
            0x12,
            0x34,
            0x81,
            0x80,
            0,
            1,
            0,
            if cname.is_some() { 2 } else { 1 },
            0,
            0,
            0,
            0,
        ];
        m.extend(dns_name_bytes(q));
        m.extend([0, 1, 0, 1]);
        let mut owner = vec![0xc0, 12];
        if let Some(c) = cname {
            m.extend(&owner);
            m.extend([0, 5, 0, 1, 0, 0, 0, 60]);
            let target = dns_name_bytes(c);
            m.extend((target.len() as u16).to_be_bytes());
            let at = m.len();
            m.extend(target);
            owner = vec![0xc0, at as u8];
        }
        m.extend(&owner);
        m.extend([0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        m.extend(addr);
        m
    }

    /// A connection already open when the capture started: data, no SYN.
    fn mid_frames(l3: L3, cport: u16) -> Vec<Vec<u8>> {
        vec![
            eth(&ip(l3, 6, &tcp_seg(cport, 443, 5, 0x18, &app_data()))),
            eth(&ip(rev(l3), 6, &tcp_seg(443, cport, 9, 0x18, &app_data()))),
        ]
    }

    #[test]
    fn dns_answers_name_servers() {
        const S: L3 = L3::V4([10, 0, 0, 5], [203, 0, 113, 7]);
        let resolver = L3::V4([192, 168, 1, 1], [10, 0, 0, 5]);
        let mut frames = vec![eth(&ip(
            resolver,
            17,
            &udp(
                53,
                5353,
                &dns_response(
                    "api.example.com",
                    Some("edge.cdn.example.net"),
                    [203, 0, 113, 7],
                ),
            ),
        ))];
        frames.extend(mid_frames(S, 40100));
        frames.extend(mid_frames(S, 40101));
        let a = scan_bytes(&pcap_le(&frames, 1)).unwrap();
        assert_eq!(a.dns_names, 1);
        let c = &a.conns[0];
        assert_eq!(
            c.derived_name,
            Some(("api.example.com".into(), NameFrom::Dns))
        );
        assert_eq!(c.label(), "tls api.example.com:443");
        let (rows, footer) = findings(&a);
        assert_eq!(rows[0].layer, "started before the capture");
        assert_eq!(rows[0].items[0].name, "tls api.example.com:443");
        assert_eq!(
            rows[0].items[0].detail,
            "2 connections to 203.0.113.7:443 (named by a DNS answer)"
        );
        assert!(rows[0].detail.contains("--probe"), "{}", rows[0].detail);
        assert!(footer.contains("DNS answers"), "{footer}");
        assert_eq!(
            probe_targets(&a),
            vec![("api.example.com".to_string(), 443)]
        );

        // DNS over TCP: a length-prefixed response from port 53.
        let msg = dns_response("tcp.example.org", None, [203, 0, 113, 7]);
        let mut resp = (msg.len() as u16).to_be_bytes().to_vec();
        resp.extend(msg);
        let r4 = L3::V4([10, 0, 0, 5], [192, 168, 1, 1]);
        let mut frames = vec![
            eth(&ip(r4, 6, &tcp_seg(40200, 53, 100, 0x02, &[]))),
            eth(&ip(rev(r4), 6, &tcp_seg(53, 40200, 700, 0x12, &[]))),
            eth(&ip(rev(r4), 6, &tcp_seg(53, 40200, 701, 0x18, &resp))),
        ];
        frames.extend(mid_frames(S, 40102));
        let a = scan_bytes(&pcap_le(&frames, 1)).unwrap();
        assert_eq!(a.conns.len(), 1);
        assert_eq!(a.conns[0].server_name(), Some("tcp.example.org"));
        // Garbage never panics.
        for n in 0..60 {
            let m = dns_response("x.example", Some("y.example"), [1, 2, 3, 4]);
            let _ = parse_dns(&m[..n.min(m.len())]);
        }
        let mut lp = dns_response("x.example", None, [1, 2, 3, 4]);
        let at = lp.len() - 14;
        lp[at] = 0xc0;
        lp[at + 1] = at as u8; // a pointer to itself
        assert!(parse_dns(&lp).is_none_or(|v| v.is_empty()));
    }

    #[test]
    fn pre_capture_connections_take_the_servers_verdict() {
        let ready = client_hello(
            "srv.example",
            &[X25519MLKEM768, X25519],
            &[X25519MLKEM768, X25519],
        );
        let old = client_hello("old.example", &[X25519], &[X25519]);
        let refuser = L3::V4([10, 0, 0, 5], [198, 51, 100, 1]);
        let acceptor = L3::V4([10, 0, 0, 5], [198, 51, 100, 2]);
        let classical_only = L3::V4([10, 0, 0, 5], [198, 51, 100, 3]);
        let mut frames = conn_frames(refuser, 41000, &ready, &server_hello(X25519, false), 1);
        frames.extend(mid_frames(refuser, 41001));
        frames.extend(conn_frames(
            acceptor,
            41002,
            &ready,
            &server_hello(X25519MLKEM768, false),
            1,
        ));
        frames.extend(mid_frames(acceptor, 41003));
        frames.extend(mid_frames(acceptor, 41004));
        frames.extend(conn_frames(
            classical_only,
            41005,
            &old,
            &server_hello(X25519, false),
            1,
        ));
        frames.extend(mid_frames(classical_only, 41006));
        let a = scan_bytes(&pcap_le(&frames, 1)).unwrap();
        let (rows, _) = findings(&a);
        assert!(rows.iter().all(|r| r.status != Status::Unknown));
        assert_eq!(rows.len(), 2, "{rows:#?}");
        // Refused ML-KEM: the earlier connection is inferred not PQ, in the same row.
        let r = &rows[0];
        assert_eq!(r.layer, "tls srv.example:443");
        assert_eq!(r.status, Status::NotPq);
        assert_eq!(r.connections.len(), 5);
        let pre = |addr: &str| {
            a.conns
                .iter()
                .find(|c| c.started_before && c.server.ip.to_string() == addr)
                .unwrap()
        };
        let c = pre("198.51.100.1");
        assert_eq!(c.status, Status::NotPq);
        assert_eq!(c.derived_name, Some(("srv.example".into(), NameFrom::Sni)));
        assert_eq!(
            c.detail,
            "started before the capture: the same server chose X25519 although other connections offered ML-KEM (inferred)"
        );
        // Accepts ML-KEM: info, never post-quantum.
        let c = pre("198.51.100.2");
        assert_eq!(c.status, Status::Info);
        assert!(c
            .detail
            .contains("so it accepts ML-KEM (this connection's client wasn't observed)"));
        let detail = &r.detail;
        assert!(
            detail.starts_with("5 connections, 1 post-quantum; "),
            "{detail}"
        );
        assert_eq!(r.items.len(), 4);
        assert_eq!(
            r.items
                .iter()
                .find(|i| i.status == Some(Status::Info))
                .unwrap()
                .name,
            "2 connections"
        );
        // The server only ever saw classical clients: unknown support, said so.
        let c = pre("198.51.100.3");
        assert_eq!(c.status, Status::Info);
        assert!(
            c.detail.contains("its ML-KEM support is unknown"),
            "{}",
            c.detail
        );
        assert_eq!(rows[1].layer, "tls old.example:443");
        // The fix plan still blames the right side.
        use crate::heal::{remedy, Os};
        let fix = remedy(r, &Os::Remote).unwrap();
        assert!(
            fix.summary.contains("server chose a classical"),
            "{}",
            fix.summary
        );
    }

    #[test]
    fn probe_results_judge_unjudged_connections() {
        let resolver = L3::V4([192, 168, 1, 1], [10, 0, 0, 5]);
        let mut frames = Vec::new();
        for (i, (name, last)) in [("yes.example", 1u8), ("no.example", 2), ("down.example", 3)]
            .into_iter()
            .enumerate()
        {
            frames.push(eth(&ip(
                resolver,
                17,
                &udp(53, 6000, &dns_response(name, None, [203, 0, 113, last])),
            )));
            frames.extend(mid_frames(
                L3::V4([10, 0, 0, 5], [203, 0, 113, last]),
                42000 + i as u16,
            ));
        }
        frames.extend(mid_frames(L3::V4([10, 0, 0, 5], [203, 0, 113, 9]), 42010));
        let mut a = scan_bytes(&pcap_le(&frames, 1)).unwrap();
        assert_eq!(probe_targets(&a).len(), 3);
        apply_probes(
            &mut a,
            &[
                (
                    "yes.example".into(),
                    443,
                    ProbeResult::Accepts("X25519MLKEM768".into()),
                ),
                (
                    "no.example".into(),
                    443,
                    ProbeResult::Refuses(Some("X25519".into())),
                ),
                (
                    "down.example".into(),
                    443,
                    ProbeResult::Failed("connection refused".into()),
                ),
            ],
        );
        let (rows, footer) = findings(&a);
        let row = |l: &str| rows.iter().find(|r| r.layer == l).unwrap();
        assert_eq!(row("tls yes.example:443").status, Status::Info);
        let no = row("tls no.example:443");
        assert_eq!(no.status, Status::NotPq);
        assert_eq!(
            no.detail,
            "started before the capture: --probe found the server refuses ML-KEM (it chose X25519)"
        );
        let rest = row("started before the capture");
        assert_eq!(rest.items.len(), 2);
        assert!(rest
            .items
            .iter()
            .any(|i| i.detail.contains("(--probe: connection refused)")));
        assert!(!rest.detail.contains("--probe checks"));
        assert!(footer.contains("for --probe, did TLS handshakes"));
    }

    // --- Collapsing, summary, process names ---

    #[test]
    fn identical_connections_collapse_and_the_summary_says_who_to_fix() {
        let old = client_hello("app.example", &[X25519, P256], &[X25519]);
        let ready = client_hello("api.example", &[X25519MLKEM768, X25519], &[X25519MLKEM768]);
        let lan = L3::V4([10, 0, 0, 5], [192, 168, 1, 20]);
        let mut frames = Vec::new();
        for p in 0..5 {
            frames.extend(conn_frames(
                C4,
                44000 + p,
                &old,
                &server_hello(X25519, false),
                1,
            ));
        }
        for p in 0..3 {
            frames.extend(conn_frames(
                L3::V4([10, 0, 0, 5], [140, 82, 1, 1]),
                44100 + p,
                &ready,
                &server_hello(X25519, false),
                1,
            ));
        }
        let nas = client_hello("nas.local", &[X25519, P256], &[X25519]);
        frames.extend(conn_frames(
            lan,
            44200,
            &nas,
            &server_hello(X25519, false),
            1,
        ));
        let a = scan_bytes(&pcap_le(&frames, 1)).unwrap();
        let (rows, _) = findings(&a);
        assert_eq!(rows.len(), 3);
        assert_eq!(
            rows[0].detail,
            "5 connections, 0 post-quantum: client offered only classical groups (X25519, secp256r1), server chose X25519"
        );
        assert!(rows[0].items.is_empty());
        assert_eq!(rows[0].connections.len(), 5);
        // Local network last.
        assert_eq!(rows[2].layer, "tls nas.local:443");
        assert!(is_local(a.conns.last().unwrap().server.ip));

        let s = summary(&a);
        assert_eq!(s.clients_holding_pq_back.len(), 1);
        let c = &s.clients_holding_pq_back[0];
        assert_eq!(c.connections, 5);
        assert_eq!(c.ja4.len(), 1);
        assert_eq!(
            c.servers,
            vec![Count {
                name: "app.example:443".into(),
                connections: 5
            }]
        );
        assert_eq!(s.servers_refusing_mlkem.len(), 1);
        assert_eq!(s.servers_refusing_mlkem[0].server, "api.example:443");
        assert_eq!(s.servers_refusing_mlkem[0].connections, 3);
        assert_eq!(
            s.servers_refusing_mlkem[0].chose,
            vec!["X25519".to_string()]
        );
        assert_eq!(s.local_network.len(), 1);
        assert_eq!(s.local_network[0].status, Status::NotPq);
        let lines = s.lines();
        assert!(lines[0].starts_with("Clients holding PQ back"));
        assert!(
            lines[1].contains(": 5 connections to app.example:443 (5)"),
            "{}",
            lines[1]
        );
        assert!(lines.contains(&"- api.example:443: 3 connections, chose X25519".to_string()));
        assert!(lines.contains(&"Local network:".to_string()));
        let j = serde_json::to_value(&s).unwrap();
        assert_eq!(j["servers_refusing_mlkem"][0]["connections"], 3);
        // Link-local, ULA and loopback are local too.
        for ip in [
            "fe80::1",
            "fd00::5",
            "127.0.0.1",
            "169.254.3.4",
            "172.20.0.1",
        ] {
            assert!(is_local(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["2606:4700::1", "8.8.8.8", "172.32.0.1"] {
            assert!(!is_local(ip.parse().unwrap()), "{ip}");
        }
    }

    /// A pcapng file as macOS tcpdump writes it from a pktap interface:
    /// Process Information Blocks, and EPBs that point at them.
    fn pktap_pcapng(
        frames: &[(Vec<u8>, Option<u32>, Option<u32>)],
        procs: &[&str],
        big: bool,
    ) -> Vec<u8> {
        let u32b = |v: u32| {
            if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let u16b = |v: u16| {
            if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let block = |typ: u32, body: &[u8]| {
            let mut body = body.to_vec();
            while !body.len().is_multiple_of(4) {
                body.push(0);
            }
            let len = (body.len() + 12) as u32;
            let mut b = u32b(typ).to_vec();
            b.extend(u32b(len));
            b.extend(&body);
            b.extend(u32b(len));
            b
        };
        let opt = |code: u16, v: &[u8]| {
            let mut o = u16b(code).to_vec();
            o.extend(u16b(v.len() as u16));
            o.extend(v);
            while o.len() % 4 != 0 {
                o.push(0);
            }
            o
        };
        let mut shb = u32b(0x1a2b3c4d).to_vec();
        shb.extend(u16b(1));
        shb.extend(u16b(0));
        shb.extend([0xff; 8]);
        let mut f = block(0x0a0d0d0a, &shb);
        let mut idb = u16b(1).to_vec();
        idb.extend([0, 0]);
        idb.extend(u32b(0));
        f.extend(block(1, &idb));
        for (i, p) in procs.iter().enumerate() {
            let mut pib = u32b(100 + i as u32).to_vec();
            pib.extend(opt(2, p.as_bytes()));
            pib.extend(opt(4, &[7u8; 16]));
            pib.extend([0, 0, 0, 0]);
            f.extend(block(PIB, &pib));
        }
        for (fr, p, ep) in frames {
            let mut epb = u32b(0).to_vec();
            epb.extend(u32b(0));
            epb.extend(u32b(0));
            epb.extend(u32b(fr.len() as u32));
            epb.extend(u32b(fr.len() as u32));
            epb.extend(fr);
            while epb.len() % 4 != 0 {
                epb.push(0);
            }
            epb.extend(opt(2, &u32b(2)));
            if let Some(p) = p {
                epb.extend(opt(0x8001, &u32b(*p)));
            }
            if let Some(ep) = ep {
                epb.extend(opt(0x8003, &u32b(*ep)));
            }
            epb.extend([0, 0, 0, 0]);
            f.extend(block(6, &epb));
        }
        f
    }

    #[test]
    fn pktap_process_names() {
        let old = client_hello("chat.example", &[X25519, P256], &[X25519]);
        let ready = client_hello("pq.example", &[X25519MLKEM768, X25519], &[X25519MLKEM768]);
        let mut frames = Vec::new();
        for (p, ep) in [(Some(0), None), (Some(0), None)] {
            let port = 45000 + frames.len() as u16;
            for fr in conn_frames(C4, port, &old, &server_hello(X25519, false), 1) {
                frames.push((fr, p, ep));
            }
        }
        // A daemon working for an app: "App (via daemon)".
        for fr in conn_frames(C4, 45100, &ready, &server_hello(X25519MLKEM768, false), 1) {
            frames.push((fr, Some(1), Some(2)));
        }
        for big in [false, true] {
            let a = scan_bytes(&pktap_pcapng(
                &frames,
                &["Chat Helper", "nsurlsessiond", "Mail"],
                big,
            ))
            .unwrap();
            assert!(a.processes);
            assert_eq!(a.conns.len(), 3);
            assert_eq!(a.conns[0].process.as_deref(), Some("Chat Helper"));
            assert_eq!(
                a.conns[2].process.as_deref(),
                Some("Mail (via nsurlsessiond)")
            );
            let (rows, _) = findings(&a);
            assert!(
                rows[0].detail.ends_with("(client: Chat Helper)"),
                "{}",
                rows[0].detail
            );
            assert_eq!(rows[0].connections[0]["process"], "Chat Helper");
            let s = summary(&a);
            assert_eq!(
                s.clients_holding_pq_back[0].process.as_deref(),
                Some("Chat Helper")
            );
            assert!(
                s.lines()[1].starts_with("- Chat Helper, likely"),
                "{}",
                s.lines()[1]
            );
        }
        // An index past the blocks, a truncated option: no name, no panic.
        let bad: Vec<_> = frames
            .iter()
            .map(|(f, _, _)| (f.clone(), Some(9), None))
            .collect();
        let a = scan_bytes(&pktap_pcapng(&bad, &["X"], false)).unwrap();
        assert!(a.conns.iter().all(|c| c.process.is_none()));
        let file = pktap_pcapng(&frames, &["Chat Helper", "nsurlsessiond", "Mail"], false);
        for n in (0..file.len()).step_by(5) {
            let _ = scan_bytes(&file[..n]);
        }
    }

    #[test]
    fn local_peers_on_dynamic_ports_share_a_row() {
        let ch = client_hello("", &[P256], &[P256]);
        let mut s = [0u8; 16];
        s[0] = 0xfe;
        s[1] = 0x80;
        s[15] = 1;
        let mut d = s;
        d[15] = 2;
        let l3 = L3::V6(s, d);
        let mut frames = Vec::new();
        for p in 0..3u16 {
            // conn_frames sends to port 443; rewrite it to a dynamic port.
            let port = 57000 + p;
            let mut fs = conn_frames(
                l3,
                60000 + p,
                &ch,
                &server_hello_tls12(0xc02f, Some(P256)),
                1,
            );
            for f in &mut fs {
                let t = 14 + 40;
                for off in [t, t + 2] {
                    if f[off..off + 2] == 443u16.to_be_bytes() {
                        f[off..off + 2].copy_from_slice(&port.to_be_bytes());
                    }
                }
            }
            frames.extend(fs);
        }
        let a = scan_bytes(&pcap_le(&frames, 1)).unwrap();
        let (rows, _) = findings(&a);
        assert_eq!(rows.len(), 1, "{rows:#?}");
        assert_eq!(rows[0].layer, "tls fe80::2 (dynamic ports)");
        assert_eq!(summary(&a).local_network[0].connections, 3);
    }
}
