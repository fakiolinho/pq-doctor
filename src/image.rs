//! `pq-doctor image`: audit a container image without running it.
//!
//! The image comes as a `docker save` archive (Docker or OCI layout, plain
//! or gzip-compressed), an OCI layout directory, stdin, or a reference the
//! local Docker daemon has (`docker image save`, streamed). `docker
//! --no-exec` feeds `docker export` of a running container through the same
//! code as a single layer.
//!
//! Layers (tar, gzip or zstd) are read as streams, in memory, and never
//! extracted: each entry's path is normalised (no `..`, nothing absolute),
//! whiteouts are applied, and only a few files are kept (os-release, package
//! databases, Java `release` and `java.security` files) or scanned for version strings (TLS
//! libraries and ELF executables). Limits stop archive bombs: decompressed
//! bytes, entries, path lengths, kept bytes. Nothing in the image is run.
//!
//! The verdicts are the host audit's, from versions: the same TLS library
//! thresholds (`version::tls_lib`), the same Go threshold, the same Java
//! one. Every judged row is inferred.

use std::cell::Cell;
use std::collections::{BTreeMap, HashMap};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value;

use crate::report::{Finding, Item, Status};

/// Limits against archive bombs and runaway inputs.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Bytes read from the archive itself (the outer tar, or a flat export).
    pub archive: u64,
    /// Decompressed bytes of every layer together.
    pub layers: u64,
    /// Tar entries across every layer.
    pub entries: u64,
    /// A path or link name (GNU long names, PAX records).
    pub name: u64,
    /// A PAX extended header.
    pub pax: u64,
    /// A file kept in memory (os-release, package databases).
    pub keep_file: u64,
    /// Every kept file together.
    pub keep_total: u64,
    /// A JSON blob of the archive (manifest, index, config).
    pub json: u64,
    /// A file scanned for version strings; bigger ones are skipped.
    pub scan_file: u64,
}

pub const LIMITS: Limits = Limits {
    archive: 64 << 30,
    layers: 32 << 30,
    entries: 4_000_000,
    name: 64 << 10,
    pax: 1 << 20,
    keep_file: 64 << 20,
    keep_total: 256 << 20,
    json: 16 << 20,
    scan_file: 1 << 30,
};

/// A byte budget shared by readers; reading past it is an error.
struct Budget {
    used: Cell<u64>,
    cap: u64,
    what: &'static str,
}

impl Budget {
    fn new(cap: u64, what: &'static str) -> Budget {
        Budget {
            used: Cell::new(0),
            cap,
            what,
        }
    }
}

/// A reader that counts against a [`Budget`].
struct Capped<'a, R> {
    inner: R,
    budget: &'a Budget,
}

impl<R: Read> Read for Capped<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        let used = self.budget.used.get() + n as u64;
        if used > self.budget.cap {
            return Err(std::io::Error::other(format!(
                "refused: more than {} of {}; pq-doctor stops there (an archive bomb, or an unusually large image)",
                bytes(self.budget.cap),
                self.budget.what
            )));
        }
        self.budget.used.set(used);
        Ok(n)
    }
}

fn bytes(n: u64) -> String {
    if n >= 1 << 30 {
        format!("{} GiB", n >> 30)
    } else if n >= 1 << 20 {
        format!("{} MiB", n >> 20)
    } else {
        format!("{} KiB", n >> 10)
    }
}

/// A path inside an image, normalised: no leading `/` or `./`, no `.`
/// parts. `None` for anything with `..` (it could point outside the root).
pub fn clean_path(p: &str) -> Option<String> {
    let mut parts = Vec::new();
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." => return None,
            x => parts.push(x),
        }
    }
    Some(parts.join("/"))
}

// --------------------------------------------------------------------------
// Tar

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    Hardlink,
    Other,
}

#[derive(Debug)]
struct Header {
    path: String,
    kind: Kind,
    size: u64,
    mode: u32,
    link: String,
}

/// A minimal tar reader (ustar, GNU long names, PAX): headers and entry
/// bodies from a stream, with every length checked against the limits.
struct Tar<R> {
    r: R,
    /// Bytes of the current entry not read yet, and its padding.
    left: u64,
    pad: u64,
    limits: Limits,
}

fn octal(field: &[u8]) -> Option<u64> {
    // GNU base-256 for big values.
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        let mut v: u64 = u64::from(field[0] & 0x7f);
        for b in &field[1..] {
            v = v.checked_mul(256)?.checked_add(u64::from(*b))?;
        }
        return Some(v);
    }
    let s: String = field
        .iter()
        .take_while(|b| **b != 0)
        .map(|b| *b as char)
        .collect();
    let s = s.trim();
    if s.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(s, 8).ok()
}

fn cstr(field: &[u8]) -> String {
    let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

/// Is this 512-byte block a tar header (its checksum adds up)?
fn is_tar_header(b: &[u8]) -> bool {
    if b.len() < 512 || b.iter().all(|x| *x == 0) {
        return false;
    }
    let Some(want) = octal(&b[148..156]) else {
        return false;
    };
    let sum: u64 = b[..512]
        .iter()
        .enumerate()
        .map(|(i, x)| {
            if (148..156).contains(&i) {
                32
            } else {
                u64::from(*x)
            }
        })
        .sum();
    sum == want
}

impl<R: Read> Tar<R> {
    fn new(r: R, limits: Limits) -> Self {
        Tar {
            r,
            left: 0,
            pad: 0,
            limits,
        }
    }

    fn skip(&mut self, mut n: u64) -> std::io::Result<()> {
        let mut buf = [0u8; 8192];
        while n > 0 {
            let want = n.min(buf.len() as u64) as usize;
            let got = self.r.read(&mut buf[..want])?;
            if got == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            n -= got as u64;
        }
        Ok(())
    }

    /// Read the rest of the current entry into memory (at most `cap` bytes).
    fn body(&mut self, size: u64, cap: u64, what: &str) -> Result<Vec<u8>> {
        if size > cap {
            bail!("refused: a {what} of {size} bytes in a tar entry (at most {cap})");
        }
        let len = usize::try_from(size).context("tar entry too large for this platform")?;
        let mut v = vec![0u8; len];
        self.r.read_exact(&mut v).context("truncated tar entry")?;
        self.left = 0;
        Ok(v)
    }

    fn next(&mut self) -> Result<Option<Header>> {
        let skip = self
            .left
            .checked_add(self.pad)
            .context("tar entry size overflow")?;
        self.skip(skip).context("truncated tar entry")?;
        self.left = 0;
        self.pad = 0;
        let mut long_name: Option<String> = None;
        let mut long_link: Option<String> = None;
        let mut pax_path: Option<String> = None;
        let mut pax_link: Option<String> = None;
        let mut pax_size: Option<u64> = None;
        loop {
            let mut block = [0u8; 512];
            match read_full(&mut self.r, &mut block)? {
                0 => return Ok(None),
                512 => {}
                _ => bail!("truncated tar header"),
            }
            if block.iter().all(|b| *b == 0) {
                return Ok(None);
            }
            if !is_tar_header(&block) {
                bail!("not a tar archive (bad header checksum)");
            }
            let size = octal(&block[124..136]).context("bad tar size field")?;
            let pad = (512 - size % 512) % 512;
            let typ = block[156];
            match typ {
                b'L' | b'K' => {
                    let v = self.body(size, self.limits.name, "long name")?;
                    self.skip(pad)?;
                    let s = cstr(&v);
                    if typ == b'L' {
                        long_name = Some(s);
                    } else {
                        long_link = Some(s);
                    }
                    continue;
                }
                b'x' => {
                    let v = self.body(size, self.limits.pax, "PAX header")?;
                    self.skip(pad)?;
                    for (k, val) in pax_records(&v) {
                        match k.as_str() {
                            "path" => pax_path = Some(val),
                            "linkpath" => pax_link = Some(val),
                            "size" => pax_size = val.parse().ok(),
                            _ => {}
                        }
                    }
                    continue;
                }
                b'g' => {
                    let skip = size.checked_add(pad).context("tar header size overflow")?;
                    self.skip(skip)?;
                    continue;
                }
                _ => {}
            }
            let ustar = &block[257..263] == b"ustar\0";
            let mut name = cstr(&block[0..100]);
            if ustar {
                let prefix = cstr(&block[345..500]);
                if !prefix.is_empty() {
                    name = format!("{prefix}/{name}");
                }
            }
            let path = pax_path.or(long_name).unwrap_or(name);
            let link = pax_link
                .or(long_link)
                .unwrap_or_else(|| cstr(&block[157..257]));
            let size = pax_size.unwrap_or(size);
            let kind = match typ {
                b'0' | 0 | b'7' => Kind::File,
                b'1' => Kind::Hardlink,
                b'2' => Kind::Symlink,
                b'5' => Kind::Dir,
                _ => Kind::Other,
            };
            if path.len() as u64 > self.limits.name || link.len() as u64 > self.limits.name {
                bail!(
                    "refused: a tar entry name longer than {} bytes",
                    self.limits.name
                );
            }
            self.left = size;
            self.pad = (512 - size % 512) % 512;
            return Ok(Some(Header {
                path,
                kind,
                size,
                mode: octal(&block[100..108]).unwrap_or(0) as u32,
                link,
            }));
        }
    }

    /// The current entry's body, as a reader (what's left is skipped at the
    /// next header).
    fn entry(&mut self) -> Entry<'_, R> {
        Entry { tar: self }
    }
}

struct Entry<'a, R> {
    tar: &'a mut Tar<R>,
}

impl<R: Read> Read for Entry<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.tar.left == 0 {
            return Ok(0);
        }
        let want = buf.len().min(self.tar.left.min(usize::MAX as u64) as usize);
        let n = self.tar.r.read(&mut buf[..want])?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        self.tar.left -= n as u64;
        Ok(n)
    }
}

/// A stream with bytes read ahead put back in front.
type Peeked<R> = std::io::Chain<std::io::Cursor<Vec<u8>>, R>;

/// The first `n` bytes of a stream (fewer if it ends), and the stream with
/// them put back in front.
fn peek<R: Read>(mut r: R, n: usize) -> Result<(Vec<u8>, Peeked<R>)> {
    let mut head = vec![0u8; n];
    let got = read_full(&mut r, &mut head)?;
    head.truncate(got);
    Ok((head.clone(), std::io::Cursor::new(head).chain(r)))
}

fn read_full(r: &mut impl Read, buf: &mut [u8]) -> Result<usize> {
    let mut got = 0;
    while got < buf.len() {
        match r.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(got)
}

/// `<len> <key>=<value>\n` records of a PAX header.
fn pax_records(b: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = b;
    while !rest.is_empty() {
        let Some(sp) = rest.iter().position(|c| *c == b' ') else {
            break;
        };
        let Some(len) = std::str::from_utf8(&rest[..sp])
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
        else {
            break;
        };
        if len <= sp || len > rest.len() {
            break;
        }
        let rec = &rest[sp + 1..len];
        let rec = rec.strip_suffix(b"\n").unwrap_or(rec);
        if let Some(eq) = rec.iter().position(|c| *c == b'=') {
            out.push((
                String::from_utf8_lossy(&rec[..eq]).into_owned(),
                String::from_utf8_lossy(&rec[eq + 1..]).into_owned(),
            ));
        }
        rest = &rest[len..];
    }
    out
}

// --------------------------------------------------------------------------
// Scanning file contents for versions

/// What a file's bytes say about it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Facts {
    pub elf: bool,
    /// "OpenSSL 3.0.13 30 Jan 2024", "LibreSSL 3.9.2": the TLS library it
    /// carries (a libcrypto, or a binary with OpenSSL linked in).
    pub tls: Option<String>,
    /// The Go toolchain that built it.
    pub go: Option<(u32, u32)>,
    /// A Node.js binary's version, from its release URL.
    pub node: Option<String>,
    /// It names libssl/libcrypto as a shared library (DT_NEEDED): it uses
    /// the image's system OpenSSL, and a version string in it is only the
    /// headers it was built with.
    pub links_tls: bool,
    /// It carries TLS code (cipher-suite names, TLS 1.3 key-schedule
    /// labels), not only a version string: a TLS library is linked in.
    pub tls_code: bool,
    /// Bigger than the scan limit: not scanned.
    pub too_big: bool,
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let first = *needle.first()?;
    let mut at = 0;
    while at + needle.len() <= hay.len() {
        let i = hay[at..=hay.len() - needle.len()]
            .iter()
            .position(|b| *b == first)?;
        let p = at + i;
        if &hay[p..p + needle.len()] == needle {
            return Some(p);
        }
        at = p + 1;
    }
    None
}

/// A version-like run after a TLS library's name: "OpenSSL 3.0.13 30 Jan
/// 2024" (dated: `OPENSSL_VERSION_TEXT`) or "OpenSSL 3.0.13".
fn tls_text_at(b: &[u8]) -> Option<(String, bool)> {
    let s: String = b
        .iter()
        .take(64)
        .take_while(|c| c.is_ascii_graphic() || **c == b' ')
        .map(|c| *c as char)
        .collect();
    let mut words = s.split(' ');
    let lib = words.next()?;
    let ver = words.next()?;
    let mut parts = ver.split('.');
    let ok = parts
        .next()
        .is_some_and(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()))
        && parts
            .next()
            .is_some_and(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()))
        && parts.next().is_some_and(|p| {
            p.bytes().next().is_some_and(|c| c.is_ascii_digit())
                && p.bytes().all(|c| c.is_ascii_alphanumeric())
        });
    if !ok {
        return None;
    }
    let rest: Vec<&str> = words.take(3).collect();
    let dated = rest.len() == 3
        && rest[0].len() <= 2
        && rest[0].bytes().all(|c| c.is_ascii_digit())
        && rest[1].len() == 3
        && rest[2].len() == 4
        && rest[2].bytes().all(|c| c.is_ascii_digit());
    let text = if dated {
        format!("{lib} {ver} {} {} {}", rest[0], rest[1], rest[2])
    } else {
        format!("{lib} {ver}")
    };
    Some((text, dated))
}

/// Streams a file's bytes and picks out [`Facts`].
#[derive(Default)]
struct Scanner {
    facts: Facts,
    started: bool,
    carry: Vec<u8>,
    /// An undated TLS string, used if no dated one turns up.
    undated: Option<String>,
    /// Bytes from Go's build-info magic on, until there are enough.
    go_capture: Option<Vec<u8>>,
}

const GO_MAGIC: &[u8] = b"\xff Go buildinf:";
const GO_WINDOW: usize = 65_536;
const CARRY: usize = 128;

impl Scanner {
    /// Feed the next chunk. False once there's nothing more to learn.
    fn feed(&mut self, chunk: &[u8]) -> bool {
        if !self.started {
            self.started = true;
            self.facts.elf = chunk.starts_with(b"\x7fELF");
            if !self.facts.elf {
                return false;
            }
        }
        if let Some(cap) = &mut self.go_capture {
            let need = GO_WINDOW - cap.len();
            cap.extend_from_slice(&chunk[..chunk.len().min(need)]);
            if cap.len() >= GO_WINDOW {
                self.finish_go();
            }
        }
        let mut buf = std::mem::take(&mut self.carry);
        buf.extend_from_slice(chunk);
        let tail_from = buf.len().saturating_sub(CARRY);
        self.tls_search(&buf, tail_from);
        if self.facts.go.is_none() && self.go_capture.is_none() {
            if let Some(p) = find(&buf, GO_MAGIC) {
                let mut cap = buf[p..].to_vec();
                cap.truncate(GO_WINDOW);
                self.go_capture = Some(cap);
                if self
                    .go_capture
                    .as_ref()
                    .is_some_and(|c| c.len() >= GO_WINDOW)
                {
                    self.finish_go();
                }
            }
        }
        if !self.facts.links_tls {
            self.facts.links_tls =
                find(&buf, b"libcrypto.so").is_some() || find(&buf, b"libssl.so").is_some();
        }
        if !self.facts.tls_code {
            self.facts.tls_code = find(&buf, b"ECDHE-RSA-AES128-GCM-SHA256").is_some()
                || find(&buf, b"s hs traffic").is_some();
        }
        if self.facts.node.is_none() {
            let needle = b"nodejs.org/download/release/v";
            if let Some(p) = find(&buf, needle) {
                let v: String = buf[p + needle.len()..]
                    .iter()
                    .take(16)
                    .take_while(|c| c.is_ascii_digit() || **c == b'.')
                    .map(|c| *c as char)
                    .collect();
                if v.contains('.') && !v.ends_with('.') {
                    self.facts.node = Some(v);
                }
            }
        }
        self.carry = buf[tail_from..].to_vec();
        true
    }

    /// Look for a TLS library's version text in `buf`. Matches starting at
    /// `tail_from` or later without 64 bytes after them come round again
    /// in the next buffer; pass `buf.len()` at the end of the file.
    fn tls_search(&mut self, buf: &[u8], tail_from: usize) {
        if self.facts.tls.is_some() {
            return;
        }
        for name in [&b"OpenSSL "[..], b"LibreSSL "] {
            let mut at = 0;
            while let Some(i) = find(&buf[at..], name) {
                let p = at + i;
                at = p + 1;
                if p >= tail_from && p + 64 > buf.len() {
                    break;
                }
                if let Some((text, dated)) = tls_text_at(&buf[p..]) {
                    if dated {
                        self.facts.tls = Some(text);
                        return;
                    }
                    self.undated.get_or_insert(text);
                }
            }
        }
    }

    fn finish_go(&mut self) {
        if let Some(cap) = self.go_capture.take() {
            self.facts.go = crate::workstation::go_version(&cap);
        }
    }

    fn done(mut self) -> Facts {
        self.finish_go();
        if self.facts.elf {
            let carry = std::mem::take(&mut self.carry);
            self.tls_search(&carry, carry.len());
        }
        if self.facts.tls.is_none() {
            self.facts.tls = self.undated.take();
        }
        self.facts
    }
}

fn scan(r: &mut impl Read) -> Result<Facts> {
    let mut s = Scanner::default();
    let mut buf = vec![0u8; 256 << 10];
    let mut more = true;
    loop {
        let n = read_full(r, &mut buf)?;
        if n == 0 {
            break;
        }
        if more {
            more = s.feed(&buf[..n]);
        }
    }
    Ok(s.done())
}

// --------------------------------------------------------------------------
// Layers

/// A file in the image's filesystem view.
#[derive(Debug, Clone)]
pub struct FileRec {
    pub kind: Kind,
    pub size: u64,
    pub mode: u32,
    pub link: Option<String>,
    pub content: Option<Arc<Vec<u8>>>,
    pub facts: Facts,
}

#[derive(Debug)]
enum Op {
    Put(String, FileRec),
    Whiteout(String),
    Opaque(String),
}

#[derive(Debug, Default)]
pub struct Layer {
    ops: Vec<Op>,
}

/// What reading an image noticed, for the notes under the table.
#[derive(Debug, Default)]
pub struct Stats {
    pub layers: usize,
    pub entries: u64,
    /// Entries skipped for a `..` in their path.
    pub unsafe_paths: u64,
    /// Files too big to scan.
    pub too_big: u64,
    kept: u64,
}

/// Files whose content is kept, and how much of each at most.
fn keep(path: &str) -> bool {
    matches!(
        path,
        "etc/os-release"
            | "usr/lib/os-release"
            | "var/lib/dpkg/status"
            | "lib/apk/db/installed"
            | "usr/lib/apk/db/installed"
    ) || path.starts_with("var/lib/dpkg/status.d/")
        || (path.ends_with("/release") && is_java_home(path.trim_end_matches("/release")))
        || path.ends_with("/security/java.security")
        // Includes and distro symlink targets: anything under a Java
        // `security/` directory (in a runtime or /etc/java-*).
        || (path.contains("/security/")
            && (is_java_home(security_home(path)) || path.starts_with("etc/java-")))
        || path.ends_with("/php/main/php_version.h")
}

/// The runtime home of a `<home>/conf/security/...` or
/// `<home>/lib/security/...` path.
fn security_home(path: &str) -> &str {
    if let Some((home, _)) = path.split_once("/conf/security/") {
        home
    } else if let Some((home, _)) = path.split_once("/lib/security/") {
        home
    } else {
        path
    }
}

fn is_java_home(dir: &str) -> bool {
    let d = dir.to_ascii_lowercase();
    d.contains("jvm") || d.contains("java") || d.contains("jdk") || d.contains("jre")
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn is_tls_lib(path: &str) -> bool {
    let b = basename(path);
    b.starts_with("libcrypto.so")
        || b.starts_with("libssl.so")
        || b.starts_with("libcrypto-")
        || b.starts_with("libssl-")
}

/// Should this file's bytes be scanned? TLS libraries and executables.
fn scan_it(path: &str, mode: u32) -> bool {
    is_tls_lib(path) || mode & 0o111 != 0
}

fn read_layer<R: Read>(
    r: R,
    limits: Limits,
    layer_budget: &Budget,
    stats: &mut Stats,
) -> Result<Layer> {
    let (head, br) = peek(r, 4)?;
    let br = BufReader::with_capacity(64 << 10, br);
    let stream: Box<dyn Read + '_> = if head.starts_with(&[0x1f, 0x8b]) {
        Box::new(flate2::read::MultiGzDecoder::new(br))
    } else if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Box::new(
            ruzstd::decoding::StreamingDecoder::new(br).map_err(|e| anyhow!("zstd layer: {e}"))?,
        )
    } else {
        Box::new(br)
    };
    let mut tar = Tar::new(
        Capped {
            inner: stream,
            budget: layer_budget,
        },
        limits,
    );
    let mut layer = Layer::default();
    // Earlier entries of this layer, for hard links.
    let mut seen: HashMap<String, usize> = HashMap::new();
    stats.layers += 1;
    while let Some(h) = tar.next()? {
        stats.entries += 1;
        if stats.entries > limits.entries {
            bail!(
                "refused: more than {} entries in the image's layers",
                limits.entries
            );
        }
        let Some(path) = clean_path(&h.path) else {
            stats.unsafe_paths += 1;
            continue;
        };
        if path.is_empty() {
            continue;
        }
        let base = basename(&path);
        if base == ".wh..wh..opq" {
            let dir = path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
            layer.ops.push(Op::Opaque(dir.to_string()));
            continue;
        }
        if let Some(name) = base.strip_prefix(".wh.") {
            let target = match path.rsplit_once('/') {
                Some((d, _)) => format!("{d}/{name}"),
                None => name.to_string(),
            };
            layer.ops.push(Op::Whiteout(target));
            continue;
        }
        let mut rec = FileRec {
            kind: h.kind,
            size: h.size,
            mode: h.mode,
            link: None,
            content: None,
            facts: Facts::default(),
        };
        match h.kind {
            Kind::Symlink => rec.link = Some(h.link.clone()),
            Kind::Hardlink => {
                // The target came earlier in this layer: same bytes.
                if let Some(target) = clean_path(&h.link) {
                    if let Some(Op::Put(_, t)) = seen.get(&target).and_then(|i| layer.ops.get(*i)) {
                        rec.content = t.content.clone();
                        rec.facts = t.facts.clone();
                        rec.size = t.size;
                        rec.mode = t.mode;
                    }
                    rec.link = Some(target);
                }
            }
            Kind::File => {
                if keep(&path) {
                    if h.size > limits.keep_file || stats.kept + h.size > limits.keep_total {
                        bail!(
                            "refused: /{path} is {} bytes; pq-doctor keeps at most {} per file and {} in all",
                            h.size,
                            bytes(limits.keep_file),
                            bytes(limits.keep_total)
                        );
                    }
                    let v = tar.body(h.size, limits.keep_file, "file")?;
                    stats.kept += h.size;
                    rec.content = Some(Arc::new(v));
                } else if scan_it(&path, h.mode) {
                    if h.size > limits.scan_file {
                        stats.too_big += 1;
                        rec.facts.too_big = true;
                    } else {
                        rec.facts = scan(&mut tar.entry())?;
                    }
                }
            }
            Kind::Dir | Kind::Other => {}
        }
        seen.insert(path.clone(), layer.ops.len());
        layer.ops.push(Op::Put(path, rec));
    }
    Ok(layer)
}

/// The filesystem the layers add up to: path → file.
pub type Fs = BTreeMap<String, FileRec>;

fn remove_tree(fs: &mut Fs, path: &str, keep_root: bool) {
    if !keep_root {
        fs.remove(path);
    }
    let prefix = if path.is_empty() {
        String::new()
    } else {
        format!("{path}/")
    };
    let doomed: Vec<String> = fs
        .range(prefix.clone()..)
        .take_while(|(k, _)| k.starts_with(&prefix))
        .map(|(k, _)| k.clone())
        .collect();
    for k in doomed {
        fs.remove(&k);
    }
}

/// Apply the layers in order, lowest first: whiteouts and opaque
/// directories hide what the layers below have, then the layer's own
/// entries go on top.
pub fn merge(layers: Vec<Layer>) -> Fs {
    let mut fs = Fs::new();
    for layer in layers {
        for op in &layer.ops {
            match op {
                Op::Whiteout(p) => remove_tree(&mut fs, p, false),
                Op::Opaque(d) => remove_tree(&mut fs, d, true),
                Op::Put(..) => {}
            }
        }
        for op in layer.ops {
            if let Op::Put(p, rec) = op {
                if rec.kind != Kind::Dir {
                    // A file over a lower directory hides what was in it.
                    remove_tree(&mut fs, &p, true);
                }
                fs.insert(p, rec);
            }
        }
    }
    fs
}

/// Follow symlinks inside the image (never on this machine), at most 16.
pub fn resolve<'a>(fs: &'a Fs, path: &str) -> Option<(String, &'a FileRec)> {
    let clean = clean_path(path)?;
    // Component worklist: symlinks are expanded even in a parent directory,
    // which is how distro JDKs link conf/security to /etc/java-*.
    let mut todo: Vec<String> = clean
        .split('/')
        .filter(|c| !c.is_empty())
        .map(str::to_string)
        .collect();
    let mut done: Vec<String> = Vec::new();
    let mut steps = 0usize;
    let mut i = 0;
    while i < todo.len() {
        steps += 1;
        if steps > 64 {
            return None;
        }
        let part = todo[i].as_str();
        if part == "." {
            i += 1;
            continue;
        }
        if part == ".." {
            done.pop();
            i += 1;
            continue;
        }
        done.push(part.to_string());
        let cur = done.join("/");
        // Directories are often not stored as entries; only a symlink or a
        // file in a parent position matters here.
        let Some(rec) = fs.get(&cur) else {
            i += 1;
            continue;
        };
        if matches!(rec.kind, Kind::Symlink) {
            let target = rec.link.as_deref()?;
            done.pop();
            let mut next: Vec<String> = if target.starts_with('/') {
                Vec::new()
            } else {
                done.clone()
            };
            next.extend(
                target
                    .split('/')
                    .filter(|c| !c.is_empty())
                    .map(str::to_string),
            );
            next.extend(todo[i + 1..].iter().cloned());
            todo = next;
            done.clear();
            i = 0;
            continue;
        }
        if i + 1 < todo.len() && rec.kind == Kind::File {
            // A file with components after it is not a directory.
            return None;
        }
        i += 1;
    }
    let p = done.join("/");
    let rec = fs.get(&p)?;
    if matches!(rec.kind, Kind::Symlink) {
        return None;
    }
    Some((p, rec))
}

fn content<'a>(fs: &'a Fs, path: &str) -> Option<&'a [u8]> {
    resolve(fs, path).and_then(|(_, r)| r.content.as_deref().map(Vec::as_slice))
}

// --------------------------------------------------------------------------
// Archives

/// What the archive says about the image.
#[derive(Debug, Default, Clone)]
pub struct Meta {
    /// `RepoTags[0]` of a `docker save`, or the OCI ref name annotation.
    pub name: Option<String>,
    /// The config blob's digest: the image id.
    pub id: Option<String>,
    /// More than one image in the archive: only the first is read.
    pub more_images: usize,
}

/// Layer paths (inside the archive) in order, from `manifest.json`
/// (`docker save`) or `index.json` (OCI layout).
fn layer_order(json: &HashMap<String, Vec<u8>>) -> Result<(Vec<String>, Meta)> {
    let parse = |p: &str| -> Option<Value> { serde_json::from_slice(json.get(p)?).ok() };
    if let Some(m) = parse("manifest.json") {
        let list = m.as_array().context("manifest.json is not a list")?;
        let first = list.first().context("manifest.json lists no image")?;
        let layers = first
            .get("Layers")
            .and_then(Value::as_array)
            .context("manifest.json has no Layers")?
            .iter()
            .filter_map(Value::as_str)
            .map(|s| {
                clean_path(s).with_context(|| format!("manifest.json: unsafe layer path {s:?}"))
            })
            .collect::<Result<Vec<_>>>()?;
        let name = first
            .get("RepoTags")
            .and_then(Value::as_array)
            .and_then(|t| t.first())
            .and_then(Value::as_str)
            .map(str::to_string);
        let id = first.get("Config").and_then(Value::as_str).map(|c| {
            let hex = basename(c).trim_end_matches(".json");
            format!("sha256:{hex}")
        });
        return Ok((
            layers,
            Meta {
                name,
                id,
                more_images: list.len() - 1,
            },
        ));
    }
    let index = parse("index.json").context(
        "no manifest.json or index.json: not a `docker save` archive or an OCI image layout",
    )?;
    let mut meta = Meta::default();
    let manifest = oci_manifest(&index, json, &mut meta, 0)?;
    let layers = manifest
        .get("layers")
        .and_then(Value::as_array)
        .context("OCI manifest has no layers")?
        .iter()
        .map(|l| blob_path(l.get("digest").and_then(Value::as_str).unwrap_or("")))
        .collect::<Result<Vec<_>>>()?;
    meta.id = manifest
        .pointer("/config/digest")
        .and_then(Value::as_str)
        .map(str::to_string);
    Ok((layers, meta))
}

/// `sha256:<hex>` → `blobs/sha256/<hex>`.
fn blob_path(digest: &str) -> Result<String> {
    let (alg, hex) = digest
        .split_once(':')
        .with_context(|| format!("bad digest {digest:?}"))?;
    if alg.is_empty()
        || hex.is_empty()
        || !alg.bytes().all(|c| c.is_ascii_alphanumeric())
        || !hex.bytes().all(|c| c.is_ascii_hexdigit())
    {
        bail!("bad digest {digest:?}");
    }
    Ok(format!("blobs/{alg}/{hex}"))
}

/// The image manifest an OCI index points at (through nested indexes): the
/// first whose blob is in the archive.
fn oci_manifest(
    index: &Value,
    json: &HashMap<String, Vec<u8>>,
    meta: &mut Meta,
    depth: u8,
) -> Result<Value> {
    if depth > 4 {
        bail!("OCI index nested too deep");
    }
    let manifests = index
        .get("manifests")
        .and_then(Value::as_array)
        .context("OCI index has no manifests")?;
    let mut found = Vec::new();
    for m in manifests {
        let Some(digest) = m.get("digest").and_then(Value::as_str) else {
            continue;
        };
        let Some(blob) = json.get(&blob_path(digest)?) else {
            continue;
        };
        let Ok(v) = serde_json::from_slice::<Value>(blob) else {
            continue;
        };
        if meta.name.is_none() {
            meta.name = m
                .pointer("/annotations/io.containerd.image.name")
                .or_else(|| m.pointer("/annotations/org.opencontainers.image.ref.name"))
                .and_then(Value::as_str)
                .filter(|n| n.contains(':') || n.contains('/'))
                .map(str::to_string);
        }
        found.push(v);
    }
    let mut first = None;
    for v in found {
        let v = if v.get("manifests").is_some() {
            match oci_manifest(&v, json, meta, depth + 1) {
                Ok(m) => m,
                Err(_) => continue,
            }
        } else if v.get("layers").is_some() {
            v
        } else {
            continue;
        };
        if first.is_none() {
            first = Some(v);
        } else {
            meta.more_images += 1;
        }
    }
    first.context("the OCI index points at no image manifest in the archive")
}

/// An image as read: its filesystem, what the archive says, and the notes.
#[derive(Debug)]
pub struct Image {
    pub fs: Fs,
    pub meta: Meta,
    pub stats: Stats,
}

/// A `docker save` / OCI archive from a stream. Blobs come in any order, so
/// each is read as it passes (layers into their file lists, small JSON
/// kept) and the manifest puts them in order at the end.
pub fn read_archive<R: Read>(r: R, limits: Limits) -> Result<Image> {
    let outer = Budget::new(limits.archive, "archive");
    let layer_budget = Budget::new(limits.layers, "decompressed layers");
    let (head, br) = peek(
        Capped {
            inner: r,
            budget: &outer,
        },
        2,
    )?;
    let br = BufReader::with_capacity(64 << 10, br);
    // `docker save | gzip`: the whole archive compressed.
    let gz = head.starts_with(&[0x1f, 0x8b]);
    let decompressed = Budget::new(limits.archive, "decompressed archive");
    let r: Box<dyn Read + '_> = if gz {
        Box::new(Capped {
            inner: flate2::read::MultiGzDecoder::new(br),
            budget: &decompressed,
        })
    } else {
        Box::new(br)
    };
    let mut tar = Tar::new(r, limits);
    let mut stats = Stats::default();
    let mut json: HashMap<String, Vec<u8>> = HashMap::new();
    let mut json_bytes = 0u64;
    const MAX_JSON_TOTAL: u64 = 64 << 20;
    let mut layers: HashMap<String, Layer> = HashMap::new();
    let mut entries = 0u64;
    while let Some(h) = tar.next().context("reading the image archive")? {
        entries += 1;
        if entries > limits.entries {
            bail!(
                "refused: more than {} entries in the archive",
                limits.entries
            );
        }
        let Some(path) = clean_path(&h.path) else {
            stats.unsafe_paths += 1;
            continue;
        };
        if h.kind != Kind::File || h.size == 0 {
            continue;
        }
        let (head, mut e) = peek(tar.entry(), 512)?;
        let layer_like = head.starts_with(&[0x1f, 0x8b])
            || head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd])
            || is_tar_header(&head)
            || (h.size >= 1024 && head.len() == 512 && head.iter().all(|b| *b == 0));
        if layer_like {
            let layer = read_layer(&mut e, limits, &layer_budget, &mut stats)
                .with_context(|| format!("reading layer {path}"))?;
            // Whatever is left after the tar's end blocks.
            std::io::copy(&mut e, &mut std::io::sink())?;
            layers.insert(path, layer);
        } else if h.size <= limits.json {
            if json_bytes + h.size > MAX_JSON_TOTAL {
                bail!(
                    "refused: more than {} of JSON metadata in the archive",
                    bytes(MAX_JSON_TOTAL)
                );
            }
            let mut v = Vec::with_capacity(h.size as usize);
            e.read_to_end(&mut v)?;
            json_bytes += v.len() as u64;
            json.insert(path, v);
        }
    }
    let (order, meta) = layer_order(&json)?;
    let mut ordered = Vec::new();
    for p in &order {
        // An empty layer can be stored as an empty tar (all zeros).
        let layer = layers
            .remove(p)
            .or_else(|| json.contains_key(p).then(Layer::default))
            .with_context(|| {
                format!("layer {p} is listed in the manifest but not in the archive")
            })?;
        ordered.push(layer);
    }
    Ok(Image {
        fs: merge(ordered),
        meta,
        stats,
    })
}

/// An OCI layout or `docker save` output unpacked into a directory: only
/// files the manifest names are read, and only inside `dir`.
pub fn read_dir(dir: &Path, limits: Limits) -> Result<Image> {
    let layer_budget = Budget::new(limits.layers, "decompressed layers");
    let canon_dir = std::fs::canonicalize(dir).context("reading the image directory")?;
    let safe_path = |rel: &str| -> Result<Option<PathBuf>> {
        let p = dir.join(rel);
        let canon = match std::fs::canonicalize(&p) {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if !canon.starts_with(&canon_dir) {
            bail!("{rel}: path escapes the image directory");
        }
        let meta = std::fs::metadata(&canon)?;
        if !meta.is_file() {
            return Ok(None);
        }
        Ok(Some(canon))
    };
    let read_small = |rel: &str| -> Result<Option<Vec<u8>>> {
        let Some(canon) = safe_path(rel)? else {
            return Ok(None);
        };
        let meta = std::fs::metadata(&canon)?;
        if meta.len() > limits.json {
            return Ok(None);
        }
        let file = std::fs::File::open(&canon)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.len() > limits.json {
            return Ok(None);
        }
        let mut v = Vec::new();
        file.take(limits.json + 1).read_to_end(&mut v)?;
        if v.len() as u64 > limits.json {
            return Ok(None);
        }
        Ok(Some(v))
    };
    let mut json = HashMap::new();
    for name in ["manifest.json", "index.json"] {
        if let Some(v) = read_small(name)? {
            json.insert(name.to_string(), v);
        }
    }
    // OCI: the index's manifests (and nested indexes) are blobs.
    if !json.contains_key("manifest.json") {
        let mut todo: Vec<Value> = json
            .get("index.json")
            .and_then(|v| serde_json::from_slice(v).ok())
            .into_iter()
            .collect();
        let mut rounds = 0;
        while let Some(v) = todo.pop() {
            rounds += 1;
            if rounds > 64 {
                break;
            }
            for m in v
                .get("manifests")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[])
            {
                let Some(d) = m.get("digest").and_then(Value::as_str) else {
                    continue;
                };
                let p = blob_path(d)?;
                if let Some(b) = read_small(&p)? {
                    if let Ok(inner) = serde_json::from_slice::<Value>(&b) {
                        if inner.get("manifests").is_some() {
                            todo.push(inner);
                        }
                    }
                    json.insert(p, b);
                }
            }
        }
    }
    let (order, meta) = layer_order(&json)?;
    let mut stats = Stats::default();
    let mut layers = Vec::new();
    for p in &order {
        let canon = safe_path(p)?.ok_or_else(|| {
            anyhow::anyhow!(
                "layer {p} is listed but can't be read as a regular file inside the layout"
            )
        })?;
        let f = std::fs::File::open(&canon)
            .with_context(|| format!("layer {p} is listed but can't be read"))?;
        let meta = f.metadata()?;
        if !meta.is_file() {
            bail!("layer {p} is not a regular file");
        }
        layers.push(
            read_layer(f, limits, &layer_budget, &mut stats)
                .with_context(|| format!("reading layer {p}"))?,
        );
    }
    Ok(Image {
        fs: merge(layers),
        meta,
        stats,
    })
}

/// A flat filesystem tar (`docker export`): one layer.
pub fn read_flat<R: Read>(r: R, limits: Limits) -> Result<Image> {
    let budget = Budget::new(limits.layers, "exported filesystem");
    let mut stats = Stats::default();
    let layer = read_layer(r, limits, &budget, &mut stats)?;
    Ok(Image {
        fs: merge(vec![layer]),
        meta: Meta::default(),
        stats,
    })
}

// --------------------------------------------------------------------------
// Where the image comes from

/// What `pq-doctor image` was given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    Stdin,
    File(PathBuf),
    Dir(PathBuf),
    /// A reference the local Docker daemon has.
    Daemon(String),
}

impl Source {
    pub fn parse(arg: &str) -> Result<Source> {
        if arg == "-" {
            return Ok(Source::Stdin);
        }
        let p = Path::new(arg);
        if p.is_dir() {
            return Ok(Source::Dir(p.to_path_buf()));
        }
        if p.exists() {
            return Ok(Source::File(p.to_path_buf()));
        }
        let looks_like_file = arg.starts_with('/')
            || arg.starts_with("./")
            || arg.starts_with("../")
            || arg.starts_with('~')
            || [".tar", ".tar.gz", ".tgz", ".tar.zst"]
                .iter()
                .any(|e| arg.ends_with(e));
        if looks_like_file {
            bail!("{arg}: no such file or directory");
        }
        if arg.starts_with('-')
            || arg.is_empty()
            || arg.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            bail!("{arg:?} is not an image reference");
        }
        Ok(Source::Daemon(arg.to_string()))
    }

    /// The default asset: the reference, or what the archive names.
    pub fn asset(&self, meta: &Meta) -> Option<String> {
        match self {
            Source::Daemon(r) => Some(r.clone()),
            Source::File(p) | Source::Dir(p) => meta
                .name
                .clone()
                .or_else(|| meta.id.clone())
                .or_else(|| p.file_name().map(|n| n.to_string_lossy().into_owned())),
            Source::Stdin => meta.name.clone().or_else(|| meta.id.clone()),
        }
    }
}

/// Run `docker` with these arguments; its stdout as a stream. The child is
/// waited for by [`DockerStream::finish`].
pub struct DockerStream {
    child: std::process::Child,
    what: String,
}

impl DockerStream {
    pub fn start(args: &[&str]) -> Result<DockerStream> {
        Self::start_with("docker", args)
    }

    /// The same with another engine's CLI (`podman`, `nerdctl`), whose
    /// `export` and `save` write the same tar streams.
    pub fn start_with(program: &str, args: &[&str]) -> Result<DockerStream> {
        let child = std::process::Command::new(program)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .with_context(|| format!("running `{program}` (is it installed and on PATH?)"))?;
        let mut what = vec![program];
        what.extend(args.iter().take(2).copied());
        Ok(DockerStream {
            child,
            what: what.join(" "),
        })
    }

    pub fn stdout(&mut self) -> impl Read + '_ {
        self.child.stdout.as_mut().expect("piped stdout")
    }

    /// Wait for docker; an error with its stderr if it failed. `read` is the
    /// result of reading its output, which a docker failure explains better.
    pub fn finish<T>(mut self, read: Result<T>) -> Result<T> {
        // Stop reading: a refused archive leaves docker blocked on the pipe.
        drop(self.child.stdout.take());
        let mut err = String::new();
        if read.is_err() {
            let _ = self.child.kill();
        }
        if let Some(mut e) = self.child.stderr.take() {
            let _ = e.read_to_string(&mut err);
        }
        let status = self.child.wait()?;
        match read {
            Ok(v) if status.success() => Ok(v),
            Ok(_) => bail!("{}: {}", self.what, err.trim()),
            Err(e) if !status.success() && !err.trim().is_empty() => {
                bail!("{}: {} ({e:#})", self.what, err.trim())
            }
            Err(e) => Err(e),
        }
    }
}

fn docker_out(args: &[&str]) -> Result<String> {
    let out = std::process::Command::new("docker")
        .args(args)
        .output()
        .context("running `docker` (is the Docker CLI installed and on PATH?)")?;
    if !out.status.success() {
        bail!(
            "docker {}: {}",
            args.iter().take(2).copied().collect::<Vec<_>>().join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Read the image the arguments name.
pub fn load(src: &Source, online: bool, limits: Limits) -> Result<Image> {
    match src {
        Source::Stdin => read_archive(std::io::stdin().lock(), limits)
            .context("reading an image archive from stdin"),
        Source::File(p) => {
            let f = std::fs::File::open(p).with_context(|| format!("reading {}", p.display()))?;
            read_archive(f, limits).with_context(|| format!("reading {}", p.display()))
        }
        Source::Dir(p) => read_dir(p, limits).with_context(|| format!("reading {}", p.display())),
        Source::Daemon(r) => {
            crate::docker::check_daemon()?;
            if docker_out(&["image", "inspect", "--format", "{{.Id}}", r]).is_err() {
                if !online {
                    bail!(
                        "{r} is not on this machine's Docker daemon, and pq-doctor doesn't pull without --online: \
                         run `docker pull {r}` first, add --online, or pass a `docker save` archive"
                    );
                }
                let registry = crate::plan::registry_of(r);
                let (host, port) = match registry.rsplit_once(':') {
                    Some((h, p)) if p.parse::<u16>().is_ok() => (h, p.parse().unwrap_or(443)),
                    _ => (registry.as_str(), 443),
                };
                crate::net::gate().allow(host, port, crate::net::Why::Pull)?;
                docker_out(&["pull", "--quiet", r])?;
            }
            let mut s = DockerStream::start(&["image", "save", r])?;
            let read = read_archive(s.stdout(), limits);
            s.finish(read)
                .with_context(|| format!("reading {r} from the Docker daemon"))
        }
    }
}

// --------------------------------------------------------------------------
// Rows

/// Library directories: a TLS library there is the image's system one.
fn in_system_lib(path: &str) -> bool {
    let dir = path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    [
        "lib",
        "lib64",
        "usr/lib",
        "usr/lib64",
        "usr/local/lib",
        "usr/local/lib64",
    ]
    .iter()
    .any(|l| {
        dir == *l
            || dir
                .strip_prefix(l)
                .is_some_and(|r| r.starts_with('/') && !r[1..].contains('/'))
    })
}

/// `Package: x` / `Version: y` stanzas (dpkg status, status.d files).
pub fn dpkg_packages(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for stanza in text.split("\n\n") {
        let mut name = None;
        let mut version = None;
        let mut installed = true;
        for line in stanza.lines() {
            if let Some(v) = line.strip_prefix("Package:") {
                name = Some(v.trim().to_string());
            } else if let Some(v) = line.strip_prefix("Version:") {
                version = Some(v.trim().to_string());
            } else if let Some(v) = line.strip_prefix("Status:") {
                installed = v.trim().ends_with(" installed");
            }
        }
        if let (Some(n), Some(v), true) = (name, version, installed) {
            out.insert(n, v);
        }
    }
    out
}

/// `P:` / `V:` stanzas of apk's installed database.
pub fn apk_packages(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for stanza in text.split("\n\n") {
        let get = |k: &str| {
            stanza
                .lines()
                .find_map(|l| l.strip_prefix(k))
                .map(|v| v.trim().to_string())
        };
        if let (Some(n), Some(v)) = (get("P:"), get("V:")) {
            out.insert(n, v);
        }
    }
    out
}

/// The upstream part of a package version: `1:3.0.15-1~deb12u1` → `3.0.15`.
fn upstream(v: &str) -> &str {
    let v = v.split_once(':').map(|(_, r)| r).unwrap_or(v);
    v.split(['-', '~', '+']).next().unwrap_or(v)
}

/// The image's installed packages, and which database they came from.
fn packages(fs: &Fs) -> (BTreeMap<String, String>, Option<&'static str>) {
    let mut pkgs = BTreeMap::new();
    let mut db = None;
    if let Some(t) = content(fs, "var/lib/dpkg/status") {
        pkgs.extend(dpkg_packages(&String::from_utf8_lossy(t)));
        db = Some("dpkg");
    }
    for (p, rec) in fs.range("var/lib/dpkg/status.d/".to_string()..) {
        if !p.starts_with("var/lib/dpkg/status.d/") {
            break;
        }
        if let Some(c) = &rec.content {
            pkgs.extend(dpkg_packages(&String::from_utf8_lossy(c)));
            db = Some("dpkg");
        }
    }
    for p in ["lib/apk/db/installed", "usr/lib/apk/db/installed"] {
        if let Some(t) = content(fs, p) {
            pkgs.extend(apk_packages(&String::from_utf8_lossy(t)));
            db = Some("apk");
        }
    }
    (pkgs, db)
}

fn has_rpm_db(fs: &Fs) -> bool {
    [
        "var/lib/rpm/rpmdb.sqlite",
        "var/lib/rpm/Packages",
        "usr/lib/sysimage/rpm/rpmdb.sqlite",
    ]
    .iter()
    .any(|p| fs.contains_key(*p))
}

/// Make a version-based verdict say so.
fn inferred(mut f: Finding) -> Finding {
    if !f.inferred() && f.status != Status::Info {
        f.detail.push_str(" (inferred)");
    }
    f
}

/// Executables called `name` (or `name` + a version, e.g. python3.12),
/// resolved, deduplicated by the file they point at.
fn executables(fs: &Fs, matches: impl Fn(&str) -> bool) -> Vec<(String, &FileRec)> {
    let mut out: Vec<(String, &FileRec)> = Vec::new();
    for p in fs.keys() {
        let base = basename(p);
        if !matches(base) || !p.contains("bin/") {
            continue;
        }
        let Some((real, r)) = resolve(fs, p) else {
            continue;
        };
        if r.kind != Kind::File || !r.facts.elf {
            continue;
        }
        if !out.iter().any(|(q, _)| *q == real) {
            out.push((real, r));
        }
    }
    out
}

/// `python3.12` → `3.12`.
fn version_suffix<'a>(base: &'a str, name: &str) -> Option<&'a str> {
    let v = base.strip_prefix(name)?;
    (v.contains('.') && v.bytes().all(|c| c.is_ascii_digit() || c == b'.')).then_some(v)
}

/// The rows for an image: its OS, TLS libraries, runtimes and Go binaries,
/// judged from their versions. Paths are as in the image (`/usr/...`).
pub fn findings(img: &Image) -> (Vec<Finding>, String) {
    let fs = &img.fs;
    let mut rows = Vec::new();
    let mut notes: Vec<String> = Vec::new();

    let os_text = content(fs, "etc/os-release").or_else(|| content(fs, "usr/lib/os-release"));
    let os = os_text.map(|t| crate::identity::os_release_name(&String::from_utf8_lossy(t)));
    rows.push(
        Finding::new(
            "Image OS",
            Status::Info,
            match &os {
                Some(o) => format!("{o} (from /etc/os-release)"),
                None => {
                    "no /etc/os-release: a scratch or distroless image, or a single binary".into()
                }
            },
        )
        .with_check("image"),
    );

    let (pkgs, db) = packages(fs);

    // TLS libraries, by version.
    let mut libs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut other_libs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (p, rec) in fs {
        if rec.kind == Kind::File && is_tls_lib(p) {
            if let Some(t) = &rec.facts.tls {
                let to = if in_system_lib(p) {
                    &mut libs
                } else {
                    &mut other_libs
                };
                to.entry(t.clone()).or_default().push(format!("/{p}"));
            }
        }
    }
    let pkg_tls = [
        "libssl3t64",
        "libssl3",
        "libcrypto3",
        "libssl1.1",
        "libcrypto1.1",
        "libssl1.0.2",
        "libssl1.0.0",
        "openssl",
    ]
    .iter()
    .find_map(|n| pkgs.get(*n).map(|v| (*n, v.clone())));
    let mut system_tls: Option<String> = None;
    for (text, paths) in &libs {
        system_tls.get_or_insert_with(|| text.clone());
        let mut f = crate::host::outbound_finding("System OpenSSL", Some(text), None)
            .with_check("system-openssl");
        f.detail = format!("{}; {}", f.detail, paths.join(", "));
        if let Some((n, v)) = &pkg_tls {
            f.items.push(Item {
                name: format!("package {n}"),
                status: None,
                detail: format!("{v} ({})", db.unwrap_or("package database")),
            });
        }
        f.items.extend(paths.iter().map(|p| Item {
            name: p.clone(),
            status: None,
            detail: text.clone(),
        }));
        rows.push(inferred(f));
    }
    if libs.is_empty() {
        if let Some((n, v)) = &pkg_tls {
            let text = format!("OpenSSL {}", upstream(v));
            system_tls = Some(text.clone());
            let mut f = crate::host::outbound_finding("System OpenSSL", Some(&text), None)
                .with_check("system-openssl");
            f.detail = format!("{}; package {n} {v}", f.detail);
            rows.push(inferred(f));
        }
    }
    for (text, paths) in &other_libs {
        let layer = format!("OpenSSL ({})", paths[0]);
        let mut f = crate::host::outbound_finding(&layer, Some(text), None).with_check("image");
        if paths.len() > 1 {
            f.items = paths
                .iter()
                .map(|p| Item {
                    name: p.clone(),
                    status: None,
                    detail: text.clone(),
                })
                .collect();
        }
        rows.push(inferred(f));
    }
    let any_tls = system_tls
        .clone()
        .or_else(|| other_libs.keys().next().cloned());
    if any_tls.is_none() {
        let mut why = "no OpenSSL library (libssl/libcrypto) in the image".to_string();
        if has_rpm_db(fs) {
            why.push_str(
                "; its RPM database isn't read (Berkeley DB / SQLite), so packages can't be listed",
            );
        }
        rows.push(Finding::new("TLS library", Status::Info, why).with_check("image"));
    }

    // Runtimes: judged by the TLS library they use.
    let lib_text = any_tls.as_deref();
    let runtime_row = |layer: &str, what: String, own: Option<&str>| -> Finding {
        let text = own.or(lib_text);
        let mut f = crate::host::outbound_finding(layer, text, None);
        f.detail = format!("{what}: {}", f.detail);
        inferred(f)
    };
    for (p, rec) in executables(fs, |b| b == "node" || b == "nodejs") {
        let v = rec
            .facts
            .node
            .clone()
            .or_else(|| pkgs.get("nodejs").map(|v| upstream(v).to_string()));
        let what = match &v {
            Some(v) => format!("Node.js {v} at /{p}"),
            None => format!("Node.js at /{p}"),
        };
        // Official builds carry their own OpenSSL; distro ones link the system's.
        let own = rec.facts.tls.as_deref().filter(|_| !rec.facts.links_tls);
        rows.push(runtime_row("Node.js outbound", what, own));
    }
    let pythons = executables(fs, |b| {
        version_suffix(b, "python").is_some() || b == "python3" || b == "python"
    });
    if let Some((p, _)) = pythons
        .iter()
        .max_by_key(|(p, _)| version_key(version_suffix(basename(p), "python").unwrap_or("")))
    {
        let v = version_suffix(basename(p), "python");
        let what = match v {
            Some(v) => format!("Python {v} at /{p}"),
            None => format!("Python at /{p}"),
        };
        rows.push(runtime_row("Python outbound", what, None));
    }
    if let Some((p, _)) =
        executables(fs, |b| b == "ruby" || version_suffix(b, "ruby").is_some()).first()
    {
        let v = version_suffix(basename(p), "ruby")
            .map(str::to_string)
            .or_else(|| {
                fs.keys()
                    .find_map(|k| basename(k).strip_prefix("libruby.so.").map(str::to_string))
            });
        let what = match v {
            Some(v) => format!("Ruby {v} at /{p}"),
            None => format!("Ruby at /{p}"),
        };
        rows.push(runtime_row("Ruby outbound", what, None));
    }
    if let Some((p, _)) =
        executables(fs, |b| b == "php" || version_suffix(b, "php").is_some()).first()
    {
        let header = fs
            .iter()
            .find(|(k, _)| k.ends_with("/php/main/php_version.h"))
            .and_then(|(_, r)| r.content.as_deref())
            .and_then(|c| {
                let t = String::from_utf8_lossy(c);
                t.lines()
                    .find_map(|l| l.strip_prefix("#define PHP_VERSION \""))
                    .map(|v| v.trim_end_matches('"').to_string())
            });
        let v = header.or_else(|| version_suffix(basename(p), "php").map(str::to_string));
        let what = match v {
            Some(v) => format!("PHP {v} at /{p}"),
            None => format!("PHP at /{p}"),
        };
        rows.push(runtime_row("PHP outbound", what, None));
    }
    if let Some((p, _)) = executables(fs, |b| b == "curl").first() {
        rows.push(runtime_row("curl outbound", format!("curl at /{p}"), None));
    }
    for p in fs.keys() {
        if !(p.ends_with("/release") && is_java_home(p.trim_end_matches("/release"))) {
            continue;
        }
        let home = p.trim_end_matches("/release");
        // Image paths always use `/`; Path::join uses `\` on Windows.
        let key = |q: &Path| q.to_string_lossy().replace('\\', "/");
        let read = |q: &Path| {
            resolve(fs, &key(q))
                .and_then(|(_, r)| r.content.as_deref())
                .map(|c| String::from_utf8_lossy(c).into_owned())
        };
        // A present symlink (even one whose target we did not retain) is
        // "present but unreadable", not absent.
        let present = |q: &Path| {
            let k = key(q);
            fs.contains_key(&k) || resolve(fs, &k).is_some()
        };
        let is_symlink = |q: &Path| {
            let k = key(q);
            fs.get(&k).map(|r| r.kind == Kind::Symlink).unwrap_or(false)
        };
        let real = |q: &Path| {
            let k = key(q);
            resolve(fs, &k)
                .map(|(p, _)| PathBuf::from(p))
                .unwrap_or_else(|| q.to_path_buf())
        };
        let Some(mut rt) =
            crate::java::Runtime::at_home_with(Path::new(home), read, present, is_symlink, real)
        else {
            continue;
        };
        rt.home = PathBuf::from(format!("/{home}"));
        let (status, detail) = rt.judge();
        rows.push(inferred(
            Finding::new("Java (JSSE)", status, detail).with_check("java"),
        ));
    }

    // Go binaries and other executables with a TLS stack linked in.
    let mut go: BTreeMap<String, (String, (u32, u32))> = BTreeMap::new();
    let mut embedded: BTreeMap<String, (String, String)> = BTreeMap::new();
    for (p, rec) in fs {
        if rec.kind != Kind::File || !rec.facts.elf {
            continue;
        }
        let base = basename(p).to_string();
        if let Some(v) = rec.facts.go {
            go.entry(base).or_insert((p.clone(), v));
        } else if let Some(t) = &rec.facts.tls {
            if rec.facts.tls_code
                && !rec.facts.links_tls
                && !is_tls_lib(p)
                && base != "node"
                && base != "nodejs"
            {
                embedded.entry(base).or_insert((p.clone(), t.clone()));
            }
        }
    }
    for (base, (p, v)) in go {
        let mut f = crate::workstation::go_finding(format!("{base} (Go binary)"), v);
        f.detail = format!("{}; /{p}", f.detail);
        rows.push(inferred(f));
    }
    for (base, (p, t)) in embedded {
        let layer = format!("{base} (OpenSSL linked in)");
        let mut f = crate::host::outbound_finding(&layer, Some(&t), None).with_check("image");
        f.detail = format!("{}; /{p}", f.detail);
        rows.push(inferred(f));
    }

    notes.push(
        "Image rows are inferred from the files in its layers (library version strings, package databases, build info); nothing in the image was run.".into(),
    );
    if img.meta.more_images > 0 {
        notes.push(format!(
            "The archive holds {} more image(s); only the first was read.",
            img.meta.more_images
        ));
    }
    if img.stats.unsafe_paths > 0 {
        notes.push(format!(
            "Skipped {} entr{} with `..` in the path.",
            img.stats.unsafe_paths,
            if img.stats.unsafe_paths == 1 {
                "y"
            } else {
                "ies"
            }
        ));
    }
    if img.stats.too_big > 0 {
        notes.push(format!(
            "{} file(s) over {} were not scanned for versions.",
            img.stats.too_big,
            bytes(LIMITS.scan_file)
        ));
    }
    (rows, notes.join("\n"))
}

/// The OS the image is built on, for the fix plan ("rebuild on ...").
pub fn os(img: &Image) -> crate::heal::Os {
    let inner = content(&img.fs, "etc/os-release")
        .or_else(|| content(&img.fs, "usr/lib/os-release"))
        .map(|t| crate::heal::Os::from_os_release(&String::from_utf8_lossy(t)))
        .unwrap_or_else(|| crate::heal::Os::Other("unknown".into()));
    crate::heal::Os::Container(Box::new(inner))
}

fn version_key(v: &str) -> Vec<u64> {
    v.split('.').filter_map(|p| p.parse().ok()).collect()
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A tar builder for tests: ustar headers, GNU long names.
    #[derive(Default)]
    pub struct TarBuilder {
        pub out: Vec<u8>,
    }

    fn header(name: &str, size: u64, typ: u8, mode: u32, link: &str) -> [u8; 512] {
        let mut h = [0u8; 512];
        let n = name.as_bytes();
        h[..n.len().min(100)].copy_from_slice(&n[..n.len().min(100)]);
        h[100..107].copy_from_slice(format!("{mode:07o}").as_bytes());
        h[108..115].copy_from_slice(b"0000000");
        h[116..123].copy_from_slice(b"0000000");
        h[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
        h[136..147].copy_from_slice(b"00000000000");
        h[156] = typ;
        let l = link.as_bytes();
        h[157..157 + l.len().min(100)].copy_from_slice(&l[..l.len().min(100)]);
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
        h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        h
    }

    impl TarBuilder {
        fn raw(&mut self, name: &str, data: &[u8], typ: u8, mode: u32, link: &str) -> &mut Self {
            if name.len() > 100 {
                let mut long = name.as_bytes().to_vec();
                long.push(0);
                self.raw("././@LongLink", &long, b'L', 0o644, "");
            }
            self.out
                .extend_from_slice(&header(name, data.len() as u64, typ, mode, link));
            self.out.extend_from_slice(data);
            let pad = (512 - data.len() % 512) % 512;
            self.out.extend(std::iter::repeat_n(0u8, pad));
            self
        }
        pub fn file(&mut self, name: &str, data: &[u8]) -> &mut Self {
            self.raw(name, data, b'0', 0o644, "")
        }
        pub fn exe(&mut self, name: &str, data: &[u8]) -> &mut Self {
            self.raw(name, data, b'0', 0o755, "")
        }
        pub fn dir(&mut self, name: &str) -> &mut Self {
            self.raw(name, b"", b'5', 0o755, "")
        }
        pub fn symlink(&mut self, name: &str, target: &str) -> &mut Self {
            self.raw(name, b"", b'2', 0o777, target)
        }
        pub fn finish(&mut self) -> Vec<u8> {
            let mut v = std::mem::take(&mut self.out);
            v.extend([0u8; 1024]);
            v
        }
    }

    pub fn gzip(b: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(b).unwrap();
        gz.finish().unwrap()
    }

    pub fn elf_with(strings: &[&[u8]]) -> Vec<u8> {
        let mut v = b"\x7fELF\x02\x01\x01".to_vec();
        v.extend([0u8; 300]);
        for s in strings {
            v.extend_from_slice(s);
            v.extend([0u8; 40]);
        }
        v
    }

    /// A `docker save`-style archive: manifest.json, a config, layers.
    pub fn docker_save(layers: &[Vec<u8>], tag: &str) -> Vec<u8> {
        let mut t = TarBuilder::default();
        let names: Vec<String> = (0..layers.len())
            .map(|i| format!("blobs/sha256/{:064x}", i + 1))
            .collect();
        for (n, l) in names.iter().zip(layers) {
            t.file(n, l);
        }
        let manifest = serde_json::json!([{
            "Config": format!("blobs/sha256/{:064x}", 0xc0ff),
            "RepoTags": [tag],
            "Layers": names,
        }]);
        t.file(
            &format!("blobs/sha256/{:064x}", 0xc0ff),
            b"{\"architecture\":\"amd64\"}",
        );
        // The manifest last, as newer Docker writes it.
        t.file("manifest.json", manifest.to_string().as_bytes());
        t.finish()
    }

    pub const OS_RELEASE: &[u8] =
        b"PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nID=debian\n";

    pub fn sample_layers() -> Vec<Vec<u8>> {
        let base = TarBuilder::default()
            .dir("etc")
            .file("etc/os-release", OS_RELEASE)
            .file(
                "usr/lib/x86_64-linux-gnu/libcrypto.so.3",
                &elf_with(&[b"OpenSSL 3.0.15 3 Sep 2024", b"OpenSSL 1.1.1 or newer"]),
            )
            .symlink("usr/lib/x86_64-linux-gnu/libssl.so.3.link", "libcrypto.so.3")
            .file(
                "var/lib/dpkg/status",
                b"Package: libssl3\nStatus: install ok installed\nVersion: 3.0.15-1~deb12u1\n\nPackage: gone\nStatus: deinstall ok config-files\nVersion: 1\n",
            )
            .exe("usr/bin/python3.11", &elf_with(&[b"Python"]))
            .symlink("usr/bin/python3", "python3.11")
            .exe("usr/local/bin/old-tool", &elf_with(&[b"\xff Go buildinf:\x08\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x08go1.21.5"]))
            .file("secret/leftover.txt", b"x")
            .finish();
        let top = TarBuilder::default()
            .exe(
                "usr/local/bin/node",
                &elf_with(&[b"https://nodejs.org/download/release/v22.12.0/", b"OpenSSL 3.5.4 30 Sep 2025"]),
            )
            .exe("usr/bin/openssl", &elf_with(&[b"libssl.so.3", b"OpenSSL 3.0.15 3 Sep 2024"]))
            .exe("app/static-tool", &elf_with(&[b"OpenSSL 1.1.1w 11 Sep 2023", b"ECDHE-RSA-AES128-GCM-SHA256"]))
            .exe("usr/bin/some_config", &elf_with(&[b"OpenSSL 3.0.15 3 Sep 2024"]))
            .exe("app/server", &elf_with(&[b"\xff Go buildinf:\x08\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x08go1.24.1"]))
            .file("secret/.wh.leftover.txt", b"")
            .file("usr/local/bin/.wh.old-tool", b"")
            .finish();
        vec![base, gzip(&top)]
    }

    #[test]
    fn java_images_are_judged_by_java_security() {
        let layer = TarBuilder::default()
            .file("opt/app/jre/release", b"JAVA_VERSION=\"27\"\n")
            .file(
                "opt/app/jre/conf/security/java.security",
                b"jdk.tls.namedGroups = X25519\n",
            )
            .file("opt/other/jre/release", b"JAVA_VERSION=\"27\"\n")
            .file("opt/legacy/jre/release", b"JAVA_VERSION=\"1.8.0_402\"\n")
            .file(
                "opt/legacy/jre/lib/security/java.security",
                b"security.provider.1=BC\nsecurity.provider.2=SunJSSE\n",
            )
            .file(
                "etc/java-17-openjdk/security/java.security",
                b"include extra.security\n",
            )
            .file(
                "etc/java-17-openjdk/security/extra.security",
                b"jdk.tls.namedGroups = X25519,secp256r1\n",
            )
            .symlink(
                "opt/symlink/jre/conf/security/java.security",
                "/etc/java-17-openjdk/security/java.security",
            )
            .file("opt/symlink/jre/release", b"JAVA_VERSION=\"27\"\n")
            .symlink(
                "opt/symlinkdir/jre/conf/security",
                "/etc/java-17-openjdk/security",
            )
            .file("opt/symlinkdir/jre/release", b"JAVA_VERSION=\"27\"\n")
            .file("opt/missing/jre/release", b"JAVA_VERSION=\"27\"\n")
            .file(
                "opt/missing/jre/conf/security/java.security",
                b"include gone.security\n",
            )
            .symlink(
                "opt/dangling/jre/conf/security",
                "/etc/java-missing/security",
            )
            .file("opt/dangling/jre/release", b"JAVA_VERSION=\"27\"\n")
            .finish();
        let archive = docker_save(&[layer], "java:test");
        let img = read_archive(&archive[..], LIMITS).unwrap();
        let (rows, _) = findings(&img);
        let java: Vec<_> = rows.iter().filter(|f| f.layer == "Java (JSSE)").collect();
        assert_eq!(java.len(), 7, "{java:#?}");
        assert!(java.iter().all(|f| f.check == "java"), "{java:#?}");
        let at = |f: &&Finding, p: &str| f.detail.replace('\\', "/").contains(p);
        assert!(
            java.iter().any(|f| f.status == Status::NotPq
                && at(f, "/opt/app/jre")
                && f.detail.contains("X25519")),
            "{java:#?}"
        );
        assert!(
            java.iter()
                .any(|f| f.status == Status::Pq && at(f, "/opt/other/jre")),
            "{java:#?}"
        );
        assert!(
            java.iter().any(|f| f.status == Status::Unknown
                && at(f, "/opt/legacy/jre")
                && f.detail.contains("Bouncy Castle")),
            "{java:#?}"
        );
        // A symlink into /etc/java-* is followed and its target read.
        assert!(
            java.iter().any(|f| f.status == Status::NotPq
                && at(f, "/opt/symlink/jre")
                && f.detail.contains("X25519")),
            "{java:#?}"
        );
        // A symlinked conf/security directory resolves to the same target.
        assert!(
            java.iter().any(|f| f.status == Status::NotPq
                && at(f, "/opt/symlinkdir/jre")
                && f.detail.contains("X25519")),
            "{java:#?}"
        );
        // A symlinked security directory whose target is gone is unknown,
        // never the JDK 27 default.
        assert!(
            java.iter().any(|f| f.status == Status::Unknown
                && at(f, "/opt/dangling/jre")
                && f.detail.contains("could not be read")),
            "{java:#?}"
        );
        // A missing include is unknown, never the JDK 27 default.
        assert!(
            java.iter().any(|f| f.status == Status::Unknown
                && at(f, "/opt/missing/jre")
                && f.detail.contains("could not be read")),
            "{java:#?}"
        );
    }

    #[test]
    fn reads_a_docker_save_archive() {
        let archive = docker_save(&sample_layers(), "shop/api:1.4");
        let img = read_archive(&archive[..], LIMITS).unwrap();
        assert_eq!(img.meta.name.as_deref(), Some("shop/api:1.4"));
        assert!(img.fs.contains_key("etc/os-release"));
        // Whiteouts applied.
        assert!(!img.fs.contains_key("secret/leftover.txt"));
        assert!(!img.fs.contains_key("usr/local/bin/old-tool"));
        let (rows, notes) = findings(&img);
        let get = |l: &str| {
            rows.iter()
                .find(|f| f.layer == l)
                .unwrap_or_else(|| panic!("{l}: {rows:#?}"))
        };
        assert!(get("Image OS").detail.starts_with("Debian GNU/Linux 12"));
        let ssl = get("System OpenSSL");
        assert_eq!(ssl.status, Status::NotPq);
        assert!(
            ssl.detail.contains("OpenSSL 3.0.15") && ssl.inferred(),
            "{}",
            ssl.detail
        );
        assert_eq!(ssl.check, "system-openssl");
        assert!(ssl.items.iter().any(|i| i.name == "package libssl3"));
        let node = get("Node.js outbound");
        assert_eq!(node.status, Status::Pq);
        assert!(
            node.detail.contains("Node.js 22.12.0") && node.detail.contains("3.5.4"),
            "{}",
            node.detail
        );
        assert_eq!(node.check, "outbound-node");
        let py = get("Python outbound");
        assert_eq!(py.status, Status::NotPq);
        assert!(py.detail.contains("Python 3.11") && py.inferred());
        let go = get("server (Go binary)");
        assert_eq!(go.status, Status::Pq);
        assert!(go.detail.contains("/app/server"));
        assert!(rows.iter().all(|f| !f.layer.contains("old-tool")));
        // A binary with OpenSSL linked in has a row; one using the system library doesn't.
        let st = get("static-tool (OpenSSL linked in)");
        assert_eq!(st.status, Status::NotPq);
        assert!(
            rows.iter().all(|f| !f.layer.starts_with("openssl")),
            "{rows:#?}"
        );
        // A version string alone (a config tool) isn't a TLS library.
        assert!(
            rows.iter().all(|f| !f.layer.starts_with("some_config")),
            "{rows:#?}"
        );
        assert!(
            rows.iter()
                .all(|f| f.status == Status::Info || f.inferred()),
            "{rows:#?}"
        );
        assert!(notes.contains("nothing in the image was run"));
        assert_eq!(
            Source::File("x.tar".into()).asset(&img.meta).as_deref(),
            Some("shop/api:1.4")
        );
    }

    #[test]
    fn whole_archive_gzipped_and_zstd_layers() {
        // A zstd frame of a tiny layer, made with `zstd`: a raw block holding
        // a tar with etc/os-release would need an encoder; ruzstd's own
        // encoder writes one.
        let layer = TarBuilder::default()
            .file(
                "etc/os-release",
                b"NAME=\"Alpine Linux\"\nVERSION_ID=3.20.3\nID=alpine\n",
            )
            .finish();
        let z = ruzstd::encoding::compress_to_vec(
            &layer[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        assert!(z.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]));
        let archive = gzip(&docker_save(&[z], "alpine:3.20"));
        let img = read_archive(&archive[..], LIMITS).unwrap();
        let (rows, _) = findings(&img);
        assert!(
            rows[0].detail.starts_with("Alpine Linux 3.20.3"),
            "{:?}",
            rows[0]
        );
        assert!(rows.iter().any(|f| f.layer == "TLS library"));
    }

    #[test]
    fn oci_layout_and_opaque_dirs() {
        let l1 = TarBuilder::default()
            .file("etc/ssl/a.so", b"x")
            .file(
                "usr/lib/libssl.so.3",
                &elf_with(&[b"OpenSSL 3.0.2 15 Mar 2022"]),
            )
            .finish();
        let l2 = TarBuilder::default()
            .file("etc/ssl/.wh..wh..opq", b"")
            .file("etc/ssl/b.so", b"y")
            .file(
                "usr/lib/libssl.so.3",
                &elf_with(&[b"OpenSSL 3.5.1 1 Jul 2025"]),
            )
            .finish();
        let mut t = TarBuilder::default();
        let d1 = format!("{:064x}", 1);
        let d2 = format!("{:064x}", 2);
        let dm = format!("{:064x}", 3);
        t.file("oci-layout", b"{\"imageLayoutVersion\":\"1.0.0\"}");
        t.file(&format!("blobs/sha256/{d1}"), &gzip(&l1));
        t.file(&format!("blobs/sha256/{d2}"), &l2);
        let manifest = serde_json::json!({"config": {"digest": format!("sha256:{:064x}", 9)},
            "layers": [{"digest": format!("sha256:{d1}")}, {"digest": format!("sha256:{d2}")}]});
        t.file(
            &format!("blobs/sha256/{dm}"),
            manifest.to_string().as_bytes(),
        );
        let index = serde_json::json!({"manifests": [{"digest": format!("sha256:{dm}"),
            "annotations": {"io.containerd.image.name": "registry.internal/app:2"}}]});
        t.file("index.json", index.to_string().as_bytes());
        let img = read_archive(&t.finish()[..], LIMITS).unwrap();
        assert!(!img.fs.contains_key("etc/ssl/a.so"));
        assert!(img.fs.contains_key("etc/ssl/b.so"));
        assert_eq!(img.meta.name.as_deref(), Some("registry.internal/app:2"));
        let (rows, _) = findings(&img);
        let ssl = rows.iter().find(|f| f.layer == "System OpenSSL").unwrap();
        assert_eq!(ssl.status, Status::Pq, "{}", ssl.detail);
    }

    #[test]
    fn traversal_and_absolute_paths_stay_inside() {
        assert_eq!(
            clean_path("./etc/os-release").as_deref(),
            Some("etc/os-release")
        );
        assert_eq!(clean_path("/etc//x/./y").as_deref(), Some("etc/x/y"));
        assert_eq!(clean_path("../../etc/passwd"), None);
        assert_eq!(clean_path("a/../../b"), None);
        let layer = TarBuilder::default()
            .file("../../etc/os-release", b"ID=evil\n")
            .file("/etc/os-release", OS_RELEASE)
            .symlink("etc/escape", "../../../../etc/shadow")
            .finish();
        let img = read_flat(&layer[..], LIMITS).unwrap();
        assert_eq!(img.stats.unsafe_paths, 1);
        assert!(content(&img.fs, "etc/os-release")
            .unwrap()
            .starts_with(b"PRETTY"));
        // A symlink can't climb out of the root: it resolves inside it.
        assert!(resolve(&img.fs, "etc/escape").is_none());
        // Manifests can't name files outside the archive either.
        let mut t = TarBuilder::default();
        t.file("manifest.json", br#"[{"Layers":["../outside.tar"]}]"#);
        let e = read_archive(&t.finish()[..], LIMITS).unwrap_err();
        assert!(format!("{e:#}").contains("unsafe layer path"), "{e:#}");
        assert!(blob_path("sha256:../../x").is_err());
    }

    #[test]
    fn bombs_are_refused() {
        // Decompressed size: a 4 MiB layer of zeros in a few KiB of gzip.
        let mut big = TarBuilder::default();
        big.file("big.bin", &vec![0u8; 4 << 20]);
        let layer = gzip(&big.finish());
        assert!(layer.len() < 64 << 10);
        let small = Limits {
            layers: 1 << 20,
            ..LIMITS
        };
        let e = read_archive(&docker_save(&[layer], "x:1")[..], small).unwrap_err();
        assert!(
            format!("{e:#}").contains("refused: more than 1 MiB of decompressed layers"),
            "{e:#}"
        );
        // Entry counts.
        let mut many = TarBuilder::default();
        for i in 0..50 {
            many.file(&format!("f{i}"), b"");
        }
        let few = Limits {
            entries: 10,
            ..LIMITS
        };
        let e = read_flat(&many.finish()[..], few).unwrap_err();
        assert!(format!("{e:#}").contains("more than 10 entries"), "{e:#}");
        // A kept file over its cap.
        let mut t = TarBuilder::default();
        t.file("var/lib/dpkg/status", &vec![b'x'; 2048]);
        let tiny = Limits {
            keep_file: 1024,
            ..LIMITS
        };
        assert!(read_flat(&t.finish()[..], tiny).is_err());
        // A long name over its cap.
        let mut t = TarBuilder::default();
        t.file(&"a/".repeat(200), b"");
        let short = Limits {
            name: 128,
            ..LIMITS
        };
        assert!(read_flat(&t.finish()[..], short).is_err());
        // The archive itself.
        let archive = docker_save(&sample_layers(), "x:1");
        let capped = Limits {
            archive: 4096,
            ..LIMITS
        };
        assert!(read_archive(&archive[..], capped).is_err());
        // Garbage and truncation are errors, not panics.
        assert!(read_archive(&b"not a tar at all"[..], LIMITS).is_err());
        let archive = docker_save(&sample_layers(), "x:1");
        assert!(read_archive(&archive[..archive.len() / 2], LIMITS).is_err());
    }

    #[test]
    fn package_databases() {
        let d = dpkg_packages("Package: libssl3t64\nStatus: install ok installed\nVersion: 3.0.13-0ubuntu3.4\n\nPackage: x\nStatus: deinstall ok config-files\nVersion: 1\n");
        assert_eq!(
            d.get("libssl3t64").map(String::as_str),
            Some("3.0.13-0ubuntu3.4")
        );
        assert!(!d.contains_key("x"));
        let a = apk_packages("C:Q1abc\nP:libssl3\nV:3.3.2-r1\n\nP:musl\nV:1.2.5-r0\n");
        assert_eq!(a.get("libssl3").map(String::as_str), Some("3.3.2-r1"));
        assert_eq!(upstream("1:3.0.15-1~deb12u1"), "3.0.15");
        assert_eq!(upstream("3.3.2-r1"), "3.3.2");
        // Distroless: no library string, only status.d; the version decides.
        let layer = TarBuilder::default()
            .file(
                "var/lib/dpkg/status.d/libssl3",
                b"Package: libssl3\nVersion: 3.0.17-1~deb12u2\n",
            )
            .finish();
        let img = read_flat(&layer[..], LIMITS).unwrap();
        let (rows, _) = findings(&img);
        let ssl = rows.iter().find(|f| f.layer == "System OpenSSL").unwrap();
        assert_eq!(ssl.status, Status::NotPq);
        assert!(
            ssl.detail.contains("package libssl3 3.0.17-1~deb12u2"),
            "{}",
            ssl.detail
        );
    }

    #[test]
    fn scanner_finds_strings_across_chunks() {
        let text = b"OpenSSL 3.5.0 8 Apr 2025";
        let mut data = b"\x7fELF".to_vec();
        data.extend(vec![b'a'; (256 << 10) - 10]);
        data.extend_from_slice(text);
        data.extend([0u8; 10]);
        let f = scan(&mut &data[..]).unwrap();
        assert_eq!(f.tls.as_deref(), Some("OpenSSL 3.5.0 8 Apr 2025"));
        // Not ELF: not scanned.
        let f = scan(&mut &b"#!/bin/sh\nOpenSSL 3.5.0 8 Apr 2025"[..]).unwrap();
        assert!(!f.elf && f.tls.is_none());
        // An undated one when there's nothing better; error strings aren't versions.
        let f = scan(&mut &elf_with(&[b"OpenSSL 1.1 or newer", b"OpenSSL 3.2.1"])[..]).unwrap();
        assert_eq!(f.tls.as_deref(), Some("OpenSSL 3.2.1"));
        assert!(!f.links_tls);
        // Linked against the system library: only the headers' version.
        let f = scan(&mut &elf_with(&[b"libssl.so.3", b"OpenSSL 3.0.2 15 Mar 2022"])[..]).unwrap();
        assert!(f.links_tls);
    }
}
