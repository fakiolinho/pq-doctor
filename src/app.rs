//! `app`: which TLS stacks a mobile app ships, read from its package.
//!
//! pq-doctor can't run on a phone, but an app's package says a lot about the
//! TLS it will speak: an Android APK/AAB lists its minimum SDK, carries its
//! native libraries (Flutter's engine, Cronet, a bundled OpenSSL, Go) and its
//! Java/Kotlin HTTP clients (OkHttp, Conscrypt); an iOS IPA or a macOS `.app`
//! states its minimum OS (Apple's system TLS offers ML-KEM from 26) and its
//! App Transport Security exceptions. This module reads those, statically.
//!
//! Packages are untrusted input. APK, AAB and IPA are ZIP files: the reader is
//! hand-written (central directory only, stored and deflate entries), every
//! length is checked, nothing is extracted to disk or executed, and the bytes
//! inflated are capped per entry and in total (zip bombs). Binary XML (AXML),
//! aapt2's protobuf XML and binary/XML property lists are parsed with bounds
//! checks and depth and size limits; nothing panics on garbage.

use std::cell::Cell;
use std::collections::{BTreeSet, HashSet};
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use miniz_oxide::inflate::stream::{inflate, InflateState};
use miniz_oxide::{DataFormat, MZError, MZFlush, MZStatus};

use crate::report::{Finding, Item, Status};
use crate::version::{self, TlsLib};
use crate::workstation;

/// Largest manifest, plist, XML resource or properties file read.
const SMALL_CAP: u64 = 8 << 20;
/// Bytes read from one native library, dex file or executable.
const BINARY_CAP: u64 = 512 << 20;
/// Bytes read (after inflating) from one package in total.
const TOTAL_CAP: u64 = 3 << 30;
/// Most entries accepted in a ZIP central directory or a bundle directory.
const MAX_ENTRIES: usize = 300_000;
/// Largest ZIP central directory accepted.
const MAX_CD: u64 = 128 << 20;
/// Deepest directory walked in an `.app` bundle.
const MAX_DEPTH: usize = 32;
/// XML resources checked for a network security config.
const MAX_XML_SCAN: usize = 4000;
/// Binaries scanned in an Apple bundle.
const MAX_BINARIES: usize = 500;
/// Elements kept from one XML document; nesting depth accepted.
const MAX_ELEMENTS: usize = 200_000;
const MAX_XML_DEPTH: usize = 64;

// ---------------------------------------------------------------------------
// Little helpers

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// Read until `buf` is full or the input ends.
fn fill(r: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// "3.13.7" → [3, 13, 7].
fn ver(s: &str) -> Vec<u32> {
    s.split(['.', '-', '_'])
        .map_while(|p| p.parse().ok())
        .collect()
}

fn ver_at_least(v: &str, min: &[u32]) -> bool {
    let v = ver(v);
    !v.is_empty() && v.as_slice() >= min
}

/// The leading `1.2.3` of a byte string.
fn version_prefix(b: &[u8]) -> String {
    let s: String = b
        .iter()
        .take(32)
        .take_while(|c| c.is_ascii_digit() || **c == b'.')
        .map(|c| *c as char)
        .collect();
    s.trim_end_matches('.').to_string()
}

fn mib(n: u64) -> String {
    format!("{:.1} MiB", n as f64 / (1u64 << 20) as f64)
}

// ---------------------------------------------------------------------------
// The package: a ZIP file (APK, AAB, IPA) or a directory (.app)

enum Src {
    File(PathBuf),
    #[cfg(test)]
    Mem(Vec<u8>),
}

impl Src {
    fn len(&self) -> Result<u64> {
        Ok(match self {
            Src::File(p) => std::fs::metadata(p)?.len(),
            #[cfg(test)]
            Src::Mem(b) => b.len() as u64,
        })
    }

    /// Up to `len` bytes at `off` (fewer at the end of the file).
    fn read_at(&self, off: u64, len: usize) -> Result<Vec<u8>> {
        let mut r = self.range(off, len as u64)?;
        let mut out = vec![0u8; len];
        let n = fill(&mut r, &mut out)?;
        out.truncate(n);
        Ok(out)
    }

    fn range(&self, off: u64, len: u64) -> Result<Box<dyn Read + '_>> {
        Ok(match self {
            Src::File(p) => {
                let mut f = File::open(p).with_context(|| format!("opening {}", p.display()))?;
                f.seek(SeekFrom::Start(off))?;
                Box::new(BufReader::with_capacity(1 << 16, f).take(len))
            }
            #[cfg(test)]
            Src::Mem(b) => {
                let start = usize::try_from(off).unwrap_or(usize::MAX).min(b.len());
                let end = usize::try_from(len)
                    .ok()
                    .and_then(|n| start.checked_add(n))
                    .unwrap_or(b.len())
                    .min(b.len());
                Box::new(&b[start..end])
            }
        })
    }
}

#[derive(Clone, Debug)]
enum Loc {
    Zip { header: u64, comp: u64, method: u16 },
    Path(PathBuf),
}

#[derive(Clone, Debug)]
struct Entry {
    path: String,
    size: u64,
    loc: Loc,
}

struct Package {
    src: Option<Src>,
    entries: Vec<Entry>,
    /// Bytes left in the total budget.
    left: Cell<u64>,
    /// Bytes read so far.
    read: Cell<u64>,
    /// Files read (for the footer).
    files: Cell<usize>,
    /// An entry was cut at a cap.
    truncated: Cell<bool>,
    /// Encrypted or unsupported entries skipped.
    skipped: Cell<usize>,
}

impl Package {
    fn new(src: Option<Src>, entries: Vec<Entry>) -> Package {
        Package {
            src,
            entries,
            left: Cell::new(TOTAL_CAP),
            read: Cell::new(0),
            files: Cell::new(0),
            truncated: Cell::new(false),
            skipped: Cell::new(0),
        }
    }

    fn open(path: &Path) -> Result<Package> {
        let meta =
            std::fs::metadata(path).with_context(|| format!("opening {}", path.display()))?;
        if meta.is_dir() {
            if !path.join("Info.plist").is_file() && !path.join("Contents/Info.plist").is_file() {
                bail!("not an app bundle: a directory needs Info.plist (iOS .app) or Contents/Info.plist (macOS .app)");
            }
            Package::from_dir(path)
        } else {
            Package::from_zip(Src::File(path.to_path_buf()))
        }
    }

    fn from_zip(src: Src) -> Result<Package> {
        let len = src.len()?;
        if len < 22 {
            bail!("too short to be an APK, AAB or IPA (they are ZIP files)");
        }
        let tail_len = len.min(22 + 65_535);
        let tail_off = len - tail_len;
        let tail = src.read_at(tail_off, tail_len as usize)?;
        let eocd = (0..=tail.len().saturating_sub(22))
            .rev()
            .find(|&i| tail[i..].starts_with(&[0x50, 0x4b, 0x05, 0x06]))
            .context(
                "not a ZIP file (APK, AAB and IPA are ZIP files): no end of central directory",
            )?;
        let e = &tail[eocd..];
        let bad = || anyhow::anyhow!("damaged ZIP end-of-central-directory record");
        let mut cd_size = le32(e, 12).ok_or_else(bad)? as u64;
        let mut cd_off = le32(e, 16).ok_or_else(bad)? as u64;
        if cd_size == 0xffff_ffff || cd_off == 0xffff_ffff || le16(e, 10) == Some(0xffff) {
            // ZIP64: the locator sits just before the end record.
            let at = tail_off + eocd as u64;
            if at >= 20 {
                let l = src.read_at(at - 20, 20)?;
                if le32(&l, 0) == Some(0x0706_4b50) {
                    let rec = src.read_at(le64(&l, 8).ok_or_else(bad)?, 56)?;
                    if le32(&rec, 0) == Some(0x0606_4b50) {
                        cd_size = le64(&rec, 40).ok_or_else(bad)?;
                        cd_off = le64(&rec, 48).ok_or_else(bad)?;
                    }
                }
            }
        }
        if cd_size > MAX_CD || cd_off.checked_add(cd_size).is_none_or(|end| end > len) {
            bail!("the ZIP central directory is out of range or larger than pq-doctor reads");
        }
        let cd = src.read_at(cd_off, cd_size as usize)?;
        let mut entries = Vec::new();
        let mut skipped = 0;
        let mut seen_paths = HashSet::new();
        let mut p = 0usize;
        while entries.len() < MAX_ENTRIES && le32(&cd, p) == Some(0x0201_4b50) {
            let (
                Some(flags),
                Some(method),
                Some(comp),
                Some(size),
                Some(nlen),
                Some(xlen),
                Some(clen),
                Some(hdr),
            ) = (
                le16(&cd, p + 8),
                le16(&cd, p + 10),
                le32(&cd, p + 20),
                le32(&cd, p + 24),
                le16(&cd, p + 28),
                le16(&cd, p + 30),
                le16(&cd, p + 32),
                le32(&cd, p + 42),
            )
            else {
                break;
            };
            let Some(name_end) = p.checked_add(46).and_then(|v| v.checked_add(nlen as usize))
            else {
                break;
            };
            let Some(name) = cd.get(p + 46..name_end) else {
                break;
            };
            let Some(extra_end) = name_end.checked_add(xlen as usize) else {
                break;
            };
            let extra = cd.get(name_end..extra_end).unwrap_or_default();
            let (mut comp, mut size, mut hdr) = (comp as u64, size as u64, hdr as u64);
            if size == 0xffff_ffff || comp == 0xffff_ffff || hdr == 0xffff_ffff {
                // ZIP64 extra field: the 64-bit values, in this order, for
                // the fields that are 0xffffffff.
                let mut x = 0;
                while let (Some(id), Some(n)) = (le16(extra, x), le16(extra, x + 2)) {
                    let body = extra.get(x + 4..x + 4 + n as usize).unwrap_or_default();
                    if id == 1 {
                        let mut k = 0;
                        for v in [&mut size, &mut comp, &mut hdr] {
                            if *v == 0xffff_ffff {
                                if let Some(w) = le64(body, k) {
                                    *v = w;
                                }
                                k += 8;
                            }
                        }
                    }
                    let Some(nx) = x.checked_add(4 + n as usize) else {
                        break;
                    };
                    x = nx;
                }
            }
            let Some(next_p) = extra_end.checked_add(clen as usize) else {
                break;
            };
            p = next_p;
            let raw_path = String::from_utf8_lossy(name);
            if raw_path.ends_with('/') {
                continue;
            }
            let Some(path) = crate::image::clean_path(&raw_path) else {
                skipped += 1;
                continue;
            };
            if path.is_empty() || raw_path.contains('\\') {
                continue;
            }
            if !seen_paths.insert(path.clone()) || flags & 1 != 0 || !matches!(method, 0 | 8) {
                skipped += 1;
                continue;
            }
            entries.push(Entry {
                path,
                size,
                loc: Loc::Zip {
                    header: hdr,
                    comp,
                    method,
                },
            });
        }
        if entries.is_empty() && skipped == 0 {
            bail!("the ZIP file lists no entries");
        }
        let pkg = Package::new(Some(src), entries);
        pkg.skipped.set(skipped);
        Ok(pkg)
    }

    fn from_dir(root: &Path) -> Result<Package> {
        let mut entries = Vec::new();
        let mut stack = vec![(root.to_path_buf(), String::new(), 0usize)];
        while let Some((dir, rel, depth)) = stack.pop() {
            let rd =
                std::fs::read_dir(&dir).with_context(|| format!("reading {}", dir.display()))?;
            for e in rd.flatten() {
                if entries.len() >= MAX_ENTRIES {
                    break;
                }
                let Ok(meta) = std::fs::symlink_metadata(e.path()) else {
                    continue;
                };
                let name = e.file_name().to_string_lossy().to_string();
                let path = if rel.is_empty() {
                    name
                } else {
                    format!("{rel}/{name}")
                };
                if meta.file_type().is_symlink() {
                    continue;
                } else if meta.is_dir() {
                    if depth < MAX_DEPTH {
                        stack.push((e.path(), path, depth + 1));
                    }
                } else if meta.is_file() {
                    entries.push(Entry {
                        path,
                        size: meta.len(),
                        loc: Loc::Path(e.path()),
                    });
                }
            }
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(Package::new(None, entries))
    }

    fn get(&self, path: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.path == path)
    }

    /// A reader over one entry's contents, capped at `cap` bytes and the
    /// package's total budget.
    fn reader(&self, e: &Entry, cap: u64) -> Result<Box<dyn Read + '_>> {
        let raw: Box<dyn Read + '_> = match &e.loc {
            Loc::Path(p) => Box::new(BufReader::with_capacity(
                1 << 16,
                File::open(p).with_context(|| format!("opening {}", p.display()))?,
            )),
            Loc::Zip {
                header,
                comp,
                method,
            } => {
                let src = self.src.as_ref().context("no archive")?;
                let h = src.read_at(*header, 30)?;
                if le32(&h, 0) != Some(0x0403_4b50) {
                    bail!("{}: damaged ZIP entry", e.path);
                }
                let start = header
                    .checked_add(30)
                    .and_then(|v| v.checked_add(le16(&h, 26).unwrap_or(0) as u64))
                    .and_then(|v| v.checked_add(le16(&h, 28).unwrap_or(0) as u64))
                    .context("ZIP entry offset overflow")?;
                let end = start
                    .checked_add(*comp)
                    .context("ZIP entry size overflow")?;
                if end > src.len()? {
                    bail!("{}: ZIP entry data is out of range", e.path);
                }
                let body = src.range(start, *comp)?;
                if *method == 8 {
                    Box::new(Inflater::new(body))
                } else {
                    body
                }
            }
        };
        self.files.set(self.files.get() + 1);
        Ok(Box::new(Capped {
            inner: raw,
            left: cap,
            pkg: self,
        }))
    }

    /// A whole small entry (manifest, plist, XML resource).
    fn small(&self, e: &Entry) -> Option<Vec<u8>> {
        if e.size > SMALL_CAP {
            return None;
        }
        let mut r = self.reader(e, SMALL_CAP).ok()?;
        let mut out = Vec::new();
        r.read_to_end(&mut out).ok()?;
        Some(out)
    }

    /// Scan one entry for byte patterns.
    fn scan(&self, e: &Entry, pats: &[&[u8]]) -> Vec<Hit> {
        match self.reader(e, BINARY_CAP) {
            Ok(mut r) => scan(&mut r, pats, 4).unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }
}

struct Capped<'a> {
    inner: Box<dyn Read + 'a>,
    left: u64,
    pkg: &'a Package,
}

impl Read for Capped<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let allow = self.left.min(self.pkg.left.get());
        if allow == 0 {
            if !buf.is_empty() {
                let mut one = [0u8; 1];
                if self.inner.read(&mut one)? > 0 {
                    self.pkg.truncated.set(true);
                }
            }
            return Ok(0);
        }
        let n = buf.len().min(allow as usize);
        let n = self.inner.read(&mut buf[..n])?;
        self.left -= n as u64;
        self.pkg.left.set(self.pkg.left.get() - n as u64);
        self.pkg.read.set(self.pkg.read.get() + n as u64);
        Ok(n)
    }
}

/// Raw deflate, streamed: memory stays at the 32 KiB window plus buffers.
struct Inflater<'a> {
    inner: Box<dyn Read + 'a>,
    state: Box<InflateState>,
    buf: Vec<u8>,
    pos: usize,
    len: usize,
    eof: bool,
    done: bool,
}

impl<'a> Inflater<'a> {
    fn new(inner: Box<dyn Read + 'a>) -> Self {
        Inflater {
            inner,
            state: InflateState::new_boxed(DataFormat::Raw),
            buf: vec![0; 1 << 16],
            pos: 0,
            len: 0,
            eof: false,
            done: false,
        }
    }
}

impl Read for Inflater<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() || self.done {
            return Ok(0);
        }
        loop {
            if self.pos == self.len && !self.eof {
                self.len = self.inner.read(&mut self.buf)?;
                self.pos = 0;
                self.eof = self.len == 0;
            }
            let flush = if self.eof {
                MZFlush::Finish
            } else {
                MZFlush::None
            };
            let r = inflate(&mut self.state, &self.buf[self.pos..self.len], out, flush);
            self.pos += r.bytes_consumed;
            match r.status {
                Ok(MZStatus::StreamEnd) => {
                    self.done = true;
                    return Ok(r.bytes_written);
                }
                Ok(_) | Err(MZError::Buf) => {}
                Err(_) => {
                    self.done = true;
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "corrupt deflate data",
                    ));
                }
            }
            if r.bytes_written > 0 {
                return Ok(r.bytes_written);
            }
            if r.bytes_consumed == 0 && (self.eof || self.pos < self.len) {
                // No progress: a truncated or broken stream. Stop here.
                self.done = true;
                return Ok(0);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Pattern scanning, in bounded memory

const CHUNK: usize = 1 << 20;
const BEFORE: usize = 64;
const AFTER: usize = 4096;

#[derive(Debug)]
struct Hit {
    pat: usize,
    /// Up to 64 bytes before the match.
    before: Vec<u8>,
    /// The match and up to 4 KiB after it.
    after: Vec<u8>,
}

/// Find up to `max_hits` occurrences of each pattern, streaming the input in
/// 1 MiB chunks. Each hit carries context on both sides.
fn scan(r: &mut dyn Read, pats: &[&[u8]], max_hits: usize) -> io::Result<Vec<Hit>> {
    let maxpat = pats.iter().map(|p| p.len()).max().unwrap_or(0);
    let mut counts = vec![0usize; pats.len()];
    let mut hits = Vec::new();
    let mut buf: Vec<u8> = Vec::with_capacity(CHUNK + AFTER + BEFORE + maxpat);
    let mut from = 0usize;
    loop {
        let old = buf.len();
        buf.resize(old + CHUNK, 0);
        let n = fill(r, &mut buf[old..])?;
        buf.truncate(old + n);
        let eof = n < CHUNK;
        let limit = if eof {
            buf.len()
        } else {
            buf.len().saturating_sub(AFTER + maxpat)
        };
        for (k, pat) in pats.iter().enumerate() {
            let Some(&first) = pat.first() else { continue };
            let mut i = from;
            while i < limit && counts[k] < max_hits {
                let Some(off) = buf[i..limit].iter().position(|&b| b == first) else {
                    break;
                };
                let j = i + off;
                if buf[j..].starts_with(pat) {
                    hits.push(Hit {
                        pat: k,
                        before: buf[j.saturating_sub(BEFORE)..j].to_vec(),
                        after: buf[j..(j + AFTER).min(buf.len())].to_vec(),
                    });
                    counts[k] += 1;
                }
                i = j + 1;
            }
        }
        let all = pats
            .iter()
            .zip(&counts)
            .all(|(p, c)| p.is_empty() || *c >= max_hits);
        if eof || all {
            return Ok(hits);
        }
        let drop = limit.saturating_sub(BEFORE);
        buf.drain(..drop);
        from = limit - drop;
    }
}

const GO_MAGIC: &[u8] = b"\xff Go buildinf:";
const OPENSSL: &[u8] = b"OpenSSL ";
const DART_CHANNELS: [&[u8]; 3] = [b" (stable) (", b" (beta) (", b" (dev) ("];

/// "OpenSSL 1.1.1w  11 Sep 2023" / "OpenSSL 3.0.13 30 Jan 2024": OpenSSL's
/// version banner, not just any mention of OpenSSL.
fn openssl_banner(after: &[u8]) -> Option<TlsLib> {
    let s = after.get(OPENSSL.len()..)?;
    let v = version_prefix(s);
    if ver(&v).len() < 3 {
        return None;
    }
    let mut rest = &s[v.len()..];
    while rest.first().is_some_and(|c| c.is_ascii_lowercase()) {
        rest = &rest[1..];
    }
    let text: String = rest.iter().take(16).map(|c| *c as char).collect();
    let mut words = text.split_whitespace();
    let day = words.next()?;
    let month = words.next()?;
    let year = words.next()?;
    let ok = (1..=2).contains(&day.len())
        && day.chars().all(|c| c.is_ascii_digit())
        && month.len() == 3
        && month.chars().all(|c| c.is_ascii_alphabetic())
        && year.len() >= 4
        && year[..4].chars().all(|c| c.is_ascii_digit());
    if !ok {
        return None;
    }
    version::tls_lib(&format!("OpenSSL {v}"))
}

/// The Dart SDK version before " (stable) (".
fn dart_version(before: &[u8]) -> Option<String> {
    let tail: Vec<u8> = before
        .iter()
        .rev()
        .take_while(|c| c.is_ascii_digit() || **c == b'.')
        .copied()
        .collect();
    let v: String = tail.iter().rev().map(|c| *c as char).collect();
    (ver(&v).len() >= 3).then_some(v)
}

/// What the binaries in a package showed.
#[derive(Default)]
struct Native {
    /// (version, file).
    go: Vec<(String, String)>,
    openssl: Vec<(TlsLib, String)>,
    dart: Option<(String, String)>,
    cronet: Option<(Option<String>, String)>,
    secure_transport: Vec<String>,
}

fn scan_binary(pkg: &Package, e: &Entry, flutter: bool, n: &mut Native) {
    let mut pats: Vec<&[u8]> = vec![GO_MAGIC, OPENSSL, b"_SSLHandshake", b"Cronet/"];
    if flutter {
        pats.extend(DART_CHANNELS);
    }
    let name = short(&e.path);
    for h in pkg.scan(e, &pats) {
        match h.pat {
            0 => {
                if let Some((maj, min)) = workstation::go_version(&h.after) {
                    let v = format!("{maj}.{min}");
                    if !n.go.iter().any(|(gv, f)| *gv == v && *f == name) {
                        n.go.push((v, name.clone()));
                    }
                }
            }
            1 => {
                if let Some(lib) = openssl_banner(&h.after) {
                    if !n.openssl.iter().any(|(l, _)| *l == lib) {
                        n.openssl.push((lib, name.clone()));
                    }
                }
            }
            2 => {
                if !n.secure_transport.contains(&name) {
                    n.secure_transport.push(name.clone());
                }
            }
            3 => {
                let v = version_prefix(&h.after[7..]);
                if ver(&v).len() >= 2 && n.cronet.as_ref().is_none_or(|(c, _)| c.is_none()) {
                    n.cronet = Some((Some(v), name.clone()));
                }
            }
            _ => {
                if n.dart.is_none() {
                    if let Some(v) = dart_version(&h.before) {
                        n.dart = Some((v, name.clone()));
                    }
                }
            }
        }
    }
}

/// The path without the bundle prefix: `lib/arm64-v8a/libflutter.so`,
/// `Frameworks/Flutter.framework/Flutter`.
fn short(path: &str) -> String {
    if let Some(i) = path.find(".app/") {
        return path[i + 5..].to_string();
    }
    path.to_string()
}

// ---------------------------------------------------------------------------
// XML: Android binary XML (AXML) and aapt2's protobuf XML (in AABs)

#[derive(Debug, Clone, PartialEq)]
enum AVal {
    Str(String),
    Int(i64),
    Bool(bool),
    Other,
}

impl AVal {
    fn int(&self) -> Option<i64> {
        match self {
            AVal::Int(i) => Some(*i),
            AVal::Str(s) => s.trim().parse().ok(),
            _ => None,
        }
    }
    fn truthy(&self) -> Option<bool> {
        match self {
            AVal::Bool(b) => Some(*b),
            AVal::Int(i) => Some(*i != 0),
            AVal::Str(s) => match s.trim() {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            },
            AVal::Other => None,
        }
    }
    fn text(&self) -> Option<&str> {
        match self {
            AVal::Str(s) => Some(s),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
struct Attr {
    name: String,
    id: u32,
    val: AVal,
}

#[derive(Debug, Clone)]
struct El {
    name: String,
    depth: usize,
    attrs: Vec<Attr>,
    text: String,
}

impl El {
    fn attr(&self, name: &str, id: u32) -> Option<&AVal> {
        self.attrs
            .iter()
            .find(|a| (id != 0 && a.id == id) || a.name == name)
            .map(|a| &a.val)
    }
}

// android.R.attr ids, for manifests whose attribute names are stripped.
const ATTR_MIN_SDK: u32 = 0x0101_020c;
const ATTR_TARGET_SDK: u32 = 0x0101_0270;
const ATTR_VERSION_NAME: u32 = 0x0101_021c;
const ATTR_CLEARTEXT: u32 = 0x0101_04ec;
const ATTR_NSC: u32 = 0x0101_0527;

fn xml(b: &[u8]) -> Option<Vec<El>> {
    if b.starts_with(&[0x03, 0x00]) {
        axml(b)
    } else {
        let mut els = Vec::new();
        proto_node(b, 0, &mut els)?;
        (!els.is_empty()).then_some(els)
    }
}

fn string_pool(c: &[u8]) -> Option<Vec<String>> {
    let hsize = le16(c, 2)? as usize;
    let count = le32(c, 8)? as usize;
    let flags = le32(c, 16)?;
    let start = le32(c, 20)? as usize;
    if count > 1_000_000 || hsize.checked_add(count.checked_mul(4)?)? > c.len() {
        return None;
    }
    let utf8 = flags & 0x100 != 0;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let o = start.checked_add(le32(c, hsize + 4 * i)? as usize)?;
        out.push(pool_string(c, o, utf8).unwrap_or_default());
    }
    Some(out)
}

fn pool_string(c: &[u8], mut o: usize, utf8: bool) -> Option<String> {
    if utf8 {
        // Character count, then byte count; each 1 or 2 bytes.
        let read_len = |o: &mut usize| -> Option<usize> {
            let a = *c.get(*o)? as usize;
            *o += 1;
            if a & 0x80 == 0 {
                return Some(a);
            }
            let b = *c.get(*o)? as usize;
            *o += 1;
            Some(((a & 0x7f) << 8) | b)
        };
        read_len(&mut o)?;
        let len = read_len(&mut o)?;
        let bytes = c.get(o..o.checked_add(len.min(1 << 16))?)?;
        Some(String::from_utf8_lossy(bytes).into_owned())
    } else {
        let mut len = le16(c, o)? as usize;
        o += 2;
        if len & 0x8000 != 0 {
            len = ((len & 0x7fff) << 16) | le16(c, o)? as usize;
            o += 2;
        }
        let len = len.min(1 << 16);
        let units: Vec<u16> = (0..len).map_while(|k| le16(c, o + 2 * k)).collect();
        Some(String::from_utf16_lossy(&units))
    }
}

fn axml(b: &[u8]) -> Option<Vec<El>> {
    if le16(b, 0)? != 0x0003 {
        return None;
    }
    let total = (le32(b, 4)? as usize).min(b.len());
    let mut pos = le16(b, 2)? as usize;
    let mut strings: Vec<String> = Vec::new();
    let mut ids: Vec<u32> = Vec::new();
    let mut els: Vec<El> = Vec::new();
    let mut open: Vec<usize> = Vec::new();
    let s = |strings: &Vec<String>, i: u32| strings.get(i as usize).cloned().unwrap_or_default();
    while pos.checked_add(8).is_some_and(|end| end <= total) && els.len() < MAX_ELEMENTS {
        let typ = le16(b, pos)?;
        let hsize = le16(b, pos + 2)? as usize;
        let csize = le32(b, pos + 4)? as usize;
        let Some(end) = pos.checked_add(csize) else {
            break;
        };
        if csize < 8 || hsize > csize || end > total {
            break;
        }
        let c = &b[pos..end];
        let ext = &c[hsize..];
        match typ {
            0x0001 => strings = string_pool(c).unwrap_or_default(),
            0x0180 => {
                ids = ext
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .take(100_000)
                    .map(|w| u32::from_le_bytes(*w))
                    .collect()
            }
            0x0102 => {
                let (Some(name), Some(astart), Some(asize), Some(count)) =
                    (le32(ext, 4), le16(ext, 8), le16(ext, 10), le16(ext, 12))
                else {
                    break;
                };
                let mut attrs = Vec::new();
                for k in 0..count as usize {
                    let at = astart as usize + k * (asize as usize).max(20);
                    let (Some(n), Some(raw), Some(dtype), Some(data)) = (
                        le32(ext, at + 4),
                        le32(ext, at + 8),
                        ext.get(at + 15),
                        le32(ext, at + 16),
                    ) else {
                        break;
                    };
                    let val = match dtype {
                        0x03 => AVal::Str(s(&strings, data)),
                        0x10 => AVal::Int(data as i32 as i64),
                        0x11 => AVal::Int(data as i64),
                        0x12 => AVal::Bool(data != 0),
                        _ if raw != u32::MAX => AVal::Str(s(&strings, raw)),
                        _ => AVal::Other,
                    };
                    attrs.push(Attr {
                        name: s(&strings, n),
                        id: ids.get(n as usize).copied().unwrap_or(0),
                        val,
                    });
                }
                if open.len() < MAX_XML_DEPTH {
                    els.push(El {
                        name: s(&strings, name),
                        depth: open.len(),
                        attrs,
                        text: String::new(),
                    });
                    open.push(els.len() - 1);
                }
            }
            0x0103 => {
                open.pop();
            }
            0x0104 => {
                if let (Some(i), Some(&last)) = (le32(ext, 0), open.last()) {
                    if els[last].text.len() < 4096 {
                        els[last].text.push_str(s(&strings, i).trim());
                    }
                }
            }
            _ => {}
        }
        pos += csize;
    }
    (!els.is_empty()).then_some(els)
}

/// Protobuf fields: (number, wire type, varint value, bytes).
fn proto_fields(mut b: &[u8]) -> Vec<(u64, u8, u64, &[u8])> {
    fn varint(b: &mut &[u8]) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let (&byte, rest) = b.split_first()?;
            *b = rest;
            v |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }
    let mut out = Vec::new();
    while !b.is_empty() && out.len() < 1_000_000 {
        let Some(key) = varint(&mut b) else { break };
        let (num, wire) = (key >> 3, (key & 7) as u8);
        match wire {
            0 => {
                let Some(v) = varint(&mut b) else { break };
                out.push((num, 0, v, &b[..0]));
            }
            1 | 5 => {
                let n = if wire == 1 { 8 } else { 4 };
                if b.len() < n {
                    break;
                }
                b = &b[n..];
            }
            2 => {
                let Some(len) = varint(&mut b) else { break };
                let Some(body) = usize::try_from(len).ok().and_then(|l| b.get(..l)) else {
                    break;
                };
                out.push((num, 2, 0, body));
                b = &b[body.len()..];
            }
            _ => break,
        }
    }
    out
}

fn proto_node(b: &[u8], depth: usize, els: &mut Vec<El>) -> Option<()> {
    if depth > MAX_XML_DEPTH || els.len() >= MAX_ELEMENTS {
        return Some(());
    }
    for (num, wire, _, body) in proto_fields(b) {
        match (num, wire) {
            (1, 2) => proto_element(body, depth, els)?,
            (2, 2) => {
                if let Some(last) = els.last_mut() {
                    if last.text.len() < 4096 {
                        last.text.push_str(String::from_utf8_lossy(body).trim());
                    }
                }
            }
            _ => {}
        }
    }
    Some(())
}

fn proto_element(b: &[u8], depth: usize, els: &mut Vec<El>) -> Option<()> {
    let fields = proto_fields(b);
    let mut name = String::new();
    let mut attrs = Vec::new();
    for (num, wire, _, body) in &fields {
        match (num, wire) {
            (3, 2) => name = String::from_utf8_lossy(body).into_owned(),
            (4, 2) => attrs.push(proto_attr(body)),
            _ => {}
        }
    }
    if name.is_empty() {
        return None;
    }
    els.push(El {
        name,
        depth,
        attrs,
        text: String::new(),
    });
    for (num, wire, _, body) in &fields {
        if (*num, *wire) == (5, 2) {
            proto_node(body, depth + 1, els)?;
        }
    }
    Some(())
}

fn proto_attr(b: &[u8]) -> Attr {
    let mut a = Attr {
        name: String::new(),
        id: 0,
        val: AVal::Other,
    };
    let mut prim = None;
    for (num, wire, v, body) in proto_fields(b) {
        match (num, wire) {
            (2, 2) => a.name = String::from_utf8_lossy(body).into_owned(),
            (3, 2) => a.val = AVal::Str(String::from_utf8_lossy(body).into_owned()),
            (5, 0) => a.id = v as u32,
            (6, 2) => {
                // Item.prim (7) → Primitive: int_decimal 6, int_hex 7, boolean 8.
                for (n, w, _, item) in proto_fields(body) {
                    if (n, w) == (7, 2) {
                        for (pn, pw, pv, _) in proto_fields(item) {
                            match (pn, pw) {
                                (6, 0) => prim = Some(AVal::Int(pv as u32 as i32 as i64)),
                                (7, 0) => prim = Some(AVal::Int(pv as u32 as i64)),
                                (8, 0) => prim = Some(AVal::Bool(pv != 0)),
                                _ => {}
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(p) = prim {
        a.val = p;
    }
    a
}

// ---------------------------------------------------------------------------
// Property lists (binary and XML)

#[derive(Debug, Clone, PartialEq)]
enum PVal {
    Str(String),
    Int(i64),
    Bool(bool),
    Array(Vec<PVal>),
    Dict(Vec<(String, PVal)>),
    Other,
}

impl PVal {
    fn get(&self, key: &str) -> Option<&PVal> {
        match self {
            PVal::Dict(d) => d.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn str(&self) -> Option<&str> {
        match self {
            PVal::Str(s) => Some(s),
            _ => None,
        }
    }
    fn truthy(&self) -> bool {
        match self {
            PVal::Bool(b) => *b,
            PVal::Int(i) => *i != 0,
            PVal::Str(s) => s.eq_ignore_ascii_case("true") || s == "YES",
            _ => false,
        }
    }
}

fn plist(b: &[u8]) -> Option<PVal> {
    if b.starts_with(b"bplist00") {
        bplist(b)
    } else {
        xml_plist(std::str::from_utf8(b).ok()?)
    }
}

struct BPlist<'a> {
    b: &'a [u8],
    off_size: usize,
    ref_size: usize,
    count: u64,
    table: usize,
    budget: Cell<usize>,
}

fn be_uint(b: &[u8]) -> u64 {
    b.iter().fold(0u64, |a, x| (a << 8) | *x as u64)
}

fn bplist(b: &[u8]) -> Option<PVal> {
    if b.len() < 40 {
        return None;
    }
    let t = &b[b.len() - 32..];
    let off_size = t[6] as usize;
    let ref_size = t[7] as usize;
    let count = be_uint(&t[8..16]);
    let top = be_uint(&t[16..24]);
    let table = usize::try_from(be_uint(&t[24..32])).ok()?;
    let body = b.len() - 32;
    if !(1..=8).contains(&off_size) || !(1..=8).contains(&ref_size) || count > 1_000_000 {
        return None;
    }
    if table.checked_add(usize::try_from(count).ok()?.checked_mul(off_size)?)? > body {
        return None;
    }
    let p = BPlist {
        b: &b[..body],
        off_size,
        ref_size,
        count,
        table,
        budget: Cell::new(200_000),
    };
    p.obj(top, 0)
}

impl BPlist<'_> {
    fn obj(&self, idx: u64, depth: usize) -> Option<PVal> {
        if depth > 32 || idx >= self.count || self.budget.get() == 0 {
            return None;
        }
        self.budget.set(self.budget.get() - 1);
        let at = self
            .table
            .checked_add(usize::try_from(idx).ok()?.checked_mul(self.off_size)?)?;
        let off_end = at.checked_add(self.off_size)?;
        let off = usize::try_from(be_uint(self.b.get(at..off_end)?)).ok()?;
        let marker = *self.b.get(off)?;
        let (hi, lo) = (marker >> 4, marker & 0x0f);
        let mut pos = off.checked_add(1)?;
        let mut len = || -> Option<usize> {
            if lo != 0x0f {
                return Some(lo as usize);
            }
            let m = *self.b.get(pos)?;
            if m >> 4 != 1 || m & 0x0f > 3 {
                return None;
            }
            let n = 1usize << (m & 0x0f);
            let v = be_uint(self.b.get(pos + 1..pos + 1 + n)?);
            pos += 1 + n;
            usize::try_from(v).ok().filter(|v| *v <= self.b.len())
        };
        Some(match hi {
            0x0 => match lo {
                0x8 => PVal::Bool(false),
                0x9 => PVal::Bool(true),
                _ => PVal::Other,
            },
            0x1 => {
                let n = 1usize << lo.min(4);
                let raw = self.b.get(off + 1..off + 1 + n)?;
                let raw = &raw[raw.len().saturating_sub(8)..];
                PVal::Int(be_uint(raw) as i64)
            }
            0x5 => {
                let n = len()?;
                PVal::Str(
                    String::from_utf8_lossy(self.b.get(pos..pos.checked_add(n)?)?).into_owned(),
                )
            }
            0x6 => {
                let n = len()?;
                let raw = self.b.get(pos..pos.checked_add(n.checked_mul(2)?)?)?;
                let units: Vec<u16> = raw
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|w| u16::from_be_bytes(*w))
                    .collect();
                PVal::Str(String::from_utf16_lossy(&units))
            }
            0xA => {
                let n = len()?;
                if n > 100_000 {
                    return None;
                }
                let mut v = Vec::new();
                for k in 0..n {
                    if self.budget.get() == 0 {
                        break;
                    }
                    let r = pos.checked_add(k.checked_mul(self.ref_size)?)?;
                    let re = r.checked_add(self.ref_size)?;
                    let i = be_uint(self.b.get(r..re)?);
                    v.push(self.obj(i, depth + 1).unwrap_or(PVal::Other));
                }
                PVal::Array(v)
            }
            0xD => {
                let n = len()?;
                if n > 100_000 {
                    return None;
                }
                let mut d = Vec::new();
                for k in 0..n {
                    if self.budget.get() == 0 {
                        break;
                    }
                    let kr = pos.checked_add(k.checked_mul(self.ref_size)?)?;
                    let vr = pos.checked_add(n.checked_add(k)?.checked_mul(self.ref_size)?)?;
                    let kre = kr.checked_add(self.ref_size)?;
                    let vre = vr.checked_add(self.ref_size)?;
                    let ki = be_uint(self.b.get(kr..kre)?);
                    let vi = be_uint(self.b.get(vr..vre)?);
                    let Some(PVal::Str(key)) = self.obj(ki, depth + 1) else {
                        continue;
                    };
                    d.push((key, self.obj(vi, depth + 1).unwrap_or(PVal::Other)));
                }
                PVal::Dict(d)
            }
            _ => PVal::Other,
        })
    }
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

struct XmlP<'a> {
    s: &'a str,
    i: usize,
    budget: usize,
}

impl<'a> XmlP<'a> {
    fn rest(&self) -> &'a str {
        &self.s[self.i..]
    }
    fn skip(&mut self) {
        loop {
            let r = self.rest();
            let t = r.trim_start();
            self.i += r.len() - t.len();
            if t.starts_with("<!--") {
                match t.find("-->") {
                    Some(e) => self.i += e + 3,
                    None => self.i = self.s.len(),
                }
            } else {
                return;
            }
        }
    }
    /// Text up to `</tag>`, consuming the closing tag.
    fn text(&mut self, tag: &str) -> Option<String> {
        let close = format!("</{tag}>");
        let e = self.rest().find(&close)?;
        let t = xml_unescape(self.rest()[..e].trim());
        self.i += e + close.len();
        Some(t)
    }
    fn value(&mut self, depth: usize) -> Option<PVal> {
        if depth > MAX_XML_DEPTH || self.budget == 0 {
            return None;
        }
        self.budget -= 1;
        self.skip();
        let r = self.rest();
        if !r.starts_with('<') {
            return None;
        }
        let end = r.find('>')?;
        let tag = &r[1..end];
        self.i += end + 1;
        let empty = tag.ends_with('/');
        let name = tag
            .trim_end_matches('/')
            .split_whitespace()
            .next()?
            .to_string();
        Some(match name.as_str() {
            "true" | "false" => {
                if !empty {
                    self.text(&name)?;
                }
                PVal::Bool(name == "true")
            }
            "string" => PVal::Str(if empty {
                String::new()
            } else {
                self.text("string")?
            }),
            "integer" => PVal::Int(if empty {
                0
            } else {
                self.text("integer")?.parse().unwrap_or(0)
            }),
            "real" | "date" | "data" => {
                if !empty {
                    self.text(&name)?;
                }
                PVal::Other
            }
            "array" => {
                let mut v = Vec::new();
                if !empty {
                    loop {
                        self.skip();
                        if self.rest().starts_with("</array>") {
                            self.i += 8;
                            break;
                        }
                        v.push(self.value(depth + 1)?);
                    }
                }
                PVal::Array(v)
            }
            "dict" => {
                let mut d = Vec::new();
                if !empty {
                    loop {
                        self.skip();
                        if self.rest().starts_with("</dict>") {
                            self.i += 7;
                            break;
                        }
                        if !self.rest().starts_with("<key>") {
                            return None;
                        }
                        self.i += 5;
                        let key = self.text("key")?;
                        d.push((key, self.value(depth + 1)?));
                    }
                }
                PVal::Dict(d)
            }
            _ => return None,
        })
    }
}

fn xml_plist(s: &str) -> Option<PVal> {
    let start = s.find("<plist")?;
    let open_end = s[start..].find('>')? + start + 1;
    let mut p = XmlP {
        s,
        i: open_end,
        budget: 200_000,
    };
    p.value(0)
}

// ---------------------------------------------------------------------------
// Verdicts. Each states only what primary sources say; see docs/guides/apps.md.

/// Chromium's network stack (Cronet) offers X25519MLKEM768 by default on
/// Android and iOS from M133: before that the PostQuantumKyber feature was
/// off by default there (net/base/features.cc).
const CRONET_PQ_MAJOR: u32 = 133;
/// Dart's dart:io (Flutter) uses BoringSSL's default groups; BoringSSL made
/// X25519MLKEM768 a default in July 2026 (commit e748facbaa), first shipped in
/// Dart 3.13.7 / 3.14.0 (Flutter 3.47.8 / 3.50.0).
const DART_PQ: [u32; 3] = [3, 13, 7];
/// conscrypt-android 2.7.0: "TLS uses X25519MLKEM768 by default."
const CONSCRYPT_PQ: [u32; 3] = [2, 7, 0];
/// Apple: URLSession and Network.framework offer it by default from 26.
const APPLE_PQ_MAJOR: u32 = 26;

fn android_release(sdk: i64) -> String {
    let name = match sdk {
        21 => "5.0",
        22 => "5.1",
        23 => "6.0",
        24 => "7.0",
        25 => "7.1",
        26 => "8.0",
        27 => "8.1",
        28 => "9",
        29 => "10",
        30 => "11",
        31 => "12",
        32 => "12L",
        33 => "13",
        34 => "14",
        35 => "15",
        36 => "16",
        _ => return format!("API {sdk}"),
    };
    format!("Android {name}")
}

fn go_row(v: &str, file: &str) -> Finding {
    let layer = format!("Go {v} (in {})", file.rsplit('/').next().unwrap_or(file));
    let f = if crate::version_table::evaluate_version("go", v).unwrap_or(false) {
        Finding::new(
            layer,
            Status::Pq,
            format!(
                "built with go{v}: crypto/tls offers X25519MLKEM768 by default from {}",
                crate::version_table::GO_ADVICE
            ),
        )
    } else {
        Finding::new(
            layer,
            Status::NotPq,
            format!(
                "built with go{v}: no ML-KEM before Go {}",
                crate::version_table::GO_MIN_LINE
            ),
        )
    };
    f.with_items(vec![Item {
        name: file.to_string(),
        status: None,
        detail: "Go build info".into(),
    }])
}

fn openssl_row(lib: &TlsLib, file: &str) -> Finding {
    let layer = format!("bundled {}", lib.describe());
    let f = match lib.pq_by_default() {
        Some(true) => Finding::new(
            layer,
            Status::Pq,
            "OpenSSL 3.5+ offers X25519MLKEM768 by default",
        ),
        Some(false) => Finding::new(
            layer,
            Status::NotPq,
            "no ML-KEM by default before OpenSSL 3.5",
        ),
        None => Finding::new(layer, Status::Unknown, "can't tell from the version"),
    };
    f.with_items(vec![Item {
        name: file.to_string(),
        status: None,
        detail: "version banner".into(),
    }])
}

fn cronet_row(v: Option<&str>, file: &str, bundled: bool) -> Finding {
    let items = vec![Item {
        name: file.to_string(),
        status: None,
        detail: if bundled {
            "Cronet library".into()
        } else {
            "Cronet API classes".into()
        },
    }];
    let f = match v {
        Some(v) => {
            let major = ver(v).first().copied().unwrap_or(0);
            let layer = format!("Cronet {v}");
            if major >= CRONET_PQ_MAJOR {
                Finding::new(
                    layer,
                    Status::Pq,
                    "Chromium's network stack offers X25519MLKEM768 by default on Android and iOS from M133",
                )
            } else {
                Finding::new(
                    layer,
                    Status::NotPq,
                    format!("Chromium {major}: its post-quantum key exchange is off by default on Android and iOS before M133"),
                )
            }
        }
        None if bundled => Finding::new(
            "Cronet",
            Status::Unknown,
            "bundled Cronet, version not found (M133+ offers X25519MLKEM768 by default)",
        ),
        None => Finding::new(
            "Cronet (Google Play services)",
            Status::Unknown,
            "uses the Cronet API without bundling it: the implementation comes from Google Play services on the device, so its version varies (M133+ offers X25519MLKEM768 by default)",
        ),
    };
    f.with_items(items)
}

fn dart_row(v: Option<&str>, file: &str) -> Finding {
    let items = vec![Item {
        name: file.to_string(),
        status: None,
        detail: "Flutter engine (dart:io with BoringSSL)".into(),
    }];
    let f = match v {
        Some(v) if ver_at_least(v, &DART_PQ) => Finding::new(
            format!("Flutter engine, Dart {v} (BoringSSL)"),
            Status::Pq,
            "dart:io HttpClient uses BoringSSL's default groups, which include X25519MLKEM768 from Dart 3.13.7 / 3.14 (Flutter 3.47.8 / 3.50)",
        ),
        Some(v) => Finding::new(
            format!("Flutter engine, Dart {v} (BoringSSL)"),
            Status::NotPq,
            "dart:io HttpClient: the BoringSSL in this engine predates X25519MLKEM768 as a default (Dart 3.13.7 / 3.14, Flutter 3.47.8 / 3.50)",
        ),
        None => Finding::new(
            "Flutter engine (BoringSSL)",
            Status::Unknown,
            "Dart version not found in the engine; dart:io offers X25519MLKEM768 from Dart 3.13.7 / 3.14 (Flutter 3.47.8 / 3.50)",
        ),
    };
    f.with_items(items)
}

fn unknown_lib(layer: &str, detail: &str, files: &[String]) -> Finding {
    Finding::new(layer, Status::Unknown, detail).with_items(
        files
            .iter()
            .map(|f| Item {
                name: f.clone(),
                status: None,
                detail: String::new(),
            })
            .collect(),
    )
}

/// Native libraries named after a TLS library or runtime pq-doctor can't
/// give a verdict for: (file-name fragment, row, detail).
const OTHER_LIBS: &[(&str, &str, &str)] = &[
    ("libmbedtls", "bundled Mbed TLS", "pq-doctor can't tell whether this Mbed TLS build offers ML-KEM; check with `pq-doctor pcap`"),
    ("libwolfssl", "bundled wolfSSL", "wolfSSL can do ML-KEM, but whether this build offers it depends on how it was built and configured; check with `pq-doctor pcap`"),
    ("gnutls", "bundled GnuTLS", "pq-doctor can't tell whether this GnuTLS build offers ML-KEM; check with `pq-doctor pcap`"),
    ("libunity.so", "Unity engine", "Unity's networking (UnityWebRequest) brings its own TLS; pq-doctor can't tell whether it offers ML-KEM: check with `pq-doctor pcap`"),
    ("libmonodroid", ".NET for Android", "HttpClient's TLS depends on the handler the app uses; check with `pq-doctor pcap`"),
];

// ---------------------------------------------------------------------------
// Android

#[derive(Default, Debug)]
struct Manifest {
    package: Option<String>,
    version: Option<String>,
    min_sdk: Option<i64>,
    target_sdk: Option<i64>,
    cleartext: Option<bool>,
    nsc: bool,
}

fn manifest(els: &[El]) -> Manifest {
    let mut m = Manifest::default();
    for el in els {
        match el.name.as_str() {
            "manifest" => {
                m.package = el
                    .attr("package", 0)
                    .and_then(|v| v.text())
                    .map(str::to_string);
                m.version = el
                    .attr("versionName", ATTR_VERSION_NAME)
                    .and_then(|v| v.text())
                    .map(str::to_string);
            }
            "uses-sdk" => {
                m.min_sdk = el.attr("minSdkVersion", ATTR_MIN_SDK).and_then(AVal::int);
                m.target_sdk = el
                    .attr("targetSdkVersion", ATTR_TARGET_SDK)
                    .and_then(AVal::int);
            }
            "application" => {
                m.cleartext = el
                    .attr("usesCleartextTraffic", ATTR_CLEARTEXT)
                    .and_then(AVal::truthy);
                m.nsc = el.attr("networkSecurityConfig", ATTR_NSC).is_some();
            }
            _ => {}
        }
    }
    m
}

#[derive(Default, Debug)]
struct Nsc {
    file: String,
    domain_configs: usize,
    pinned: Vec<String>,
    cleartext: Vec<String>,
    user_cas: bool,
}

fn nsc(els: &[El], file: &str) -> Option<Nsc> {
    if els.first()?.name != "network-security-config" {
        return None;
    }
    let mut n = Nsc {
        file: file.to_string(),
        ..Default::default()
    };
    for (i, el) in els.iter().enumerate() {
        let inside = || els[i + 1..].iter().take_while(move |c| c.depth > el.depth);
        match el.name.as_str() {
            "base-config" => {
                if el
                    .attr("cleartextTrafficPermitted", 0)
                    .and_then(AVal::truthy)
                    == Some(true)
                {
                    n.cleartext.push("all domains (base-config)".into());
                }
            }
            "domain-config" => {
                n.domain_configs += 1;
                let domains: Vec<String> = inside()
                    .filter(|c| c.name == "domain" && c.depth == el.depth + 1)
                    .map(|c| c.text.clone())
                    .filter(|t| !t.is_empty())
                    .collect();
                let label = if domains.is_empty() {
                    "a domain-config".to_string()
                } else {
                    domains.join(", ")
                };
                if inside().any(|c| c.name == "pin-set" && c.depth == el.depth + 1) {
                    n.pinned.push(label.clone());
                }
                if el
                    .attr("cleartextTrafficPermitted", 0)
                    .and_then(AVal::truthy)
                    == Some(true)
                {
                    n.cleartext.push(label);
                }
            }
            "certificates" if el.attr("src", 0).and_then(|v| v.text()) == Some("user") => {
                n.user_cas = true;
            }
            _ => {}
        }
    }
    Some(n)
}

const ABI_ORDER: &[&str] = &["arm64-v8a", "armeabi-v7a", "x86_64", "x86"];

fn android(pkg: &Package, aab: bool) -> Result<Vec<Finding>> {
    let manifest_path = if aab {
        "base/manifest/AndroidManifest.xml"
    } else {
        "AndroidManifest.xml"
    };
    let man_entry = pkg.get(manifest_path).context("no AndroidManifest.xml")?;
    let raw = pkg
        .small(man_entry)
        .context("AndroidManifest.xml is unreadable or too large")?;
    let els = xml(&raw).context("AndroidManifest.xml isn't valid binary XML")?;
    let m = manifest(&els);

    // Network security config: any compiled XML resource whose root is
    // <network-security-config> (resource names may be obfuscated).
    let mut nscs = Vec::new();
    if m.nsc {
        let mut xmls: Vec<&Entry> = pkg
            .entries
            .iter()
            .filter(|e| {
                let p = e.path.as_str();
                (p.starts_with("res/") || (aab && p.contains("/res/")))
                    && p.ends_with(".xml")
                    && e.size <= 1 << 20
            })
            .collect();
        // Likely names first.
        xmls.sort_by_key(|e| {
            (
                !e.path.contains("network_security"),
                !e.path.contains("/xml"),
            )
        });
        for e in xmls.into_iter().take(MAX_XML_SCAN) {
            let Some(b) = pkg.small(e) else { continue };
            if let Some(n) = xml(&b).and_then(|els| nsc(&els, &e.path)) {
                nscs.push(n);
                break;
            }
        }
    }

    // Native libraries: names from every ABI, contents from one.
    let mut libs: Vec<(&str, &str, &Entry)> = Vec::new(); // (abi, file name, entry)
    for e in &pkg.entries {
        let parts: Vec<&str> = e.path.split('/').collect();
        let n = parts.len();
        if n >= 3
            && parts[n - 3] == "lib"
            && parts[n - 1].ends_with(".so")
            && (!aab || n == 4)
            && (aab || n == 3)
        {
            libs.push((parts[n - 2], parts[n - 1], e));
        }
    }
    let abis: BTreeSet<&str> = libs.iter().map(|(a, ..)| *a).collect();
    let abi = ABI_ORDER
        .iter()
        .find(|a| abis.contains(**a))
        .copied()
        .or_else(|| abis.iter().next().copied());
    let names: BTreeSet<&str> = libs.iter().map(|(_, n, _)| *n).collect();
    let mut native = Native::default();
    let mut lib_paths: Vec<String> = Vec::new();
    for (a, name, e) in &libs {
        if Some(*a) != abi {
            continue;
        }
        lib_paths.push(e.path.clone());
        scan_binary(pkg, e, *name == "libflutter.so", &mut native);
    }

    // Java/Kotlin classes.
    let dex: Vec<&Entry> = pkg
        .entries
        .iter()
        .filter(|e| {
            e.path.ends_with(".dex")
                && if aab {
                    e.path.contains("/dex/")
                } else {
                    !e.path.contains('/')
                }
        })
        .collect();
    let dex_pats: [&[u8]; 6] = [
        b"Lokhttp3/",
        b"okhttp/",
        b"Lorg/chromium/net/",
        b"Lorg/conscrypt/",
        b"Lorg/bouncycastle/",
        b"Lcom/facebook/react/",
    ];
    let mut seen = [false; 6];
    let mut okhttp_ver: Option<String> = None;
    let mut where_ = vec![Vec::<String>::new(); 6];
    for e in &dex {
        for h in pkg.scan(e, &dex_pats) {
            seen[h.pat] = true;
            if !where_[h.pat].contains(&e.path) {
                where_[h.pat].push(e.path.clone());
            }
            if h.pat == 1 && okhttp_ver.is_none() {
                let v = version_prefix(&h.after[7..]);
                if ver(&v).len() >= 2 {
                    okhttp_ver = Some(v);
                }
            }
        }
    }
    let okhttp = seen[0] || okhttp_ver.is_some();

    // conscrypt-android's version, from its properties resource.
    let conscrypt_ver = pkg
        .entries
        .iter()
        .find(|e| e.path.ends_with("org/conscrypt/conscrypt.properties"))
        .and_then(|e| pkg.small(e))
        .and_then(|b| {
            let s = String::from_utf8_lossy(&b).into_owned();
            let get = |k: &str| {
                s.lines()
                    .find_map(|l| l.trim().strip_prefix(k))
                    .map(|v| v.trim_start_matches(['=', ' ', ':']).trim().to_string())
            };
            Some(format!(
                "{}.{}.{}",
                get("org.conscrypt.version.major")?,
                get("org.conscrypt.version.minor")?,
                get("org.conscrypt.version.patch")?
            ))
        });
    let conscrypt_lib: Vec<&str> = names
        .iter()
        .filter(|n| n.starts_with("libconscrypt"))
        .copied()
        .collect();

    // Rows.
    let mut rows = Vec::new();

    // The platform's TLS: what OkHttp, HttpsURLConnection and Ktor's Android
    // engine use unless the app installs another provider.
    let min_note = match m.min_sdk {
        Some(s) if s < 29 => format!(
            ". The app supports {} (API {s})+: Android 9 and older can't get Conscrypt updates, so they connect classically",
            android_release(s)
        ),
        _ => String::new(),
    };
    let platform_layer = match (&okhttp_ver, okhttp) {
        (Some(v), _) => format!("OkHttp {v} → platform TLS"),
        (None, true) => "OkHttp → platform TLS".to_string(),
        _ => "Android platform TLS".to_string(),
    };
    let mut items = Vec::new();
    if okhttp {
        for p in where_[0].iter().chain(&where_[1]) {
            if !items.iter().any(|i: &Item| i.name == *p) {
                items.push(Item {
                    name: p.clone(),
                    status: None,
                    detail: "OkHttp classes".into(),
                });
            }
        }
    }
    rows.push(
        Finding::new(
            platform_layer,
            Status::Unknown,
            format!(
                "{} uses the device's TLS (Conscrypt), whose X25519MLKEM768 default comes with Conscrypt module updates (Google Play system updates, Android 10+): it varies by device{min_note}",
                if okhttp { "OkHttp" } else { "Java/Kotlin networking (HttpsURLConnection)" }
            ),
        )
        .with_items(items),
    );

    if conscrypt_ver.is_some() || !conscrypt_lib.is_empty() {
        let mut items: Vec<Item> = conscrypt_lib
            .iter()
            .map(|n| Item {
                name: format!("lib/{}/{n}", abi.unwrap_or("?")),
                status: None,
                detail: "Conscrypt native library".into(),
            })
            .collect();
        if let Some(v) = &conscrypt_ver {
            items.push(Item {
                name: "org/conscrypt/conscrypt.properties".into(),
                status: None,
                detail: format!("version {v}"),
            });
        }
        rows.push(
            match &conscrypt_ver {
                Some(v) if ver_at_least(v, &CONSCRYPT_PQ) => Finding::new(
                    format!("bundled Conscrypt {v}"),
                    Status::Pq,
                    "conscrypt-android 2.7.0+ offers X25519MLKEM768 by default, for connections that use it (the app installs it as a security provider)",
                ),
                Some(v) => Finding::new(
                    format!("bundled Conscrypt {v}"),
                    Status::NotPq,
                    "X25519MLKEM768 became Conscrypt's default in conscrypt-android 2.7.0",
                ),
                None => Finding::new(
                    "bundled Conscrypt",
                    Status::Unknown,
                    "version not found; conscrypt-android 2.7.0+ offers X25519MLKEM768 by default",
                ),
            }
            .with_items(items),
        );
    }

    let cronet_lib = names.iter().find(|n| n.starts_with("libcronet")).copied();
    if let Some(name) = cronet_lib {
        // libcronet.133.0.6943.49.so
        let from_name = name
            .strip_prefix("libcronet.")
            .and_then(|r| r.strip_suffix(".so"))
            .filter(|v| ver(v).len() >= 2)
            .map(str::to_string);
        let v = from_name.or_else(|| native.cronet.as_ref().and_then(|(v, _)| v.clone()));
        rows.push(cronet_row(
            v.as_deref(),
            &format!("lib/{}/{name}", abi.unwrap_or("?")),
            true,
        ));
    } else if seen[2] {
        rows.push(cronet_row(None, where_[2].first().map_or("", |s| s), false));
    }

    if names.contains("libflutter.so") {
        let file = format!("lib/{}/libflutter.so", abi.unwrap_or("?"));
        rows.push(dart_row(
            native.dart.as_ref().map(|(v, _)| v.as_str()),
            &file,
        ));
    }
    for (v, f) in &native.go {
        rows.push(go_row(v, f));
    }
    for (lib, f) in &native.openssl {
        rows.push(openssl_row(lib, f));
    }
    for (frag, layer, detail) in OTHER_LIBS {
        let files: Vec<String> = names
            .iter()
            .filter(|n| n.contains(frag))
            .map(|n| format!("lib/{}/{n}", abi.unwrap_or("?")))
            .collect();
        if !files.is_empty() {
            rows.push(unknown_lib(layer, detail, &files));
        }
    }
    if seen[5] || names.contains("libreactnativejni.so") {
        rows.push(Finding::new(
            "React Native",
            Status::Info,
            "React Native's fetch and XMLHttpRequest on Android go through OkHttp (see the platform TLS row)",
        ));
    }
    if seen[4] {
        rows.push(
            Finding::new(
                "Bouncy Castle",
                Status::Info,
                "Bouncy Castle classes are present. Its TLS provider (BCJSSE) is used only if the app installs it",
            )
            .with_items(
                where_[4]
                    .iter()
                    .map(|p| Item {
                        name: p.clone(),
                        status: None,
                        detail: String::new(),
                    })
                    .collect(),
            ),
        );
    }

    let mut cleartext: Vec<String> = Vec::new();
    if m.cleartext == Some(true) {
        cleartext.push("android:usesCleartextTraffic=\"true\" (manifest)".into());
    }
    for n in &nscs {
        for c in &n.cleartext {
            cleartext.push(format!("cleartextTrafficPermitted for {c} ({})", n.file));
        }
    }
    if !cleartext.is_empty() {
        rows.push(
            Finding::new(
                "Cleartext HTTP allowed",
                Status::Partial,
                format!(
                    "the app may send unencrypted HTTP, which has no key exchange; {}",
                    cleartext.join("; ")
                ),
            )
            .with_items(
                cleartext
                    .iter()
                    .map(|c| Item {
                        name: c.clone(),
                        status: Some(Status::Partial),
                        detail: String::new(),
                    })
                    .collect(),
            ),
        );
    }
    if m.nsc {
        rows.push(match nscs.first() {
            Some(n) => {
                let mut parts = vec![format!(
                    "{} domain config{}",
                    n.domain_configs,
                    if n.domain_configs == 1 { "" } else { "s" }
                )];
                if !n.pinned.is_empty() {
                    parts.push(format!("certificate pins for {}", n.pinned.join("; ")));
                }
                if n.user_cas {
                    parts.push("trusts user-installed CAs".into());
                }
                Finding::new(
                    "Network security config",
                    Status::Info,
                    format!(
                        "{} ({}). Pins and trust anchors don't limit the key exchange",
                        parts.join(", "),
                        n.file
                    ),
                )
            }
            None => Finding::new(
                "Network security config",
                Status::Info,
                "the manifest names one, but pq-doctor couldn't find or read it (pins and trust settings not analysed)",
            ),
        });
    }

    // The summary row.
    let mut parts = Vec::new();
    if let Some(v) = &m.version {
        parts.push(format!("version {v}"));
    }
    if let Some(s) = m.min_sdk {
        parts.push(format!("min SDK {s} ({})", android_release(s)));
    }
    if let Some(s) = m.target_sdk {
        parts.push(format!("target SDK {s}"));
    }
    parts.push(verdict_counts(&rows));
    let mut items = vec![Item {
        name: manifest_path.to_string(),
        status: None,
        detail: "manifest".into(),
    }];
    if let Some(a) = abi {
        items.push(Item {
            name: format!("lib/{a}/"),
            status: None,
            detail: format!(
                "{} native librar{} read (ABIs: {})",
                lib_paths.len(),
                if lib_paths.len() == 1 { "y" } else { "ies" },
                abis.iter().copied().collect::<Vec<_>>().join(", ")
            ),
        });
    }
    if !dex.is_empty() {
        items.push(Item {
            name: if aab { "*/dex/*.dex" } else { "classes*.dex" }.into(),
            status: None,
            detail: format!(
                "{} dex file{} read",
                dex.len(),
                if dex.len() == 1 { "" } else { "s" }
            ),
        });
    }
    let id = m
        .package
        .clone()
        .unwrap_or_else(|| "(unknown package)".into());
    let mut out = vec![Finding::new(
        format!("app {id} (Android{})", if aab { ", AAB" } else { "" }),
        Status::Info,
        parts.join(" · "),
    )
    .with_items(items)];
    out.extend(rows);
    Ok(out)
}

fn verdict_counts(rows: &[Finding]) -> String {
    let n = |s: Status| rows.iter().filter(|f| f.status == s).count();
    let stacks = rows.iter().filter(|f| f.status != Status::Info).count();
    let mut v = Vec::new();
    for s in [Status::Pq, Status::Partial, Status::NotPq, Status::Unknown] {
        if n(s) > 0 {
            v.push(format!("{} {}", n(s), s.word()));
        }
    }
    format!(
        "{stacks} TLS finding{}: {}",
        if stacks == 1 { "" } else { "s" },
        if v.is_empty() {
            "none".into()
        } else {
            v.join(", ")
        }
    )
}

// ---------------------------------------------------------------------------
// Apple (IPA, .app)

/// Where the bundle is inside the package: its prefix and whether it's a
/// macOS bundle (`Contents/`).
fn apple_root(pkg: &Package) -> Option<(String, bool)> {
    if pkg.get("Contents/Info.plist").is_some() {
        return Some(("Contents/".into(), true));
    }
    if pkg.get("Info.plist").is_some() {
        return Some((String::new(), false));
    }
    pkg.entries
        .iter()
        .filter_map(|e| {
            let p = e.path.as_str();
            // Payload/<name>.app/Info.plist (IPA), or a zipped <name>.app.
            if let Some(r) = p.strip_suffix(".app/Info.plist") {
                let name = r.strip_prefix("Payload/").unwrap_or(r);
                (!name.contains('/')).then(|| (format!("{r}.app/"), false))
            } else if let Some(r) = p.strip_suffix(".app/Contents/Info.plist") {
                (!r.contains('/')).then(|| (format!("{r}.app/Contents/"), true))
            } else {
                None
            }
        })
        .min_by_key(|(p, _)| p.len())
}

fn apple(pkg: &Package, prefix: &str, mac: bool) -> Result<Vec<Finding>> {
    let plist_path = format!("{prefix}Info.plist");
    let e = pkg.get(&plist_path).context("no Info.plist")?;
    let raw = pkg
        .small(e)
        .context("Info.plist is unreadable or too large")?;
    let info = plist(&raw).context("Info.plist isn't a valid property list")?;
    let s = |k: &str| info.get(k).and_then(PVal::str).map(str::to_string);
    let id = s("CFBundleIdentifier").unwrap_or_else(|| "(unknown bundle id)".into());
    let platform = match s("DTPlatformName").as_deref() {
        Some("iphoneos") | Some("iphonesimulator") => "iOS",
        Some("macosx") => "macOS",
        Some("xros") | Some("xrsimulator") => "visionOS",
        Some("appletvos") => "tvOS",
        Some("watchos") => "watchOS",
        _ if mac => "macOS",
        _ => "iOS",
    };
    let min = if platform == "macOS" {
        s("LSMinimumSystemVersion").or_else(|| s("MinimumOSVersion"))
    } else {
        s("MinimumOSVersion")
    };

    // Binaries: the main executable, frameworks and dylibs.
    let exe = s("CFBundleExecutable").map(|x| {
        if mac {
            format!("{prefix}MacOS/{x}")
        } else {
            format!("{prefix}{x}")
        }
    });
    let mut bins: Vec<&Entry> = Vec::new();
    if let Some(x) = exe.as_deref().and_then(|x| pkg.get(x)) {
        bins.push(x);
    }
    for e in &pkg.entries {
        if bins.len() >= MAX_BINARIES {
            break;
        }
        let Some(rel) = e.path.strip_prefix(prefix) else {
            continue;
        };
        if exe.as_deref() == Some(e.path.as_str()) || e.size < 4096 {
            continue;
        }
        let parts: Vec<&str> = rel.split('/').collect();
        let fw_bin = parts
            .windows(2)
            .any(|w| w[0].strip_suffix(".framework") == Some(w[1]))
            || parts
                .windows(4)
                .any(|w| w[0].strip_suffix(".framework") == Some(w[3]) && w[1] == "Versions");
        if fw_bin || rel.ends_with(".dylib") {
            bins.push(e);
        }
    }
    let mut native = Native::default();
    let mut flutter_file = None;
    let mut cronet_file = None;
    for e in &bins {
        let name = e.path.rsplit('/').next().unwrap_or("");
        let flutter = name == "Flutter" || name == "FlutterMacOS";
        if flutter {
            flutter_file = Some(short(&e.path));
        }
        if name == "Cronet" {
            cronet_file = Some(short(&e.path));
        }
        scan_binary(pkg, e, flutter, &mut native);
    }

    let mut rows = Vec::new();

    // The system TLS.
    let min_label = min.clone().unwrap_or_else(|| "?".into());
    let layer = format!("{platform} system TLS (min {platform} {min_label})");
    let major = min.as_deref().and_then(|m| ver(m).first().copied());
    rows.push(match (platform, major) {
        ("tvOS" | "watchOS", _) => Finding::new(
            layer,
            Status::Unknown,
            format!("Apple lists iOS, iPadOS, macOS and visionOS 26 as offering quantum-secure TLS by default, not {platform}"),
        ),
        (_, Some(m)) if m >= APPLE_PQ_MAJOR => Finding::new(
            layer,
            Status::Pq,
            format!("URLSession and Network.framework offer X25519MLKEM768 by default from {platform} 26, and the app requires {platform} {min_label}+"),
        ),
        (_, Some(_)) => Finding::new(
            layer,
            Status::Partial,
            format!("URLSession and Network.framework: post-quantum on {platform} 26+ devices; the app supports {platform} {min_label}+, so devices on older versions connect classically"),
        ),
        (_, None) => Finding::new(
            layer,
            Status::Unknown,
            format!("no minimum {platform} version in Info.plist; URLSession and Network.framework offer X25519MLKEM768 by default from {platform} 26"),
        ),
    });

    if !native.secure_transport.is_empty() {
        rows.push(
            Finding::new(
                "Secure Transport",
                Status::NotPq,
                "calls Secure Transport (SSLHandshake), Apple's legacy TLS API, which won't support quantum-secure TLS",
            )
            .with_items(
                native
                    .secure_transport
                    .iter()
                    .map(|f| Item {
                        name: f.clone(),
                        status: Some(Status::NotPq),
                        detail: "imports SSLHandshake".into(),
                    })
                    .collect(),
            ),
        );
    }

    if let Some(ats) = info.get("NSAppTransportSecurity") {
        rows.extend(ats_row(ats));
    }

    if let Some(f) = &flutter_file {
        rows.push(dart_row(native.dart.as_ref().map(|(v, _)| v.as_str()), f));
    }
    if let Some(f) = &cronet_file {
        let v = native.cronet.as_ref().and_then(|(v, _)| v.clone());
        rows.push(cronet_row(v.as_deref(), f, true));
    }
    for (v, f) in &native.go {
        rows.push(go_row(v, f));
    }
    for (lib, f) in &native.openssl {
        rows.push(openssl_row(lib, f));
    }
    for (frag, layer, detail) in OTHER_LIBS {
        let files: Vec<String> = bins
            .iter()
            .map(|e| short(&e.path))
            .filter(|p| p.rsplit('/').next().is_some_and(|n| n.contains(frag)))
            .collect();
        if !files.is_empty() {
            rows.push(unknown_lib(layer, detail, &files));
        }
    }

    let mut parts = Vec::new();
    if let Some(v) = s("CFBundleShortVersionString") {
        parts.push(format!("version {v}"));
    }
    parts.push(format!("minimum {platform} {min_label}"));
    parts.push(verdict_counts(&rows));
    let items = vec![
        Item {
            name: short(&plist_path),
            status: None,
            detail: "Info.plist".into(),
        },
        Item {
            name: exe.as_deref().map(short).unwrap_or_else(|| "?".into()),
            status: None,
            detail: format!(
                "main executable and {} other binar{} read",
                bins.len().saturating_sub(1),
                if bins.len() == 2 { "y" } else { "ies" }
            ),
        },
    ];
    let mut out = vec![Finding::new(
        format!("app {id} ({platform})"),
        Status::Info,
        parts.join(" · "),
    )
    .with_items(items)];
    out.extend(rows);
    Ok(out)
}

fn ats_row(ats: &PVal) -> Option<Finding> {
    let mut items = Vec::new();
    let mut http = false;
    for key in [
        "NSAllowsArbitraryLoads",
        "NSAllowsArbitraryLoadsInWebContent",
        "NSAllowsArbitraryLoadsForMedia",
    ] {
        if ats.get(key).is_some_and(PVal::truthy) {
            http = true;
            items.push(Item {
                name: key.into(),
                status: Some(Status::Partial),
                detail: "allows plain HTTP".into(),
            });
        }
    }
    if let Some(PVal::Dict(domains)) = ats.get("NSExceptionDomains") {
        for (domain, d) in domains.iter().take(1000) {
            let mut what = Vec::new();
            for k in [
                "NSExceptionAllowsInsecureHTTPLoads",
                "NSTemporaryExceptionAllowsInsecureHTTPLoads",
                "NSThirdPartyExceptionAllowsInsecureHTTPLoads",
            ] {
                if d.get(k).is_some_and(PVal::truthy) {
                    http = true;
                    what.push("allows plain HTTP".to_string());
                    break;
                }
            }
            for k in [
                "NSExceptionMinimumTLSVersion",
                "NSTemporaryExceptionMinimumTLSVersion",
                "NSThirdPartyExceptionMinimumTLSVersion",
            ] {
                if let Some(v) = d.get(k).and_then(PVal::str) {
                    if v != "TLSv1.3" {
                        what.push(format!("minimum {v}"));
                    }
                }
            }
            if !what.is_empty() {
                items.push(Item {
                    name: domain.clone(),
                    status: Some(if what.iter().any(|w| w.contains("HTTP")) {
                        Status::Partial
                    } else {
                        Status::Info
                    }),
                    detail: what.join(", "),
                });
            }
        }
    }
    if items.is_empty() {
        return None;
    }
    let n = items.len();
    let detail = if http {
        format!(
            "{n} exception{} plain HTTP or old TLS ({}): unencrypted connections have no key exchange to protect",
            if n == 1 { " allows" } else { "s allow" },
            items.iter().map(|i| i.name.as_str()).take(5).collect::<Vec<_>>().join(", ")
        )
    } else {
        format!(
            "{n} domain{} may use TLS below 1.3 ({}): the app still offers TLS 1.3 with ML-KEM, but a server that stops at TLS 1.2 connects classically",
            if n == 1 { "" } else { "s" },
            items.iter().map(|i| i.name.as_str()).take(5).collect::<Vec<_>>().join(", ")
        )
    };
    Some(
        Finding::new(
            "App Transport Security exceptions",
            if http { Status::Partial } else { Status::Info },
            detail,
        )
        .with_items(items),
    )
}

// ---------------------------------------------------------------------------
// Entry point

/// What was read, for the footer.
pub struct Scan {
    pub findings: Vec<Finding>,
    pub footer: String,
}

fn analyse(pkg: &Package) -> Result<Vec<Finding>> {
    let rows = if pkg.get("AndroidManifest.xml").is_some() {
        android(pkg, false)?
    } else if pkg.get("base/manifest/AndroidManifest.xml").is_some() {
        android(pkg, true)?
    } else if let Some((prefix, mac)) = apple_root(pkg) {
        apple(pkg, &prefix, mac)?
    } else {
        bail!("not an Android (APK, AAB) or Apple (IPA, .app) package: no AndroidManifest.xml or Info.plist")
    };
    Ok(rows.into_iter().map(|f| f.with_check("app")).collect())
}

/// Read app packages.
pub fn scan_paths(paths: &[impl AsRef<Path>]) -> Result<Scan> {
    let mut findings = Vec::new();
    let mut notes = Vec::new();
    for p in paths {
        let p = p.as_ref();
        let pkg = Package::open(p).with_context(|| format!("reading {}", p.display()))?;
        findings.extend(analyse(&pkg).with_context(|| format!("reading {}", p.display()))?);
        notes.push(footer_line(&pkg, &p.display().to_string()));
    }
    notes.push("pq-doctor read the package locally: it extracted, ran and sent nothing.".into());
    notes.push("Live traffic from a device: `pq-doctor pcap`. The app's servers: `pq-doctor probe <host>`.".into());
    Ok(Scan {
        findings,
        footer: notes.join("\n"),
    })
}

fn footer_line(pkg: &Package, name: &str) -> String {
    let mut s = format!(
        "{name}: read {} files ({}).",
        pkg.files.get(),
        mib(pkg.read.get())
    );
    if pkg.truncated.get() {
        s.push_str(" Some files were larger than pq-doctor reads; only their start was checked.");
    }
    if pkg.skipped.get() > 0 {
        s.push_str(&format!(
            " Skipped {} encrypted or unsupported entr{}.",
            pkg.skipped.get(),
            if pkg.skipped.get() == 1 { "y" } else { "ies" }
        ));
    }
    s
}

// ---------------------------------------------------------------------------
// Tests

#[cfg(test)]
mod tests {
    use super::*;

    // --- builders -------------------------------------------------------

    /// A ZIP file: (name, data, deflate?).
    fn zip(files: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, data, deflate) in files {
            let body = if *deflate {
                miniz_oxide::deflate::compress_to_vec(data, 6)
            } else {
                data.to_vec()
            };
            let off = out.len() as u32;
            let method: u16 = if *deflate { 8 } else { 0 };
            out.extend(0x0403_4b50u32.to_le_bytes());
            out.extend(20u16.to_le_bytes());
            out.extend(0u16.to_le_bytes());
            out.extend(method.to_le_bytes());
            out.extend([0u8; 8]); // time, date, crc
            out.extend((body.len() as u32).to_le_bytes());
            out.extend((data.len() as u32).to_le_bytes());
            out.extend((name.len() as u16).to_le_bytes());
            out.extend(0u16.to_le_bytes());
            out.extend(name.as_bytes());
            out.extend(&body);

            cd.extend(0x0201_4b50u32.to_le_bytes());
            cd.extend(20u16.to_le_bytes());
            cd.extend(20u16.to_le_bytes());
            cd.extend(0u16.to_le_bytes());
            cd.extend(method.to_le_bytes());
            cd.extend([0u8; 8]);
            cd.extend((body.len() as u32).to_le_bytes());
            cd.extend((data.len() as u32).to_le_bytes());
            cd.extend((name.len() as u16).to_le_bytes());
            cd.extend([0u8; 12]); // extra, comment, disk, internal attrs, external attrs (part)
            cd.extend([0u8; 0]);
            cd.extend(off.to_le_bytes());
            cd.extend(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        out.extend(&cd);
        out.extend(0x0605_4b50u32.to_le_bytes());
        out.extend([0u8; 4]);
        out.extend((files.len() as u16).to_le_bytes());
        out.extend((files.len() as u16).to_le_bytes());
        out.extend((cd.len() as u32).to_le_bytes());
        out.extend(cd_off.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out
    }

    /// Binary XML: elements as (depth, name, attrs (name, res id, value)).
    enum V<'a> {
        S(&'a str),
        I(u32),
        B(bool),
    }
    /// (depth, element name, attributes (name, resource id, value), text).
    type XmlEl<'a> = (usize, &'a str, Vec<(&'a str, u32, V<'a>)>, Option<&'a str>);
    fn axml_doc(els: &[XmlEl]) -> Vec<u8> {
        // String pool: attribute names first (indexed by resource map).
        let mut strings: Vec<String> = Vec::new();
        let idx = |s: &str, strings: &mut Vec<String>| -> u32 {
            if let Some(i) = strings.iter().position(|x| x == s) {
                return i as u32;
            }
            strings.push(s.to_string());
            (strings.len() - 1) as u32
        };
        let mut ids = Vec::new();
        for (_, _, attrs, _) in els {
            for (n, id, _) in attrs {
                if *id != 0 && !strings.iter().any(|x| x == n) {
                    idx(n, &mut strings);
                    ids.push(*id);
                }
            }
        }
        let mut body = Vec::new();
        let mut stack: Vec<usize> = Vec::new();
        let close = |body: &mut Vec<u8>| {
            body.extend(0x0103u16.to_le_bytes());
            body.extend(16u16.to_le_bytes());
            body.extend(24u32.to_le_bytes());
            body.extend([0u8; 16]);
        };
        for (depth, name, attrs, text) in els {
            while stack.len() > *depth {
                stack.pop();
                close(&mut body);
            }
            let ni = idx(name, &mut strings);
            let mut a = Vec::new();
            for (n, _, v) in attrs {
                let an = idx(n, &mut strings);
                let (raw, t, d) = match v {
                    V::S(s) => {
                        let si = idx(s, &mut strings);
                        (si, 0x03u8, si)
                    }
                    V::I(i) => (u32::MAX, 0x10, *i),
                    V::B(b) => (u32::MAX, 0x12, if *b { u32::MAX } else { 0 }),
                };
                a.extend(u32::MAX.to_le_bytes());
                a.extend(an.to_le_bytes());
                a.extend(raw.to_le_bytes());
                a.extend(8u16.to_le_bytes());
                a.push(0);
                a.push(t);
                a.extend(d.to_le_bytes());
            }
            let ext_len = 20 + a.len();
            body.extend(0x0102u16.to_le_bytes());
            body.extend(16u16.to_le_bytes());
            body.extend(((16 + ext_len) as u32).to_le_bytes());
            body.extend([0u8; 8]);
            body.extend(u32::MAX.to_le_bytes());
            body.extend(ni.to_le_bytes());
            body.extend(20u16.to_le_bytes());
            body.extend(20u16.to_le_bytes());
            body.extend((attrs.len() as u16).to_le_bytes());
            body.extend([0u8; 6]);
            body.extend(a);
            stack.push(0);
            if let Some(t) = text {
                let ti = idx(t, &mut strings);
                body.extend(0x0104u16.to_le_bytes());
                body.extend(16u16.to_le_bytes());
                body.extend(28u32.to_le_bytes());
                body.extend([0u8; 8]);
                body.extend(ti.to_le_bytes());
                body.extend([0u8; 8]);
            }
        }
        while stack.pop().is_some() {
            close(&mut body);
        }
        // UTF-16 string pool.
        let mut data = Vec::new();
        let mut offs = Vec::new();
        for s in &strings {
            offs.push(data.len() as u32);
            let u: Vec<u16> = s.encode_utf16().collect();
            data.extend((u.len() as u16).to_le_bytes());
            for c in u {
                data.extend(c.to_le_bytes());
            }
            data.extend([0, 0]);
        }
        while data.len() % 4 != 0 {
            data.push(0);
        }
        let start = 28 + 4 * strings.len();
        let mut pool = Vec::new();
        pool.extend(0x0001u16.to_le_bytes());
        pool.extend(28u16.to_le_bytes());
        pool.extend(((start + data.len()) as u32).to_le_bytes());
        pool.extend((strings.len() as u32).to_le_bytes());
        pool.extend(0u32.to_le_bytes());
        pool.extend(0u32.to_le_bytes());
        pool.extend((start as u32).to_le_bytes());
        pool.extend(0u32.to_le_bytes());
        for o in offs {
            pool.extend(o.to_le_bytes());
        }
        pool.extend(data);
        let mut map = Vec::new();
        map.extend(0x0180u16.to_le_bytes());
        map.extend(8u16.to_le_bytes());
        map.extend(((8 + 4 * ids.len()) as u32).to_le_bytes());
        for i in ids {
            map.extend(i.to_le_bytes());
        }
        let mut out = Vec::new();
        out.extend(0x0003u16.to_le_bytes());
        out.extend(8u16.to_le_bytes());
        out.extend(((8 + pool.len() + map.len() + body.len()) as u32).to_le_bytes());
        out.extend(pool);
        out.extend(map);
        out.extend(body);
        out
    }

    fn manifest_axml(min: u32, cleartext: bool, nsc: bool) -> Vec<u8> {
        let mut app = vec![("usesCleartextTraffic", ATTR_CLEARTEXT, V::B(cleartext))];
        if nsc {
            app.push(("networkSecurityConfig", ATTR_NSC, V::I(0x7f13_0001)));
        }
        axml_doc(&[
            (
                0,
                "manifest",
                vec![
                    ("versionName", ATTR_VERSION_NAME, V::S("1.2.3")),
                    ("package", 0, V::S("org.example.app")),
                ],
                None,
            ),
            (
                1,
                "uses-sdk",
                vec![
                    ("minSdkVersion", ATTR_MIN_SDK, V::I(min)),
                    ("targetSdkVersion", ATTR_TARGET_SDK, V::I(35)),
                ],
                None,
            ),
            (1, "application", app, None),
        ])
    }

    fn pkg(files: &[(&str, &[u8], bool)]) -> Package {
        Package::from_zip(Src::Mem(zip(files))).unwrap()
    }

    fn row<'a>(f: &'a [Finding], prefix: &str) -> &'a Finding {
        f.iter()
            .find(|x| x.layer.starts_with(prefix))
            .unwrap_or_else(|| {
                panic!(
                    "no row {prefix}: {:#?}",
                    f.iter().map(|x| &x.layer).collect::<Vec<_>>()
                )
            })
    }

    fn go_binary(minor: u32) -> Vec<u8> {
        let mut b = vec![0u8; 5000];
        b.extend(GO_MAGIC);
        b.extend([8, 2]);
        b.extend([0u8; 16]);
        b.push(9);
        b.extend(format!("go1.{minor}.3").as_bytes());
        b.extend(vec![0u8; 100]);
        b
    }

    // --- Android ----------------------------------------------------------

    #[test]
    fn flutter_okhttp_apk() {
        let mut flutter = vec![0u8; 3000];
        flutter.extend(b"\x003.14.1 (stable) (Tue Nov 17 2026 +0000) on \"android_arm64\"\x00");
        let mut old_flutter = vec![0u8; 10];
        old_flutter.extend(b"\x003.12.2 (stable) (Tue Jun 9 2026) on \"android_arm\"\x00");
        let dex =
            b"dex\n035\0....Lokhttp3/OkHttpClient;....okhttp/4.12.0\0..Lorg/bouncycastle/jce/X;"
                .to_vec();
        let mut ssl = vec![0u8; 100];
        ssl.extend(b"OpenSSL 1.1.1w  11 Sep 2023\0");
        let man = manifest_axml(21, true, false);
        let p = pkg(&[
            ("AndroidManifest.xml", &man, true),
            ("classes.dex", &dex, true),
            ("lib/arm64-v8a/libflutter.so", &flutter, true),
            ("lib/armeabi-v7a/libflutter.so", &old_flutter, true),
            ("lib/arm64-v8a/libcrypto.so", &ssl, false),
            ("lib/arm64-v8a/libgojni.so", &go_binary(22), true),
            ("lib/arm64-v8a/libcronet.133.0.6943.49.so", b"x", false),
        ]);
        let f = analyse(&p).unwrap();
        let s = row(&f, "app org.example.app (Android)");
        assert_eq!(s.status, Status::Info);
        assert!(
            s.detail.contains("min SDK 21 (Android 5.0)"),
            "{}",
            s.detail
        );
        assert!(s.detail.contains("version 1.2.3"));
        let ok = row(&f, "OkHttp 4.12.0 → platform TLS");
        assert_eq!(ok.status, Status::Unknown);
        assert!(ok.detail.contains("Android 9 and older"));
        assert_eq!(row(&f, "Flutter engine, Dart 3.14.1").status, Status::Pq);
        assert_eq!(row(&f, "bundled OpenSSL 1.1.1").status, Status::NotPq);
        assert_eq!(row(&f, "Go 1.22").status, Status::NotPq);
        assert_eq!(row(&f, "Cronet 133.0.6943.49").status, Status::Pq);
        assert_eq!(row(&f, "Cleartext HTTP allowed").status, Status::Partial);
        assert_eq!(row(&f, "Bouncy Castle").status, Status::Info);
        assert!(f.iter().all(|x| x.check == "app"));
    }

    #[test]
    fn verdict_thresholds() {
        assert_eq!(dart_row(Some("3.13.6"), "x").status, Status::NotPq);
        assert_eq!(dart_row(Some("3.13.7"), "x").status, Status::Pq);
        assert_eq!(dart_row(Some("3.14.0"), "x").status, Status::Pq);
        assert_eq!(dart_row(None, "x").status, Status::Unknown);
        assert_eq!(
            cronet_row(Some("132.0.6834.79"), "x", true).status,
            Status::NotPq
        );
        assert_eq!(
            cronet_row(Some("133.0.6943.0"), "x", true).status,
            Status::Pq
        );
        assert_eq!(cronet_row(None, "x", false).status, Status::Unknown);
        assert_eq!(go_row("1.24", "x").status, Status::Pq);
        assert_eq!(go_row("1.23", "x").status, Status::NotPq);
        assert_eq!(
            openssl_row(&TlsLib::OpenSsl(3, 5, 1), "x").status,
            Status::Pq
        );
    }

    #[test]
    fn openssl_banner_only() {
        let b = |s: &str| openssl_banner(s.as_bytes());
        assert_eq!(
            b("OpenSSL 1.1.1w  11 Sep 2023"),
            Some(TlsLib::OpenSsl(1, 1, 1))
        );
        assert_eq!(
            b("OpenSSL 3.5.4 30 Sep 2025"),
            Some(TlsLib::OpenSsl(3, 5, 4))
        );
        assert_eq!(b("OpenSSL 1.0.2 or later is required"), None);
        assert_eq!(b("OpenSSL 3 license"), None);
        assert_eq!(b("OpenSSL "), None);
    }

    #[test]
    fn conscrypt_and_nsc() {
        let man = manifest_axml(29, false, true);
        let nsc_xml = axml_doc(&[
            (0, "network-security-config", vec![], None),
            (
                1,
                "base-config",
                vec![("cleartextTrafficPermitted", 0, V::B(false))],
                None,
            ),
            (
                1,
                "domain-config",
                vec![("cleartextTrafficPermitted", 0, V::B(true))],
                None,
            ),
            (
                2,
                "domain",
                vec![("includeSubdomains", 0, V::B(true))],
                Some("legacy.example.com"),
            ),
            (1, "domain-config", vec![], None),
            (2, "domain", vec![], Some("api.example.com")),
            (2, "pin-set", vec![], None),
            (3, "pin", vec![("digest", 0, V::S("SHA-256"))], Some("abc=")),
            (1, "debug-overrides", vec![], None),
            (2, "trust-anchors", vec![], None),
            (3, "certificates", vec![("src", 0, V::S("user"))], None),
        ]);
        let props = b"org.conscrypt.version.major=2\norg.conscrypt.version.minor=7\norg.conscrypt.version.patch=0\n";
        let p = pkg(&[
            ("AndroidManifest.xml", &man, false),
            ("res/xml/layout_main.xml", b"\x03\x00garbage", false),
            ("res/a1.xml", &nsc_xml, true),
            ("org/conscrypt/conscrypt.properties", props, false),
            ("lib/x86_64/libconscrypt_jni.so", b"x", false),
            ("classes.dex", b"Lorg/conscrypt/Conscrypt;", false),
        ]);
        let f = analyse(&p).unwrap();
        assert_eq!(row(&f, "bundled Conscrypt 2.7.0").status, Status::Pq);
        assert_eq!(row(&f, "Android platform TLS").status, Status::Unknown);
        assert!(!row(&f, "Android platform TLS").detail.contains("Android 9"));
        let n = row(&f, "Network security config");
        assert!(n.detail.contains("2 domain configs"), "{}", n.detail);
        assert!(
            n.detail.contains("pins for api.example.com"),
            "{}",
            n.detail
        );
        assert!(n.detail.contains("user-installed CAs"));
        let c = row(&f, "Cleartext HTTP allowed");
        assert!(c.detail.contains("legacy.example.com"), "{}", c.detail);
    }

    /// aapt2 protobuf XML, as in an AAB.
    fn pb_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                return;
            }
            out.push(b | 0x80);
        }
    }
    fn pb_bytes(field: u64, body: &[u8], out: &mut Vec<u8>) {
        pb_varint(field << 3 | 2, out);
        pb_varint(body.len() as u64, out);
        out.extend(body);
    }
    fn pb_attr(name: &str, id: u32, value: &str, int: Option<i32>) -> Vec<u8> {
        let mut a = Vec::new();
        pb_bytes(2, name.as_bytes(), &mut a);
        pb_bytes(3, value.as_bytes(), &mut a);
        pb_varint(5 << 3, &mut a);
        pb_varint(id as u64, &mut a);
        if let Some(i) = int {
            let mut prim = Vec::new();
            pb_varint(6 << 3, &mut prim);
            pb_varint(i as u32 as u64, &mut prim);
            let mut item = Vec::new();
            pb_bytes(7, &prim, &mut item);
            pb_bytes(6, &item, &mut a);
        }
        a
    }
    fn pb_element(name: &str, attrs: &[Vec<u8>], children: &[Vec<u8>]) -> Vec<u8> {
        let mut e = Vec::new();
        pb_bytes(3, name.as_bytes(), &mut e);
        for a in attrs {
            pb_bytes(4, a, &mut e);
        }
        for c in children {
            pb_bytes(5, c, &mut e);
        }
        let mut node = Vec::new();
        pb_bytes(1, &e, &mut node);
        node
    }

    #[test]
    fn aab_proto_manifest() {
        let sdk = pb_element(
            "uses-sdk",
            &[
                pb_attr("minSdkVersion", ATTR_MIN_SDK, "26", Some(26)),
                pb_attr("targetSdkVersion", ATTR_TARGET_SDK, "", Some(35)),
            ],
            &[],
        );
        let man = pb_element(
            "manifest",
            &[pb_attr("package", 0, "org.example.bundle", None)],
            &[sdk],
        );
        let p = pkg(&[
            ("base/manifest/AndroidManifest.xml", &man, true),
            (
                "base/dex/classes.dex",
                b"Lorg/chromium/net/CronetEngine;",
                true,
            ),
            ("base/lib/arm64-v8a/libflutter.so", b"nothing", true),
        ]);
        let f = analyse(&p).unwrap();
        let s = row(&f, "app org.example.bundle (Android, AAB)");
        assert!(
            s.detail.contains("min SDK 26 (Android 8.0)"),
            "{}",
            s.detail
        );
        assert!(s.detail.contains("target SDK 35"));
        assert_eq!(
            row(&f, "Cronet (Google Play services)").status,
            Status::Unknown
        );
        assert_eq!(
            row(&f, "Flutter engine (BoringSSL)").status,
            Status::Unknown
        );
    }

    // --- Apple ------------------------------------------------------------

    /// A binary plist of a dict tree; values are strings, bools or dicts.
    enum P {
        S(&'static str),
        B(bool),
        D(Vec<(&'static str, P)>),
    }
    fn bplist_of(root: &P) -> Vec<u8> {
        fn marker(kind: u8, n: usize) -> Vec<u8> {
            if n < 15 {
                vec![kind | n as u8]
            } else {
                vec![kind | 0x0f, 0x10, n as u8]
            }
        }
        fn add(p: &P, objs: &mut Vec<Vec<u8>>) -> usize {
            let me = objs.len();
            objs.push(Vec::new());
            let bytes = match p {
                P::S(s) => {
                    let mut b = marker(0x50, s.len());
                    b.extend(s.as_bytes());
                    b
                }
                P::B(v) => vec![if *v { 0x09 } else { 0x08 }],
                P::D(kv) => {
                    let mut keys = Vec::new();
                    let mut vals = Vec::new();
                    for (k, v) in kv {
                        keys.push(add(&P::S(k), objs));
                        vals.push(add(v, objs));
                    }
                    let mut b = marker(0xD0, kv.len());
                    b.extend(keys.iter().map(|k| *k as u8));
                    b.extend(vals.iter().map(|v| *v as u8));
                    b
                }
            };
            objs[me] = bytes;
            me
        }
        let mut objs = Vec::new();
        add(root, &mut objs);
        let mut out = b"bplist00".to_vec();
        let mut offs = Vec::new();
        for o in &objs {
            offs.push(out.len() as u16);
            out.extend(o);
        }
        let table = out.len();
        for o in &offs {
            out.extend(o.to_be_bytes());
        }
        let mut trailer = vec![0u8; 6];
        trailer.push(2); // offset size
        trailer.push(1); // ref size
        trailer.extend((objs.len() as u64).to_be_bytes());
        trailer.extend(0u64.to_be_bytes());
        trailer.extend((table as u64).to_be_bytes());
        out.extend(trailer);
        out
    }

    #[test]
    fn ipa_with_binary_plist() {
        let info = bplist_of(&P::D(vec![
            ("CFBundleIdentifier", P::S("org.example.ios")),
            ("CFBundleExecutable", P::S("Runner")),
            ("CFBundleShortVersionString", P::S("2.0")),
            ("DTPlatformName", P::S("iphoneos")),
            ("MinimumOSVersion", P::S("15.0")),
            (
                "NSAppTransportSecurity",
                P::D(vec![
                    ("NSAllowsArbitraryLoads", P::B(true)),
                    (
                        "NSExceptionDomains",
                        P::D(vec![(
                            "old.example.com",
                            P::D(vec![("NSExceptionMinimumTLSVersion", P::S("TLSv1.0"))]),
                        )]),
                    ),
                ]),
            ),
        ]));
        let mut exe = vec![0u8; 5000];
        exe.extend(b"\0_SSLHandshake\0_NSURLSession\0");
        let mut flutter = vec![0u8; 5000];
        flutter.extend(b"\x003.13.6 (stable) (Mon Oct 1 2026) on \"ios_arm64\"\0");
        let p = pkg(&[
            ("Payload/Runner.app/Info.plist", &info, true),
            ("Payload/Runner.app/Runner", &exe, true),
            (
                "Payload/Runner.app/Frameworks/Flutter.framework/Flutter",
                &flutter,
                true,
            ),
            (
                "Payload/Runner.app/Frameworks/App.framework/App",
                &go_binary(25),
                true,
            ),
            (
                "Payload/Runner.app/PlugIns/Share.appex/Info.plist",
                b"<plist/>",
                false,
            ),
        ]);
        let f = analyse(&p).unwrap();
        let s = row(&f, "app org.example.ios (iOS)");
        assert!(s.detail.contains("minimum iOS 15.0"), "{}", s.detail);
        let sys = row(&f, "iOS system TLS (min iOS 15.0)");
        assert_eq!(sys.status, Status::Partial);
        assert!(sys.detail.contains("iOS 26+"));
        assert_eq!(row(&f, "Secure Transport").status, Status::NotPq);
        let ats = row(&f, "App Transport Security exceptions");
        assert_eq!(ats.status, Status::Partial);
        assert_eq!(ats.items.len(), 2);
        assert_eq!(row(&f, "Flutter engine, Dart 3.13.6").status, Status::NotPq);
        assert_eq!(row(&f, "Go 1.25").status, Status::Pq);
    }

    #[test]
    fn mac_app_dir_with_xml_plist() {
        let dir = std::env::temp_dir().join(format!("pq-doctor-app-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let c = dir.join("Example.app/Contents");
        std::fs::create_dir_all(c.join("MacOS")).unwrap();
        std::fs::create_dir_all(c.join("Frameworks/Sparkle.framework/Versions/B")).unwrap();
        std::fs::write(
            c.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <!-- a comment -->
  <key>CFBundleIdentifier</key><string>org.example.mac</string>
  <key>CFBundleExecutable</key><string>Example</string>
  <key>LSMinimumSystemVersion</key><string>26.0</string>
  <key>CFBundleURLTypes</key><array><dict><key>x</key><string>a &amp; b</string></dict></array>
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSExceptionDomains</key>
    <dict>
      <key>legacy.example.com</key>
      <dict><key>NSExceptionMinimumTLSVersion</key><string>TLSv1.2</string><key>NSIncludesSubdomains</key><true/></dict>
    </dict>
  </dict>
</dict>
</plist>"#,
        )
        .unwrap();
        let mut ssl = vec![0u8; 5000];
        ssl.extend(b"OpenSSL 3.5.2 5 Aug 2025\0");
        std::fs::write(c.join("MacOS/Example"), &ssl).unwrap();
        std::fs::write(
            c.join("Frameworks/Sparkle.framework/Versions/B/Sparkle"),
            vec![1u8; 5000],
        )
        .unwrap();
        let s = scan_paths(&[dir.join("Example.app")]).unwrap();
        let f = &s.findings;
        assert!(row(f, "app org.example.mac (macOS)")
            .detail
            .contains("minimum macOS 26.0"));
        assert_eq!(
            row(f, "macOS system TLS (min macOS 26.0)").status,
            Status::Pq
        );
        assert_eq!(row(f, "bundled OpenSSL 3.5.2").status, Status::Pq);
        let ats = row(f, "App Transport Security exceptions");
        assert_eq!(ats.status, Status::Info);
        assert!(s.footer.contains("extracted, ran and sent nothing"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plist_parsers() {
        let x = xml_plist("<plist><dict><key>a</key><integer>7</integer><key>b</key><false/><key>c</key><array><string>x</string><dict/></array></dict></plist>").unwrap();
        assert_eq!(x.get("a"), Some(&PVal::Int(7)));
        assert_eq!(x.get("b"), Some(&PVal::Bool(false)));
        assert!(xml_plist("<plist><dict><key>a</key>").is_none());
        let b = bplist_of(&P::D(vec![("k", P::S("v"))]));
        assert_eq!(bplist(&b).unwrap().get("k").and_then(PVal::str), Some("v"));
    }

    // --- untrusted input --------------------------------------------------

    #[test]
    fn garbage_never_panics() {
        let man = manifest_axml(24, false, true);
        let good = zip(&[
            ("AndroidManifest.xml", &man, true),
            ("classes.dex", b"Lokhttp3/", true),
        ]);
        // Every truncation and a sweep of single-byte corruptions.
        for cut in 0..good.len() {
            if let Ok(p) = Package::from_zip(Src::Mem(good[..cut].to_vec())) {
                let _ = analyse(&p);
            }
        }
        for i in 0..good.len() {
            for v in [0x00, 0xff, 0x7f] {
                let mut b = good.clone();
                b[i] = v;
                if let Ok(p) = Package::from_zip(Src::Mem(b)) {
                    let _ = analyse(&p);
                }
            }
        }
        // Parsers on their own.
        for cut in 0..man.len() {
            let _ = xml(&man[..cut]);
            let mut b = man.clone();
            b[cut] ^= 0xa5;
            let _ = xml(&b);
        }
        let info = bplist_of(&P::D(vec![("a", P::D(vec![("b", P::S("c"))]))]));
        for cut in 0..info.len() {
            let _ = plist(&info[..cut]);
            let mut b = info.clone();
            b[cut] ^= 0x5a;
            let _ = plist(&b);
        }
        for junk in [
            &b""[..],
            b"PK",
            b"\x03\x00\x08\x00\xff\xff\xff\xff",
            b"bplist00",
            &[0u8; 64],
        ] {
            let _ = xml(junk);
            let _ = plist(junk);
            let _ = proto_fields(junk);
            let _ = Package::from_zip(Src::Mem(junk.to_vec()));
        }
    }

    #[test]
    fn self_referencing_bplist_terminates() {
        // A dict whose value is itself: depth and budget limits stop it.
        let mut out = b"bplist00".to_vec();
        out.extend([0xD1, 1, 0]); // dict {obj1: obj0}
        out.extend([0x51, b'k']);
        let table = out.len();
        out.extend([8u8, 11]);
        let mut t = vec![0u8; 6];
        t.extend([1, 1]);
        t.extend(2u64.to_be_bytes());
        t.extend(0u64.to_be_bytes());
        t.extend((table as u64).to_be_bytes());
        out.extend(t);
        let _ = bplist(&out);
    }

    #[test]
    fn zip_bomb_is_capped() {
        // 64 MiB of zeros deflates to ~64 KiB; read it with a 1 MiB cap.
        let big = vec![0u8; 64 << 20];
        let p = pkg(&[("AndroidManifest.xml", &big, true)]);
        let e = p.get("AndroidManifest.xml").unwrap().clone();
        let mut r = p.reader(&e, 1 << 20).unwrap();
        let mut n = 0;
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let k = r.read(&mut buf).unwrap();
            if k == 0 {
                break;
            }
            n += k;
        }
        assert_eq!(n, 1 << 20);
        drop(r);
        assert!(p.truncated.get());
        // The manifest is over the small-file cap: an error, not a hang.
        assert!(analyse(&p).is_err());
        // The total budget applies across entries too.
        p.left.set(10);
        let mut r = p.reader(&e, 1 << 20).unwrap();
        let mut v = Vec::new();
        r.read_to_end(&mut v).unwrap();
        assert_eq!(v.len(), 10);
    }

    #[test]
    fn scanner_finds_across_chunks() {
        let mut b = vec![0u8; CHUNK - 3];
        b.extend(b"Lokhttp3/");
        b.extend(vec![1u8; CHUNK * 2]);
        b.extend(b"okhttp/4.9.3");
        let hits = scan(&mut &b[..], &[b"Lokhttp3/", b"okhttp/"], 4).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(version_prefix(&hits[1].after[7..]), "4.9.3");
        // Matches are reported once even in the overlap between chunks.
        let mut b = Vec::new();
        for _ in 0..3 {
            b.extend(vec![0u8; CHUNK - 5000]);
            b.extend(b"needle");
        }
        let hits = scan(&mut &b[..], &[b"needle"], 10).unwrap();
        assert_eq!(hits.len(), 3);
    }

    #[test]
    fn not_a_package() {
        let p = pkg(&[("readme.txt", b"hello", false)]);
        assert!(analyse(&p).is_err());
        assert!(Package::from_zip(Src::Mem(b"not a zip at all, sorry".to_vec())).is_err());
    }
}
