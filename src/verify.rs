//! `pq-doctor verify`: check a signed evidence pack offline.
//!
//! The pack is a zip in the `jackline-control-evidence-pack/1` format (as
//! exported by Jackline Control). `MANIFEST.json` lists the SHA-256 and size
//! of every other file; `MANIFEST.json.sig` is a base64 Ed25519 signature
//! over the manifest's exact bytes. An optional post-quantum co-signature
//! adds `signing.pq` (ML-DSA-65) to the manifest and
//! `MANIFEST.json.mldsa65.sig` to the zip; when either is there, both must
//! be, and both signatures must verify.
//!
//! Checks, in order: the format is known; the signature (or signatures)
//! verify; the signer is the one `--key` names; every listed file is there
//! with its size and SHA-256; nothing else is in the pack. Every problem is
//! reported, not only the first.
//!
//! The zip is never extracted: entries are decompressed in memory, hashed
//! as they stream, and capped per entry, in total and in number (zip
//! bombs). Entry names are only compared, never used as paths; a name with
//! `..`, a leading `/` or `\`, a backslash or a drive letter is a problem.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek};

use anyhow::{Context, Result};
use aws_lc_rs::digest;
use aws_lc_rs::signature::{UnparsedPublicKey, ED25519, ML_DSA_65};
use base64::Engine as _;
use serde::{Deserialize, Serialize};

pub const FORMAT: &str = "jackline-control-evidence-pack/1";
pub const MANIFEST: &str = "MANIFEST.json";
pub const SIGNATURE: &str = "MANIFEST.json.sig";
pub const PQ_SIGNATURE: &str = "MANIFEST.json.mldsa65.sig";
const ED25519_NAME: &str = "Ed25519";
const ML_DSA_65_NAME: &str = "ML-DSA-65";
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// How much of a zip pq-doctor will read.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Decompressed bytes over all entries.
    pub total: u64,
    /// Decompressed bytes of one entry.
    pub entry: u64,
    /// Entries in the central directory.
    pub entries: u64,
    /// `MANIFEST.json`, which is parsed whole.
    pub manifest: u64,
    /// Each signature file.
    pub signature: u64,
    /// `attestation.json`, which is parsed whole.
    pub attestation: u64,
    /// `report.json`, read to bind an attestation's subject and claims.
    pub report: u64,
    /// `ASSESSOR.json`, which is parsed whole.
    pub assessor: u64,
}

pub const LIMITS: Limits = Limits {
    total: 1 << 30,
    entry: 512 << 20,
    entries: 100_000,
    manifest: 64 << 20,
    signature: 64 << 10,
    attestation: 1 << 20,
    report: 64 << 20,
    assessor: 64 << 10,
};

/// The manifest's fields past `format`, which is checked on its own first.
#[derive(Deserialize)]
struct Manifest {
    created_at: String,
    created_at_unix: i64,
    window: Window,
    signing: Signing,
    files: Vec<FileEntry>,
}

#[derive(Deserialize, Serialize, Clone, Copy)]
struct Window {
    since_unix: i64,
    until_unix: i64,
}

#[derive(Deserialize)]
struct Signing {
    algorithm: String,
    public_key: String,
    fingerprint: String,
    #[serde(default)]
    pq: Option<PqSigning>,
}

#[derive(Deserialize)]
struct PqSigning {
    algorithm: String,
    public_key: String,
}

#[derive(Deserialize)]
struct FileEntry {
    path: String,
    sha256: String,
    bytes: u64,
}

/// What `verify` found: the `--json` output.
#[derive(Debug, Default, Serialize)]
pub struct Verdict {
    pub verified: bool,
    /// The key that signed the manifest; `null` when there is no readable manifest.
    pub signer: Option<Signer>,
    /// `null` when the pack has no post-quantum co-signature.
    pub pq_cosignature: Option<PqCosignature>,
    /// Present when the pack carries `attestation.json` (a
    /// `pq-doctor-attestation/1` or `/2` readiness attestation).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation: Option<crate::attestation::AttestationOut>,
    /// Present when the pack carries `ASSESSOR.json` (an independent
    /// assessor countersignature).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assessor: Option<crate::assessor::AssessorOut>,
    /// Present when `--transparency FILE` was supplied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transparency: Option<crate::transparency::TransparencyOut>,
    /// Present when `--live --online` re-verified the attested targets.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live: Option<crate::live::LiveOut>,
    /// Present when `--policy FILE` was applied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<crate::policy::PolicyOut>,
    pub format: Option<String>,
    pub created_at: Option<String>,
    pub created_at_unix: Option<i64>,
    pub window: Option<WindowOut>,
    /// Every file the manifest lists, and what was found.
    pub files: Vec<FileCheck>,
    pub problems: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Signer {
    pub algorithm: String,
    /// First 32 hex digits of the SHA-256 of the public key, in groups of 4.
    pub fingerprint: String,
    pub public_key: String,
    pub signature_verified: bool,
    /// `--key` was given (and the verdict says whether it matched).
    pub pinned: bool,
}

#[derive(Debug, Serialize)]
pub struct PqCosignature {
    pub algorithm: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub public_key: String,
    pub verified: bool,
}

#[derive(Debug, Serialize)]
pub struct WindowOut {
    pub since_unix: i64,
    pub until_unix: i64,
    pub since: String,
    pub until: String,
}

#[derive(Debug, Serialize)]
pub struct FileCheck {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
    /// `intact`, `changed`, `missing` or `not_checked` (a limit or an unsafe name).
    pub status: &'static str,
}

impl Verdict {
    pub fn intact(&self) -> usize {
        self.files.iter().filter(|f| f.status == "intact").count()
    }
}

/// The first 32 hex digits of the key's SHA-256, grouped by 4 with `:`.
pub fn fingerprint(public_key: &[u8]) -> String {
    let h = hex(digest::digest(&digest::SHA256, public_key).as_ref());
    h.as_bytes()[..32]
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(":")
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A fingerprint as typed: colons dropped, lower case.
fn normal_fp(s: &str) -> String {
    s.trim().replace(':', "").to_ascii_lowercase()
}

/// `--pq-key`: a base64 ML-DSA-65 public key (or any non-empty base64 public
/// key) or its fingerprint (32 hex digits, colons optional, any case).
pub fn parse_pq_key(s: &str) -> Result<String, String> {
    let t = s.trim();
    let fp = normal_fp(t);
    if fp.len() == 32 && fp.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(t.to_string());
    }
    if B64.decode(t).is_ok_and(|k| !k.is_empty()) {
        return Ok(t.to_string());
    }
    Err("expected the signer's base64 ML-DSA-65 public key or its fingerprint (32 hex digits, colons optional)".into())
}

/// `--key`: a base64 Ed25519 public key (32 bytes) or its fingerprint (32
/// hex digits, colons optional, any case).
pub fn parse_key(s: &str) -> Result<String, String> {
    let t = s.trim();
    let fp = normal_fp(t);
    if fp.len() == 32 && fp.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(t.to_string());
    }
    if B64.decode(t).is_ok_and(|k| k.len() == 32) {
        return Ok(t.to_string());
    }
    Err("expected the signer's base64 Ed25519 public key (44 characters) or its fingerprint (32 hex digits, colons optional)".into())
}

pub(crate) fn key_matches(expected: &str, public_key: &[u8], fp: &str) -> bool {
    let e = expected.trim();
    normal_fp(e) == fp.replace(':', "") || B64.decode(e).is_ok_and(|k| k == public_key)
}

/// Why an entry name can't be trusted, or `None`. Names are compared,
/// never opened, but an extractor would write these outside its folder.
fn unsafe_name(n: &str) -> Option<&'static str> {
    let b = n.as_bytes();
    if n.contains('\0') {
        Some("a NUL byte")
    } else if n.starts_with('/') || n.starts_with('\\') {
        Some("an absolute path")
    } else if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        Some("a drive letter")
    } else if n.contains('\\') {
        Some("a backslash")
    } else if n.split('/').any(|c| c == "..") {
        Some("a `..` component")
    } else {
        None
    }
}

/// Why an entry couldn't be checked.
enum Unread {
    /// Over the per-entry limit, or not readable: a problem for this file.
    Entry(String),
    /// Over the total: stop reading entries.
    Total,
}

/// Read a whole entry (the manifest, a signature), at most `cap` bytes.
fn read_small<R: Read + Seek>(
    zip: &mut zip::ZipArchive<R>,
    idx: usize,
    cap: u64,
    budget: &mut u64,
) -> Result<Vec<u8>, String> {
    let mut f = zip
        .by_index(idx)
        .map_err(|e| format!("can't be read: {e}"))?;
    let cap = cap.min(*budget);
    if f.size() > cap {
        return Err(format!(
            "declares {} bytes, over the {} limit: not read",
            f.size(),
            size_text(cap)
        ));
    }
    let mut v = Vec::new();
    let read = (&mut f).take(cap + 1).read_to_end(&mut v);
    *budget = budget.saturating_sub(v.len() as u64);
    read.map_err(|e| format!("can't be read: {e}"))?;
    if v.len() as u64 > cap {
        return Err(format!("is over the {} limit: not read", size_text(cap)));
    }
    Ok(v)
}

/// A signature file: `None` when absent, empty when unreadable (a problem
/// already reported).
fn read_sig<R: Read + Seek>(
    zip: &mut zip::ZipArchive<R>,
    index: &BTreeMap<String, usize>,
    name: &str,
    lim: &Limits,
    budget: &mut u64,
    problems: &mut Vec<String>,
) -> Option<Vec<u8>> {
    let i = *index.get(name)?;
    Some(
        read_small(zip, i, lim.signature, budget).unwrap_or_else(|e| {
            problems.push(format!("{name} {e}"));
            Vec::new()
        }),
    )
}

/// Stream an entry through SHA-256: (bytes, hex digest).
fn hash_entry<R: Read + Seek>(
    zip: &mut zip::ZipArchive<R>,
    idx: usize,
    lim: &Limits,
    budget: &mut u64,
) -> Result<(u64, String), Unread> {
    let mut f = zip
        .by_index(idx)
        .map_err(|e| Unread::Entry(format!("can't be read: {e}")))?;
    if f.size() > lim.entry {
        return Err(Unread::Entry(format!(
            "declares {} bytes, over the {} limit per file: not read",
            f.size(),
            size_text(lim.entry)
        )));
    }
    if f.size() > *budget {
        return Err(Unread::Total);
    }
    let cap = lim.entry.min(*budget);
    let mut ctx = digest::Context::new(&digest::SHA256);
    let mut buf = vec![0u8; 64 << 10];
    let mut n = 0u64;
    loop {
        let k = match f.read(&mut buf) {
            Ok(k) => k,
            Err(e) => {
                *budget = budget.saturating_sub(n);
                return Err(Unread::Entry(format!("can't be read: {e}")));
            }
        };
        if k == 0 {
            break;
        }
        n += k as u64;
        if n > cap {
            *budget = budget.saturating_sub(n);
            return Err(if cap == lim.entry {
                Unread::Entry(format!(
                    "is over the {} limit per file: not read",
                    size_text(lim.entry)
                ))
            } else {
                Unread::Total
            });
        }
        ctx.update(&buf[..k]);
    }
    *budget = budget.saturating_sub(n);
    Ok((n, hex(ctx.finish().as_ref())))
}

fn size_text(n: u64) -> String {
    if n >= 1 << 30 && n.is_multiple_of(1 << 30) {
        format!("{} GiB", n >> 30)
    } else if n >= 1 << 20 && n.is_multiple_of(1 << 20) {
        format!("{} MiB", n >> 20)
    } else if n >= 1 << 10 && n.is_multiple_of(1 << 10) {
        format!("{} KiB", n >> 10)
    } else {
        format!("{n}-byte")
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// Check a pack. `key` pins the signer (a base64 public key or its
/// fingerprint). An error means the input isn't a readable zip at all;
/// anything wrong inside a zip is a problem in the verdict.
#[allow(dead_code)]
pub fn verify<R: Read + Seek>(r: R, key: Option<&str>, lim: &Limits) -> Result<Verdict> {
    verify_with(r, key, None, None, None, None, lim)
}

/// Like [`verify`], with optional independent trust anchors: the assessor
/// key pin and a signed transparency/revocation statement.
pub fn verify_with<R: Read + Seek>(
    r: R,
    key: Option<&str>,
    pq_key: Option<&str>,
    assessor_key: Option<&str>,
    assessor_pq_key: Option<&str>,
    transparency: Option<(&[u8], Option<&str>, Option<&str>)>,
    lim: &Limits,
) -> Result<Verdict> {
    let mut v = Verdict::default();
    let mut zip = zip::ZipArchive::new(r).context("not a zip file")?;
    if zip.len() as u64 > lim.entries {
        v.problems.push(format!(
            "the zip has {} entries, over the limit of {}: not read",
            zip.len(),
            lim.entries
        ));
        return Ok(v);
    }
    if zip.has_duplicate_names() {
        v.problems.push(format!(
            "the zip has {} entries but fewer distinct names: a repeated name could make an extractor show a different file than the one checked",
            zip.len()
        ));
    }
    if let Err(e) = zip.validate_header_consistency() {
        v.problems.push(format!(
            "the zip header consistency check failed ({e}): local and central directory names or sizes disagree, or entries overlap"
        ));
        return Ok(v);
    }

    // Every entry by name; unsafe names are reported and never read.
    let mut index: BTreeMap<String, usize> = BTreeMap::new();
    for i in 0..zip.len() {
        let Some(name) = zip.name_for_index(i) else {
            continue;
        };
        let Ok(name) = name else {
            v.problems
                .push(format!("entry {i}: invalid name: not read"));
            continue;
        };
        if let Some(why) = unsafe_name(&name) {
            v.problems
                .push(format!("{name:?}: unsafe entry name ({why}): not read"));
            continue;
        }
        index.insert(name.to_string(), i);
    }
    let mut budget = lim.total;

    // The manifest and the signatures.
    let Some(&mi) = index.get(MANIFEST) else {
        v.problems
            .push(format!("{MANIFEST} is missing: not an evidence pack"));
        return Ok(v);
    };
    let manifest_bytes = match read_small(&mut zip, mi, lim.manifest, &mut budget) {
        Ok(b) => b,
        Err(e) => {
            v.problems.push(format!("{MANIFEST} {e}"));
            return Ok(v);
        }
    };
    let sig_text = read_sig(
        &mut zip,
        &index,
        SIGNATURE,
        lim,
        &mut budget,
        &mut v.problems,
    );
    let pq_sig_text = read_sig(
        &mut zip,
        &index,
        PQ_SIGNATURE,
        lim,
        &mut budget,
        &mut v.problems,
    );

    let value: serde_json::Value = match crate::jsoncheck::parse(&manifest_bytes) {
        Ok(x) => x,
        Err(e) => {
            v.problems
                .push(format!("{MANIFEST} is not valid JSON: {e}"));
            return Ok(v);
        }
    };
    // 1. The format.
    let format = value.get("format").and_then(|f| f.as_str());
    v.format = format.map(str::to_string);
    if format != Some(FORMAT) {
        v.problems.push(match format {
            Some(f) => format!("unknown pack format {f:?} (expected {FORMAT})"),
            None => format!("{MANIFEST} has no format (expected {FORMAT})"),
        });
    }
    let m: Manifest = match serde_json::from_value(value) {
        Ok(m) => m,
        Err(e) => {
            v.problems
                .push(format!("{MANIFEST} is not a valid manifest: {e}"));
            return Ok(v);
        }
    };
    if m.files.len() as u64 > lim.entries {
        v.problems.push(format!(
            "{MANIFEST} lists {} files, over the limit of {}",
            m.files.len(),
            lim.entries
        ));
        return Ok(v);
    }
    v.created_at = Some(m.created_at.clone());
    v.created_at_unix = Some(m.created_at_unix);
    v.window = Some(WindowOut {
        since_unix: m.window.since_unix,
        until_unix: m.window.until_unix,
        since: crate::cert::rfc3339(m.window.since_unix),
        until: crate::cert::rfc3339(m.window.until_unix),
    });

    // 2. The signatures over the manifest's exact bytes.
    let pk = B64.decode(m.signing.public_key.trim()).ok();
    let fp = pk.as_deref().map(fingerprint).unwrap_or_default();
    let mut signature_ok = false;
    if sig_text.is_none() {
        v.problems
            .push(format!("{SIGNATURE} is missing: the pack is not signed"));
    }
    if m.signing.algorithm != ED25519_NAME {
        v.problems.push(format!(
            "unsupported signing algorithm {:?} (expected {ED25519_NAME})",
            m.signing.algorithm
        ));
    } else if let Some(pk) = &pk {
        if normal_fp(&m.signing.fingerprint) != fp.replace(':', "") {
            v.problems.push(format!(
                "{MANIFEST}: signing.fingerprint {} is not the fingerprint of signing.public_key ({fp})",
                m.signing.fingerprint
            ));
        }
        match &sig_text {
            None => {} // already a problem
            Some(t) if t.is_empty() => v.problems.push(format!(
                "{SIGNATURE} is empty: the signature is missing or unreadable"
            )),
            Some(t) => {
                let sig = B64
                    .decode(String::from_utf8_lossy(t).trim())
                    .unwrap_or_default();
                signature_ok = UnparsedPublicKey::new(&ED25519, pk)
                    .verify(&manifest_bytes, &sig)
                    .is_ok();
                if !signature_ok {
                    v.problems.push(format!(
                        "{MANIFEST}: the Ed25519 signature does not match: the manifest was changed after signing"
                    ));
                }
            }
        }
    } else {
        v.problems
            .push(format!("{MANIFEST}: signing.public_key is not base64"));
    }
    v.pq_cosignature = pq_check(
        m.signing.pq.as_ref(),
        pq_sig_text.as_deref(),
        &manifest_bytes,
        pq_key.filter(|k| !k.trim().is_empty()),
        &mut v.problems,
    );

    // 3. The signer.
    let pinned = key.is_some_and(|k| !k.trim().is_empty());
    if let (Some(e), Some(pk)) = (key.filter(|_| pinned), &pk) {
        if !key_matches(e, pk, &fp) {
            v.problems.push(format!(
                "signer: the pack was signed by key {fp}, not the expected key {}",
                e.trim()
            ));
        }
    }
    v.signer = Some(Signer {
        algorithm: m.signing.algorithm.clone(),
        fingerprint: fp,
        public_key: m.signing.public_key.clone(),
        signature_verified: signature_ok,
        pinned,
    });

    // 4. Every listed file.
    let mut over_total = false;
    let listed: BTreeSet<&str> = m.files.iter().map(|f| f.path.as_str()).collect();
    for f in &m.files {
        let mut status = "not_checked";
        if let Some(why) = unsafe_name(&f.path) {
            v.problems.push(format!(
                "{:?}: the manifest lists an unsafe path ({why})",
                f.path
            ));
        } else if [MANIFEST, SIGNATURE, PQ_SIGNATURE].contains(&f.path.as_str()) {
            v.problems.push(format!(
                "{}: the manifest lists its own signature files",
                f.path
            ));
        } else if let (false, Some(&i)) = (over_total, index.get(&f.path)) {
            match hash_entry(&mut zip, i, lim, &mut budget) {
                Ok((n, sha)) => {
                    status = "changed";
                    if n != f.bytes {
                        v.problems.push(format!(
                            "{}: {} in the pack, the manifest says {}: the file was changed",
                            f.path,
                            plural(n as usize, "byte", "bytes"),
                            f.bytes
                        ));
                    } else if !sha.eq_ignore_ascii_case(f.sha256.trim()) {
                        v.problems.push(format!(
                            "{}: SHA-256 does not match the manifest: the file was changed",
                            f.path
                        ));
                    } else {
                        status = "intact";
                    }
                }
                Err(Unread::Entry(e)) => v.problems.push(format!("{} {e}", f.path)),
                Err(Unread::Total) => {
                    over_total = true;
                    v.problems.push(format!(
                        "the pack decompresses to more than {} in all: stopped reading at {} (zip bomb guard)",
                        size_text(lim.total),
                        f.path
                    ));
                }
            }
        } else if !over_total {
            status = "missing";
            v.problems.push(format!(
                "{}: listed in the manifest but missing from the pack",
                f.path
            ));
        }
        v.files.push(FileCheck {
            path: f.path.clone(),
            bytes: f.bytes,
            sha256: f.sha256.clone(),
            status,
        });
    }

    // 5. Nothing unlisted.
    for n in index.keys() {
        if ![MANIFEST, SIGNATURE, PQ_SIGNATURE, crate::assessor::FILE].contains(&n.as_str())
            && !listed.contains(n.as_str())
            && !n.ends_with('/')
        {
            v.problems.push(format!(
                "{n}: not in the manifest: the file was added after signing"
            ));
        }
    }

    // 6. Attestation semantics, when the pack carries attestation.json.
    let mut attestation_bytes_for_trust: Option<Vec<u8>> = None;
    let att_listed = m.files.iter().any(|f| f.path == crate::attestation::FILE);
    if att_listed {
        if let Some(&ai) = index.get(crate::attestation::FILE) {
            match read_small(&mut zip, ai, lim.attestation, &mut budget) {
                Err(e) => v.problems.push(format!("{} {e}", crate::attestation::FILE)),
                Ok(att_bytes) => {
                    attestation_bytes_for_trust = Some(att_bytes.clone());
                    let report_bytes = index
                        .get("report.json")
                        .and_then(|&ri| read_small(&mut zip, ri, lim.report, &mut budget).ok());
                    let auth_evidence_bytes = index
                        .get(crate::attestation::AUTH_EVIDENCE_FILE)
                        .and_then(|&ai| read_small(&mut zip, ai, lim.report, &mut budget).ok());
                    let data_evidence_bytes = index
                        .get(crate::attestation::DATA_EVIDENCE_FILE)
                        .and_then(|&di| read_small(&mut zip, di, lim.report, &mut budget).ok());
                    let cloud_evidence_bytes = index
                        .get(crate::attestation::CLOUD_EVIDENCE_FILE)
                        .and_then(|&ci| read_small(&mut zip, ci, lim.report, &mut budget).ok());
                    let manifest_files: BTreeMap<String, (String, u64)> = m
                        .files
                        .iter()
                        .map(|f| (f.path.clone(), (f.sha256.clone(), f.bytes)))
                        .collect();
                    let now_unix = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    let ctx = crate::attestation::Context {
                        manifest_created_at_unix: m.created_at_unix,
                        now_unix,
                        pq_verified: v.pq_cosignature.as_ref().is_some_and(|p| p.verified),
                        manifest_files: &manifest_files,
                        report_bytes: report_bytes.as_deref(),
                        auth_evidence_bytes: auth_evidence_bytes.as_deref(),
                        data_evidence_bytes: data_evidence_bytes.as_deref(),
                        cloud_evidence_bytes: cloud_evidence_bytes.as_deref(),
                    };
                    let (att, problems) = crate::attestation::validate(&att_bytes, &ctx);
                    v.attestation = att;
                    v.problems.extend(problems);
                }
            }
        }
    }

    // 7. Independent assessor countersignature (ASSESSOR.json).
    if let Some(&ai) = index.get(crate::assessor::FILE) {
        match read_small(&mut zip, ai, lim.assessor, &mut budget) {
            Err(e) => v.problems.push(format!("{} {e}", crate::assessor::FILE)),
            Ok(bytes) => {
                let (assessor, problems) = crate::assessor::validate(
                    &bytes,
                    &manifest_bytes,
                    m.created_at_unix,
                    assessor_key,
                    assessor_pq_key,
                );
                v.assessor = assessor;
                v.problems.extend(problems);
            }
        }
    } else if let Some(expected) = assessor_key {
        v.problems.push(format!(
            "assessor: --assessor-key {} was given but the pack has no {} endorsement",
            expected.trim(),
            crate::assessor::FILE
        ));
    }

    // 8. Detached transparency/revocation statement, when supplied.
    if let Some((bytes, pin, pq_pin)) = transparency {
        let (statement, problems) = crate::transparency::validate(
            bytes,
            &manifest_bytes,
            attestation_bytes_for_trust.as_deref(),
            m.created_at_unix,
            pin,
            pq_pin,
        );
        v.transparency = statement;
        v.problems.extend(problems);
    }

    v.verified = signature_ok && v.problems.is_empty();
    Ok(v)
}

/// The optional ML-DSA-65 co-signature: when the manifest names a key or
/// the zip has the signature file, both must be there and verify.
fn pq_check(
    pq: Option<&PqSigning>,
    sig: Option<&[u8]>,
    manifest: &[u8],
    pq_key_pin: Option<&str>,
    problems: &mut Vec<String>,
) -> Option<PqCosignature> {
    let (pq, sig) = match (pq, sig) {
        (None, None) => {
            if let Some(pin) = pq_key_pin {
                problems.push(format!(
                    "signer: --pq-key {} was given but the pack has no ML-DSA-65 co-signature",
                    pin.trim()
                ));
            }
            return None;
        }
        (Some(p), None) => {
            problems.push(format!(
                "{MANIFEST} names a post-quantum key (signing.pq) but {PQ_SIGNATURE} is missing: the co-signature was removed"
            ));
            return Some(PqCosignature {
                algorithm: p.algorithm.clone(),
                fingerprint: String::new(),
                public_key: String::new(),
                verified: false,
            });
        }
        (None, Some(_)) => {
            problems.push(format!(
                "{PQ_SIGNATURE} is in the pack but {MANIFEST} has no signing.pq key to check it with"
            ));
            return Some(PqCosignature {
                algorithm: ML_DSA_65_NAME.into(),
                fingerprint: String::new(),
                public_key: String::new(),
                verified: false,
            });
        }
        (Some(p), Some(s)) => (p, s),
    };
    let mut out = PqCosignature {
        algorithm: pq.algorithm.clone(),
        fingerprint: pq.public_key.trim().to_string(),
        public_key: pq.public_key.clone(),
        verified: false,
    };
    if pq.algorithm != ML_DSA_65_NAME {
        problems.push(format!(
            "unsupported post-quantum signing algorithm {:?} (expected {ML_DSA_65_NAME})",
            pq.algorithm
        ));
        return Some(out);
    }
    if sig.is_empty() {
        problems.push(format!(
            "{PQ_SIGNATURE} is empty: the co-signature is missing, truncated or unreadable"
        ));
        return Some(out);
    }
    let Ok(pk) = B64.decode(pq.public_key.trim()) else {
        problems.push(format!("{MANIFEST}: signing.pq.public_key is not base64"));
        return Some(out);
    };
    let fp = fingerprint(&pk);
    out.fingerprint = fp.clone();
    out.public_key = B64.encode(&pk);
    if let Some(pin) = pq_key_pin {
        if !key_matches(pin, &pk, &fp) {
            problems.push(format!(
                "signer: the pack's ML-DSA-65 key is {fp}, not the expected PQ key {}",
                pin.trim()
            ));
        }
    }
    let sig = B64
        .decode(String::from_utf8_lossy(sig).trim())
        .unwrap_or_default();
    out.verified = UnparsedPublicKey::new(&ML_DSA_65, &pk)
        .verify(manifest, &sig)
        .is_ok();
    if !out.verified {
        problems.push(format!(
            "{MANIFEST}: the ML-DSA-65 co-signature does not match: the manifest was changed after signing, or the co-signature belongs to another key"
        ));
    }
    Some(out)
}

/// The terminal output.
pub fn render(v: &Verdict, pack: &str, st: &crate::ui::Style) -> String {
    let mut out = format!("{} · verify · {pack}\n\n", st.bold("pq-doctor"));
    let fp = v.signer.as_ref().map(|s| s.fingerprint.as_str());
    if v.verified {
        out.push_str(&format!(
            "  {}\n",
            st.good(&format!(
                "Verified: signed by {}, {} intact",
                fp.unwrap_or("?"),
                plural(v.intact(), "file", "files")
            ))
        ));
    } else {
        out.push_str(&format!(
            "  {}\n",
            st.bad(&format!(
                "NOT verified: {}",
                plural(v.problems.len(), "problem", "problems")
            ))
        ));
        out.push('\n');
        for p in &v.problems {
            for (i, w) in crate::ui::wrap(p, st.width.saturating_sub(8))
                .iter()
                .enumerate()
            {
                let lead = if i == 0 { "    - " } else { "      " };
                out.push_str(&format!("{lead}{w}\n"));
            }
        }
    }
    out.push('\n');
    let mut rows: Vec<(&str, String)> = Vec::new();
    if let Some(s) = &v.signer {
        rows.push((
            "Signer",
            format!(
                "{} {}{}",
                s.algorithm,
                s.fingerprint,
                if s.pinned {
                    " (pinned with --key)"
                } else {
                    " (not pinned: the key inside the pack; pin it with --key)"
                }
            ),
        ));
    }
    rows.push((
        "PQ co-signature",
        match &v.pq_cosignature {
            None => "none".into(),
            Some(p) => format!(
                "{}, {}",
                p.algorithm,
                if p.verified {
                    "verified"
                } else {
                    "not verified"
                }
            ),
        },
    ));
    if let Some(a) = &v.attestation {
        rows.push((
            "Attestation",
            format!(
                "{} · {}{}",
                a.format,
                a.asset,
                if a.expired { " (expired)" } else { "" }
            ),
        ));
        rows.push(("Subject", format!("{} ({})", a.asset, a.scope)));
        rows.push(("Valid until", a.valid_until.clone()));
        if let Some(n) = &a.nonce {
            rows.push(("Nonce", n.clone()));
        }
        let claims = a
            .claims
            .iter()
            .map(|c| format!("{} {}", c.id, c.status))
            .collect::<Vec<_>>()
            .join("; ");
        rows.push(("Claims", claims));
    }
    if let Some(a) = &v.assessor {
        let name = a.assessor.as_deref().unwrap_or("independent assessor");
        rows.push((
            "Assessor",
            format!(
                "{name}, Ed25519 {} ({}), ML-DSA-65 {}",
                a.fingerprint,
                if a.pinned {
                    "pinned with --assessor-key"
                } else {
                    "not pinned: pin with --assessor-key"
                },
                if a.pq_signature_verified {
                    "verified"
                } else {
                    "not verified"
                }
            ),
        ));
        rows.push(("Statement", a.statement.clone()));
        rows.push(("Reviewed", a.reviewed_at.clone()));
    }
    if let Some(t) = &v.transparency {
        rows.push((
            "Transparency",
            format!(
                "{} (log: {}) · recorded {} · signer {} ({}), ML-DSA-65 {}",
                t.status,
                t.log.as_deref().unwrap_or("unnamed"),
                t.recorded_at,
                if t.fingerprint.is_empty() {
                    "<unknown>"
                } else {
                    &t.fingerprint
                },
                if t.pinned {
                    "pinned with --transparency-key"
                } else {
                    "not pinned: pin with --transparency-key"
                },
                if t.pq_signature_verified {
                    "verified"
                } else {
                    "not verified"
                }
            ),
        ));
    }
    if let Some(l) = &v.live {
        rows.push((
            "Live",
            format!(
                "{}/{} attested targets match{}",
                l.matched,
                l.checked,
                if l.passed { "" } else { " (mismatch)" }
            ),
        ));
    }
    if let Some(p) = &v.policy {
        rows.push((
            "Policy",
            format!(
                "{} · {}",
                p.format,
                if p.passed { "passed" } else { "failed" }
            ),
        ));
    }
    if let Some(f) = &v.format {
        rows.push(("Format", f.clone()));
    }
    if let Some(c) = &v.created_at {
        rows.push(("Created", c.clone()));
    }
    if let Some(w) = &v.window {
        rows.push(("Window", format!("{} to {}", w.since, w.until)));
    }
    if !v.files.is_empty() {
        rows.push((
            "Files",
            format!("{} listed, {} intact", v.files.len(), v.intact()),
        ));
    }
    for (k, val) in rows {
        out.push_str(&format!("  {} {val}\n", st.dim(&format!("{k:<16}"))));
    }
    if st.verbose {
        out.push('\n');
        for f in &v.files {
            out.push_str(&format!(
                "    {:<11} {} ({})\n",
                f.status,
                f.path,
                plural(f.bytes as usize, "byte", "bytes")
            ));
        }
    }
    out.push('\n');
    out.push_str(&crate::ui::note(
        "pq-doctor read the pack locally: it extracted nothing and contacted nothing.",
        st,
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _, PqdsaKeyPair, ML_DSA_65_SIGNING};
    use std::io::{Cursor, Write as _};

    // --- a pack writer, from the format description -------------------

    fn ed_key() -> Ed25519KeyPair {
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap()
    }

    fn sha(b: &[u8]) -> String {
        hex(digest::digest(&digest::SHA256, b).as_ref())
    }

    fn files() -> Vec<(String, Vec<u8>)> {
        vec![
            (
                "reports/host/web-1/2026-12-01-0123456789ab.json".into(),
                br#"{"tool":"pq-doctor"}"#.to_vec(),
            ),
            (
                "findings.csv".into(),
                b"\"generated_at\",\"asset\"\r\n".to_vec(),
            ),
            ("coverage.json".into(), b"{}".repeat(500)),
            ("README.txt".into(), b"Evidence pack\n".to_vec()),
        ]
    }

    /// The manifest bytes, signed by `key` and (optionally) co-signed.
    fn manifest(
        files: &[(String, Vec<u8>)],
        key: &Ed25519KeyPair,
        pq: Option<&PqdsaKeyPair>,
    ) -> Vec<u8> {
        let pk = key.public_key().as_ref();
        let mut signing = serde_json::json!({
            "algorithm": "Ed25519",
            "public_key": B64.encode(pk),
            "fingerprint": fingerprint(pk),
        });
        if let Some(pq) = pq {
            signing["pq"] = serde_json::json!({
                "algorithm": "ML-DSA-65",
                "public_key": B64.encode(pq.public_key().as_ref()),
            });
        }
        let m = serde_json::json!({
            "format": FORMAT,
            "created_at": "2026-12-06T10:00:00Z",
            "created_at_unix": 1_796_551_200,
            "window": {"since_unix": 1_794_000_000, "until_unix": 1_796_551_200},
            "signing": signing,
            "files": files.iter().map(|(p, b)| serde_json::json!({
                "path": p, "sha256": sha(b), "bytes": b.len(),
            })).collect::<Vec<_>>(),
        });
        serde_json::to_vec_pretty(&m).unwrap()
    }

    fn ed_sig(key: &Ed25519KeyPair, m: &[u8]) -> Vec<u8> {
        format!("{}\n", B64.encode(key.sign(m).as_ref())).into_bytes()
    }

    fn pq_sig(key: &PqdsaKeyPair, m: &[u8]) -> Vec<u8> {
        let mut sig = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
        let n = key.sign(m, &mut sig).unwrap();
        format!("{}\n", B64.encode(&sig[..n])).into_bytes()
    }

    fn zip_of(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
        let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .unix_permissions(0o644);
        for (p, b) in entries {
            z.start_file(p.as_str(), opts).unwrap();
            z.write_all(b).unwrap();
        }
        z.finish().unwrap().into_inner()
    }

    /// The zip entries of a valid pack, as the exporter lays them out.
    fn entries(key: &Ed25519KeyPair, pq: Option<&PqdsaKeyPair>) -> Vec<(String, Vec<u8>)> {
        let fs = files();
        let m = manifest(&fs, key, pq);
        let mut e = vec![
            (MANIFEST.to_string(), m.clone()),
            (SIGNATURE.to_string(), ed_sig(key, &m)),
        ];
        if let Some(pq) = pq {
            e.push((PQ_SIGNATURE.to_string(), pq_sig(pq, &m)));
        }
        e.extend(fs);
        e
    }

    fn check(entries: &[(String, Vec<u8>)], key: Option<&str>) -> Verdict {
        verify(Cursor::new(zip_of(entries)), key, &LIMITS).unwrap()
    }

    fn set(e: &mut [(String, Vec<u8>)], name: &str, data: Vec<u8>) {
        e.iter_mut().find(|(n, _)| n == name).unwrap().1 = data;
    }

    fn has(v: &Verdict, s: &str) -> bool {
        v.problems.iter().any(|p| p.contains(s))
    }

    // --- cases --------------------------------------------------------

    #[test]
    fn a_valid_pack_verifies() {
        let k = ed_key();
        let v = check(&entries(&k, None), None);
        assert!(v.verified, "{:?}", v.problems);
        assert!(v.problems.is_empty());
        assert_eq!(v.intact(), 4);
        let s = v.signer.as_ref().unwrap();
        assert_eq!(s.fingerprint, fingerprint(k.public_key().as_ref()));
        assert!(s.signature_verified && !s.pinned);
        assert!(v.pq_cosignature.is_none());
        assert_eq!(v.format.as_deref(), Some(FORMAT));
        assert_eq!(v.window.as_ref().unwrap().until, "2026-12-06T10:00:00Z");
    }

    #[test]
    fn fingerprint_is_32_hex_digits_in_groups_of_4() {
        let fp = fingerprint(b"key");
        assert_eq!(fp.len(), 39);
        assert_eq!(fp.split(':').count(), 8);
        assert!(sha(b"key").starts_with(&fp.replace(':', "")));
    }

    #[test]
    fn a_changed_file_is_named() {
        let k = ed_key();
        let mut e = entries(&k, None);
        set(
            &mut e,
            "findings.csv",
            b"\"generated_at\",\"asset\"\r\n"
                .map(|c| if c == b'a' { b'b' } else { c })
                .to_vec(),
        );
        let v = check(&e, None);
        assert!(!v.verified);
        assert_eq!(v.problems.len(), 1, "{:?}", v.problems);
        assert!(has(&v, "findings.csv: SHA-256 does not match"));
        assert_eq!(v.intact(), 3);
        // A different size says so.
        set(&mut e, "findings.csv", b"x".to_vec());
        let v = check(&e, None);
        assert!(
            has(&v, "findings.csv: 1 byte in the pack, the manifest says 24"),
            "{:?}",
            v.problems
        );
    }

    #[test]
    fn added_and_removed_files_are_named() {
        let k = ed_key();
        let mut e = entries(&k, None);
        e.retain(|(n, _)| n != "README.txt");
        e.push(("extra.json".into(), b"{}".to_vec()));
        e.push(("reports/".into(), Vec::new())); // a directory entry: ignored
        let v = check(&e, None);
        assert!(!v.verified);
        assert_eq!(v.problems.len(), 2, "{:?}", v.problems);
        assert!(has(&v, "README.txt: listed in the manifest but missing"));
        assert!(has(&v, "extra.json: not in the manifest"));
        assert_eq!(
            v.files
                .iter()
                .find(|f| f.path == "README.txt")
                .unwrap()
                .status,
            "missing"
        );
    }

    #[test]
    fn an_edited_manifest_fails_the_signature() {
        let k = ed_key();
        let mut e = entries(&k, None);
        let m = String::from_utf8(e[0].1.clone())
            .unwrap()
            .replace("2026-12-06T10:00:00Z", "2026-12-07T10:00:00Z");
        set(&mut e, MANIFEST, m.into_bytes());
        let v = check(&e, None);
        assert!(!v.verified);
        assert!(has(&v, "Ed25519 signature does not match"));
        assert!(!v.signer.as_ref().unwrap().signature_verified);
        // Every file is still checked.
        assert_eq!(v.intact(), 4);
    }

    #[test]
    fn a_manifest_signed_again_by_another_key_fails_only_with_key() {
        let (k, other) = (ed_key(), ed_key());
        let fs = files();
        let m = manifest(&fs, &other, None);
        let mut e = vec![
            (MANIFEST.to_string(), m.clone()),
            (SIGNATURE.to_string(), ed_sig(&other, &m)),
        ];
        e.extend(fs);
        // Without --key the pack is self-consistent.
        assert!(check(&e, None).verified);
        // Pinned to the real signer, it fails, by key or by fingerprint.
        let pk = B64.encode(k.public_key().as_ref());
        let fp = fingerprint(k.public_key().as_ref());
        for key in [pk.as_str(), fp.as_str()] {
            let v = check(&e, Some(key));
            assert!(!v.verified);
            assert!(
                has(&v, "signer: the pack was signed by key"),
                "{:?}",
                v.problems
            );
            assert!(v.signer.as_ref().unwrap().pinned);
        }
    }

    #[test]
    fn key_matches_the_key_or_the_fingerprint_with_or_without_colons() {
        let k = ed_key();
        let e = entries(&k, None);
        let pk = B64.encode(k.public_key().as_ref());
        let fp = fingerprint(k.public_key().as_ref());
        for key in [
            pk.clone(),
            fp.clone(),
            fp.replace(':', ""),
            fp.to_uppercase(),
            format!("  {fp} "),
        ] {
            assert!(parse_key(&key).is_ok(), "{key}");
            let v = check(&e, Some(&key));
            assert!(v.verified, "{key}: {:?}", v.problems);
        }
        assert!(parse_key("abcd").is_err());
        assert!(parse_key(&fp[..20]).is_err());
        assert!(parse_key("not base64 at all, not hex either!!!").is_err());
    }

    #[test]
    fn missing_manifest_or_signature_and_bad_json_are_problems() {
        let k = ed_key();
        let mut e = entries(&k, None);
        e.retain(|(n, _)| n != SIGNATURE);
        let v = check(&e, None);
        assert!(!v.verified);
        assert!(has(&v, "MANIFEST.json.sig is missing"));

        let mut e = entries(&k, None);
        e.retain(|(n, _)| n != MANIFEST);
        let v = check(&e, None);
        assert!(has(&v, "MANIFEST.json is missing"));
        assert!(v.signer.is_none());

        let mut e = entries(&k, None);
        set(&mut e, MANIFEST, b"{not json".to_vec());
        assert!(has(&check(&e, None), "MANIFEST.json is not valid JSON"));

        let mut e = entries(&k, None);
        set(
            &mut e,
            MANIFEST,
            br#"{"format":"jackline-control-evidence-pack/1"}"#.to_vec(),
        );
        assert!(has(&check(&e, None), "is not a valid manifest"));
    }

    #[test]
    fn an_unknown_format_is_a_problem() {
        let k = ed_key();
        let fs = files();
        let m = String::from_utf8(manifest(&fs, &k, None))
            .unwrap()
            .replace(FORMAT, "jackline-control-evidence-pack/2")
            .into_bytes();
        let mut e = vec![
            (MANIFEST.to_string(), m.clone()),
            (SIGNATURE.to_string(), ed_sig(&k, &m)),
        ];
        e.extend(fs);
        let v = check(&e, None);
        assert!(!v.verified);
        assert!(has(
            &v,
            "unknown pack format \"jackline-control-evidence-pack/2\""
        ));
    }

    #[test]
    fn unsafe_entry_names_are_problems_and_never_read() {
        for name in [
            "../evil.sh",
            "a/../../b",
            "/etc/passwd",
            "\\win",
            "C:/x",
            "a\\b",
        ] {
            assert!(unsafe_name(name).is_some(), "{name}");
        }
        for name in ["reports/a/b.json", "a..b", ".hidden", "reports/"] {
            assert!(unsafe_name(name).is_none(), "{name}");
        }
        let k = ed_key();
        let mut e = entries(&k, None);
        e.push(("../evil.sh".into(), b"rm -rf /".to_vec()));
        let v = check(&e, None);
        assert!(!v.verified);
        assert!(
            has(&v, "\"../evil.sh\": unsafe entry name (a `..` component)"),
            "{:?}",
            v.problems
        );
        // Reported once: not also as an unlisted file.
        assert_eq!(v.problems.len(), 1);
    }

    #[test]
    fn entries_over_the_limits_are_not_read() {
        let k = ed_key();
        let e = entries(&k, None);
        let z = zip_of(&e);
        // coverage.json is 1000 bytes.
        let lim = Limits {
            entry: 500,
            ..LIMITS
        };
        let v = verify(Cursor::new(&z), None, &lim).unwrap();
        assert!(!v.verified);
        assert!(
            has(
                &v,
                "coverage.json declares 1000 bytes, over the 500-byte limit per file"
            ),
            "{:?}",
            v.problems
        );
        // The total: stop reading.
        let lim = Limits {
            total: 1200,
            ..LIMITS
        };
        let v = verify(Cursor::new(&z), None, &lim).unwrap();
        assert!(has(&v, "zip bomb guard"), "{:?}", v.problems);
        // Too many entries: nothing is read at all.
        let lim = Limits {
            entries: 3,
            ..LIMITS
        };
        let v = verify(Cursor::new(&z), None, &lim).unwrap();
        assert_eq!(v.problems.len(), 1);
        assert!(has(&v, "the zip has 6 entries, over the limit of 3"));
    }

    /// A stored zip written by hand, to make what a zip library won't:
    /// repeated names, and sizes that lie.
    fn raw_zip(files: &[(&str, &[u8], u32)]) -> Vec<u8> {
        fn crc32(b: &[u8]) -> u32 {
            let mut c = !0u32;
            for &x in b {
                c ^= u32::from(x);
                for _ in 0..8 {
                    c = if c & 1 != 0 {
                        (c >> 1) ^ 0xedb8_8320
                    } else {
                        c >> 1
                    };
                }
            }
            !c
        }
        let (mut out, mut cd) = (Vec::new(), Vec::new());
        for (name, data, declared) in files {
            let off = out.len() as u32;
            let crc = crc32(data);
            let head = |sig: u32, central: bool| {
                let mut h = Vec::new();
                h.extend(sig.to_le_bytes());
                if central {
                    h.extend(20u16.to_le_bytes());
                }
                h.extend(20u16.to_le_bytes());
                h.extend([0u8; 4]); // flags, method (stored)
                h.extend([0u8; 4]); // time, date
                h.extend(crc.to_le_bytes());
                h.extend((data.len() as u32).to_le_bytes());
                h.extend(declared.to_le_bytes());
                h.extend((name.len() as u16).to_le_bytes());
                h.extend(0u16.to_le_bytes());
                h
            };
            out.extend(head(0x0403_4b50, false));
            out.extend(name.as_bytes());
            out.extend(*data);
            cd.extend(head(0x0201_4b50, true));
            cd.extend([0u8; 10]); // comment, disk, internal and external attributes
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

    #[test]
    fn a_declared_size_over_the_limit_is_refused_before_reading() {
        // A zip bomb's tell: a huge uncompressed size in the directory.
        let z = raw_zip(&[("MANIFEST.json", b"{}", 2), ("big.bin", b"tiny", 600 << 20)]);
        let mut zip = zip::ZipArchive::new(Cursor::new(&z)).unwrap();
        let mut budget = LIMITS.total;
        match hash_entry(&mut zip, 1, &LIMITS, &mut budget) {
            Err(Unread::Entry(e)) => assert!(
                e.contains("declares 629145600 bytes, over the 512 MiB limit per file"),
                "{e}"
            ),
            _ => panic!("read an entry over the limit"),
        }
        assert_eq!(budget, LIMITS.total);
    }

    #[test]
    fn repeated_entry_names_are_a_problem() {
        let k = ed_key();
        let e = entries(&k, None);
        let mut files: Vec<(&str, &[u8], u32)> = e
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice(), b.len() as u32))
            .collect();
        files.push(("README.txt", b"something else\n", 15));
        let z = raw_zip(&files);
        let v = verify(Cursor::new(&z), None, &LIMITS).unwrap();
        assert!(!v.verified);
        assert!(has(&v, "fewer distinct names"), "{:?}", v.problems);
    }

    #[test]
    fn not_a_zip_is_an_error() {
        assert!(verify(Cursor::new(b"hello"), None, &LIMITS).is_err());
        assert!(verify(Cursor::new(Vec::new()), None, &LIMITS).is_err());
    }

    #[test]
    fn an_ml_dsa_65_co_signature_is_checked() {
        let k = ed_key();
        let pq = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
        let e = entries(&k, Some(&pq));
        let v = check(&e, None);
        assert!(v.verified, "{:?}", v.problems);
        let c = v.pq_cosignature.as_ref().unwrap();
        assert!(c.verified);
        assert_eq!(c.algorithm, "ML-DSA-65");

        // Signed by another ML-DSA key.
        let other = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
        let mut bad = e.clone();
        let m = bad[0].1.clone();
        set(&mut bad, PQ_SIGNATURE, pq_sig(&other, &m));
        let v = check(&bad, None);
        assert!(!v.verified);
        assert!(!v.pq_cosignature.as_ref().unwrap().verified);
        assert!(has(&v, "ML-DSA-65 co-signature does not match"));
        assert!(v.signer.as_ref().unwrap().signature_verified);

        // The signature file removed.
        let mut gone = e.clone();
        gone.retain(|(n, _)| n != PQ_SIGNATURE);
        assert!(has(&check(&gone, None), "the co-signature was removed"));

        // A present but zero-byte PQ signature must not silently downgrade.
        let mut empty = e.clone();
        set(&mut empty, PQ_SIGNATURE, Vec::new());
        let v = check(&empty, None);
        assert!(!v.verified, "empty PQ signature must fail");
        assert!(has(&v, "MANIFEST.json.mldsa65.sig is empty"));
        assert!(!v.pq_cosignature.as_ref().unwrap().verified);

        // Same for a zero-byte Ed25519 signature: problems must name it.
        let mut empty_ed = entries(&k, None);
        set(&mut empty_ed, SIGNATURE, Vec::new());
        let v = check(&empty_ed, None);
        assert!(!v.verified);
        assert!(has(&v, "MANIFEST.json.sig is empty"));

        // A signature file without a key in the manifest.
        let mut stray = entries(&k, None);
        stray.push((PQ_SIGNATURE.into(), pq_sig(&pq, &stray[0].1.clone())));
        let v = check(&stray, None);
        assert!(!v.verified);
        assert!(has(&v, "has no signing.pq key"));
    }

    fn att_report() -> crate::report::Report {
        use crate::report::{Coverage, Finding, Report, Status};
        let findings = vec![
            Finding::new("TLS service", Status::NotPq, "classical"),
            Finding::new("SSH server", Status::Pq, "hybrid"),
        ];
        let cov = Coverage::of(&findings);
        let mut labels = BTreeMap::new();
        labels.insert("supplier".to_string(), "Acme".to_string());
        let id = crate::identity::Identity {
            asset: "api".into(),
            hostname: "host".into(),
            machine_id: None,
            os: "Linux".into(),
            labels,
        };
        Report::new("audit", findings, cov, None, id, 1_796_551_200)
    }

    fn att_files(report: &crate::report::Report) -> Vec<(String, Vec<u8>)> {
        let report_json =
            serde_json::to_vec_pretty(&serde_json::to_value(report).unwrap()).unwrap();
        vec![
            ("README.txt".into(), b"evidence".to_vec()),
            (
                crate::attestation::AUTH_EVIDENCE_FILE.into(),
                crate::attestation::AuthEvidence::empty()
                    .to_bytes()
                    .unwrap(),
            ),
            (
                crate::attestation::DATA_EVIDENCE_FILE.into(),
                crate::attestation::DataEvidence::empty()
                    .to_bytes()
                    .unwrap(),
            ),
            (
                crate::attestation::CLOUD_EVIDENCE_FILE.into(),
                crate::attestation::CloudEvidence::empty()
                    .to_bytes()
                    .unwrap(),
            ),
            (
                "cbom.json".into(),
                b"{\"bomFormat\":\"CycloneDX\"}".to_vec(),
            ),
            ("report.json".into(), report_json),
        ]
    }

    fn att_files_v1(report: &crate::report::Report) -> Vec<(String, Vec<u8>)> {
        att_files(report)
            .into_iter()
            .filter(|(p, _)| {
                p != crate::attestation::AUTH_EVIDENCE_FILE
                    && p != crate::attestation::DATA_EVIDENCE_FILE
                    && p != crate::attestation::CLOUD_EVIDENCE_FILE
            })
            .collect()
    }

    fn att_doc(report: &crate::report::Report, days: u16) -> serde_json::Value {
        let fs = att_files(report);
        let b = crate::attestation::build(report, 1_796_551_200, days, Some("nonce-1"), &fs, &[])
            .unwrap();
        serde_json::from_slice(&b).unwrap()
    }

    fn att_entries(
        key: &Ed25519KeyPair,
        pq: Option<&PqdsaKeyPair>,
        report: &crate::report::Report,
        att: &serde_json::Value,
    ) -> Vec<(String, Vec<u8>)> {
        let mut fs = att_files(report);
        fs.push((
            crate::attestation::FILE.into(),
            serde_json::to_vec_pretty(att).unwrap(),
        ));
        fs.sort_by(|a, b| a.0.cmp(&b.0));
        let m = manifest(&fs, key, pq);
        let mut e = vec![
            (MANIFEST.to_string(), m.clone()),
            (SIGNATURE.to_string(), ed_sig(key, &m)),
        ];
        if let Some(pq) = pq {
            e.push((PQ_SIGNATURE.to_string(), pq_sig(pq, &m)));
        }
        e.extend(fs);
        e
    }

    #[test]
    fn a_valid_attestation_verifies_and_exposes_its_claims() {
        let k = ed_key();
        let pq = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
        let report = att_report();
        let att = att_doc(&report, 90);
        let v = check(&att_entries(&k, Some(&pq), &report, &att), None);
        assert!(v.verified, "{:?}", v.problems);
        let a = v.attestation.as_ref().unwrap();
        assert_eq!(a.format, crate::attestation::FORMAT);
        assert_eq!(a.asset, "api");
        assert_eq!(a.scope, "audit");
        assert_eq!(a.nonce.as_deref(), Some("nonce-1"));
        assert!(!a.expired);
        assert_eq!(a.claims.len(), 4);
        assert!(a
            .claims
            .iter()
            .any(|c| c.id == "transport-key-exchange" && c.status == "partial"));
    }

    fn att_files_v3(report: &crate::report::Report) -> Vec<(String, Vec<u8>)> {
        att_files(report)
            .into_iter()
            .filter(|(p, _)| p != crate::attestation::CLOUD_EVIDENCE_FILE)
            .collect()
    }

    fn att_files_v2(report: &crate::report::Report) -> Vec<(String, Vec<u8>)> {
        att_files(report)
            .into_iter()
            .filter(|(p, _)| {
                p != crate::attestation::DATA_EVIDENCE_FILE
                    && p != crate::attestation::CLOUD_EVIDENCE_FILE
            })
            .collect()
    }

    #[test]
    fn a_v3_attestation_still_verifies() {
        let k = ed_key();
        let pq = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
        let report = att_report();
        let fs = att_files_v3(&report);
        let b = crate::attestation::build_v3(&report, 1_796_551_200, 90, Some("nonce-1"), &fs, &[])
            .unwrap();
        let att: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(att["format"], crate::attestation::FORMAT_V3);
        let mut entries = fs;
        entries.push((
            crate::attestation::FILE.into(),
            serde_json::to_vec_pretty(&att).unwrap(),
        ));
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let m = manifest(&entries, &k, Some(&pq));
        let mut e = vec![
            (MANIFEST.to_string(), m.clone()),
            (SIGNATURE.to_string(), ed_sig(&k, &m)),
            (PQ_SIGNATURE.to_string(), pq_sig(&pq, &m)),
        ];
        e.extend(entries);
        let v = check(&e, None);
        assert!(v.verified, "{:?}", v.problems);
        let a = v.attestation.as_ref().unwrap();
        assert_eq!(a.format, crate::attestation::FORMAT_V3);
        assert_eq!(a.ruleset, crate::attestation::RULESET_ID_V3);
        assert!(a
            .claims
            .iter()
            .any(|c| c.id == "symmetric-and-data-at-rest" && c.status == "not_assessed"));
    }

    #[test]
    fn a_v2_attestation_still_verifies() {
        let k = ed_key();
        let pq = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
        let report = att_report();
        let fs = att_files_v2(&report);
        let b = crate::attestation::build_v2(&report, 1_796_551_200, 90, Some("nonce-1"), &fs, &[])
            .unwrap();
        let att: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(att["format"], crate::attestation::FORMAT_V2);
        let mut entries = fs;
        entries.push((
            crate::attestation::FILE.into(),
            serde_json::to_vec_pretty(&att).unwrap(),
        ));
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let m = manifest(&entries, &k, Some(&pq));
        let mut e = vec![
            (MANIFEST.to_string(), m.clone()),
            (SIGNATURE.to_string(), ed_sig(&k, &m)),
            (PQ_SIGNATURE.to_string(), pq_sig(&pq, &m)),
        ];
        e.extend(entries);
        let v = check(&e, None);
        assert!(v.verified, "{:?}", v.problems);
        let a = v.attestation.as_ref().unwrap();
        assert_eq!(a.format, crate::attestation::FORMAT_V2);
        assert_eq!(a.ruleset, crate::attestation::RULESET_ID_V2);
        assert!(a
            .claims
            .iter()
            .any(|c| c.id == "symmetric-and-data-at-rest" && c.status == "not_assessed"));
    }

    #[test]
    fn a_v1_attestation_still_verifies() {
        let k = ed_key();
        let pq = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
        let report = att_report();
        let fs = att_files_v1(&report);
        let b = crate::attestation::build_v1(&report, 1_796_551_200, 90, Some("nonce-1"), &fs, &[])
            .unwrap();
        let att: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(att["format"], crate::attestation::FORMAT_V1);
        let mut entries = fs;
        entries.push((
            crate::attestation::FILE.into(),
            serde_json::to_vec_pretty(&att).unwrap(),
        ));
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let m = manifest(&entries, &k, Some(&pq));
        let mut e = vec![
            (MANIFEST.to_string(), m.clone()),
            (SIGNATURE.to_string(), ed_sig(&k, &m)),
            (PQ_SIGNATURE.to_string(), pq_sig(&pq, &m)),
        ];
        e.extend(entries);
        let v = check(&e, None);
        assert!(v.verified, "{:?}", v.problems);
        let a = v.attestation.as_ref().unwrap();
        assert_eq!(a.format, crate::attestation::FORMAT_V1);
        assert_eq!(a.ruleset, crate::attestation::RULESET_ID_V1);
        assert_eq!(a.claims.len(), 4);
        assert!(a
            .claims
            .iter()
            .any(|c| c.id == "authentication-signatures" && c.status == "not_assessed"));
    }

    #[test]
    fn an_attestation_requires_the_pq_cosignature() {
        let k = ed_key();
        let report = att_report();
        let att = att_doc(&report, 90);
        let v = check(&att_entries(&k, None, &report, &att), None);
        assert!(!v.verified);
        assert!(has(
            &v,
            "attestation.json requires a verified ML-DSA-65 co-signature"
        ));
    }

    #[test]
    fn expired_attestations_and_falsified_claims_fail() {
        let k = ed_key();
        let pq = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
        let report = att_report();

        let expired = att_doc(&report, 1);
        let v = check(&att_entries(&k, Some(&pq), &report, &expired), None);
        assert!(!v.verified);
        assert!(has(&v, "expired at"), "{:?}", v.problems);
        assert!(v.attestation.as_ref().unwrap().expired);

        let mut falsified = att_doc(&report, 90);
        for claim in falsified["claims"].as_array_mut().unwrap() {
            if claim["id"] == "transport-key-exchange" {
                claim["status"] = serde_json::json!("pq");
            }
        }
        let v = check(&att_entries(&k, Some(&pq), &report, &falsified), None);
        assert!(!v.verified);
        assert!(
            has(&v, "transport-key-exchange status \"pq\" does not match"),
            "{:?}",
            v.problems
        );

        let mut falsified_auth = att_doc(&report, 90);
        for claim in falsified_auth["claims"].as_array_mut().unwrap() {
            if claim["id"] == "authentication-signatures" {
                claim["status"] = serde_json::json!("pq");
            }
        }
        let v = check(&att_entries(&k, Some(&pq), &report, &falsified_auth), None);
        assert!(!v.verified);
        assert!(
            has(&v, "authentication-signatures status \"pq\" does not match"),
            "{:?}",
            v.problems
        );

        let mut falsified_data = att_doc(&report, 90);
        for claim in falsified_data["claims"].as_array_mut().unwrap() {
            if claim["id"] == "symmetric-and-data-at-rest" {
                claim["status"] = serde_json::json!("pq");
            }
        }
        let v = check(&att_entries(&k, Some(&pq), &report, &falsified_data), None);
        assert!(!v.verified);
        assert!(
            has(
                &v,
                "symmetric-and-data-at-rest status \"pq\" does not match"
            ),
            "{:?}",
            v.problems
        );

        let mut wrong_subject = att_doc(&report, 90);
        wrong_subject["subject"]["labels"]["supplier"] = serde_json::json!("Other");
        let v = check(&att_entries(&k, Some(&pq), &report, &wrong_subject), None);
        assert!(!v.verified);
        assert!(
            has(&v, "subject.labels do not match report.json labels"),
            "{:?}",
            v.problems
        );

        let mut bad_evidence = att_doc(&report, 90);
        bad_evidence["evidence"][0]["sha256"] = serde_json::json!("00");
        let v = check(&att_entries(&k, Some(&pq), &report, &bad_evidence), None);
        assert!(!v.verified);
        assert!(
            has(&v, "sha256 does not match the manifest"),
            "{:?}",
            v.problems
        );
    }

    #[test]
    fn the_table_names_every_problem() {
        let k = ed_key();
        let mut e = entries(&k, None);
        e.retain(|(n, _)| n != "README.txt");
        e.push(("extra.json".into(), b"{}".to_vec()));
        let v = check(&e, None);
        let out = render(&v, "pack.zip", &crate::ui::Style::plain(100));
        assert!(out.contains("NOT verified: 2 problems"), "{out}");
        assert!(out.contains("- README.txt: listed in the manifest but missing"));
        assert!(out.contains("- extra.json: not in the manifest"));
        let v = check(&entries(&k, None), None);
        let out = render(&v, "pack.zip", &crate::ui::Style::plain(100));
        assert!(
            out.contains(&format!(
                "Verified: signed by {}, 4 files intact",
                fingerprint(k.public_key().as_ref())
            )),
            "{out}"
        );
        assert!(out.contains("not pinned"));
    }
}
