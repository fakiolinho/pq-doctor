//! Signed transparency and revocation statements (`pq-doctor transparency`).
//!
//! A statement is a detached JSON document issued by a transparency log or
//! registry operator for one attestation pack. It records the exact
//! `MANIFEST.json` and `attestation.json` hashes and a status (`logged` or
//! `revoked`), signed with Ed25519 and ML-DSA-65. `pq-doctor verify` checks
//! it when passed `--transparency FILE`.

use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::attestation;
use crate::cert::rfc3339;
use crate::sign::{verify_signing_block, PackSigner};
use crate::verify;

pub const FORMAT: &str = "pq-doctor-transparency/1";
pub const STATUSES: [&str; 2] = ["logged", "revoked"];
/// Largest transparency/revocation statement file verify will read.
pub const MAX_FILE: u64 = 64 << 10;

fn parse_meta(s: &str, what: &str, max: usize) -> Result<String, String> {
    let t = s.trim();
    if t.is_empty() {
        return Err(format!("{what} is empty"));
    }
    if t.chars().count() > max {
        return Err(format!("{what} is longer than {max} characters"));
    }
    if t.chars().any(char::is_control) {
        return Err(format!("{what} has a control character"));
    }
    Ok(t.to_string())
}

pub fn parse_log(s: &str) -> Result<String, String> {
    parse_meta(s, "log name", 256)
}

pub fn parse_reason(s: &str) -> Result<String, String> {
    parse_meta(s, "reason", 2000)
}

fn payload(
    manifest_sha256: &str,
    attestation_sha256: &str,
    status: &str,
    log: Option<&str>,
    recorded_at_unix: u64,
    reason: Option<&str>,
) -> Value {
    let mut p = json!({
        "format": FORMAT,
        "manifest_sha256": manifest_sha256,
        "attestation_sha256": attestation_sha256,
        "status": status,
        "recorded_at": rfc3339(recorded_at_unix as i64),
        "recorded_at_unix": recorded_at_unix as i64,
    });
    if let Some(log) = log {
        p["log"] = json!(log);
    }
    if let Some(reason) = reason {
        p["reason"] = json!(reason);
    }
    p
}

/// Build deterministic transparency/revocation statement bytes. Both
/// signing keys are required.
pub fn build(
    manifest_sha256: &str,
    attestation_sha256: &str,
    status: &str,
    log: Option<&str>,
    reason: Option<&str>,
    recorded_at_unix: u64,
    signer: &PackSigner,
) -> Result<Vec<u8>> {
    if !STATUSES.contains(&status) {
        bail!("unsupported transparency status {status:?} (expected logged or revoked)");
    }
    if signer.pq_public_key().is_none() {
        bail!("a transparency statement needs a post-quantum signature (--sign-pq-key)");
    }
    let log = log.map(parse_log).transpose().map_err(anyhow::Error::msg)?;
    let reason = reason
        .map(parse_reason)
        .transpose()
        .map_err(anyhow::Error::msg)?;
    let mut doc = payload(
        manifest_sha256,
        attestation_sha256,
        status,
        log.as_deref(),
        recorded_at_unix,
        reason.as_deref(),
    );
    let bytes = crate::sign::canonical(&doc).map_err(anyhow::Error::msg)?;
    let signing = signer.signing_block(&bytes)?;
    if signing.get("pq").is_none() {
        bail!("a transparency statement needs a post-quantum signature (--sign-pq-key)");
    }
    doc["signing"] = signing;
    Ok(serde_json::to_vec_pretty(&doc)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Doc {
    format: String,
    manifest_sha256: String,
    attestation_sha256: String,
    status: String,
    #[serde(default)]
    log: Option<String>,
    recorded_at: String,
    recorded_at_unix: i64,
    #[serde(default)]
    reason: Option<String>,
    signing: Value,
}

/// What `verify` prints for a transparency/revocation statement.
#[derive(Debug, Serialize)]
pub struct TransparencyOut {
    pub format: String,
    pub manifest_sha256: String,
    pub attestation_sha256: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log: Option<String>,
    pub recorded_at: String,
    pub recorded_at_unix: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub algorithm: String,
    pub fingerprint: String,
    pub public_key: String,
    pub signature_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_algorithm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_public_key: Option<String>,
    pub pq_signature_verified: bool,
    pub pinned: bool,
}

/// Validate a statement against the pack's manifest and attestation bytes.
pub fn validate(
    bytes: &[u8],
    manifest_bytes: &[u8],
    attestation_bytes: Option<&[u8]>,
    manifest_created_at_unix: i64,
    pin: Option<&str>,
    pq_pin: Option<&str>,
) -> (Option<TransparencyOut>, Vec<String>) {
    let mut problems = Vec::new();
    let value: Value = match crate::jsoncheck::parse(bytes) {
        Ok(v) => v,
        Err(e) => {
            problems.push(format!("transparency: not valid JSON: {e}"));
            return (None, problems);
        }
    };
    let format = value.get("format").and_then(Value::as_str);
    if format != Some(FORMAT) {
        problems.push(match format {
            Some(f) => format!("transparency: unsupported format {f:?} (expected {FORMAT})"),
            None => format!("transparency: missing format (expected {FORMAT})"),
        });
        return (None, problems);
    }
    let doc: Doc = match serde_json::from_value(value) {
        Ok(d) => d,
        Err(e) => {
            problems.push(format!("transparency: not a valid statement: {e}"));
            return (None, problems);
        }
    };
    if doc.format != FORMAT {
        problems.push(format!(
            "transparency: unsupported format {:?} (expected {FORMAT})",
            doc.format
        ));
    }
    let manifest_sha = attestation::sha256_hex(manifest_bytes);
    if !manifest_sha.eq_ignore_ascii_case(doc.manifest_sha256.trim()) {
        problems
            .push("transparency: manifest_sha256 does not match this pack's MANIFEST.json".into());
    }
    match attestation_bytes {
        None => problems.push(
            "transparency: the pack has no attestation.json for this statement to match".into(),
        ),
        Some(att) => {
            let att_sha = attestation::sha256_hex(att);
            if !att_sha.eq_ignore_ascii_case(doc.attestation_sha256.trim()) {
                problems.push(
                    "transparency: attestation_sha256 does not match this pack's attestation.json"
                        .into(),
                );
            }
        }
    }
    if !STATUSES.contains(&doc.status.as_str()) {
        problems.push(format!(
            "transparency: unsupported status {:?} (expected logged or revoked)",
            doc.status
        ));
    }
    if doc.recorded_at != rfc3339(doc.recorded_at_unix) {
        problems
            .push("transparency: recorded_at is not the RFC 3339 form of recorded_at_unix".into());
    }
    if doc.recorded_at_unix < manifest_created_at_unix {
        problems.push(format!(
            "transparency: recorded_at_unix {} is before the pack was created ({})",
            doc.recorded_at_unix, manifest_created_at_unix
        ));
    }
    if doc.recorded_at_unix > now_unix() as i64 {
        problems.push(format!(
            "transparency: recorded_at_unix {} is in the future",
            doc.recorded_at_unix
        ));
    }
    if let Some(log) = &doc.log {
        match parse_log(log) {
            Ok(clean) if clean == *log => {}
            Ok(_) => problems.push("transparency: log name is not normalized".into()),
            Err(e) => problems.push(format!("transparency: log name is not valid: {e}")),
        }
    }
    if let Some(reason) = &doc.reason {
        match parse_reason(reason) {
            Ok(clean) if clean == *reason => {}
            Ok(_) => problems.push("transparency: reason is not normalized".into()),
            Err(e) => problems.push(format!("transparency: reason is not valid: {e}")),
        }
    }

    let payload = payload(
        &doc.manifest_sha256,
        &doc.attestation_sha256,
        &doc.status,
        doc.log.as_deref(),
        doc.recorded_at_unix as u64,
        doc.reason.as_deref(),
    );
    let payload_bytes = crate::sign::canonical(&payload).unwrap_or_default();
    let check = verify_signing_block(
        &doc.signing,
        &payload_bytes,
        "transparency",
        true,
        &mut problems,
    );
    let pinned = pin.is_some();
    if let Some(expected) = pin {
        use base64::Engine as _;
        let pk = base64::engine::general_purpose::STANDARD
            .decode(check.public_key.as_bytes())
            .unwrap_or_default();
        if !verify::key_matches(expected, &pk, &check.fingerprint) {
            problems.push(format!(
                "transparency: the statement was signed by key {}, not the expected transparency key {}",
                if check.fingerprint.is_empty() {
                    "<unknown>"
                } else {
                    &check.fingerprint
                },
                expected.trim()
            ));
        }
    }
    if let Some(expected) = pq_pin {
        match &check.pq_public_key {
            Some(pq_pk) => {
                use base64::Engine as _;
                let pk = base64::engine::general_purpose::STANDARD
                    .decode(pq_pk.as_bytes())
                    .unwrap_or_default();
                let fp = verify::fingerprint(&pk);
                if !verify::key_matches(expected, &pk, &fp) {
                    problems.push(format!(
                        "transparency: the statement's ML-DSA-65 key is {fp}, not the expected PQ key {}",
                        expected.trim()
                    ));
                }
            }
            None => problems.push(
                "transparency: --transparency-pq-key was given but the statement has no ML-DSA-65 signature".into(),
            ),
        }
    }
    if doc.status == "revoked" {
        let at = if doc.recorded_at.is_empty() {
            format!("unix {}", doc.recorded_at_unix)
        } else {
            doc.recorded_at.clone()
        };
        let why = doc
            .reason
            .as_deref()
            .map(|r| format!(": {r}"))
            .unwrap_or_default();
        problems.push(format!(
            "transparency: the attestation was revoked at {at}{why}"
        ));
    }

    let out = TransparencyOut {
        format: doc.format,
        manifest_sha256: doc.manifest_sha256,
        attestation_sha256: doc.attestation_sha256,
        status: doc.status,
        log: doc.log,
        recorded_at: doc.recorded_at,
        recorded_at_unix: doc.recorded_at_unix,
        reason: doc.reason,
        algorithm: check.algorithm,
        fingerprint: check.fingerprint,
        public_key: check.public_key,
        signature_verified: check.signature_verified,
        pq_algorithm: check.pq_algorithm,
        pq_fingerprint: check.pq_fingerprint,
        pq_public_key: check.pq_public_key,
        pq_signature_verified: check.pq_signature_verified,
        pinned,
    };
    (Some(out), problems)
}

pub struct Issued {
    pub bytes: Vec<u8>,
    pub fingerprint: String,
    pub pq_fingerprint: Option<String>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Verify an attestation pack and issue a signed transparency/revocation
/// statement for it.
#[allow(clippy::too_many_arguments)]
pub fn issue_pack(
    pack: &Path,
    expected_key: Option<&str>,
    expected_pq_key: Option<&str>,
    status: &str,
    log: Option<&str>,
    reason: Option<&str>,
    sign_key: &Path,
    pq_key: &Path,
) -> Result<Issued> {
    let mut f = File::open(pack).with_context(|| format!("reading {}", pack.display()))?;
    let verdict = verify::verify_with(
        BufReader::new(&mut f),
        expected_key,
        expected_pq_key,
        None,
        None,
        None,
        &verify::LIMITS,
    )
    .with_context(|| format!("{} is not an evidence pack", pack.display()))?;
    if !verdict.verified {
        bail!(
            "{} did not verify: {}",
            pack.display(),
            verdict.problems.join("; ")
        );
    }
    if verdict.attestation.is_none() {
        bail!(
            "{} has no attestation.json; a transparency statement needs an attestation pack (run `pq-doctor attest` first)",
            pack.display()
        );
    }
    f.seek(SeekFrom::Start(0))?;
    let mut zip = zip::ZipArchive::new(BufReader::new(&mut f))
        .with_context(|| format!("{} is not a zip", pack.display()))?;
    let mut manifest = Vec::new();
    let mut att = Vec::new();
    for i in 0..zip.len() {
        let Ok(entry) = zip.by_index(i) else {
            continue;
        };
        let Ok(entry_name) = entry.name() else {
            continue;
        };
        if entry_name == verify::MANIFEST {
            let mut limited = entry.take(verify::LIMITS.manifest + 1);
            limited.read_to_end(&mut manifest)?;
            if manifest.len() as u64 > verify::LIMITS.manifest {
                bail!("MANIFEST.json is over the size limit");
            }
        } else if entry_name == attestation::FILE {
            let mut limited = entry.take(verify::LIMITS.attestation + 1);
            limited.read_to_end(&mut att)?;
            if att.len() as u64 > verify::LIMITS.attestation {
                bail!("attestation.json is over the size limit");
            }
        }
    }
    if manifest.is_empty() || att.is_empty() {
        bail!(
            "{} is missing MANIFEST.json or attestation.json",
            pack.display()
        );
    }
    let manifest_sha256 = attestation::sha256_hex(&manifest);
    let attestation_sha256 = attestation::sha256_hex(&att);
    let signer = PackSigner::load(sign_key, Some(pq_key))?;
    if signer.pq_public_key().is_none() {
        bail!("a transparency statement needs --sign-pq-key");
    }
    let bytes = build(
        &manifest_sha256,
        &attestation_sha256,
        status,
        log,
        reason,
        now_unix(),
        &signer,
    )?;
    Ok(Issued {
        bytes,
        fingerprint: signer.fingerprint(),
        pq_fingerprint: signer.pq_fingerprint(),
    })
}
