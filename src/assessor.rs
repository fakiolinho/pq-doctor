//! Independent assessor countersignature (`pq-doctor countersign`).
//!
//! An assessor endorses an already verified attestation pack without
//! changing the operator's signed manifest or evidence. The endorsement is
//! `ASSESSOR.json`, a sidecar in the same zip, signed by the assessor over
//! a canonical payload that includes the exact `MANIFEST.json` SHA-256.
//! Ed25519 and ML-DSA-65 are both required.

use std::fs::File;
use std::io::{BufReader, Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::attestation;
use crate::cert::rfc3339;
use crate::sign::{verify_signing_block, PackSigner};
use crate::verify;

pub const FORMAT: &str = "pq-doctor-assessor-endorsement/1";
pub const FILE: &str = "ASSESSOR.json";
pub const DEFAULT_STATEMENT: &str =
    "Reviewed the evidence in this pack and countersigned its manifest and attestation.";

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

pub fn parse_name(s: &str) -> Result<String, String> {
    parse_meta(s, "assessor name", 256)
}

pub fn parse_statement(s: &str) -> Result<String, String> {
    parse_meta(s, "statement", 2000)
}

fn payload(
    manifest_sha256: &str,
    reviewed_at_unix: u64,
    name: Option<&str>,
    statement: &str,
) -> Value {
    let mut p = json!({
        "format": FORMAT,
        "manifest_sha256": manifest_sha256,
        "reviewed_at": rfc3339(reviewed_at_unix as i64),
        "reviewed_at_unix": reviewed_at_unix as i64,
        "statement": statement,
    });
    if let Some(name) = name {
        p["assessor"] = json!(name);
    }
    p
}

/// Build the deterministic `ASSESSOR.json` bytes. Both signing keys are
/// required.
pub fn build(
    manifest_sha256: &str,
    reviewed_at_unix: u64,
    name: Option<&str>,
    statement: &str,
    signer: &PackSigner,
) -> Result<Vec<u8>> {
    if signer.pq_public_key().is_none() {
        bail!("an assessor endorsement needs a post-quantum signature (--sign-pq-key)");
    }
    let mut doc = payload(manifest_sha256, reviewed_at_unix, name, statement);
    let bytes = crate::sign::canonical(&doc).map_err(anyhow::Error::msg)?;
    let signing = signer.signing_block(&bytes)?;
    if signing.get("pq").is_none() {
        bail!("an assessor endorsement needs a post-quantum signature (--sign-pq-key)");
    }
    doc["signing"] = signing;
    Ok(serde_json::to_vec_pretty(&doc)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Doc {
    format: String,
    manifest_sha256: String,
    reviewed_at: String,
    reviewed_at_unix: i64,
    #[serde(default)]
    assessor: Option<String>,
    statement: String,
    signing: Value,
}

/// What `verify` prints for an assessor endorsement.
#[derive(Debug, Serialize)]
pub struct AssessorOut {
    pub format: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assessor: Option<String>,
    pub statement: String,
    pub reviewed_at: String,
    pub reviewed_at_unix: i64,
    pub manifest_sha256: String,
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

/// Validate `ASSESSOR.json` against the exact manifest bytes. `pin` is the
/// expected assessor Ed25519 key or fingerprint, when given.
pub fn validate(
    bytes: &[u8],
    manifest_bytes: &[u8],
    manifest_created_at_unix: i64,
    pin: Option<&str>,
    pq_pin: Option<&str>,
) -> (Option<AssessorOut>, Vec<String>) {
    let mut problems = Vec::new();
    let value: Value = match crate::jsoncheck::parse(bytes) {
        Ok(v) => v,
        Err(e) => {
            problems.push(format!("{FILE} is not valid JSON: {e}"));
            return (None, problems);
        }
    };
    let format = value.get("format").and_then(Value::as_str);
    if format != Some(FORMAT) {
        problems.push(match format {
            Some(f) => format!("{FILE}: unsupported format {f:?} (expected {FORMAT})"),
            None => format!("{FILE}: missing format (expected {FORMAT})"),
        });
        return (None, problems);
    }
    let doc: Doc = match serde_json::from_value(value) {
        Ok(d) => d,
        Err(e) => {
            problems.push(format!("{FILE} is not a valid endorsement: {e}"));
            return (None, problems);
        }
    };
    if doc.format != FORMAT {
        problems.push(format!(
            "{FILE}: unsupported format {:?} (expected {FORMAT})",
            doc.format
        ));
    }
    let actual_sha = attestation::sha256_hex(manifest_bytes);
    if !actual_sha.eq_ignore_ascii_case(doc.manifest_sha256.trim()) {
        problems.push(format!(
            "{FILE}: manifest_sha256 does not match MANIFEST.json (the endorsement is for another manifest)"
        ));
    }
    if doc.reviewed_at != rfc3339(doc.reviewed_at_unix) {
        problems.push(format!(
            "{FILE}: reviewed_at {:?} is not the RFC 3339 form of reviewed_at_unix",
            doc.reviewed_at
        ));
    }
    if doc.reviewed_at_unix < manifest_created_at_unix {
        problems.push(format!(
            "{FILE}: reviewed_at_unix {} is before the pack was created ({})",
            doc.reviewed_at_unix, manifest_created_at_unix
        ));
    }
    if doc.reviewed_at_unix > now_unix() as i64 {
        problems.push(format!(
            "{FILE}: reviewed_at_unix {} is in the future",
            doc.reviewed_at_unix
        ));
    }
    if let Some(name) = &doc.assessor {
        match parse_name(name) {
            Ok(clean) if clean == *name => {}
            Ok(_) => problems.push(format!("{FILE}: assessor name is not normalized")),
            Err(e) => problems.push(format!("{FILE}: assessor name is not valid: {e}")),
        }
    }
    match parse_statement(&doc.statement) {
        Ok(clean) if clean == doc.statement => {}
        Ok(_) => problems.push(format!("{FILE}: statement is not normalized")),
        Err(e) => problems.push(format!("{FILE}: statement is not valid: {e}")),
    }

    let payload = payload(
        &doc.manifest_sha256,
        doc.reviewed_at_unix as u64,
        doc.assessor.as_deref(),
        &doc.statement,
    );
    let payload_bytes = crate::sign::canonical(&payload).unwrap_or_default();
    let check = verify_signing_block(&doc.signing, &payload_bytes, FILE, true, &mut problems);
    let pinned = pin.is_some();
    if let Some(expected) = pin {
        let pk = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            check.public_key.as_bytes(),
        )
        .unwrap_or_default();
        if !verify::key_matches(expected, &pk, &check.fingerprint) {
            problems.push(format!(
                "assessor: the endorsement was signed by key {}, not the expected assessor key {}",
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
                let pk = base64::Engine::decode(
                    &base64::engine::general_purpose::STANDARD,
                    pq_pk.as_bytes(),
                )
                .unwrap_or_default();
                let fp = verify::fingerprint(&pk);
                if !verify::key_matches(expected, &pk, &fp) {
                    problems.push(format!(
                        "assessor: the endorsement's ML-DSA-65 key is {fp}, not the expected PQ key {}",
                        expected.trim()
                    ));
                }
            }
            None => problems.push(
                "assessor: --assessor-pq-key was given but the endorsement has no ML-DSA-65 signature".into(),
            ),
        }
    }
    let out = AssessorOut {
        format: doc.format,
        assessor: doc.assessor,
        statement: doc.statement,
        reviewed_at: doc.reviewed_at,
        reviewed_at_unix: doc.reviewed_at_unix,
        manifest_sha256: doc.manifest_sha256,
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

pub struct Countersigned {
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

/// Verify an attestation pack and return a new zip with `ASSESSOR.json`
/// added. The original manifest and every original file are unchanged.
pub fn countersign_pack(
    input: &Path,
    expected_key: Option<&str>,
    expected_pq_key: Option<&str>,
    sign_key: &Path,
    pq_key: &Path,
    name: Option<&str>,
    statement: Option<&str>,
) -> Result<Countersigned> {
    let mut f = File::open(input).with_context(|| format!("reading {}", input.display()))?;
    let verdict = verify::verify_with(
        BufReader::new(&mut f),
        expected_key,
        expected_pq_key,
        None,
        None,
        None,
        &verify::LIMITS,
    )
    .with_context(|| format!("{} is not an evidence pack", input.display()))?;
    if !verdict.verified {
        bail!(
            "{} did not verify: {}",
            input.display(),
            verdict.problems.join("; ")
        );
    }
    if verdict.attestation.is_none() {
        bail!(
            "{} has no attestation.json; countersign needs an attestation pack (run `pq-doctor attest` first)",
            input.display()
        );
    }

    f.seek(SeekFrom::Start(0))?;
    let mut zip = zip::ZipArchive::new(BufReader::new(&mut f))
        .with_context(|| format!("{} is not a zip", input.display()))?;
    let mut has_assessor = false;
    let mut manifest = Vec::new();
    for i in 0..zip.len() {
        let Ok(entry) = zip.by_index(i) else {
            continue;
        };
        let Ok(entry_name) = entry.name() else {
            continue;
        };
        if entry_name == FILE {
            has_assessor = true;
        }
        if entry_name == verify::MANIFEST {
            let mut limited = entry.take(verify::LIMITS.manifest + 1);
            limited.read_to_end(&mut manifest)?;
            if manifest.len() as u64 > verify::LIMITS.manifest {
                bail!("MANIFEST.json is over the size limit");
            }
        }
    }
    if has_assessor {
        bail!(
            "{} already has an assessor endorsement ({FILE})",
            input.display()
        );
    }
    let manifest_sha256 = attestation::sha256_hex(&manifest);
    let signer = PackSigner::load(sign_key, Some(pq_key))?;
    if signer.pq_public_key().is_none() {
        bail!("an assessor endorsement needs --sign-pq-key");
    }
    let statement = statement.unwrap_or(DEFAULT_STATEMENT);
    let endorsement = build(&manifest_sha256, now_unix(), name, statement, &signer)?;

    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .unix_permissions(0o600);
    let mut total = 0u64;
    for i in 0..zip.len() {
        let mut entry = zip
            .by_index(i)
            .with_context(|| format!("reading entry {i} of {}", input.display()))?;
        let entry_name = entry
            .name()
            .with_context(|| format!("reading entry {i} name"))?
            .to_string();
        if entry_name.ends_with('/') {
            continue;
        }
        let mut data = Vec::new();
        let mut limited = (&mut entry).take(verify::LIMITS.entry + 1);
        limited.read_to_end(&mut data)?;
        if data.len() as u64 > verify::LIMITS.entry {
            bail!("entry {entry_name:?} is over the size limit");
        }
        total = total.saturating_add(data.len() as u64);
        if total > verify::LIMITS.total {
            bail!("the pack is over the total decompressed size limit");
        }
        drop(entry);
        writer.start_file(entry_name.as_str(), opts)?;
        writer.write_all(&data)?;
    }
    writer.start_file(FILE, opts)?;
    writer.write_all(&endorsement)?;
    let bytes = writer.finish()?.into_inner();
    Ok(Countersigned {
        bytes,
        fingerprint: signer.fingerprint(),
        pq_fingerprint: signer.pq_fingerprint(),
    })
}
