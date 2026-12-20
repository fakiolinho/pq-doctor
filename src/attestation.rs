//! `pq-doctor attest`: a scoped, time-bounded post-quantum readiness
//! attestation inside a signed evidence pack.
//!
//! The attestation is `attestation.json`, covered by the pack's signed
//! manifest (Ed25519 plus the required ML-DSA-65 co-signature). It states
//! the subject, the explicit claims, the evidence files and their hashes,
//! the ruleset and its digest, the validity window and limitations. It is
//! operator evidence, not independent certification.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::cert::rfc3339;
use crate::report::{Counts, Coverage, Report};

pub const FORMAT: &str = "pq-doctor-attestation/1";
pub const FILE: &str = "attestation.json";
pub const RULESET_ID: &str = "pq-doctor-readiness/1";
pub const DEFAULT_VALID_DAYS: u16 = 90;
/// Longest validity a single attestation may declare, in days (10 years).
pub const MAX_VALID_DAYS: u16 = 3650;

const REQUIRED_CLAIMS: [&str; 4] = [
    "transport-key-exchange",
    "authentication-signatures",
    "symmetric-and-data-at-rest",
    "cryptographic-inventory",
];

const ALLOWED_STATUSES: [&str; 6] = [
    "pq",
    "partial",
    "not_pq",
    "unknown",
    "not_assessed",
    "reported",
];

const LIMITATIONS: [&str; 5] = [
    "This is operator evidence for the scanned scope, not a certification by an independent assessor.",
    "Key exchange is graded; certificates, handshake signatures and code-signing keys are reported but not graded as PQ ready.",
    "Source findings show pins and dependencies, not proof of what a deployed runtime negotiates; pair them with runtime evidence.",
    "Not assessed: clients outside scope, symmetric ciphers, data at rest, key custody, hardware modules and supply chain beyond the scanned source.",
    "Trust comes from pinning the signer key out of band and, for independent assurance, an assessor countersignature.",
];

/// A challenge nonce for `--nonce`: non-empty, at most 256 characters, no
/// control characters, surrounding whitespace trimmed.
pub fn parse_nonce(s: &str) -> Result<String, String> {
    let t = s.trim();
    if t.is_empty() {
        return Err("the nonce is empty".into());
    }
    if t.chars().count() > 256 {
        return Err("the nonce is longer than 256 characters".into());
    }
    if t.chars().any(char::is_control) {
        return Err("the nonce has a control character".into());
    }
    Ok(t.to_string())
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn valid_until_unix(created_at_unix: u64, days: u16) -> u64 {
    created_at_unix.saturating_add(u64::from(days) * 86_400)
}

/// The overall status of the transport key-exchange claim, from the report's
/// counts and coverage.
pub fn transport_status(counts: &Counts, coverage: &Coverage) -> &'static str {
    if coverage.total == 0 {
        "not_assessed"
    } else if counts.pq == coverage.total {
        "pq"
    } else if counts.pq == 0 && counts.partial == 0 && counts.not_pq == 0 {
        "unknown"
    } else if counts.pq == 0 && counts.partial == 0 && counts.unknown == 0 {
        "not_pq"
    } else {
        "partial"
    }
}

fn transport_summary(counts: &Counts, coverage: &Coverage) -> String {
    match coverage.percent {
        Some(pct) => format!(
            "{} of {} judged rows are PQ ready ({}%); {} PQ ready, {} partly ready, {} not PQ ready, {} unknown, {} info.",
            coverage.pq,
            coverage.total,
            pct,
            counts.pq,
            counts.partial,
            counts.not_pq,
            counts.unknown,
            counts.info
        ),
        None => format!(
            "No rows had a verdict; {} info rows. PQ readiness was not assessed in this scan.",
            counts.info
        ),
    }
}

/// Build the deterministic `attestation.json` bytes from the report and the
/// other evidence files that will be in the pack.
pub fn build(
    report: &Report,
    created_at_unix: u64,
    valid_days: u16,
    nonce: Option<&str>,
    files: &[(String, Vec<u8>)],
    targets: &[String],
) -> Result<Vec<u8>> {
    let valid_until = valid_until_unix(created_at_unix, valid_days);
    let label_map = serde_json::to_value(&report.identity.labels)?;
    let mut subject = json!({
        "asset": report.identity.asset,
        "scope": report.scope,
        "hostname": report.identity.hostname,
        "os": report.identity.os,
        "profile": report.profile,
        "generated_at_unix": report.generated_at_unix,
        "labels": label_map,
    });
    if let Some(id) = &report.identity.machine_id {
        subject["machine_id"] = json!(id);
    }
    let mut target_claims = Vec::new();
    for raw in targets {
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        if let Ok(target) = crate::target::parse_target(raw) {
            let label = target.label();
            let status = report
                .findings
                .iter()
                .find(|f| f.layer == label)
                .map(|f| f.status.id())
                .unwrap_or("unknown");
            target_claims.push(json!({
                "target": raw,
                "label": label,
                "status": status,
            }));
        }
    }
    if !target_claims.is_empty() {
        subject["targets"] = json!(target_claims);
    }

    let mut ruleset = json!({
        "id": RULESET_ID,
        "tool": "pq-doctor",
        "tool_version": report.version,
        "profile": report.profile,
    });
    let ruleset_core = crate::sign::canonical(&ruleset).map_err(anyhow::Error::msg)?;
    ruleset["sha256"] = json!(sha256_hex(&ruleset_core));

    let transport_status = transport_status(&report.counts, &report.coverage);
    let claims = vec![
        json!({
            "id": "transport-key-exchange",
            "title": "Post-quantum transport key exchange",
            "status": transport_status,
            "summary": transport_summary(&report.counts, &report.coverage),
            "counts": report.counts,
            "coverage": report.coverage,
            "evidence": ["report.json"],
        }),
        json!({
            "id": "authentication-signatures",
            "title": "Post-quantum authentication and signatures",
            "status": "not_assessed",
            "summary": "Certificates, TLS handshake signatures, SSH host keys and code-signing keys are reported as evidence but not graded as PQ ready by this ruleset.",
            "evidence": ["report.json", "cbom.json"],
        }),
        json!({
            "id": "symmetric-and-data-at-rest",
            "title": "Symmetric encryption and data at rest",
            "status": "not_assessed",
            "summary": "Symmetric ciphers, data at rest, key custody and hardware modules are outside this scan.",
            "evidence": [],
        }),
        json!({
            "id": "cryptographic-inventory",
            "title": "Cryptographic inventory",
            "status": "reported",
            "summary": "The CycloneDX 1.6 CBOM and report findings list the cryptographic assets observed in the scanned scope.",
            "evidence": ["cbom.json", "report.json"],
        }),
    ];

    let mut sorted: Vec<&(String, Vec<u8>)> = files.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let evidence: Vec<Value> = sorted
        .iter()
        .map(|(path, bytes)| {
            json!({
                "path": path,
                "sha256": sha256_hex(bytes),
                "bytes": bytes.len(),
            })
        })
        .collect();

    let mut doc = json!({
        "format": FORMAT,
        "created_at": rfc3339(created_at_unix as i64),
        "created_at_unix": created_at_unix as i64,
        "valid_until": rfc3339(valid_until as i64),
        "valid_until_unix": valid_until as i64,
        "ruleset": ruleset,
        "subject": subject,
        "claims": claims,
        "evidence": evidence,
        "limitations": LIMITATIONS,
    });
    if let Some(nonce) = nonce {
        doc["nonce"] = json!(nonce);
    }
    Ok(serde_json::to_vec_pretty(&doc)?)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claim {
    pub id: String,
    pub title: String,
    pub status: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counts: Option<Counts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<Coverage>,
    #[serde(default)]
    pub evidence: Vec<String>,
}

/// A `--target` endpoint recorded in the attestation, with the status the
/// report gave it at attestation time (used by `verify --live`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetClaim {
    pub target: String,
    pub label: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Debug, Deserialize)]
struct Doc {
    format: String,
    created_at: String,
    created_at_unix: i64,
    valid_until: String,
    valid_until_unix: i64,
    #[serde(default)]
    nonce: Option<String>,
    ruleset: Ruleset,
    subject: Subject,
    claims: Vec<Claim>,
    evidence: Vec<Evidence>,
    limitations: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Ruleset {
    id: String,
    tool: String,
    tool_version: String,
    profile: String,
    sha256: String,
}

#[derive(Debug, Deserialize)]
struct Subject {
    asset: String,
    scope: String,
    hostname: String,
    #[serde(default)]
    machine_id: Option<String>,
    os: String,
    profile: String,
    generated_at_unix: u64,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    #[serde(default)]
    targets: Vec<TargetClaim>,
}

/// What `verify` prints for an attestation.
#[derive(Debug, Serialize)]
pub struct AttestationOut {
    pub format: String,
    pub asset: String,
    pub scope: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    pub hostname: String,
    pub profile: String,
    pub created_at: String,
    pub created_at_unix: i64,
    pub valid_until: String,
    pub valid_until_unix: i64,
    pub expired: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    pub ruleset: String,
    pub ruleset_sha256: String,
    pub claims: Vec<Claim>,
    pub limitations: Vec<String>,
    pub evidence: Vec<Evidence>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<TargetClaim>,
}

/// What the attestation is checked against, from the already-verified pack.
pub struct Context<'a> {
    pub manifest_created_at_unix: i64,
    pub now_unix: i64,
    pub pq_verified: bool,
    /// Every file listed in the signed manifest: path -> (sha256, bytes).
    pub manifest_files: &'a BTreeMap<String, (String, u64)>,
    /// The report.json bytes from the pack, when readable.
    pub report_bytes: Option<&'a [u8]>,
}

/// Validate `attestation.json` against the manifest, report and current time.
/// Every problem is reported, not only the first.
pub fn validate(bytes: &[u8], ctx: &Context) -> (Option<AttestationOut>, Vec<String>) {
    let mut problems = Vec::new();
    let value: Value = match serde_json::from_slice(bytes) {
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
            problems.push(format!("{FILE} is not a valid attestation: {e}"));
            return (None, problems);
        }
    };

    if doc.format != FORMAT {
        problems.push(format!(
            "{FILE}: unsupported format {:?} (expected {FORMAT})",
            doc.format
        ));
    }
    if doc.created_at_unix != ctx.manifest_created_at_unix {
        problems.push(format!(
            "{FILE}: created_at_unix {} does not match the manifest's created_at_unix {}",
            doc.created_at_unix, ctx.manifest_created_at_unix
        ));
    }
    if doc.created_at != rfc3339(doc.created_at_unix) {
        problems.push(format!(
            "{FILE}: created_at {:?} is not the RFC 3339 form of created_at_unix",
            doc.created_at
        ));
    }
    if doc.valid_until_unix <= doc.created_at_unix {
        problems.push(format!(
            "{FILE}: valid_until_unix {} is not after created_at_unix {}",
            doc.valid_until_unix, doc.created_at_unix
        ));
    }
    if doc.valid_until != rfc3339(doc.valid_until_unix) {
        problems.push(format!(
            "{FILE}: valid_until {:?} is not the RFC 3339 form of valid_until_unix",
            doc.valid_until
        ));
    }
    let expired = ctx.now_unix > doc.valid_until_unix;
    if expired {
        problems.push(format!(
            "{FILE}: expired at {} (validity ended)",
            doc.valid_until
        ));
    }
    if let Some(nonce) = &doc.nonce {
        match parse_nonce(nonce) {
            Ok(clean) if clean == *nonce => {}
            Ok(_) => problems.push(format!(
                "{FILE}: nonce has surrounding whitespace or is not normalized"
            )),
            Err(e) => problems.push(format!("{FILE}: nonce is not valid: {e}")),
        }
    }

    if doc.ruleset.id != RULESET_ID {
        problems.push(format!(
            "{FILE}: ruleset.id {:?} is not {RULESET_ID:?}",
            doc.ruleset.id
        ));
    }
    if doc.ruleset.tool != "pq-doctor" {
        problems.push(format!(
            "{FILE}: ruleset.tool {:?} is not \"pq-doctor\"",
            doc.ruleset.tool
        ));
    }
    let ruleset_core = json!({
        "id": doc.ruleset.id,
        "tool": doc.ruleset.tool,
        "tool_version": doc.ruleset.tool_version,
        "profile": doc.ruleset.profile,
    });
    match crate::sign::canonical(&ruleset_core) {
        Ok(bytes) => {
            let expected = sha256_hex(&bytes);
            if !expected.eq_ignore_ascii_case(doc.ruleset.sha256.trim()) {
                problems.push(format!(
                    "{FILE}: ruleset.sha256 does not match the ruleset fields"
                ));
            }
        }
        Err(e) => problems.push(format!("{FILE}: cannot canonicalize ruleset: {e}")),
    }

    let report: Option<Value> = match ctx.report_bytes {
        Some(bytes) => match serde_json::from_slice(bytes) {
            Ok(v) => Some(v),
            Err(e) => {
                problems.push(format!("{FILE}: report.json is not valid JSON: {e}"));
                None
            }
        },
        None => {
            problems.push(format!(
                "{FILE}: report.json is missing: cannot bind the attestation subject"
            ));
            None
        }
    };
    if let Some(report) = &report {
        let mut check_str = |field: &str, attestation: &str, report_field: &str| {
            let actual = report.get(report_field).and_then(Value::as_str);
            if actual != Some(attestation) {
                problems.push(format!(
                    "{FILE}: subject.{field} {attestation:?} does not match report.json {} {:?}",
                    report_field,
                    actual.unwrap_or("<missing>")
                ));
            }
        };
        check_str("asset", &doc.subject.asset, "asset");
        check_str("scope", &doc.subject.scope, "scope");
        check_str("hostname", &doc.subject.hostname, "hostname");
        check_str("os", &doc.subject.os, "os");
        check_str("profile", &doc.subject.profile, "profile");
        let report_generated = report.get("generated_at_unix").and_then(Value::as_u64);
        if report_generated != Some(doc.subject.generated_at_unix) {
            problems.push(format!(
                "{FILE}: subject.generated_at_unix {} does not match report.json generated_at_unix {:?}",
                doc.subject.generated_at_unix, report_generated
            ));
        }
        let expected_labels = serde_json::to_value(&doc.subject.labels).unwrap_or(Value::Null);
        let actual_labels = report.get("labels").cloned().unwrap_or_else(|| json!({}));
        if expected_labels != actual_labels {
            problems.push(format!(
                "{FILE}: subject.labels do not match report.json labels"
            ));
        }
        let actual_mid = report
            .get("machine_id")
            .and_then(Value::as_str)
            .map(str::to_string);
        if doc.subject.machine_id != actual_mid {
            problems.push(format!(
                "{FILE}: subject.machine_id does not match report.json machine_id"
            ));
        }
        if report.get("version").and_then(Value::as_str) != Some(doc.ruleset.tool_version.as_str())
        {
            problems.push(format!(
                "{FILE}: ruleset.tool_version {:?} does not match report.json version {:?}",
                doc.ruleset.tool_version,
                report.get("version").and_then(Value::as_str)
            ));
        }
        if report.get("profile").and_then(Value::as_str) != Some(doc.ruleset.profile.as_str()) {
            problems.push(format!(
                "{FILE}: ruleset.profile {:?} does not match report.json profile {:?}",
                doc.ruleset.profile,
                report.get("profile").and_then(Value::as_str)
            ));
        }
    }

    // Evidence hashes must match the signed manifest and cover every file
    // except the attestation itself.
    let mut evidence_paths = BTreeSet::new();
    for e in &doc.evidence {
        if e.path.is_empty() {
            problems.push(format!("{FILE}: evidence has an empty path"));
            continue;
        }
        if e.path == FILE
            || e.path == crate::verify::MANIFEST
            || e.path == crate::verify::SIGNATURE
            || e.path == crate::verify::PQ_SIGNATURE
        {
            problems.push(format!(
                "{FILE}: evidence lists {0:?}, which is not an evidence file",
                e.path
            ));
            continue;
        }
        if !evidence_paths.insert(e.path.clone()) {
            problems.push(format!(
                "{FILE}: evidence lists {:?} more than once",
                e.path
            ));
            continue;
        }
        match ctx.manifest_files.get(&e.path) {
            None => problems.push(format!(
                "{FILE}: evidence path {:?} is not listed in the manifest",
                e.path
            )),
            Some((sha, bytes)) => {
                if !sha.eq_ignore_ascii_case(e.sha256.trim()) {
                    problems.push(format!(
                        "{FILE}: evidence {} sha256 does not match the manifest",
                        e.path
                    ));
                }
                if *bytes != e.bytes {
                    problems.push(format!(
                        "{FILE}: evidence {} bytes ({}) does not match the manifest ({bytes})",
                        e.path, e.bytes
                    ));
                }
            }
        }
    }
    for path in ctx.manifest_files.keys() {
        if path != FILE && !evidence_paths.contains(path) {
            problems.push(format!(
                "{FILE}: evidence does not cover manifest file {path:?}"
            ));
        }
    }
    for required in ["report.json", "cbom.json"] {
        if !evidence_paths.contains(required) {
            problems.push(format!("{FILE}: evidence must include {required:?}"));
        }
    }

    if doc.limitations.is_empty() {
        problems.push(format!("{FILE}: limitations must not be empty"));
    } else if doc.limitations.iter().any(|l| l.trim().is_empty()) {
        problems.push(format!("{FILE}: limitations contains an empty entry"));
    }

    const LIVE_STATUSES: [&str; 5] = ["pq", "partial", "not_pq", "unknown", "info"];
    for t in &doc.subject.targets {
        if t.target.trim().is_empty()
            || t.target.chars().count() > 512
            || t.target.chars().any(char::is_control)
        {
            problems.push(format!(
                "{FILE}: subject.targets has an invalid target string"
            ));
        }
        if t.label.trim().is_empty() {
            problems.push(format!("{FILE}: subject.targets has an empty label"));
        }
        if !LIVE_STATUSES.contains(&t.status.as_str()) {
            problems.push(format!(
                "{FILE}: subject.targets status {:?} is not a live verdict status",
                t.status
            ));
        }
        match crate::target::parse_target(&t.target) {
            Ok(parsed) if parsed.label() == t.label => {}
            Ok(_) => problems.push(format!(
                "{FILE}: subject.targets label {:?} does not match target {:?}",
                t.label, t.target
            )),
            Err(e) => problems.push(format!(
                "{FILE}: subject.targets target {:?} is not valid: {e}",
                t.target
            )),
        }
    }

    let mut seen_claims = BTreeSet::new();
    for claim in &doc.claims {
        if !seen_claims.insert(claim.id.clone()) {
            problems.push(format!("{FILE}: duplicate claim id {:?}", claim.id));
        }
        if !REQUIRED_CLAIMS.contains(&claim.id.as_str()) {
            problems.push(format!(
                "{FILE}: unknown claim id {:?} for {FORMAT}",
                claim.id
            ));
        }
        if claim.title.trim().is_empty() {
            problems.push(format!("{FILE}: claim {:?} has an empty title", claim.id));
        }
        if claim.summary.trim().is_empty() {
            problems.push(format!("{FILE}: claim {:?} has an empty summary", claim.id));
        }
        if !ALLOWED_STATUSES.contains(&claim.status.as_str()) {
            problems.push(format!(
                "{FILE}: claim {:?} has unsupported status {:?}",
                claim.id, claim.status
            ));
        }
        for path in &claim.evidence {
            if !evidence_paths.contains(path) {
                problems.push(format!(
                    "{FILE}: claim {:?} references evidence {path:?} not in the evidence list",
                    claim.id
                ));
            }
        }
        match claim.id.as_str() {
            "transport-key-exchange" => match (&claim.counts, &claim.coverage) {
                (Some(counts), Some(coverage)) => {
                    if let Some(report) = &report {
                        let report_counts: Option<Counts> = report
                            .get("counts")
                            .cloned()
                            .and_then(|v| serde_json::from_value(v).ok());
                        let report_coverage: Option<Coverage> = report
                            .get("coverage")
                            .cloned()
                            .and_then(|v| serde_json::from_value(v).ok());
                        match (report_counts, report_coverage) {
                            (Some(rc), Some(rcov)) => {
                                if *counts != rc {
                                    problems.push(format!(
                                        "{FILE}: transport-key-exchange counts do not match report.json counts"
                                    ));
                                }
                                if *coverage != rcov {
                                    problems.push(format!(
                                        "{FILE}: transport-key-exchange coverage does not match report.json coverage"
                                    ));
                                }
                                let expected = transport_status(&rc, &rcov);
                                if claim.status != expected {
                                    problems.push(format!(
                                        "{FILE}: transport-key-exchange status {:?} does not match the report's counts and coverage ({expected:?})",
                                        claim.status
                                    ));
                                }
                            }
                            _ => problems
                                .push(format!("{FILE}: report.json is missing counts or coverage")),
                        }
                    }
                }
                _ => problems.push(format!(
                    "{FILE}: transport-key-exchange must include counts and coverage"
                )),
            },
            "authentication-signatures" | "symmetric-and-data-at-rest"
                if claim.status != "not_assessed" =>
            {
                problems.push(format!(
                    "{FILE}: claim {:?} must have status \"not_assessed\" in {FORMAT}",
                    claim.id
                ));
            }
            "cryptographic-inventory" if claim.status != "reported" => {
                problems.push(format!(
                    "{FILE}: claim {:?} must have status \"reported\" in {FORMAT}",
                    claim.id
                ));
            }
            _ => {}
        }
    }
    for required in REQUIRED_CLAIMS {
        if !seen_claims.contains(required) {
            problems.push(format!("{FILE}: missing required claim {required:?}"));
        }
    }

    if !ctx.pq_verified {
        problems.push(format!(
            "{FILE} requires a verified ML-DSA-65 co-signature over the manifest (--sign-pq-key); it is missing or did not verify"
        ));
    }

    let out = AttestationOut {
        format: doc.format,
        asset: doc.subject.asset,
        scope: doc.subject.scope,
        labels: doc.subject.labels,
        hostname: doc.subject.hostname,
        profile: doc.subject.profile,
        created_at: doc.created_at,
        created_at_unix: doc.created_at_unix,
        valid_until: doc.valid_until,
        valid_until_unix: doc.valid_until_unix,
        expired,
        nonce: doc.nonce,
        ruleset: doc.ruleset.id,
        ruleset_sha256: doc.ruleset.sha256,
        claims: doc.claims,
        limitations: doc.limitations,
        evidence: doc.evidence,
        targets: doc.subject.targets,
    };
    (Some(out), problems)
}
