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
use crate::report::{Counts, Coverage, Finding, Report, Status};

pub const FORMAT: &str = "pq-doctor-attestation/4";
pub const FORMAT_V3: &str = "pq-doctor-attestation/3";
pub const FORMAT_V2: &str = "pq-doctor-attestation/2";
pub const FORMAT_V1: &str = "pq-doctor-attestation/1";
pub const FILE: &str = "attestation.json";
pub const AUTH_EVIDENCE_FORMAT: &str = "pq-doctor-auth-evidence/1";
pub const AUTH_EVIDENCE_FILE: &str = "auth-evidence.json";
pub const DATA_EVIDENCE_FORMAT: &str = "pq-doctor-data-evidence/1";
pub const DATA_EVIDENCE_FILE: &str = "data-evidence.json";
pub const CLOUD_EVIDENCE_FORMAT: &str = "pq-doctor-cloud-evidence/1";
pub const CLOUD_EVIDENCE_FILE: &str = "cloud-evidence.json";
pub const RULESET_ID: &str = "pq-doctor-readiness/4";
pub const RULESET_ID_V3: &str = "pq-doctor-readiness/3";
pub const RULESET_ID_V2: &str = "pq-doctor-readiness/2";
pub const RULESET_ID_V1: &str = "pq-doctor-readiness/1";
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
    "Authentication signatures, presented TLS/local certificate-chain checks, data-at-rest encryption and key custody are graded only from the included signature probes, key/keystore inventory (including chain evidence), cloud API metadata and source/config references; trust-anchor and revocation validation, code-signing private keys, keystore contents, provider key specs and deployed storage encryption are not assessed beyond what the evidence reports.",
    "Source findings show pins and dependencies, not proof of what a deployed runtime negotiates; pair them with runtime evidence.",
    "Not assessed: clients outside scope, hardware modules, application runtime keys and supply chain beyond the scanned source.",
    "Trust comes from pinning the signer key out of band and, for independent assurance, an assessor countersignature.",
];

#[cfg(test)]
const LIMITATIONS_V3: [&str; 5] = [
    "This is operator evidence for the scanned scope, not a certification by an independent assessor.",
    "Authentication signatures, presented certificate-chain checks (TLS and local key/keystore chains), data-at-rest encryption and key custody are graded only from the included signature probes, key inventory and chain evidence, and source/config references; trust-anchor and revocation validation, code-signing private keys, keystore contents, provider key specs and deployed storage encryption are not assessed.",
    "Source findings show pins and dependencies, not proof of what a deployed runtime negotiates; pair them with runtime evidence.",
    "Not assessed: clients outside scope, hardware modules, application runtime keys and supply chain beyond the scanned source.",
    "Trust comes from pinning the signer key out of band and, for independent assurance, an assessor countersignature.",
];

#[cfg(test)]
const LIMITATIONS_V2: [&str; 5] = [
    "This is operator evidence for the scanned scope, not a certification by an independent assessor.",
    "Authentication signatures and presented certificate-chain checks are graded only from the included live signature probes and certificate/SSH/JKS public-key inventory; trust-anchor and revocation validation, code-signing keys and client certificates are not assessed.",
    "Source findings show pins and dependencies, not proof of what a deployed runtime negotiates; pair them with runtime evidence.",
    "Not assessed: clients outside scope, symmetric ciphers, data at rest, key custody, hardware modules and supply chain beyond the scanned source.",
    "Trust comes from pinning the signer key out of band and, for independent assurance, an assessor countersignature.",
];

#[cfg(test)]
const LIMITATIONS_V1: [&str; 5] = [
    "This is operator evidence for the scanned scope, not a certification by an independent assessor.",
    "Key exchange is graded; certificates, handshake signatures and code-signing keys are reported but not graded as PQ ready.",
    "Source findings show pins and dependencies, not proof of what a deployed runtime negotiates; pair them with runtime evidence.",
    "Not assessed: clients outside scope, symmetric ciphers, data at rest, key custody, hardware modules and supply chain beyond the scanned source.",
    "Trust comes from pinning the signer key out of band and, for independent assurance, an assessor countersignature.",
];

/// One live signature or certificate/SSH key finding recorded in
/// `auth-evidence.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthRow {
    pub label: String,
    pub status: String,
    pub check: String,
    pub detail: String,
}

/// The evidence behind the v2 `authentication-signatures` claim: live
/// signature probes of the `--target` endpoints and the certificate/SSH
/// public-key inventory found under the audited path.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthEvidence {
    pub format: String,
    #[serde(default)]
    pub live_signatures: Vec<AuthRow>,
    #[serde(default)]
    pub key_inventory: Vec<AuthRow>,
    #[serde(default)]
    pub key_files_scanned: u64,
}

impl AuthEvidence {
    pub fn empty() -> Self {
        AuthEvidence {
            format: AUTH_EVIDENCE_FORMAT.to_string(),
            live_signatures: Vec::new(),
            key_inventory: Vec::new(),
            key_files_scanned: 0,
        }
    }

    pub fn from_findings(live: &[Finding], keys: &[Finding], key_files_scanned: u64) -> Self {
        fn rows(findings: &[Finding]) -> Vec<AuthRow> {
            findings
                .iter()
                .filter(|f| f.status != Status::Info)
                .map(|f| AuthRow {
                    label: f.layer.clone(),
                    status: f.status.id().to_string(),
                    check: f.check.clone(),
                    detail: f.detail.clone(),
                })
                .collect()
        }
        AuthEvidence {
            format: AUTH_EVIDENCE_FORMAT.to_string(),
            live_signatures: rows(live),
            key_inventory: rows(keys),
            key_files_scanned,
        }
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut out = serde_json::to_vec_pretty(self)?;
        out.push(b'\n');
        Ok(out)
    }

    fn parse(bytes: &[u8]) -> std::result::Result<Self, String> {
        let ev: AuthEvidence = crate::jsoncheck::from_slice(bytes)
            .map_err(|e| format!("{AUTH_EVIDENCE_FILE} is not valid JSON: {e}"))?;
        if ev.format != AUTH_EVIDENCE_FORMAT {
            return Err(format!(
                "{AUTH_EVIDENCE_FILE}: unsupported format {:?} (expected {AUTH_EVIDENCE_FORMAT})",
                ev.format
            ));
        }
        let check_rows = |kind: &str, rows: &[AuthRow], allowed: &[&str]| {
            for (i, row) in rows.iter().enumerate() {
                if row.label.trim().is_empty() {
                    return Err(format!(
                        "{AUTH_EVIDENCE_FILE}: {kind}[{i}] has an empty label"
                    ));
                }
                if row.detail.trim().is_empty() {
                    return Err(format!(
                        "{AUTH_EVIDENCE_FILE}: {kind}[{i}] has an empty detail"
                    ));
                }
                if !["pq", "partial", "not_pq", "unknown"].contains(&row.status.as_str()) {
                    return Err(format!(
                        "{AUTH_EVIDENCE_FILE}: {kind}[{i}] has unsupported status {:?}",
                        row.status
                    ));
                }
                if !allowed.contains(&row.check.as_str()) {
                    return Err(format!(
                        "{AUTH_EVIDENCE_FILE}: {kind}[{i}] has unexpected check {:?}",
                        row.check
                    ));
                }
            }
            Ok(())
        };
        check_rows(
            "live_signatures",
            &ev.live_signatures,
            &["tls-signature", "ssh-host-key", "ike"],
        )?;
        check_rows(
            "key_inventory",
            &ev.key_inventory,
            &[
                "x509-cert",
                "ssh-key",
                "ssh-cert",
                "jwk-key",
                "keystore-private-key",
            ],
        )?;
        Ok(ev)
    }

    fn counts(&self) -> Counts {
        let rows = self.live_signatures.iter().chain(self.key_inventory.iter());
        let mut counts = Counts::default();
        for row in rows {
            match row.status.as_str() {
                "pq" => counts.pq += 1,
                "partial" => counts.partial += 1,
                "not_pq" => counts.not_pq += 1,
                "unknown" => counts.unknown += 1,
                _ => {}
            }
            counts.total += 1;
        }
        counts
    }

    fn coverage(&self) -> Coverage {
        let c = self.counts();
        Coverage::new(c.pq, c.partial, c.not_pq, c.unknown)
    }

    fn status(&self) -> &'static str {
        let c = self.counts();
        if c.total == 0 {
            "not_assessed"
        } else if c.pq == c.total {
            "pq"
        } else if c.pq == 0 && c.partial == 0 && c.not_pq == 0 {
            "unknown"
        } else if c.pq == 0 && c.partial == 0 && c.unknown == 0 {
            "not_pq"
        } else {
            "partial"
        }
    }

    fn summary(&self) -> String {
        let c = self.counts();
        if c.total == 0 {
            "No live signature probes or certificate/SSH public-key inventory rows were included in auth-evidence.json; signature readiness was not assessed.".to_string()
        } else {
            format!(
                "{} live signature endpoint(s) and {} certificate/SSH public-key finding(s) were assessed: {} PQ ready, {} partly ready, {} not PQ ready, {} unknown.",
                self.live_signatures.len(),
                self.key_inventory.len(),
                c.pq,
                c.partial,
                c.not_pq,
                c.unknown
            )
        }
    }
}

/// The evidence behind the v3 `symmetric-and-data-at-rest` claim:
/// source/config symmetric encryption references and key-custody/KMS/HSM/
/// keystore references from the audited path.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataEvidence {
    pub format: String,
    #[serde(default)]
    pub symmetric_and_data_at_rest: Vec<AuthRow>,
    #[serde(default)]
    pub key_custody: Vec<AuthRow>,
    #[serde(default)]
    pub files_scanned: u64,
    #[serde(default)]
    pub keystore_files: u64,
}

impl DataEvidence {
    pub fn empty() -> Self {
        DataEvidence {
            format: DATA_EVIDENCE_FORMAT.to_string(),
            symmetric_and_data_at_rest: Vec::new(),
            key_custody: Vec::new(),
            files_scanned: 0,
            keystore_files: 0,
        }
    }

    pub fn from_inventory(inv: &crate::code_data::Inventory) -> Self {
        let rows = |uses: &[crate::code_data::Use], check: &str| -> Vec<AuthRow> {
            uses.iter()
                .map(|u| AuthRow {
                    label: if u.line == 0 {
                        u.path.clone()
                    } else {
                        format!("{}:{}", u.path, u.line)
                    },
                    status: u.grade.id().to_string(),
                    check: check.to_string(),
                    detail: format!("{}: {}", u.label, u.detail),
                })
                .collect()
        };
        DataEvidence {
            format: DATA_EVIDENCE_FORMAT.to_string(),
            symmetric_and_data_at_rest: rows(&inv.symmetric, "code-data-at-rest"),
            key_custody: rows(&inv.custody, "code-key-custody"),
            files_scanned: inv.files_scanned as u64,
            keystore_files: inv.keystore_files as u64,
        }
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut out = serde_json::to_vec_pretty(self)?;
        out.push(b'\n');
        Ok(out)
    }

    pub fn redact(&mut self, r: &crate::redact::Redactor) {
        for row in self
            .symmetric_and_data_at_rest
            .iter_mut()
            .chain(self.key_custody.iter_mut())
        {
            row.label = r.text(&row.label);
            row.detail = r.text(&row.detail);
        }
    }

    fn parse(bytes: &[u8]) -> std::result::Result<Self, String> {
        let ev: DataEvidence = crate::jsoncheck::from_slice(bytes)
            .map_err(|e| format!("{DATA_EVIDENCE_FILE} is not valid JSON: {e}"))?;
        if ev.format != DATA_EVIDENCE_FORMAT {
            return Err(format!(
                "{DATA_EVIDENCE_FILE}: unsupported format {:?} (expected {DATA_EVIDENCE_FORMAT})",
                ev.format
            ));
        }
        let check_rows = |kind: &str, rows: &[AuthRow], allowed: &[&str]| {
            for (i, row) in rows.iter().enumerate() {
                if row.label.trim().is_empty() {
                    return Err(format!(
                        "{DATA_EVIDENCE_FILE}: {kind}[{i}] has an empty label"
                    ));
                }
                if row.detail.trim().is_empty() {
                    return Err(format!(
                        "{DATA_EVIDENCE_FILE}: {kind}[{i}] has an empty detail"
                    ));
                }
                if !["pq", "partial", "not_pq", "info"].contains(&row.status.as_str()) {
                    return Err(format!(
                        "{DATA_EVIDENCE_FILE}: {kind}[{i}] has unsupported status {:?}",
                        row.status
                    ));
                }
                if !allowed.contains(&row.check.as_str()) {
                    return Err(format!(
                        "{DATA_EVIDENCE_FILE}: {kind}[{i}] has unexpected check {:?}",
                        row.check
                    ));
                }
            }
            Ok(())
        };
        check_rows(
            "symmetric_and_data_at_rest",
            &ev.symmetric_and_data_at_rest,
            &["code-data-at-rest"],
        )?;
        check_rows("key_custody", &ev.key_custody, &["code-key-custody"])?;
        Ok(ev)
    }

    fn counts(&self) -> Counts {
        let rows = self
            .symmetric_and_data_at_rest
            .iter()
            .chain(self.key_custody.iter());
        let mut counts = Counts::default();
        for row in rows {
            match row.status.as_str() {
                "pq" => counts.pq += 1,
                "partial" => counts.partial += 1,
                "not_pq" => counts.not_pq += 1,
                "info" => counts.info += 1,
                _ => {}
            }
            counts.total += 1;
        }
        counts
    }

    fn coverage(&self) -> Coverage {
        let c = self.counts();
        Coverage::new(c.pq, c.partial, c.not_pq, 0)
    }

    fn status(&self) -> &'static str {
        let c = self.coverage();
        if c.total == 0 {
            "not_assessed"
        } else if c.pq == c.total {
            "pq"
        } else if c.pq == 0 && c.partial == 0 && c.not_pq == 0 {
            "unknown"
        } else if c.pq == 0 && c.partial == 0 && c.not_pq > 0 {
            "not_pq"
        } else {
            "partial"
        }
    }

    fn summary(&self) -> String {
        let c = self.counts();
        let judged = c.pq + c.partial + c.not_pq + c.unknown;
        if c.total == 0 {
            "No data-at-rest or key-custody references were included in data-evidence.json; data-at-rest readiness was not assessed.".to_string()
        } else if judged == 0 {
            format!(
                "{} info-only data-at-rest/key-custody reference(s) were found (provider-managed or reference-only); encryption readiness was not graded. Verify AES-256/ChaCha20 settings and key custody in the deployment.",
                c.info
            )
        } else {
            format!(
                "{} at-rest encryption row(s) and {} key-custody row(s) were assessed: {} PQ ready, {} partly ready, {} not PQ ready, {} info reference(s). Source/config evidence only: deployed storage encryption and provider key specs are not verified.",
                self.symmetric_and_data_at_rest.len(),
                self.key_custody.len(),
                c.pq,
                c.partial,
                c.not_pq,
                c.info
            )
        }
    }
}

/// The cloud/KMS data-at-rest evidence behind the v4 claim: rows from saved
/// cloud CLI analysis (`cloud-evidence.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudEvidence {
    pub format: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub rows: Vec<AuthRow>,
}

pub const CLOUD_AT_REST_CHECKS: [&str; 36] = [
    "aws-kms-key",
    "aws-s3-encryption",
    "aws-rds-encryption",
    "aws-rds-cluster-encryption",
    "aws-dynamodb-encryption",
    "aws-redshift-encryption",
    "aws-elasticache-encryption",
    "aws-opensearch-encryption",
    "aws-ecr-encryption",
    "aws-efs-encryption",
    "aws-ebs-volume-encryption",
    "aws-ebs-snapshot-encryption",
    "aws-ebs-default-encryption",
    "aws-sqs-encryption",
    "aws-sns-encryption",
    "gcp-bucket-encryption",
    "gcp-disk-encryption",
    "gcp-kms-key",
    "gcp-cloudsql-encryption",
    "gcp-bigquery-encryption",
    "gcp-spanner-encryption",
    "gcp-filestore-encryption",
    "gcp-bigtable-encryption",
    "gcp-firestore-encryption",
    "gcp-snapshot-encryption",
    "gcp-alloydb-encryption",
    "azure-keyvault-key",
    "azure-storage-encryption",
    "azure-disk-encryption",
    "azure-sql-encryption",
    "azure-cosmosdb-encryption",
    "azure-postgres-encryption",
    "azure-mysql-encryption",
    "azure-acr-encryption",
    "azure-redis-encryption",
    "azure-servicebus-encryption",
];

impl CloudEvidence {
    pub fn empty() -> Self {
        CloudEvidence {
            format: CLOUD_EVIDENCE_FORMAT.to_string(),
            provider: String::new(),
            rows: Vec::new(),
        }
    }

    pub fn from_analysis(provider: &str, findings: &[Finding]) -> Self {
        let rows = findings
            .iter()
            .filter(|f| CLOUD_AT_REST_CHECKS.contains(&f.check.as_str()))
            .map(|f| AuthRow {
                label: f.layer.clone(),
                status: f.status.id().to_string(),
                check: f.check.clone(),
                detail: f.detail.clone(),
            })
            .collect();
        CloudEvidence {
            format: CLOUD_EVIDENCE_FORMAT.to_string(),
            provider: provider.to_string(),
            rows,
        }
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut out = serde_json::to_vec_pretty(self)?;
        out.push(b'\n');
        Ok(out)
    }

    pub fn redact(&mut self, r: &crate::redact::Redactor) {
        for row in &mut self.rows {
            row.label = r.text(&row.label);
            row.detail = r.text(&row.detail);
        }
    }

    fn parse(bytes: &[u8]) -> std::result::Result<Self, String> {
        let ev: CloudEvidence = crate::jsoncheck::from_slice(bytes)
            .map_err(|e| format!("{CLOUD_EVIDENCE_FILE} is not valid JSON: {e}"))?;
        if ev.format != CLOUD_EVIDENCE_FORMAT {
            return Err(format!(
                "{CLOUD_EVIDENCE_FILE}: unsupported format {:?} (expected {CLOUD_EVIDENCE_FORMAT})",
                ev.format
            ));
        }
        if !["", "aws", "gcp", "azure"].contains(&ev.provider.as_str()) {
            return Err(format!(
                "{CLOUD_EVIDENCE_FILE}: unsupported provider {:?} (expected aws, gcp or azure)",
                ev.provider
            ));
        }
        for (i, row) in ev.rows.iter().enumerate() {
            if row.label.trim().is_empty() {
                return Err(format!(
                    "{CLOUD_EVIDENCE_FILE}: rows[{i}] has an empty label"
                ));
            }
            if row.detail.trim().is_empty() {
                return Err(format!(
                    "{CLOUD_EVIDENCE_FILE}: rows[{i}] has an empty detail"
                ));
            }
            if !["pq", "partial", "not_pq", "unknown", "info"].contains(&row.status.as_str()) {
                return Err(format!(
                    "{CLOUD_EVIDENCE_FILE}: rows[{i}] has unsupported status {:?}",
                    row.status
                ));
            }
            if !CLOUD_AT_REST_CHECKS.contains(&row.check.as_str()) {
                return Err(format!(
                    "{CLOUD_EVIDENCE_FILE}: rows[{i}] has unexpected check {:?}",
                    row.check
                ));
            }
        }
        Ok(ev)
    }
}

fn combined_counts(data: &DataEvidence, cloud: Option<&CloudEvidence>) -> Counts {
    let mut counts = data.counts();
    if let Some(cloud) = cloud {
        for row in &cloud.rows {
            match row.status.as_str() {
                "pq" => counts.pq += 1,
                "partial" => counts.partial += 1,
                "not_pq" => counts.not_pq += 1,
                "unknown" => counts.unknown += 1,
                "info" => counts.info += 1,
                _ => {}
            }
            counts.total += 1;
        }
    }
    counts
}

fn combined_coverage(data: &DataEvidence, cloud: Option<&CloudEvidence>) -> Coverage {
    let c = combined_counts(data, cloud);
    Coverage::new(c.pq, c.partial, c.not_pq, c.unknown)
}

fn combined_status(data: &DataEvidence, cloud: Option<&CloudEvidence>) -> &'static str {
    let c = combined_coverage(data, cloud);
    if c.total == 0 {
        "not_assessed"
    } else if c.pq == c.total {
        "pq"
    } else if c.pq == 0 && c.partial == 0 && c.not_pq == 0 {
        "unknown"
    } else if c.pq == 0 && c.partial == 0 && c.not_pq > 0 {
        "not_pq"
    } else {
        "partial"
    }
}

fn combined_summary(data: &DataEvidence, cloud: Option<&CloudEvidence>) -> String {
    let c = combined_counts(data, cloud);
    let judged = c.pq + c.partial + c.not_pq + c.unknown;
    let code_rows = data.symmetric_and_data_at_rest.len() + data.key_custody.len();
    let cloud_rows = cloud.map(|x| x.rows.len()).unwrap_or(0);
    if c.total == 0 {
        "No data-at-rest or key-custody references were included in data-evidence.json/cloud-evidence.json; data-at-rest readiness was not assessed.".to_string()
    } else if judged == 0 {
        format!(
            "{} info-only data-at-rest/key-custody reference(s) were found ({} code source row(s), {} cloud/KMS row(s)); encryption readiness was not graded. Verify AES-256/ChaCha20 settings and key custody in the deployment.",
            c.info, code_rows, cloud_rows
        )
    } else {
        format!(
            "{} code source row(s) and {} cloud/KMS row(s) were assessed: {} PQ ready, {} partly ready, {} not PQ ready, {} unknown, {} info reference(s). Source/config and cloud API metadata only: deployed storage encryption and provider key specs are not verified beyond what the evidence reports.",
            code_rows, cloud_rows, c.pq, c.partial, c.not_pq, c.unknown, c.info
        )
    }
}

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

/// Build the deterministic `attestation.json` bytes (current v4 format) from
/// the report and the other evidence files that will be in the pack.
pub fn build(
    report: &Report,
    created_at_unix: u64,
    valid_days: u16,
    nonce: Option<&str>,
    files: &[(String, Vec<u8>)],
    targets: &[String],
) -> Result<Vec<u8>> {
    build_version(
        FORMAT,
        RULESET_ID,
        &LIMITATIONS,
        report,
        created_at_unix,
        valid_days,
        nonce,
        files,
        targets,
    )
}

/// Build a legacy `pq-doctor-attestation/3` document (tests and migration
/// coverage only; new attestations always use v4).
#[cfg(test)]
pub(crate) fn build_v3(
    report: &Report,
    created_at_unix: u64,
    valid_days: u16,
    nonce: Option<&str>,
    files: &[(String, Vec<u8>)],
    targets: &[String],
) -> Result<Vec<u8>> {
    build_version(
        FORMAT_V3,
        RULESET_ID_V3,
        &LIMITATIONS_V3,
        report,
        created_at_unix,
        valid_days,
        nonce,
        files,
        targets,
    )
}

/// Build a legacy `pq-doctor-attestation/2` document (tests and migration
/// coverage only; new attestations always use v4).
#[cfg(test)]
pub(crate) fn build_v2(
    report: &Report,
    created_at_unix: u64,
    valid_days: u16,
    nonce: Option<&str>,
    files: &[(String, Vec<u8>)],
    targets: &[String],
) -> Result<Vec<u8>> {
    build_version(
        FORMAT_V2,
        RULESET_ID_V2,
        &LIMITATIONS_V2,
        report,
        created_at_unix,
        valid_days,
        nonce,
        files,
        targets,
    )
}

/// Build a legacy `pq-doctor-attestation/1` document (tests and migration
/// coverage only; new attestations always use v4).
#[cfg(test)]
pub(crate) fn build_v1(
    report: &Report,
    created_at_unix: u64,
    valid_days: u16,
    nonce: Option<&str>,
    files: &[(String, Vec<u8>)],
    targets: &[String],
) -> Result<Vec<u8>> {
    build_version(
        FORMAT_V1,
        RULESET_ID_V1,
        &LIMITATIONS_V1,
        report,
        created_at_unix,
        valid_days,
        nonce,
        files,
        targets,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_version(
    format: &str,
    ruleset_id: &str,
    limitations: &[&str],
    report: &Report,
    created_at_unix: u64,
    valid_days: u16,
    nonce: Option<&str>,
    files: &[(String, Vec<u8>)],
    targets: &[String],
) -> Result<Vec<u8>> {
    let valid_until = valid_until_unix(created_at_unix, valid_days);
    let v4 = format == FORMAT;
    let v3 = v4 || format == FORMAT_V3;
    let v2 = v3 || format == FORMAT_V2;
    let auth_evidence = if v2 {
        let bytes = files
            .iter()
            .find(|(path, _)| path == AUTH_EVIDENCE_FILE)
            .map(|(_, bytes)| bytes.as_slice())
            .ok_or_else(|| anyhow::anyhow!("{format} needs {AUTH_EVIDENCE_FILE} in the pack"))?;
        Some(AuthEvidence::parse(bytes).map_err(anyhow::Error::msg)?)
    } else {
        None
    };
    let data_evidence = if v3 {
        let bytes = files
            .iter()
            .find(|(path, _)| path == DATA_EVIDENCE_FILE)
            .map(|(_, bytes)| bytes.as_slice())
            .ok_or_else(|| anyhow::anyhow!("{format} needs {DATA_EVIDENCE_FILE} in the pack"))?;
        Some(DataEvidence::parse(bytes).map_err(anyhow::Error::msg)?)
    } else {
        None
    };
    let cloud_evidence = if v4 {
        let bytes = files
            .iter()
            .find(|(path, _)| path == CLOUD_EVIDENCE_FILE)
            .map(|(_, bytes)| bytes.as_slice())
            .ok_or_else(|| anyhow::anyhow!("{format} needs {CLOUD_EVIDENCE_FILE} in the pack"))?;
        Some(CloudEvidence::parse(bytes).map_err(anyhow::Error::msg)?)
    } else {
        None
    };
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
        "id": ruleset_id,
        "tool": "pq-doctor",
        "tool_version": report.version,
        "profile": report.profile,
    });
    let ruleset_core = crate::sign::canonical(&ruleset).map_err(anyhow::Error::msg)?;
    ruleset["sha256"] = json!(sha256_hex(&ruleset_core));

    let transport_status = transport_status(&report.counts, &report.coverage);
    let transport_claim = json!({
        "id": "transport-key-exchange",
        "title": "Post-quantum transport key exchange",
        "status": transport_status,
        "summary": transport_summary(&report.counts, &report.coverage),
        "counts": report.counts,
        "coverage": report.coverage,
        "evidence": ["report.json"],
    });
    let claims = if let Some(auth) = &auth_evidence {
        let data_claim = match &data_evidence {
            Some(data) => {
                if v4 {
                    let cloud = cloud_evidence.as_ref().expect("v4 cloud evidence parsed");
                    json!({
                        "id": "symmetric-and-data-at-rest",
                        "title": "Symmetric encryption and data at rest",
                        "status": combined_status(data, Some(cloud)),
                        "summary": combined_summary(data, Some(cloud)),
                        "counts": combined_counts(data, Some(cloud)),
                        "coverage": combined_coverage(data, Some(cloud)),
                        "evidence": [DATA_EVIDENCE_FILE, CLOUD_EVIDENCE_FILE],
                    })
                } else {
                    json!({
                        "id": "symmetric-and-data-at-rest",
                        "title": "Symmetric encryption and data at rest",
                        "status": data.status(),
                        "summary": data.summary(),
                        "counts": data.counts(),
                        "coverage": data.coverage(),
                        "evidence": [DATA_EVIDENCE_FILE],
                    })
                }
            }
            None => json!({
                "id": "symmetric-and-data-at-rest",
                "title": "Symmetric encryption and data at rest",
                "status": "not_assessed",
                "summary": "Symmetric ciphers, data at rest, key custody and hardware modules are not assessed by this ruleset; no data-at-rest evidence is included.",
                "evidence": [],
            }),
        };
        let (inventory_summary, inventory_evidence) = if v4 {
            (
                "The CycloneDX 1.6 CBOM and report findings list the cryptographic assets observed in the scanned scope; auth-evidence.json, data-evidence.json and cloud-evidence.json list the signature, source/config and cloud/KMS rows.",
                vec![AUTH_EVIDENCE_FILE, DATA_EVIDENCE_FILE, CLOUD_EVIDENCE_FILE, "cbom.json", "report.json"],
            )
        } else if v3 {
            (
                "The CycloneDX 1.6 CBOM and report findings list the cryptographic assets observed in the scanned scope; auth-evidence.json and data-evidence.json list the signature and data-at-rest/key-custody rows.",
                vec![AUTH_EVIDENCE_FILE, DATA_EVIDENCE_FILE, "cbom.json", "report.json"],
            )
        } else {
            (
                "The CycloneDX 1.6 CBOM and report findings list the cryptographic assets observed in the scanned scope; auth-evidence.json lists the live signature and key inventory rows.",
                vec![AUTH_EVIDENCE_FILE, "cbom.json", "report.json"],
            )
        };
        vec![
            transport_claim,
            json!({
                "id": "authentication-signatures",
                "title": "Post-quantum authentication and signatures",
                "status": auth.status(),
                "summary": auth.summary(),
                "counts": auth.counts(),
                "coverage": auth.coverage(),
                "evidence": [AUTH_EVIDENCE_FILE],
            }),
            data_claim,
            json!({
                "id": "cryptographic-inventory",
                "title": "Cryptographic inventory",
                "status": "reported",
                "summary": inventory_summary,
                "evidence": inventory_evidence,
            }),
        ]
    } else {
        vec![
            transport_claim,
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
        ]
    };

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
        "format": format,
        "created_at": rfc3339(created_at_unix as i64),
        "created_at_unix": created_at_unix as i64,
        "valid_until": rfc3339(valid_until as i64),
        "valid_until_unix": valid_until as i64,
        "ruleset": ruleset,
        "subject": subject,
        "claims": claims,
        "evidence": evidence,
        "limitations": limitations,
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
    /// v4 only: summary of the signed `cloud-evidence.json`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud_evidence: Option<CloudEvidenceOut>,
}

/// Summary of the v4 signed cloud evidence for `verify --json` and policies.
#[derive(Debug, Serialize)]
pub struct CloudEvidenceOut {
    pub format: String,
    pub provider: String,
    pub rows: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<String>,
    /// Statuses seen for each check (sorted, deduplicated); used by
    /// `cloud_check_statuses` policy gates and shown in `verify --json`.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub check_statuses: BTreeMap<String, Vec<String>>,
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
    /// The auth-evidence.json bytes from the pack, when readable (v2+).
    pub auth_evidence_bytes: Option<&'a [u8]>,
    /// The data-evidence.json bytes from the pack, when readable (v3+).
    pub data_evidence_bytes: Option<&'a [u8]>,
    /// The cloud-evidence.json bytes from the pack, when readable (v4).
    pub cloud_evidence_bytes: Option<&'a [u8]>,
}

/// Validate `attestation.json` against the manifest, report and current time.
/// Every problem is reported, not only the first.
pub fn validate(bytes: &[u8], ctx: &Context) -> (Option<AttestationOut>, Vec<String>) {
    let mut problems = Vec::new();
    let value: Value = match crate::jsoncheck::parse(bytes) {
        Ok(v) => v,
        Err(e) => {
            problems.push(format!("{FILE} is not valid JSON: {e}"));
            return (None, problems);
        }
    };
    let format = value.get("format").and_then(Value::as_str);
    let version: u8 = match format {
        Some(FORMAT) => 4,
        Some(FORMAT_V3) => 3,
        Some(FORMAT_V2) => 2,
        Some(FORMAT_V1) => 1,
        Some(f) => {
            problems.push(format!(
                "{FILE}: unsupported format {f:?} (expected {FORMAT}, {FORMAT_V3}, {FORMAT_V2} or {FORMAT_V1})"
            ));
            return (None, problems);
        }
        None => {
            problems.push(format!(
                "{FILE}: missing format (expected {FORMAT}, {FORMAT_V3}, {FORMAT_V2} or {FORMAT_V1})"
            ));
            return (None, problems);
        }
    };
    let v4 = version == 4;
    let v3 = version >= 3;
    let v2 = version >= 2;
    let (expected_format, expected_ruleset) = match version {
        4 => (FORMAT, RULESET_ID),
        3 => (FORMAT_V3, RULESET_ID_V3),
        2 => (FORMAT_V2, RULESET_ID_V2),
        _ => (FORMAT_V1, RULESET_ID_V1),
    };
    let doc: Doc = match serde_json::from_value(value) {
        Ok(d) => d,
        Err(e) => {
            problems.push(format!("{FILE} is not a valid attestation: {e}"));
            return (None, problems);
        }
    };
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
    if doc.created_at_unix > ctx.now_unix {
        problems.push(format!(
            "{FILE}: created_at_unix {} is in the future (now {})",
            doc.created_at_unix, ctx.now_unix
        ));
    }
    if doc.valid_until_unix <= doc.created_at_unix {
        problems.push(format!(
            "{FILE}: valid_until_unix {} is not after created_at_unix {}",
            doc.valid_until_unix, doc.created_at_unix
        ));
    }
    if doc.valid_until_unix.saturating_sub(doc.created_at_unix) > i64::from(MAX_VALID_DAYS) * 86_400
    {
        problems.push(format!(
            "{FILE}: validity window exceeds the maximum of {MAX_VALID_DAYS} days"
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

    if doc.ruleset.id != expected_ruleset {
        problems.push(format!(
            "{FILE}: ruleset.id {:?} is not {expected_ruleset:?} for {expected_format}",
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
        Some(bytes) => match crate::jsoncheck::parse(bytes) {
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
    let required_evidence: &[&str] = match version {
        4 => &[
            "report.json",
            "cbom.json",
            AUTH_EVIDENCE_FILE,
            DATA_EVIDENCE_FILE,
            CLOUD_EVIDENCE_FILE,
        ],
        3 => &[
            "report.json",
            "cbom.json",
            AUTH_EVIDENCE_FILE,
            DATA_EVIDENCE_FILE,
        ],
        2 => &["report.json", "cbom.json", AUTH_EVIDENCE_FILE],
        _ => &["report.json", "cbom.json"],
    };
    for required in required_evidence {
        if !evidence_paths.contains(*required) {
            problems.push(format!("{FILE}: evidence must include {required:?}"));
        }
    }

    let mut parsed_auth: Option<AuthEvidence> = None;
    if v2 {
        match ctx.auth_evidence_bytes {
            Some(bytes) => match AuthEvidence::parse(bytes) {
                Ok(ev) => parsed_auth = Some(ev),
                Err(e) => problems.push(format!("{FILE}: {e}")),
            },
            None => problems.push(format!(
                "{FILE}: {AUTH_EVIDENCE_FILE} is missing: cannot validate authentication-signatures"
            )),
        }
    }
    let mut parsed_data: Option<DataEvidence> = None;
    if v3 {
        match ctx.data_evidence_bytes {
            Some(bytes) => match DataEvidence::parse(bytes) {
                Ok(ev) => parsed_data = Some(ev),
                Err(e) => problems.push(format!("{FILE}: {e}")),
            },
            None => problems.push(format!(
                "{FILE}: {DATA_EVIDENCE_FILE} is missing: cannot validate symmetric-and-data-at-rest"
            )),
        }
    }
    let mut parsed_cloud: Option<CloudEvidence> = None;
    if v4 {
        match ctx.cloud_evidence_bytes {
            Some(bytes) => match CloudEvidence::parse(bytes) {
                Ok(ev) => parsed_cloud = Some(ev),
                Err(e) => problems.push(format!("{FILE}: {e}")),
            },
            None => problems.push(format!(
                "{FILE}: {CLOUD_EVIDENCE_FILE} is missing: cannot validate symmetric-and-data-at-rest"
            )),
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
                "{FILE}: unknown claim id {:?} for {expected_format}",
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
            "authentication-signatures" => {
                if v2 {
                    if !claim.evidence.iter().any(|p| p == AUTH_EVIDENCE_FILE) {
                        problems.push(format!(
                            "{FILE}: authentication-signatures must reference {AUTH_EVIDENCE_FILE:?}"
                        ));
                    }
                    if let Some(ev) = &parsed_auth {
                        match (&claim.counts, &claim.coverage) {
                            (Some(counts), Some(coverage)) => {
                                if *counts != ev.counts() {
                                    problems.push(format!(
                                        "{FILE}: authentication-signatures counts do not match {AUTH_EVIDENCE_FILE}"
                                    ));
                                }
                                if *coverage != ev.coverage() {
                                    problems.push(format!(
                                        "{FILE}: authentication-signatures coverage does not match {AUTH_EVIDENCE_FILE}"
                                    ));
                                }
                            }
                            _ => problems.push(format!(
                                "{FILE}: authentication-signatures must include counts and coverage"
                            )),
                        }
                        let expected = ev.status();
                        if claim.status != expected {
                            problems.push(format!(
                                "{FILE}: authentication-signatures status {:?} does not match {AUTH_EVIDENCE_FILE} ({expected:?})",
                                claim.status
                            ));
                        }
                    }
                } else if claim.status != "not_assessed" {
                    problems.push(format!(
                        "{FILE}: claim {:?} must have status \"not_assessed\" in {FORMAT_V1}",
                        claim.id
                    ));
                }
            }
            "symmetric-and-data-at-rest" => {
                if v3 {
                    if !claim.evidence.iter().any(|p| p == DATA_EVIDENCE_FILE) {
                        problems.push(format!(
                            "{FILE}: symmetric-and-data-at-rest must reference {DATA_EVIDENCE_FILE:?}"
                        ));
                    }
                    if v4 && !claim.evidence.iter().any(|p| p == CLOUD_EVIDENCE_FILE) {
                        problems.push(format!(
                            "{FILE}: symmetric-and-data-at-rest must reference {CLOUD_EVIDENCE_FILE:?}"
                        ));
                    }
                    if let Some(ev) = &parsed_data {
                        let cloud = if v4 { parsed_cloud.as_ref() } else { None };
                        let expected_counts = if v4 {
                            combined_counts(ev, cloud)
                        } else {
                            ev.counts()
                        };
                        let expected_coverage = if v4 {
                            combined_coverage(ev, cloud)
                        } else {
                            ev.coverage()
                        };
                        let expected_status = if v4 {
                            combined_status(ev, cloud)
                        } else {
                            ev.status()
                        };
                        match (&claim.counts, &claim.coverage) {
                            (Some(counts), Some(coverage)) => {
                                if *counts != expected_counts {
                                    problems.push(format!(
                                        "{FILE}: symmetric-and-data-at-rest counts do not match the evidence files"
                                    ));
                                }
                                if *coverage != expected_coverage {
                                    problems.push(format!(
                                        "{FILE}: symmetric-and-data-at-rest coverage does not match the evidence files"
                                    ));
                                }
                            }
                            _ => problems.push(format!(
                                "{FILE}: symmetric-and-data-at-rest must include counts and coverage"
                            )),
                        }
                        if claim.status != expected_status {
                            problems.push(format!(
                                "{FILE}: symmetric-and-data-at-rest status {:?} does not match the evidence files ({expected_status:?})",
                                claim.status
                            ));
                        }
                    }
                } else if claim.status != "not_assessed" {
                    problems.push(format!(
                        "{FILE}: claim {:?} must have status \"not_assessed\" in {expected_format}",
                        claim.id
                    ));
                }
            }
            "cryptographic-inventory" if claim.status != "reported" => {
                problems.push(format!(
                    "{FILE}: claim {:?} must have status \"reported\" in {expected_format}",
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
        cloud_evidence: parsed_cloud.as_ref().map(|c| {
            let mut checks: Vec<String> = Vec::new();
            let mut check_statuses: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for row in &c.rows {
                if row.check.is_empty() {
                    continue;
                }
                if !checks.contains(&row.check) {
                    checks.push(row.check.clone());
                }
                check_statuses
                    .entry(row.check.clone())
                    .or_default()
                    .push(row.status.clone());
            }
            for statuses in check_statuses.values_mut() {
                statuses.sort();
                statuses.dedup();
            }
            CloudEvidenceOut {
                format: c.format.clone(),
                provider: c.provider.clone(),
                rows: c.rows.len(),
                checks,
                check_statuses,
            }
        }),
    };
    (Some(out), problems)
}
