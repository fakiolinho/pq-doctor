//! Verification policies (`pq-doctor verify --policy FILE`).
//!
//! A policy is a local verifier-side JSON file (`pq-doctor-policy/1`) that
//! turns the optional trust anchors and freshness checks into a gate:
//! required attestation, PQ signature, pinned/allowed operator, assessor and
//! transparency keys, profiles, transport status, maximum ages and live
//! re-verification.

use std::collections::BTreeMap;

use anyhow::{bail, Result};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::verify;

pub const FORMAT: &str = "pq-doctor-policy/1";
pub const MAX_FILE: u64 = 64 << 10;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub format: String,
    #[serde(default)]
    pub require_attestation: bool,
    #[serde(default)]
    pub require_pq_signature: bool,
    #[serde(default)]
    pub require_operator_pin: bool,
    #[serde(default)]
    pub operator_keys: Vec<String>,
    #[serde(default)]
    pub operator_pq_keys: Vec<String>,
    #[serde(default)]
    pub require_assessor: bool,
    #[serde(default)]
    pub require_assessor_pin: bool,
    #[serde(default)]
    pub assessor_keys: Vec<String>,
    #[serde(default)]
    pub assessor_pq_keys: Vec<String>,
    #[serde(default)]
    pub require_transparency: bool,
    #[serde(default)]
    pub require_transparency_pin: bool,
    #[serde(default)]
    pub transparency_keys: Vec<String>,
    #[serde(default)]
    pub transparency_pq_keys: Vec<String>,
    #[serde(default)]
    pub max_age_days: Option<u64>,
    #[serde(default)]
    pub max_transparency_age_days: Option<u64>,
    #[serde(default)]
    pub allowed_profiles: Vec<String>,
    #[serde(default)]
    pub allowed_attestation_formats: Vec<String>,
    #[serde(default)]
    pub allowed_transport_status: Vec<String>,
    #[serde(default)]
    pub allowed_signature_status: Vec<String>,
    #[serde(default)]
    pub allowed_data_at_rest_status: Vec<String>,
    #[serde(default)]
    pub require_cloud_evidence: bool,
    #[serde(default)]
    pub allowed_cloud_providers: Vec<String>,
    #[serde(default)]
    pub required_cloud_checks: Vec<String>,
    /// Per-check status allow-lists for v4 `cloud-evidence.json`, for example
    /// `{"aws-opensearch-encryption": ["pq"]}`. Each named check must have at
    /// least one row and every row's status must be in its list.
    #[serde(default)]
    pub cloud_check_statuses: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub require_live: bool,
}

/// What `verify` prints about a policy that was applied.
#[derive(Debug, Serialize)]
pub struct PolicyOut {
    pub format: String,
    pub passed: bool,
}

pub fn load(bytes: &[u8]) -> Result<Policy> {
    let value: Value = crate::jsoncheck::parse(bytes)
        .map_err(|e| anyhow::anyhow!("policy is not valid JSON: {e}"))?;
    let policy: Policy =
        serde_json::from_value(value).map_err(|e| anyhow::anyhow!("policy is not valid: {e}"))?;
    if policy.format != FORMAT {
        bail!(
            "unsupported policy format {:?} (expected {FORMAT})",
            policy.format
        );
    }
    for (field, list) in [
        ("operator_keys", &policy.operator_keys),
        ("assessor_keys", &policy.assessor_keys),
        ("transparency_keys", &policy.transparency_keys),
    ] {
        for key in list {
            if let Err(e) = verify::parse_key(key) {
                bail!("policy {field}: {e}");
            }
        }
    }
    for (field, list) in [
        ("operator_pq_keys", &policy.operator_pq_keys),
        ("assessor_pq_keys", &policy.assessor_pq_keys),
        ("transparency_pq_keys", &policy.transparency_pq_keys),
    ] {
        for key in list {
            if let Err(e) = verify::parse_pq_key(key) {
                bail!("policy {field}: {e}");
            }
        }
    }
    for p in &policy.allowed_profiles {
        if !["pq", "cnsa2"].contains(&p.as_str()) {
            bail!("policy allowed_profiles: unknown profile {p:?} (expected pq or cnsa2)");
        }
    }
    for (field, list) in [
        ("allowed_transport_status", &policy.allowed_transport_status),
        ("allowed_signature_status", &policy.allowed_signature_status),
        (
            "allowed_data_at_rest_status",
            &policy.allowed_data_at_rest_status,
        ),
    ] {
        for s in list {
            if !["pq", "partial", "not_pq", "unknown", "not_assessed"].contains(&s.as_str()) {
                bail!("policy {field}: unknown status {s:?}");
            }
        }
    }
    for p in &policy.allowed_cloud_providers {
        if !["aws", "gcp", "azure"].contains(&p.as_str()) {
            bail!("policy allowed_cloud_providers: unknown provider {p:?} (expected aws, gcp or azure)");
        }
    }
    for c in &policy.required_cloud_checks {
        if !crate::attestation::CLOUD_AT_REST_CHECKS.contains(&c.as_str()) {
            bail!("policy required_cloud_checks: unknown cloud check {c:?}");
        }
    }
    for (check, allowed) in &policy.cloud_check_statuses {
        if !crate::attestation::CLOUD_AT_REST_CHECKS.contains(&check.as_str()) {
            bail!("policy cloud_check_statuses: unknown cloud check {check:?}");
        }
        if allowed.is_empty() {
            bail!("policy cloud_check_statuses: {check:?} needs at least one allowed status");
        }
        for status in allowed {
            if !["pq", "partial", "not_pq", "unknown", "info"].contains(&status.as_str()) {
                bail!("policy cloud_check_statuses[{check:?}]: unknown status {status:?}");
            }
        }
    }
    for f in &policy.allowed_attestation_formats {
        if ![
            crate::attestation::FORMAT,
            crate::attestation::FORMAT_V3,
            crate::attestation::FORMAT_V2,
            crate::attestation::FORMAT_V1,
        ]
        .contains(&f.as_str())
        {
            bail!("policy allowed_attestation_formats: unknown format {f:?}");
        }
    }
    Ok(policy)
}

fn key_in_list(list: &[String], public_key: &str, fingerprint: &str) -> bool {
    let pk = base64::engine::general_purpose::STANDARD
        .decode(public_key.as_bytes())
        .unwrap_or_default();
    list.iter()
        .any(|expected| verify::key_matches(expected, &pk, fingerprint))
}

fn days_in_secs(days: u64) -> i64 {
    i64::try_from(days)
        .unwrap_or(i64::MAX)
        .saturating_mul(86_400)
}

/// Evaluate a policy against a finished verification verdict. Every failure
/// is returned as a problem string; the caller adds them to the verdict.
pub fn evaluate(policy: &Policy, v: &verify::Verdict, now_unix: i64) -> Vec<String> {
    let mut problems = Vec::new();
    if policy.require_attestation && v.attestation.is_none() {
        problems
            .push("policy: an attestation is required (the pack has no attestation.json)".into());
    }
    if policy.require_pq_signature && !v.pq_cosignature.as_ref().is_some_and(|pq| pq.verified) {
        problems.push("policy: a verified ML-DSA-65 co-signature is required".into());
    }

    match &v.signer {
        Some(s) => {
            if !s.signature_verified {
                problems.push("policy: the operator signature is not verified".into());
            }
            if policy.require_operator_pin && !s.pinned {
                problems.push("policy: the operator signer must be pinned (--key)".into());
            }
            if !policy.operator_keys.is_empty()
                && !key_in_list(&policy.operator_keys, &s.public_key, &s.fingerprint)
            {
                problems.push(format!(
                    "policy: operator signer {} is not in operator_keys",
                    s.fingerprint
                ));
            }
            if !policy.operator_pq_keys.is_empty() {
                match &v.pq_cosignature {
                    Some(pq)
                        if key_in_list(
                            &policy.operator_pq_keys,
                            &pq.public_key,
                            &pq.fingerprint,
                        ) => {}
                    Some(pq) => problems.push(format!(
                        "policy: operator PQ signer {} is not in operator_pq_keys",
                        pq.fingerprint
                    )),
                    None => problems
                        .push("policy: operator_pq_keys needs an ML-DSA-65 co-signature".into()),
                }
            }
        }
        None if policy.require_operator_pin || !policy.operator_keys.is_empty() => {
            problems.push("policy: there is no valid operator signer to check".into());
        }
        None => {}
    }

    let need_assessor =
        policy.require_assessor || policy.require_assessor_pin || !policy.assessor_keys.is_empty();
    match &v.assessor {
        Some(a) => {
            if !a.signature_verified || !a.pq_signature_verified {
                problems
                    .push("policy: the assessor endorsement signatures are not verified".into());
            }
            if policy.require_assessor_pin && !a.pinned {
                problems.push(
                    "policy: the assessor endorsement must be pinned (--assessor-key)".into(),
                );
            }
            if !policy.assessor_keys.is_empty()
                && !key_in_list(&policy.assessor_keys, &a.public_key, &a.fingerprint)
            {
                problems.push(format!(
                    "policy: assessor {} is not in assessor_keys",
                    a.fingerprint
                ));
            }
            if !policy.assessor_pq_keys.is_empty() {
                let pk = a.pq_public_key.as_deref().unwrap_or("");
                let fp = a.pq_fingerprint.as_deref().unwrap_or("");
                if pk.is_empty() || !key_in_list(&policy.assessor_pq_keys, pk, fp) {
                    problems.push(format!(
                        "policy: assessor PQ signer {} is not in assessor_pq_keys",
                        if fp.is_empty() { "<missing>" } else { fp }
                    ));
                }
            }
        }
        None if need_assessor => {
            problems.push(
                "policy: an independent assessor endorsement (ASSESSOR.json) is required".into(),
            );
        }
        None => {}
    }

    let need_transparency = policy.require_transparency
        || policy.require_transparency_pin
        || !policy.transparency_keys.is_empty();
    match &v.transparency {
        Some(t) => {
            if !t.signature_verified || !t.pq_signature_verified {
                problems
                    .push("policy: the transparency statement signatures are not verified".into());
            }
            if policy.require_transparency_pin && !t.pinned {
                problems.push(
                    "policy: the transparency statement must be pinned (--transparency-key)".into(),
                );
            }
            if !policy.transparency_keys.is_empty()
                && !key_in_list(&policy.transparency_keys, &t.public_key, &t.fingerprint)
            {
                problems.push(format!(
                    "policy: transparency signer {} is not in transparency_keys",
                    t.fingerprint
                ));
            }
            if !policy.transparency_pq_keys.is_empty() {
                let pk = t.pq_public_key.as_deref().unwrap_or("");
                let fp = t.pq_fingerprint.as_deref().unwrap_or("");
                if pk.is_empty() || !key_in_list(&policy.transparency_pq_keys, pk, fp) {
                    problems.push(format!(
                        "policy: transparency PQ signer {} is not in transparency_pq_keys",
                        if fp.is_empty() { "<missing>" } else { fp }
                    ));
                }
            }
            if t.status != "logged" {
                problems.push(format!(
                    "policy: transparency status is {:?}, expected \"logged\"",
                    t.status
                ));
            }
            if t.recorded_at_unix > now_unix {
                problems.push("policy: transparency statement is future-dated".into());
            }
            if let Some(days) = policy.max_transparency_age_days {
                let max = days_in_secs(days);
                let age = now_unix.saturating_sub(t.recorded_at_unix);
                if age > max {
                    problems.push(format!(
                        "policy: transparency statement is {age}s old; max_transparency_age_days {days} allows {max}s"
                    ));
                }
            }
        }
        None if need_transparency => {
            problems
                .push("policy: a transparency statement is required (--transparency FILE)".into());
        }
        None if policy.max_transparency_age_days.is_some() => {
            problems
                .push("policy: max_transparency_age_days needs a transparency statement".into());
        }
        None => {}
    }

    match &v.attestation {
        Some(a) => {
            if !policy.allowed_profiles.is_empty()
                && !policy.allowed_profiles.iter().any(|p| p == &a.profile)
            {
                problems.push(format!(
                    "policy: attestation profile {:?} is not in allowed_profiles",
                    a.profile
                ));
            }
            if !policy.allowed_attestation_formats.is_empty()
                && !policy
                    .allowed_attestation_formats
                    .iter()
                    .any(|f| f == &a.format)
            {
                problems.push(format!(
                    "policy: attestation format {:?} is not in allowed_attestation_formats",
                    a.format
                ));
            }
            for (claim_id, allowed, field) in [
                (
                    "transport-key-exchange",
                    &policy.allowed_transport_status,
                    "allowed_transport_status",
                ),
                (
                    "authentication-signatures",
                    &policy.allowed_signature_status,
                    "allowed_signature_status",
                ),
                (
                    "symmetric-and-data-at-rest",
                    &policy.allowed_data_at_rest_status,
                    "allowed_data_at_rest_status",
                ),
            ] {
                if allowed.is_empty() {
                    continue;
                }
                let status = a
                    .claims
                    .iter()
                    .find(|c| c.id == claim_id)
                    .map(|c| c.status.as_str())
                    .unwrap_or("<missing>");
                if !allowed.iter().any(|s| s == status) {
                    problems.push(format!(
                        "policy: {claim_id} status {status:?} is not in {field}"
                    ));
                }
            }
            if policy.require_cloud_evidence || !policy.allowed_cloud_providers.is_empty() {
                match &a.cloud_evidence {
                    Some(ce) => {
                        if policy.require_cloud_evidence && (ce.rows == 0 || ce.provider.is_empty())
                        {
                            problems.push("policy: cloud evidence is required and must include at least one cloud/KMS row from a provider".into());
                        }
                        if !policy.allowed_cloud_providers.is_empty()
                            && !policy
                                .allowed_cloud_providers
                                .iter()
                                .any(|p| p == &ce.provider)
                        {
                            problems.push(format!(
                                "policy: cloud evidence provider {:?} is not in allowed_cloud_providers",
                                ce.provider
                            ));
                        }
                    }
                    None => {
                        if policy.require_cloud_evidence {
                            problems.push("policy: cloud evidence is required (v4 cloud-evidence.json is missing)".into());
                        }
                        if !policy.allowed_cloud_providers.is_empty() {
                            problems.push("policy: allowed_cloud_providers needs v4 cloud evidence (v4 cloud-evidence.json is missing)".into());
                        }
                    }
                }
            }
            if !policy.required_cloud_checks.is_empty() {
                match &a.cloud_evidence {
                    Some(ce) => {
                        for name in &policy.required_cloud_checks {
                            if !ce.checks.iter().any(|c| c == name) {
                                problems.push(format!(
                                    "policy: required cloud check {name:?} is missing from cloud evidence"
                                ));
                            }
                        }
                    }
                    None => problems.push(
                        "policy: required_cloud_checks needs v4 cloud evidence (v4 cloud-evidence.json is missing)".into(),
                    ),
                }
            }
            if !policy.cloud_check_statuses.is_empty() {
                match &a.cloud_evidence {
                    Some(ce) => {
                        for (check, allowed) in &policy.cloud_check_statuses {
                            match ce.check_statuses.get(check) {
                                None => problems.push(format!(
                                    "policy: cloud check {check:?} is missing from cloud evidence"
                                )),
                                Some(statuses) => {
                                    let bad: Vec<&str> = statuses
                                        .iter()
                                        .map(String::as_str)
                                        .filter(|s| !allowed.iter().any(|a| a == s))
                                        .collect();
                                    if !bad.is_empty() {
                                        problems.push(format!(
                                            "policy: cloud check {check:?} has disallowed status(es) {}; allowed cloud_check_statuses: {}",
                                            bad.join(", "),
                                            allowed.join(", ")
                                        ));
                                    }
                                }
                            }
                        }
                    }
                    None => problems.push(
                        "policy: cloud_check_statuses needs v4 cloud evidence (v4 cloud-evidence.json is missing)".into(),
                    ),
                }
            }
            if a.created_at_unix > now_unix {
                problems.push("policy: attestation is future-dated".into());
            }
            if let Some(days) = policy.max_age_days {
                let max = days_in_secs(days);
                let age = now_unix.saturating_sub(a.created_at_unix);
                if age > max {
                    problems.push(format!(
                        "policy: attestation is {age}s old; max_age_days {days} allows {max}s"
                    ));
                }
            }
        }
        None => {
            if !policy.allowed_profiles.is_empty() {
                problems.push("policy: allowed_profiles needs an attestation".into());
            }
            for (allowed, field) in [
                (
                    &policy.allowed_attestation_formats,
                    "allowed_attestation_formats",
                ),
                (&policy.allowed_transport_status, "allowed_transport_status"),
                (&policy.allowed_signature_status, "allowed_signature_status"),
                (
                    &policy.allowed_data_at_rest_status,
                    "allowed_data_at_rest_status",
                ),
            ] {
                if !allowed.is_empty() {
                    problems.push(format!("policy: {field} needs an attestation"));
                }
            }
            if policy.require_cloud_evidence {
                problems.push("policy: require_cloud_evidence needs an attestation".into());
            }
            if !policy.allowed_cloud_providers.is_empty() {
                problems.push("policy: allowed_cloud_providers needs an attestation".into());
            }
            if !policy.required_cloud_checks.is_empty() {
                problems.push("policy: required_cloud_checks needs an attestation".into());
            }
            if !policy.cloud_check_statuses.is_empty() {
                problems.push("policy: cloud_check_statuses needs an attestation".into());
            }
            if policy.max_age_days.is_some() {
                problems.push("policy: max_age_days needs an attestation".into());
            }
        }
    }

    if policy.require_live && !v.live.as_ref().is_some_and(|l| l.passed) {
        problems.push(
            "policy: live re-verification is required and must pass (--live --online)".into(),
        );
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unknown_required_cloud_check() {
        let bad = br#"{"format":"pq-doctor-policy/1","required_cloud_checks":["aws-not-a-check"]}"#;
        let e = load(bad).unwrap_err().to_string();
        assert!(
            e.contains("required_cloud_checks: unknown cloud check"),
            "{e}"
        );
    }

    #[test]
    fn rejects_bad_cloud_check_statuses() {
        let bad =
            br#"{"format":"pq-doctor-policy/1","cloud_check_statuses":{"aws-not-a-check":["pq"]}}"#;
        let e = load(bad).unwrap_err().to_string();
        assert!(
            e.contains("cloud_check_statuses: unknown cloud check"),
            "{e}"
        );
        let empty =
            br#"{"format":"pq-doctor-policy/1","cloud_check_statuses":{"aws-ecr-encryption":[]}}"#;
        let e = load(empty).unwrap_err().to_string();
        assert!(e.contains("needs at least one allowed status"), "{e}");
        let status = br#"{"format":"pq-doctor-policy/1","cloud_check_statuses":{"aws-ecr-encryption":["ready"]}}"#;
        let e = load(status).unwrap_err().to_string();
        assert!(e.contains("unknown status"), "{e}");
    }

    #[test]
    fn cloud_check_statuses_fail_closed_without_v4_cloud_evidence() {
        let policy = load(
            br#"{"format":"pq-doctor-policy/1","cloud_check_statuses":{"aws-ecr-encryption":["pq"]}}"#,
        )
        .unwrap();
        let no_att = verify::Verdict {
            verified: true,
            signer: None,
            pq_cosignature: None,
            attestation: None,
            assessor: None,
            transparency: None,
            live: None,
            policy: None,
            format: None,
            created_at: None,
            created_at_unix: None,
            window: None,
            files: Vec::new(),
            problems: Vec::new(),
        };
        let problems = evaluate(&policy, &no_att, 0);
        assert!(
            problems
                .iter()
                .any(|p| p.contains("cloud_check_statuses needs an attestation")),
            "{problems:?}"
        );
        let old_att = verify::Verdict {
            attestation: Some(crate::attestation::AttestationOut {
                format: crate::attestation::FORMAT_V3.into(),
                asset: "a".into(),
                scope: "code".into(),
                labels: Default::default(),
                hostname: "h".into(),
                profile: "pq".into(),
                created_at: String::new(),
                created_at_unix: 0,
                valid_until: String::new(),
                valid_until_unix: 0,
                expired: false,
                nonce: None,
                ruleset: "r".into(),
                ruleset_sha256: "s".into(),
                claims: Vec::new(),
                limitations: Vec::new(),
                evidence: Vec::new(),
                targets: Vec::new(),
                cloud_evidence: None,
            }),
            ..no_att
        };
        let problems = evaluate(&policy, &old_att, 0);
        assert!(
            problems
                .iter()
                .any(|p| p.contains("cloud_check_statuses needs v4 cloud evidence")),
            "{problems:?}"
        );
    }

    #[test]
    fn rejects_unknown_cloud_provider() {
        let bad = br#"{"format":"pq-doctor-policy/1","allowed_cloud_providers":["oracle"]}"#;
        let e = load(bad).unwrap_err().to_string();
        assert!(
            e.contains("allowed_cloud_providers: unknown provider"),
            "{e}"
        );
    }

    #[test]
    fn example_policies_load() {
        let cases = [
            (
                "basic-attestation.json",
                include_str!("../examples/policies/basic-attestation.json"),
                "pq",
                false,
            ),
            (
                "supplier-assurance.json",
                include_str!("../examples/policies/supplier-assurance.json"),
                "pq",
                false,
            ),
            (
                "fintech-cnsa2-live.json",
                include_str!("../examples/policies/fintech-cnsa2-live.json"),
                "cnsa2",
                true,
            ),
        ];
        for (name, text, profile, live) in cases {
            let p = load(text.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e:#}"));
            assert_eq!(p.allowed_profiles, [profile.to_string()], "{name}");
            assert_eq!(p.require_live, live, "{name}");
            assert_eq!(
                p.allowed_attestation_formats,
                [crate::attestation::FORMAT.to_string()],
                "{name}"
            );
        }
    }
}
