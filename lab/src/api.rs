//! Response types (shared with the OpenAPI document) and the handshake JSON
//! builder. Check IDs and pass conditions come from index/profile/checks.yaml.

use std::collections::BTreeMap;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use utoipa::ToSchema;

use crate::shared::{self, Host};
use crate::tls::{EndpointTls, WireSummary};

pub const SERVICE: &str = "pq-lab";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Fail,
    NotApplicable,
    NotTriggered,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct Negotiated {
    /// "1.3" on every pq-lab hostname.
    pub tls_version: String,
    /// Named group as "Name (0xhex)".
    pub group: String,
    /// Cipher suite as "Name (0xhex)".
    pub cipher_suite: String,
    pub hello_retry_request: bool,
    /// Signature scheme the server used in CertificateVerify as "Name (0xhex)".
    pub server_signature_algorithm: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ClientHelloJson {
    pub supported_groups: Vec<String>,
    pub key_share_groups: Vec<String>,
    pub signature_algorithms: Vec<String>,
    pub signature_algorithms_cert: Option<Vec<String>>,
    pub supported_versions: Vec<String>,
    pub cipher_suites: Vec<String>,
    pub alpn: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ChainJson {
    /// public, mldsa44, mldsa65, mldsa87 or mixed.
    pub kind: String,
    /// SHA-256 of DER, lowercase hex, leaf first.
    pub fingerprints: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ClassicalGroupTier {
    pub identifier: String,
    pub status: String,
    pub changes_on: Option<String>,
    #[schema(value_type = Option<Object>)]
    pub classical_component: Option<Value>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ClassicalSignatureTier {
    pub identifier: String,
    pub status: String,
    pub changes_on: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ClientSignatureOffer {
    pub identifier: String,
    pub status: String,
    pub changes_on: Option<String>,
    pub note: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct NistCatalogRef {
    pub dataset_version: String,
    pub sha256: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ClassicalJson {
    pub negotiated_group: ClassicalGroupTier,
    pub server_signature: ClassicalSignatureTier,
    pub client_fallback: Option<ClassicalGroupTier>,
    /// Present on p384-only: false when a hybrid or ML-KEM group was
    /// negotiated, true when secp384r1 was negotiated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_exercised: Option<bool>,
    pub client_signature_offers: Vec<ClientSignatureOffer>,
    pub nist_catalog: NistCatalogRef,
    pub as_of: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct HandshakeJson {
    pub service: String,
    pub version: String,
    pub commit: String,
    pub endpoint: String,
    pub time: String,
    pub negotiated: Negotiated,
    pub client_hello: ClientHelloJson,
    /// True when supported_groups contained at least one group and every
    /// non-GREASE group was post-quantum or hybrid.
    pub pq_only_offer: bool,
    pub classical: ClassicalJson,
    pub checks: BTreeMap<String, CheckStatus>,
    /// One-line reason for any check reported as not_triggered.
    pub check_notes: BTreeMap<String, String>,
    pub chain: ChainJson,
}

/// Whether a ClientHello offered only post-quantum or hybrid groups.
/// `groups` are named groups from the parsed ClientHello (GREASE is already
/// omitted by the parser); tolerate an explicit GREASE label as well.
pub fn pq_only_offer(groups: &[String]) -> bool {
    let mut saw_group = false;
    for g in groups {
        if g == "GREASE" {
            continue;
        }
        saw_group = true;
        if !shared::is_pq_group(g) {
            return false;
        }
    }
    saw_group
}

/// K2 is the client-side check: completes against a server that accepts only
/// post-quantum groups. On this pq-only endpoint any completed handshake is a
/// client K2 pass; `pq_only_offer` separately records whether the client's own
/// ClientHello offered only PQ groups. The server-side K2 condition stays
/// "accepts a ClientHello with only PQ groups".
pub fn evaluate_checks(
    host_id: &str,
    check_ids: &[String],
    groups: &[String],
    shares: &[String],
    mldsa_offered: bool,
    hrr: bool,
    negotiated_name: &str,
) -> (BTreeMap<String, CheckStatus>, BTreeMap<String, String>) {
    let mut checks = BTreeMap::new();
    let mut check_notes = BTreeMap::new();
    for id in check_ids {
        let status = match id.as_str() {
            "A1" => {
                if mldsa_offered {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Fail
                }
            }
            "K1" => {
                if shared::is_pq_group(negotiated_name) {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Fail
                }
            }
            "K3" => {
                let hybrid_offered = groups.iter().any(|g| shared::is_hybrid_group(g));
                let hybrid_share = shares.iter().any(|g| shared::is_hybrid_group(g));
                if hybrid_offered && !shares.is_empty() && !hybrid_share {
                    if hrr && shared::is_hybrid_group(negotiated_name) {
                        CheckStatus::Pass
                    } else {
                        CheckStatus::Fail
                    }
                } else {
                    let reason = if !hybrid_offered {
                        "client did not offer a hybrid group in supported_groups"
                    } else if shares.is_empty() {
                        "client sent no key_share entries"
                    } else {
                        "client sent a hybrid key share, so no HelloRetryRequest was needed"
                    };
                    check_notes.insert("K3".to_string(), reason.to_string());
                    CheckStatus::NotTriggered
                }
            }
            "K2" => CheckStatus::Pass,
            "K4" => {
                if matches!(negotiated_name, "MLKEM1024" | "SecP384r1MLKEM1024") {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Fail
                }
            }
            "C4" => {
                // C4 is reported only on the classical-only control host.
                if host_id != "classical" {
                    continue;
                }
                let status = if matches!(negotiated_name, "secp384r1" | "secp521r1") {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Fail
                };
                let offered = if groups.is_empty() {
                    "none".to_string()
                } else {
                    groups.join(", ")
                };
                check_notes.insert(
                    "C4".to_string(),
                    format!(
                        "client supported_groups order: {offered}; group chosen: {negotiated_name}"
                    ),
                );
                status
            }
            "C6" => {
                // C6 is reported only on p384-only. A completed handshake is
                // the pass; a client that gets handshake_failure receives no
                // JSON and fails the check in the profile run.
                if host_id != "p384-only" {
                    continue;
                }
                CheckStatus::Pass
            }
            "A2" | "A6" | "A3" => CheckStatus::Pass,
            _ => CheckStatus::NotApplicable,
        };
        checks.insert(id.clone(), status);
    }
    (checks, check_notes)
}

fn tier_string(tier: &Value, key: &str) -> Option<String> {
    tier.get(key).and_then(Value::as_str).map(str::to_string)
}

fn group_tier(identifier: &str, as_of: &str) -> ClassicalGroupTier {
    let tier = pq_doctor::nist::tier(
        "tls_named_groups",
        identifier,
        Some("ke-initiate"),
        as_of,
        &Map::new(),
    );
    ClassicalGroupTier {
        identifier: identifier.to_string(),
        status: tier_string(&tier, "status").unwrap_or_else(|| "unknown_identifier".into()),
        changes_on: tier_string(&tier, "changes_on"),
        classical_component: tier.get("classical_component").cloned(),
    }
}

fn signature_params(
    identifier: &str,
    leaf_key_bits: u32,
    leaf_key_curve: Option<&str>,
) -> Map<String, Value> {
    let mut params = Map::new();
    if identifier.starts_with("rsa_") {
        params.insert("modulus_bits".into(), Value::from(leaf_key_bits));
    } else if identifier.starts_with("ecdsa_") {
        if let Some(curve) = leaf_key_curve {
            params.insert("curve".into(), Value::from(curve));
        }
    }
    params
}

fn signature_tier(identifier: &str, as_of: &str, params: &Map<String, Value>) -> Value {
    pq_doctor::nist::tier(
        "tls_signature_schemes",
        identifier,
        Some("sign"),
        as_of,
        params,
    )
}

fn disallowed_date(identifier: &str, as_of: &str) -> Option<String> {
    let mut date = as_of.to_string();
    for _ in 0..8 {
        let tier = signature_tier(identifier, &date, &Map::new());
        let status = tier_string(&tier, "status").unwrap_or_default();
        if status == "disallowed" {
            return Some(date);
        }
        if matches!(
            status.as_str(),
            "unknown_identifier" | "not_in_nist_catalog" | "not_determined"
        ) {
            return None;
        }
        let next = tier_string(&tier, "changes_on")?;
        if next <= date {
            return None;
        }
        date = next;
    }
    None
}

fn classical_json(
    host_id: &str,
    client_groups: &[u16],
    client_sig_algs: &[u16],
    negotiated_group: Option<u16>,
    server_sig_name: &str,
    leaf_key: (u32, Option<&str>),
    as_of: &str,
) -> ClassicalJson {
    use pq_doctor::parser::{group_name, is_grease, signature_scheme_name};
    let (leaf_key_bits, leaf_key_curve) = leaf_key;

    let negotiated_identifier = negotiated_group
        .map(group_name)
        .unwrap_or_else(|| "unknown".to_string());
    let fallback_exercised = if host_id == "p384-only" {
        Some(negotiated_identifier == "secp384r1")
    } else {
        None
    };
    let negotiated_group = group_tier(&negotiated_identifier, as_of);

    let server_params = signature_params(server_sig_name, leaf_key_bits, leaf_key_curve);
    let server_tier = signature_tier(server_sig_name, as_of, &server_params);
    let server_signature = ClassicalSignatureTier {
        identifier: server_sig_name.to_string(),
        status: tier_string(&server_tier, "status").unwrap_or_else(|| "unknown_identifier".into()),
        changes_on: tier_string(&server_tier, "changes_on"),
    };

    let fallback_identifier = client_groups
        .iter()
        .map(|code| group_name(*code))
        .find(|name| !shared::is_pq_group(name));
    let client_fallback = fallback_identifier.map(|id| group_tier(&id, as_of));

    let client_signature_offers = client_sig_algs
        .iter()
        .filter(|code| !is_grease(**code))
        .map(|code| {
            let identifier = signature_scheme_name(*code);
            let tier = signature_tier(&identifier, as_of, &Map::new());
            let status =
                tier_string(&tier, "status").unwrap_or_else(|| "unknown_identifier".into());
            let changes_on = tier_string(&tier, "changes_on");
            let note = disallowed_date(&identifier, as_of)
                .map(|date| format!("a peer could not newly sign with this from {date}"));
            ClientSignatureOffer {
                identifier,
                status,
                changes_on,
                note,
            }
        })
        .collect();

    let metadata = pq_doctor::nist::catalog_metadata();
    let nist_catalog = NistCatalogRef {
        dataset_version: metadata
            .get("dataset_version")
            .and_then(Value::as_str)
            .unwrap_or("0.1.0")
            .to_string(),
        sha256: metadata
            .get("sha256")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
    };

    ClassicalJson {
        negotiated_group,
        server_signature,
        client_fallback,
        fallback_exercised,
        client_signature_offers,
        nist_catalog,
        as_of: as_of.to_string(),
    }
}

pub fn build_handshake(
    host: &Host,
    ch: &pq_doctor::parser::ClientHello,
    wire: &WireSummary,
    tls: &EndpointTls,
) -> HandshakeJson {
    use pq_doctor::parser::{
        cipher_suite_name, codepoint_label, group_name, protocol_version_name,
        signature_scheme_name,
    };

    let group_code = wire.group.unwrap_or(0);
    let group_label = if wire.group.is_some() {
        codepoint_label(group_code, &group_name(group_code))
    } else {
        "unknown".to_string()
    };
    let cipher_code = wire.cipher_suite.unwrap_or(0);
    let cipher_label = if wire.cipher_suite.is_some() {
        codepoint_label(cipher_code, &cipher_suite_name(cipher_code))
    } else {
        "unknown".to_string()
    };
    let version_label = match wire.version {
        Some(0x0304) | None => "1.3".to_string(),
        Some(v) => protocol_version_name(v),
    };
    let sigalg_label = codepoint_label(tls.sigalg_code, &tls.sigalg_name);
    let _ = signature_scheme_name;

    let negotiated = Negotiated {
        tls_version: version_label,
        group: group_label,
        cipher_suite: cipher_label,
        hello_retry_request: wire.hrr,
        server_signature_algorithm: sigalg_label,
    };

    let client_hello = ClientHelloJson {
        supported_groups: ch.supported_groups(),
        key_share_groups: ch.key_share_groups(),
        signature_algorithms: ch.signature_algorithms(),
        signature_algorithms_cert: ch.signature_algorithms_cert(),
        supported_versions: ch.supported_versions(),
        cipher_suites: ch.cipher_suites(),
        alpn: ch.alpn_protocols(),
    };

    let groups: Vec<String> = ch.groups.iter().map(|g| group_name(*g)).collect();
    let mldsa_offered = ch.sig_algs.iter().any(|s| matches!(s, 0x0904..=0x0906));
    let negotiated_name = group_name(group_code);
    let pq_only_offer = pq_only_offer(&groups);
    let as_of = pq_doctor::nist::current_as_of();
    let classical = classical_json(
        &host.id,
        &ch.groups,
        &ch.sig_algs,
        wire.group,
        &tls.sigalg_name,
        (tls.leaf_key_bits, tls.leaf_key_curve.as_deref()),
        &as_of,
    );
    let (checks, check_notes) = evaluate_checks(
        &host.id,
        &host.checks,
        &groups,
        &ch.shares.iter().map(|g| group_name(*g)).collect::<Vec<_>>(),
        mldsa_offered,
        wire.hrr,
        &negotiated_name,
    );

    HandshakeJson {
        service: SERVICE.to_string(),
        version: env!("PQ_LAB_VERSION").to_string(),
        commit: env!("PQ_LAB_COMMIT").to_string(),
        endpoint: host.id.clone(),
        time: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        negotiated,
        client_hello,
        pq_only_offer,
        classical,
        checks,
        check_notes,
        chain: ChainJson {
            kind: host.chain_kind.clone(),
            fingerprints: tls.fingerprints.clone(),
        },
    }
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct VersionJson {
    pub service: String,
    pub version: String,
    /// Release tag this binary was built for, e.g. "lab-v0.1.0"; null if untagged.
    pub tag: Option<String>,
    pub commit: String,
    pub build_time: String,
    pub tls_library: String,
    pub tls_library_version: String,
    pub tls_library_full: String,
    pub os: String,
    pub arch: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ReadyCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ReadyJson {
    pub ready: bool,
    pub checks: Vec<ReadyCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RootEntry {
    pub name: String,
    pub file: String,
    /// SHA-256 of DER, lowercase hex.
    pub sha256: String,
    /// Public key type of this root certificate.
    pub key_type: String,
    pub pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CaKeyType {
    /// root, intermediate or leaf.
    pub role: String,
    pub name: String,
    pub key_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RootsJson {
    /// SHA-256 is computed over the DER-encoded certificate, not the PEM text.
    pub sha256_over: String,
    /// One-line command that reproduces a root fingerprint.
    pub reproduce: String,
    /// Key type of every root, intermediate and leaf in lab/testca.
    pub key_types: Vec<CaKeyType>,
    pub roots: Vec<RootEntry>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CertificateStatus {
    pub endpoint: String,
    pub hostname: String,
    pub certificate: String,
    pub not_after: String,
    pub days_remaining: i64,
    pub fingerprints: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ProbeResultJson {
    pub ok: Option<bool>,
    pub detail: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct EndpointState {
    pub endpoint: String,
    pub hostname: String,
    pub purpose: String,
    pub checks: Vec<String>,
    pub state: ProbeResultJson,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct StatusJson {
    pub service: String,
    pub time: String,
    pub last_self_probe: Option<String>,
    pub endpoints: Vec<EndpointState>,
    pub certificates: Vec<CertificateStatus>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ErrorJson {
    pub code: String,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn k2_client_shapes_report_pq_only_offer() {
        let pq_only = labels(&["X25519MLKEM768"]);
        let mixed = labels(&["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"]);
        assert!(pq_only_offer(&pq_only));
        assert!(pq_only_offer(&labels(&["GREASE", "X25519MLKEM768"])));
        assert!(!pq_only_offer(&mixed));
        assert!(!pq_only_offer(&labels(&["0x1234"])));
        assert!(!pq_only_offer(&[]));

        let checks = vec!["K2".to_string()];
        let shares_pq = labels(&["X25519MLKEM768"]);
        let shares_mixed = labels(&["X25519"]);
        let (pq_checks, _) = evaluate_checks(
            "pq-only",
            &checks,
            &pq_only,
            &shares_pq,
            true,
            false,
            "X25519MLKEM768",
        );
        let (mixed_checks, _) = evaluate_checks(
            "pq-only",
            &checks,
            &mixed,
            &shares_mixed,
            true,
            false,
            "X25519MLKEM768",
        );
        assert_eq!(pq_checks["K2"], CheckStatus::Pass);
        assert_eq!(mixed_checks["K2"], CheckStatus::Pass);
    }

    #[test]
    fn classical_tiers_use_pq_doctor_and_unknown_identifiers() {
        let as_of = "2027-01-01";
        let classical = classical_json(
            "base",
            &[0x11ec, 0x001d],
            &[0x0503, 0x0403, 0x0905, 0x1234],
            Some(0x11ec),
            "ecdsa_secp384r1_sha384",
            (384, Some("P-384")),
            as_of,
        );
        assert_eq!(classical.negotiated_group.identifier, "X25519MLKEM768");
        assert_eq!(classical.negotiated_group.status, "acceptable");
        assert!(classical.negotiated_group.classical_component.is_some());
        assert_eq!(
            classical.server_signature.identifier,
            "ecdsa_secp384r1_sha384"
        );
        assert_eq!(classical.server_signature.status, "acceptable");
        assert_eq!(
            classical.server_signature.changes_on.as_deref(),
            Some("2029-01-01")
        );
        let fallback = classical.client_fallback.as_ref().unwrap();
        assert_eq!(fallback.identifier, "X25519");
        assert_eq!(fallback.status, "not_in_nist_catalog");
        let offers = &classical.client_signature_offers;
        let p384 = offers
            .iter()
            .find(|o| o.identifier == "ecdsa_secp384r1_sha384")
            .unwrap();
        assert_eq!(p384.status, "acceptable");
        assert_eq!(p384.changes_on.as_deref(), Some("2029-01-01"));
        assert!(p384
            .note
            .as_deref()
            .unwrap()
            .contains("a peer could not newly sign with this from 2033-01-01"));
        let p256 = offers
            .iter()
            .find(|o| o.identifier == "ecdsa_secp256r1_sha256")
            .unwrap();
        assert_eq!(p256.status, "deprecated");
        assert_eq!(p256.changes_on.as_deref(), Some("2028-01-01"));
        assert!(p256.note.as_deref().unwrap().contains("from 2028-01-01"));
        let unknown = offers.iter().find(|o| o.identifier == "0x1234").unwrap();
        assert_eq!(unknown.status, "unknown_identifier");
        assert_eq!(classical.nist_catalog.dataset_version, "0.1.0");
        assert!(!classical.nist_catalog.sha256.is_empty());
        assert_eq!(classical.as_of, as_of);

        let unknown_group = classical_json(
            "base",
            &[0x1234],
            &[],
            Some(0x1234),
            "ecdsa_secp384r1_sha384",
            (384, Some("P-384")),
            as_of,
        );
        assert_eq!(unknown_group.negotiated_group.status, "unknown_identifier");
        assert_eq!(
            unknown_group.client_fallback.as_ref().unwrap().status,
            "unknown_identifier"
        );
    }

    #[test]
    fn c4_only_on_classical_with_notes_and_c6_only_on_p384_only() {
        let groups = labels(&["X25519", "secp256r1", "secp384r1"]);
        let shares = labels(&["X25519"]);
        let c4 = vec!["C4".to_string()];
        let (classical_checks, classical_notes) =
            evaluate_checks("classical", &c4, &groups, &shares, false, false, "X25519");
        assert_eq!(classical_checks["C4"], CheckStatus::Fail);
        let note = &classical_notes["C4"];
        assert!(note.contains("X25519, secp256r1, secp384r1"), "{note}");
        assert!(note.contains("group chosen: X25519"), "{note}");

        let (classical_p384_checks, classical_p384_notes) = evaluate_checks(
            "classical",
            &c4,
            &groups,
            &shares,
            false,
            false,
            "secp384r1",
        );
        assert_eq!(classical_p384_checks["C4"], CheckStatus::Pass);
        assert!(classical_p384_notes["C4"].contains("group chosen: secp384r1"));

        for host in ["base", "hello", "pq-only", "p384-only", "mldsa44", "mixed"] {
            let (reported, _) =
                evaluate_checks(host, &c4, &groups, &shares, false, false, "X25519MLKEM768");
            assert!(!reported.contains_key("C4"), "{host} reported C4");
        }

        let c6 = vec!["C6".to_string()];
        let (p384_checks, _) = evaluate_checks(
            "p384-only",
            &c6,
            &labels(&["X25519MLKEM768"]),
            &shares,
            true,
            false,
            "X25519MLKEM768",
        );
        assert_eq!(p384_checks["C6"], CheckStatus::Pass);
        for host in ["base", "hello", "pq-only", "classical", "mldsa44", "mixed"] {
            let (reported, _) =
                evaluate_checks(host, &c6, &groups, &shares, false, false, "X25519MLKEM768");
            assert!(!reported.contains_key("C6"), "{host} reported C6");
        }
    }

    #[test]
    fn fallback_exercised_is_reported_only_on_p384_only() {
        let hybrid = classical_json(
            "p384-only",
            &[0x11ec],
            &[],
            Some(0x11ec),
            "ecdsa_secp384r1_sha384",
            (384, Some("P-384")),
            "2027-01-01",
        );
        assert_eq!(hybrid.fallback_exercised, Some(false));
        let p384 = classical_json(
            "p384-only",
            &[0x0018],
            &[],
            Some(0x0018),
            "ecdsa_secp384r1_sha384",
            (384, Some("P-384")),
            "2027-01-01",
        );
        assert_eq!(p384.fallback_exercised, Some(true));
        let pure_mlkem = classical_json(
            "p384-only",
            &[0x0201],
            &[],
            Some(0x0201),
            "ecdsa_secp384r1_sha384",
            (384, Some("P-384")),
            "2027-01-01",
        );
        assert_eq!(pure_mlkem.fallback_exercised, Some(false));
        let other = classical_json(
            "base",
            &[0x11ec],
            &[],
            Some(0x11ec),
            "ecdsa_secp384r1_sha384",
            (384, Some("P-384")),
            "2027-01-01",
        );
        assert_eq!(other.fallback_exercised, None);
    }

    #[test]
    fn k2_sentence_is_identical_in_checks_yaml_landing_llms_and_openapi() {
        let sentence = crate::shared::K2_SENTENCE;
        let checks = include_str!("../../index/profile/checks.yaml");
        let escaped = sentence.replace('\'', "''");
        assert!(
            checks.contains(sentence) || checks.contains(&escaped),
            "checks.yaml lacks the K2 sentence"
        );
        let guide = crate::shared::CHECK_GUIDES
            .iter()
            .find(|g| g.id == "K2")
            .unwrap();
        assert_eq!(guide.meaning, sentence);
        assert!(
            crate::http::llms_txt().contains(sentence),
            "llms.txt lacks the K2 sentence"
        );
        assert!(
            crate::openapi::openapi_json().contains(sentence),
            "OpenAPI lacks the K2 sentence"
        );
    }
}
