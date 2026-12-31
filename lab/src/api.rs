//! Response types (shared with the OpenAPI document) and the handshake JSON
//! builder. Check IDs and pass conditions come from index/profile/checks.yaml.

use std::collections::BTreeMap;

use chrono::Utc;
use serde::{Deserialize, Serialize};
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
            "A2" | "A6" | "A3" => CheckStatus::Pass,
            _ => CheckStatus::NotApplicable,
        };
        checks.insert(id.clone(), status);
    }
    (checks, check_notes)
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
    let (checks, check_notes) = evaluate_checks(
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
    pub pem: String,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RootsJson {
    /// SHA-256 is computed over the DER-encoded certificate, not the PEM text.
    pub sha256_over: String,
    /// One-line command that reproduces a root fingerprint.
    pub reproduce: String,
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
        let (pq_checks, _) =
            evaluate_checks(&checks, &pq_only, &shares_pq, true, false, "X25519MLKEM768");
        let (mixed_checks, _) = evaluate_checks(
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
}
