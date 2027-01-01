//! The one shared hostname table: lab/hostnames.json. The service embeds it,
//! the index-site builder reads the same file, and the OpenAPI description is
//! generated from it so the docs and the live endpoints cannot disagree.

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

pub const HOSTNAMES_JSON: &str = include_str!("../hostnames.json");
pub const CA_KEY_TYPES_JSON: &str = include_str!("../testca/key_types.json");

/// The one K2 sentence used by checks.yaml, the landing page, /llms.txt and
/// the OpenAPI description.
pub const K2_SENTENCE: &str = "Server: accepts a ClientHello that offers only post-quantum groups. Client: completes against a server that accepts only post-quantum groups. `pq_only_offer` records whether the client's own ClientHello offered only post-quantum groups.";

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Host {
    pub id: String,
    pub short: String,
    pub name: String,
    pub hostname: String,
    pub certificate: String,
    pub chain_kind: String,
    pub groups: Vec<String>,
    pub purpose: String,
    pub checks: Vec<String>,
    /// Optional per-host signature_algorithms list (OpenSSL names), used by
    /// p384-only to offer only P-384 and RSA >=3072-bit schemes.
    #[serde(default)]
    pub signature_algorithms: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Shared {
    pub base_domain: String,
    pub checks_file: String,
    pub hostnames: Vec<Host>,
}

static SHARED: OnceLock<Shared> = OnceLock::new();

pub fn shared() -> &'static Shared {
    SHARED.get_or_init(|| {
        serde_json::from_str(HOSTNAMES_JSON).expect("lab/hostnames.json is valid JSON")
    })
}

impl Shared {
    pub fn by_hostname(&self, sni: &str) -> Option<&Host> {
        let name = sni.trim_end_matches('.').to_ascii_lowercase();
        self.hostnames
            .iter()
            .find(|h| h.hostname.eq_ignore_ascii_case(&name))
    }
}

/// OpenSSL's spelling of a group from the shared table.
pub fn openssl_group(name: &str) -> &str {
    match name {
        "X25519" => "x25519",
        other => other,
    }
}

pub fn openssl_groups(groups: &[String]) -> String {
    groups
        .iter()
        .map(|g| openssl_group(g))
        .collect::<Vec<_>>()
        .join(":")
}

pub fn is_hybrid_group(name: &str) -> bool {
    matches!(
        name,
        "X25519MLKEM768" | "SecP256r1MLKEM768" | "SecP384r1MLKEM1024"
    )
}

pub fn is_pq_group(name: &str) -> bool {
    crate::shared::is_hybrid_group(name) || name.contains("MLKEM") || name.contains("Kyber")
}

pub struct CheckGuide {
    pub id: &'static str,
    pub meaning: &'static str,
    pub where_triggered: &'static str,
}

/// One-line meanings and the host/client behaviour that triggers each check.
pub const CHECK_GUIDES: &[CheckGuide] = &[
    CheckGuide {
        id: "K1",
        meaning: "Default negotiation selects a hybrid or pure ML-KEM group.",
        where_triggered: "hello or lab: a client completes its default TLS 1.3 handshake; pass when the negotiated group is hybrid or pure ML-KEM.",
    },
    CheckGuide {
        id: "K2",
        meaning: K2_SENTENCE,
        where_triggered: "pq-only: the server accepts only PQ/hybrid groups; any client that completes is a client K2 pass, and pq_only_offer reports whether its own ClientHello offered only PQ groups. A classical-only client gets handshake_failure.",
    },
    CheckGuide {
        id: "K3",
        meaning: "Hybrid in supported_groups with only a classical key share leads to HelloRetryRequest and then the hybrid.",
        where_triggered: "hello or lab: the client puts a hybrid group in supported_groups but sends only a classical key_share; the server sends HRR, then the hybrid.",
    },
    CheckGuide {
        id: "K4",
        meaning: "MLKEM1024 or SecP384r1MLKEM1024 is negotiated when offered.",
        where_triggered: "mldsa87 only: the client offers SecP384r1MLKEM1024 or MLKEM1024 (CNSA 2.0 shape); pass when one is negotiated.",
    },
    CheckGuide {
        id: "C4",
        meaning: "Against a classical-only reference server offering X25519, secp256r1 and secp384r1, the client selects secp384r1 or larger.",
        where_triggered: "classical only: the server offers X25519, secp256r1 and secp384r1, honors the client's order, reports the chosen group and writes the offered order and chosen group to check_notes.C4; a client that picks X25519 or P-256 when P-384 was offered fails C4.",
    },
    CheckGuide {
        id: "C6",
        meaning: "Interim path: the client completes when the server offers only P-384 or RSA 3072-bit and larger signature schemes, and only hybrid, ML-KEM or secp384r1 groups.",
        where_triggered: "p384-only only: the server offers only those groups and signature schemes; completing the TLS 1.3 handshake passes C6, and a client that gets handshake_failure fails C6. classical.fallback_exercised is false for a hybrid or ML-KEM group and true for secp384r1.",
    },
    CheckGuide {
        id: "A1",
        meaning: "signature_algorithms lists an ML-DSA scheme (0x0904, 0x0905 or 0x0906).",
        where_triggered: "every hostname (reported on hello, lab, pq-only, p384-only, classical, mldsa44/65/87 and mixed): read from the caller's ClientHello.",
    },
    CheckGuide {
        id: "A2",
        meaning: "The client verifies an all ML-DSA certificate chain.",
        where_triggered: "mldsa44, mldsa65, mldsa87: trust only that host's root from /roots/ and complete TLS 1.3; receiving the JSON is the pass.",
    },
    CheckGuide {
        id: "A3",
        meaning: "The client verifies an ML-DSA leaf under a classical CA.",
        where_triggered: "mixed: trust the classical root from /roots/ and complete TLS 1.3; receiving the JSON is the pass.",
    },
    CheckGuide {
        id: "A6",
        meaning: "A2 holds at ML-DSA-44, ML-DSA-65 and ML-DSA-87.",
        where_triggered: "mldsa44, mldsa65, mldsa87: complete A2 at all three parameter sets (three repeats); each host reports pass for its own parameter set.",
    },
];
