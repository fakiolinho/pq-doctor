//! The one shared hostname table: lab/hostnames.json. The service embeds it,
//! the index-site builder reads the same file, and the OpenAPI description is
//! generated from it so the docs and the live endpoints cannot disagree.

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

pub const HOSTNAMES_JSON: &str = include_str!("../hostnames.json");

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
