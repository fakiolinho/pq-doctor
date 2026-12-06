//! Findings and how they are printed.

use serde::{Deserialize, Serialize};

use crate::heal::Remedy;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Post-quantum key agreement is offered or was negotiated.
    Pq,
    /// Some of the path is post-quantum, some is not.
    Partial,
    /// Classical only.
    NotPq,
    /// Present, but pq-doctor could not tell.
    Unknown,
    /// Not a verdict: a note about something PQ doesn't apply to yet (SSH
    /// keys) or that another command checks (`pq-doctor docker`).
    Info,
}

impl Status {
    /// The word shown in the status column.
    pub fn word(self) -> &'static str {
        match self {
            Status::Pq => "post-quantum",
            Status::Partial => "partial",
            Status::NotPq => "not PQ",
            Status::Unknown => "unknown",
            Status::Info => "info",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub layer: String,
    pub status: Status,
    pub detail: String,
    /// Which check produced this row (`nginx`, `postgres`, `outbound-php`, ...).
    /// `heal` picks its remedy from this.
    #[serde(default)]
    pub check: String,
    /// How to fix it, for rows that aren't post-quantum.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<Remedy>,
    /// What the handshake showed: protocol, groups, signature, certificate.
    /// The CBOM is built from this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Evidence>,
    /// What a summary row is made of: each installed version, each
    /// container. Shown with `--verbose`; always in `--json`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<Item>,
}

/// One part of a summary row (an installed version, a container).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Item {
    pub name: String,
    /// None when the item has no verdict of its own (a container before
    /// `pq-doctor docker` has looked inside it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<Status>,
    #[serde(default)]
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    /// "tls" or "ssh".
    pub protocol: String,
    /// host:port that was contacted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Protocol version, e.g. "1.3".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Key exchange negotiated with a typical client (PQ first).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_exchange: Option<String>,
    /// PQ group the server accepted when offered only PQ groups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_key_exchange: Option<String>,
    /// Handshake signature scheme.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<crate::cert::CertInfo>,
    /// SSH: key exchanges offered by the server.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_kex: Vec<String>,
    /// SSH: host key algorithms offered by the server.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_host_keys: Vec<String>,
}

impl Finding {
    pub fn new(layer: impl Into<String>, status: Status, detail: impl Into<String>) -> Self {
        let layer = layer.into();
        let check = check_for_layer(&layer).to_string();
        Finding {
            layer,
            status,
            detail: detail.into(),
            check,
            fix: None,
            evidence: None,
            items: Vec::new(),
        }
    }

    pub fn with_evidence(mut self, e: Evidence) -> Self {
        self.evidence = Some(e);
        self
    }

    pub fn with_check(mut self, check: impl Into<String>) -> Self {
        self.check = check.into();
        self
    }

    pub fn with_items(mut self, items: Vec<Item>) -> Self {
        self.items = items;
        self
    }
}

/// The check id for the host audit's fixed row labels and `probe` labels.
/// Kubernetes rows set theirs explicitly.
/// The findings glossary on the docs site.
pub const GLOSSARY_URL: &str = "https://fakiolinho.github.io/pq-doctor/reference/findings/";

/// Every entry in docs/reference/findings.md, by anchor.
pub const GLOSSARY: &[&str] = &[
    "system-openssl",
    "homebrew-openssl",
    "crypto-policy",
    "https-local",
    "nginx",
    "apache",
    "tls",
    "ingress",
    "ssh-server",
    "ssh",
    "ssh-client",
    "postgres",
    "mysql",
    "mssql",
    "oracle",
    "cockroachdb",
    "yugabytedb",
    "nats",
    "redis",
    "maybe-tls",
    "smtp",
    "rdp",
    "schannel",
    "outbound",
    "versions",
    "java",
    "go-cli",
    "cloudflared",
    "tailscale",
    "vpn",
    "browser",
    "macos-tls",
    "ssh-keys",
    "docker-hint",
    "services",
    "docker",
    "inside-outside",
    "asterisk-sip",
    "asterisk-media",
    "freeswitch-sip",
    "freeswitch-media",
    "kamailio-sip",
    "pcap",
    "app",
];

/// The glossary anchor for a check (several checks share one entry).
pub fn glossary_anchor(check: &str) -> &str {
    if check.starts_with("outbound-") {
        "outbound"
    } else if check.starts_with("versions-") {
        "versions"
    } else if let Some(name) = check.strip_prefix("maybe-tls:") {
        // Services with an entry of their own (Oracle); the rest share one.
        GLOSSARY
            .iter()
            .find(|a| **a == name)
            .copied()
            .unwrap_or("maybe-tls")
    } else if check.starts_with("maybe-tls") {
        "maybe-tls"
    } else {
        check
    }
}

/// Link to the glossary entry for a check.
pub fn glossary_link(check: &str) -> String {
    let a = glossary_anchor(check);
    if GLOSSARY.contains(&a) {
        format!("{GLOSSARY_URL}#{a}")
    } else {
        GLOSSARY_URL.to_string()
    }
}

pub fn check_for_layer(layer: &str) -> &'static str {
    const PREFIXES: &[(&str, &str)] = &[
        ("System OpenSSL", "system-openssl"),
        ("Homebrew OpenSSL", "homebrew-openssl"),
        ("System crypto policy", "crypto-policy"),
        ("HTTPS on this box", "https-local"),
        ("nginx config", "nginx"),
        ("Apache config", "apache"),
        ("SSH server", "ssh-server"),
        ("SSH client", "ssh-client"),
        ("curl outbound", "outbound-curl"),
        ("PHP outbound", "outbound-php"),
        ("Node.js outbound", "outbound-node"),
        ("Python outbound", "outbound-python"),
        ("Ruby outbound", "outbound-ruby"),
        ("HTTPie outbound", "outbound-httpie"),
        ("wget outbound", "outbound-wget"),
        ("Java", "java"),
        ("cloudflared", "cloudflared"),
        ("Tailscale", "tailscale"),
        ("PostgreSQL", "postgres"),
        ("MySQL", "mysql"),
        ("SQL Server", "mssql"),
        ("NATS", "nats"),
        ("CockroachDB", "cockroachdb"),
        ("Redis", "redis"),
        ("SMTP", "smtp"),
        ("RDP", "rdp"),
        ("rdp ", "rdp"),
        ("Windows Schannel", "schannel"),
        ("tls ", "tls"),
        ("ssh ", "ssh"),
        ("postgres ", "postgres"),
        ("smtp ", "smtp"),
        ("redis ", "redis"),
        ("mysql ", "mysql"),
        ("mssql ", "mssql"),
        ("nats ", "nats"),
        ("cockroachdb ", "cockroachdb"),
        ("yugabytedb ", "yugabytedb"),
        ("ingress ", "ingress"),
    ];
    PREFIXES
        .iter()
        .find(|(p, _)| layer.starts_with(p))
        .map(|(_, c)| *c)
        .unwrap_or("tls")
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub tool: &'static str,
    pub version: &'static str,
    pub generated_at_unix: u64,
    pub scope: String,
    pub findings: Vec<Finding>,
}

#[cfg(test)]
mod glossary_tests {
    use super::*;

    #[test]
    fn every_check_has_a_glossary_entry() {
        let doc = include_str!("../docs/reference/findings.md");
        for a in GLOSSARY {
            assert!(
                doc.contains(&format!("{{#{a}}}")),
                "docs/reference/findings.md has no {{#{a}}}"
            );
        }
        // Every check id the code produces.
        let src = [
            include_str!("host.rs"),
            include_str!("apache.rs"),
            include_str!("workstation.rs"),
            include_str!("telephony.rs"),
            include_str!("windows.rs"),
            include_str!("docker.rs"),
            include_str!("outside.rs"),
            include_str!("k8s.rs"),
            include_str!("logs.rs"),
            include_str!("pcap.rs"),
            include_str!("services.rs"),
            include_str!("app.rs"),
            include_str!("main.rs"),
            include_str!("report.rs"),
        ]
        .concat();
        let mut ids: Vec<String> = src
            .split("with_check(\"")
            .skip(1)
            .filter_map(|r| r.split('"').next().map(str::to_string))
            .collect();
        ids.extend(
            src.split("check: \"")
                .skip(1)
                .filter_map(|r| r.split('"').next().map(str::to_string)),
        );
        for layer in [
            "System OpenSSL",
            "Homebrew OpenSSL",
            "System crypto policy",
            "HTTPS on this box",
            "nginx config",
            "Apache config",
            "SSH server",
            "SSH client",
            "curl outbound",
            "PHP outbound",
            "Node.js outbound",
            "Python outbound",
            "Ruby outbound",
            "Java",
            "cloudflared",
            "Tailscale",
            "PostgreSQL",
            "MySQL",
            "SQL Server",
            "NATS",
            "CockroachDB",
            "Redis",
            "SMTP",
            "RDP",
            "Windows Schannel",
            "tls x",
            "ssh x",
            "ingress x",
        ] {
            ids.push(check_for_layer(layer).to_string());
        }
        for id in ids.iter().filter(|i| !i.is_empty() && !i.contains('{')) {
            assert!(
                GLOSSARY.contains(&glossary_anchor(id)),
                "check {id} has no glossary entry"
            );
        }
    }
}
