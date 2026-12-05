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
}

impl Status {
    /// The word shown in the status column.
    pub fn word(self) -> &'static str {
        match self {
            Status::Pq => "post-quantum",
            Status::Partial => "partial",
            Status::NotPq => "not PQ",
            Status::Unknown => "unknown",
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
        }
    }

    pub fn with_check(mut self, check: impl Into<String>) -> Self {
        self.check = check.into();
        self
    }
}

/// The check id for the host audit's fixed row labels and `probe` labels.
/// Kubernetes rows set theirs explicitly.
pub fn check_for_layer(layer: &str) -> &'static str {
    const PREFIXES: &[(&str, &str)] = &[
        ("System OpenSSL", "system-openssl"),
        ("HTTPS on this box", "https-local"),
        ("nginx config", "nginx"),
        ("SSH server", "ssh-server"),
        ("SSH client", "ssh-client"),
        ("curl outbound", "outbound-curl"),
        ("PHP outbound", "outbound-php"),
        ("Node.js outbound", "outbound-node"),
        ("Python outbound", "outbound-python"),
        ("Ruby outbound", "outbound-ruby"),
        ("Java", "java"),
        ("cloudflared", "cloudflared"),
        ("Tailscale", "tailscale"),
        ("PostgreSQL", "postgres"),
        ("MySQL", "mysql"),
        ("Redis", "redis"),
        ("SMTP", "smtp"),
        ("tls ", "tls"),
        ("ssh ", "ssh"),
        ("postgres ", "postgres"),
        ("smtp ", "smtp"),
        ("redis ", "redis"),
        ("mysql ", "mysql"),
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
