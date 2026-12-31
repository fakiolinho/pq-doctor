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
    /// The JSON value: `pq`, `partial`, `not_pq`, `unknown` or `info`.
    pub const fn id(self) -> &'static str {
        match self {
            Status::Pq => "pq",
            Status::Partial => "partial",
            Status::NotPq => "not_pq",
            Status::Unknown => "unknown",
            Status::Info => "info",
        }
    }

    /// The label shown in the status column, the tally and the HTML
    /// report. Display only: JSON, CSV and SARIF levels keep the snake_case
    /// values (`pq`, `partial`, `not_pq`, ...).
    pub const fn word(self) -> &'static str {
        match self {
            Status::Pq => "PQ ready",
            Status::Partial => "partly ready",
            Status::NotPq => "not PQ ready",
            Status::Unknown => "unknown",
            Status::Info => "info",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// Stable id, unique within a report: `<check>:<slug>`. Set when the
    /// report is built ([`assign_ids`]); empty (and left out) before.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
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
    /// Which part of the host audit the row belongs to (`machine`,
    /// `outbound`, `services`, `developer-tools`, `outside`, `other`). Set
    /// for `scan` reports; empty (and left out of JSON) elsewhere.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub section: String,
    /// Every connection behind a `pcap` row (items group identical ones).
    /// Only in `--json`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connections: Vec<serde_json::Value>,
    /// `merge` only: the asset the row is about, in a fleet report. Empty
    /// (and left out of JSON) elsewhere.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub asset: String,
    /// True when the row came from a declared target (`--target` or a
    /// positional probe host).
    #[serde(default, skip_serializing_if = "is_false")]
    pub declared: bool,
    /// Terminal/HTML display detail when the JSON `detail` keeps the raw
    /// OS error. Never serialized.
    #[serde(skip)]
    pub row_detail: Option<String>,
    /// Gate reason code for a row that could not be tested: dns, refused,
    /// timeout, closed, reset, not_tls, tls_alert or other. Never serialized.
    #[serde(skip)]
    pub failure_reason: Option<String>,
    /// Short human reason for gate messages and plan titles. Never serialized.
    #[serde(skip)]
    pub failure_text: Option<String>,
    /// `--profile nist`: classical-tier status and dates from the vendored NIST catalog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nist: Option<serde_json::Value>,
}

fn is_false(v: &bool) -> bool {
    !*v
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
    /// `--profile cnsa2`: the group the server accepted when offered only
    /// pure MLKEM1024.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mlkem1024_key_exchange: Option<String>,
    /// `--profile cnsa2`: why that handshake failed (the server refused
    /// ML-KEM-1024, or it couldn't be tried).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mlkem1024_refused: Option<String>,
    /// `--profile cnsa2`: the group the server selected when offered
    /// ML-KEM-1024 first among other groups (it must be MLKEM1024).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mlkem1024_preferred: Option<String>,
    /// Pure ML-KEM-768 handshake (TLS 1.3, group MLKEM768 only): the group
    /// accepted when it completed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mlkem768_key_exchange: Option<String>,
    /// Why the pure ML-KEM-768 handshake failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mlkem768_refused: Option<String>,
    /// TLS 1.2-only handshake: the negotiated group when it completed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls12_key_exchange: Option<String>,
    /// Why the TLS 1.2-only handshake failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls12_refused: Option<String>,
    /// `--enumerate-groups`: one independent handshake per named group.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_probes: Vec<GroupProbe>,
    /// Handshake signature scheme.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<crate::cert::CertInfo>,
    /// Presented TLS certificate chain, leaf first (leaf + any intermediates
    /// the server sent). Never a trust-anchor lookup or revocation check.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chain: Vec<crate::cert::ChainCert>,
    /// Whether the presented chain's validity periods, issuer links,
    /// signatures and CA constraints hold. `None` when no chain was presented.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_valid: Option<bool>,
    /// Problems in the presented certificate chain.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chain_issues: Vec<String>,
    /// Whether the checked hostname matches the leaf certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname_matches: Option<bool>,
    /// TLS: whether the server sent a `CertificateRequest` (mutual TLS).
    /// No client certificate is sent by the probe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_auth_requested: Option<bool>,
    /// TLS: signature schemes the server accepts for client certificates
    /// (from the `CertificateRequest`), when it requested one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_auth_signatures: Vec<String>,
    /// SSH: key exchanges offered by the server.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_kex: Vec<String>,
    /// SSH: host key algorithms offered by the server.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_host_keys: Vec<String>,
    /// `cloud`: a managed certificate's metadata (protocol `x509`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_cert: Option<crate::cloud::CloudCert>,
    /// `keys`: public JSON Web Key metadata (never key material or private fields).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwk: Option<JwkInfo>,
    /// `keys`: a PEM public key's algorithm, size, curve and PQ flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<crate::cert::PublicKeyInfo>,
    /// `keys`: CRL metadata (protocol `x509-crl`; signature not verified).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crl: Option<crate::cert::CrlInfo>,
}

/// One independent TLS group probe (`--enumerate-groups`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupProbe {
    pub group: String,
    /// `accepted`, `refused` (a TLS alert) or `unknown` (timeout, reset, closed).
    pub result: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Public metadata of a JSON Web Key (RFC 7517), never key material (`n`,
/// `e`, `x`, `y`, `k`, `d`, ...) and never a private key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwkInfo {
    /// `kty`: RSA, EC, OKP, oct, AKP, ...
    pub kty: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(default, rename = "use", skip_serializing_if = "Option::is_none")]
    pub key_use: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_ops: Vec<String>,
}

impl JwkInfo {
    /// A human algorithm label from `kty`/`crv`/`alg` ("RSA", "EC P-256",
    /// "Ed25519", "ML-DSA-65", "oct").
    pub fn algorithm_label(&self) -> String {
        let alg = self.alg.as_deref().unwrap_or("");
        let alg_l = alg.to_ascii_lowercase();
        if alg_l.contains("ml-dsa")
            || alg_l.contains("ml_dsa")
            || alg_l.contains("mldsa")
            || alg_l.contains("ml-kem")
            || alg_l.contains("ml_kem")
            || alg_l.contains("slh")
        {
            return alg.to_string();
        }
        match self.kty.to_ascii_uppercase().as_str() {
            "RSA" => "RSA".into(),
            "EC" => self
                .crv
                .as_deref()
                .filter(|c| !c.is_empty())
                .map(|c| format!("EC {c}"))
                .unwrap_or_else(|| "EC".into()),
            "OKP" => self
                .crv
                .as_deref()
                .filter(|c| !c.is_empty())
                .unwrap_or("OKP")
                .to_string(),
            "OCT" => {
                if alg.is_empty() {
                    "oct".into()
                } else {
                    alg.to_string()
                }
            }
            "AKP" => {
                if alg.is_empty() {
                    "AKP".into()
                } else {
                    alg.to_string()
                }
            }
            _ => {
                if alg.is_empty() {
                    self.kty.clone()
                } else {
                    alg.to_string()
                }
            }
        }
    }
}

impl Evidence {
    /// Copy a presented certificate-chain report into this evidence.
    pub fn with_chain(mut self, chain: crate::cert::ChainReport) -> Self {
        self.chain = chain.chain;
        self.chain_valid = chain.chain_valid;
        self.chain_issues = chain.chain_issues;
        self.hostname_matches = chain.hostname_matches;
        self
    }

    /// Copy client-certificate request (mTLS) evidence: `None` when the probe
    /// could not observe it (e.g. QUIC), `Some(None)` when no client
    /// certificate was requested, `Some(Some(schemes))` when one was.
    pub fn with_client_auth(mut self, schemes: Option<Option<&[String]>>) -> Self {
        if let Some(s) = schemes {
            self.client_auth_requested = Some(s.is_some());
            self.client_auth_signatures = s.map(|v| v.to_vec()).unwrap_or_default();
        }
        self
    }
}

impl Finding {
    pub fn new(layer: impl Into<String>, status: Status, detail: impl Into<String>) -> Self {
        let layer = layer.into();
        let check = check_for_layer(&layer).to_string();
        Finding {
            id: String::new(),
            layer,
            status,
            detail: detail.into(),
            check,
            fix: None,
            evidence: None,
            items: Vec::new(),
            section: String::new(),
            connections: Vec::new(),
            asset: String::new(),
            declared: false,
            row_detail: None,
            failure_reason: None,
            failure_text: None,
            nist: None,
        }
    }

    /// Text for terminal and other human-readable output: the simplified
    /// row detail when set, else `detail`.
    pub fn display_detail(&self) -> &str {
        self.row_detail.as_deref().unwrap_or(&self.detail)
    }

    /// The verdict comes from a version number, not from a handshake.
    pub fn inferred(&self) -> bool {
        is_inferred(&self.detail)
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

/// Detail text that marks its verdict as inferred from a version.
pub fn is_inferred(detail: &str) -> bool {
    detail.contains("(inferred)")
}

/// The parts of the host audit, in the order the table shows them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Section {
    /// TLS libraries, crypto policy and the servers this box runs.
    Machine,
    /// Connections this machine makes: curl, runtimes, brew, git, Java.
    Outbound,
    /// Databases, brokers, mail and every other listening service.
    Services,
    /// Installed versions, Go CLIs, browsers, OS TLS, VPNs, tunnels, keys.
    DeveloperTools,
    /// `--domain`: the box as clients on the internet see it.
    Outside,
    /// Anything not mapped above.
    Other,
}

impl Section {
    pub const ALL: [Section; 6] = [
        Section::Machine,
        Section::Outbound,
        Section::Services,
        Section::DeveloperTools,
        Section::Outside,
        Section::Other,
    ];

    /// The heading in the table.
    pub fn title(self) -> &'static str {
        match self {
            Section::Machine => "This machine",
            Section::Outbound => "Outbound",
            Section::Services => "Databases and services",
            Section::DeveloperTools => "Developer tools",
            Section::Outside => "Outside",
            Section::Other => "Other",
        }
    }

    /// The `section` value in JSON.
    pub fn id(self) -> &'static str {
        match self {
            Section::Machine => "machine",
            Section::Outbound => "outbound",
            Section::Services => "services",
            Section::DeveloperTools => "developer-tools",
            Section::Outside => "outside",
            Section::Other => "other",
        }
    }

    /// How much a classical row here matters, for the verdict's "fix
    /// first" list: what serves others before what this machine fetches.
    fn weight(self) -> u8 {
        match self {
            Section::Machine => 0,
            Section::Services => 1,
            Section::Outside => 2,
            Section::Outbound => 3,
            Section::DeveloperTools => 4,
            Section::Other => 5,
        }
    }
}

/// The section a host-audit row belongs to, from its check id (and, for
/// `--domain` rows, its label).
pub fn section_for(f: &Finding) -> Section {
    let c = f.check.as_str();
    if f.layer.starts_with("outside ") || c == "inside-outside" {
        return Section::Outside;
    }
    if c.starts_with("outbound-") || c == "ssh-client" || c == "java" {
        return Section::Outbound;
    }
    if c.starts_with("versions-") {
        return Section::DeveloperTools;
    }
    if c.starts_with("maybe-tls") {
        return Section::Services;
    }
    match c {
        // Schannel covers the box's TLS; PowerShell's row is its outbound.
        "schannel" if f.layer.contains("outbound") => Section::Outbound,
        "system-openssl" | "homebrew-openssl" | "crypto-policy" | "https-local" | "nginx"
        | "apache" | "ssh-server" | "rdp" | "schannel" | "asterisk-sip" | "asterisk-media"
        | "freeswitch-sip" | "freeswitch-media" | "kamailio-sip" | "strongswan" | "libreswan"
        | "wireguard" => Section::Machine,
        "postgres" | "mysql" | "mssql" | "oracle" | "cockroachdb" | "yugabytedb" | "nats"
        | "redis" | "smtp" | "services" => Section::Services,
        "go-cli" | "browser" | "macos-tls" | "vpn" | "ssh-keys" | "docker-hint" | "cloudflared"
        | "tailscale" => Section::DeveloperTools,
        _ => Section::Other,
    }
}

/// Sort weight inside a section: classical first, then partial and
/// unknown, then post-quantum, then notes.
pub fn status_rank(s: Status) -> u8 {
    match s {
        Status::NotPq => 0,
        Status::Partial | Status::Unknown => 1,
        Status::Pq => 2,
        Status::Info => 3,
    }
}

/// The rows by section (in [`Section::ALL`] order, empty ones left out),
/// each section sorted by [`status_rank`], scan order kept for ties.
pub fn grouped(findings: &[Finding]) -> Vec<(Section, Vec<&Finding>)> {
    Section::ALL
        .iter()
        .filter_map(|s| {
            let mut rows: Vec<&Finding> =
                findings.iter().filter(|f| section_for(f) == *s).collect();
            rows.sort_by_key(|f| status_rank(f.status));
            (!rows.is_empty()).then_some((*s, rows))
        })
        .collect()
}

/// Rows that need action (not PQ, then partial), most important first:
/// servers before clients, scan order otherwise.
pub fn needs_action(findings: &[Finding], by_section: bool) -> Vec<&Finding> {
    let mut v: Vec<&Finding> = findings
        .iter()
        .filter(|f| matches!(f.status, Status::NotPq | Status::Partial))
        .collect();
    v.sort_by_key(|f| {
        (
            status_rank(f.status),
            if by_section {
                section_for(f).weight()
            } else {
                0
            },
        )
    });
    v
}

/// Fill in `section` for a `scan` report.
pub fn assign_sections(findings: &mut [Finding]) {
    for f in findings {
        f.section = section_for(f).id().to_string();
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
    "ike",
    "strongswan",
    "libreswan",
    "wireguard",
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
    "image",
    "aws-elb-policy",
    "mesh",
    "aws-cloudfront",
    "aws-apigw-policy",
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
    "gcp-ssl-policy",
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
    "azure-appgw-policy",
    "azure-afd-tls",
    "azure-appservice-tls",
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
    "cloud-cert",
    "tls-signature",
    "ssh-host-key",
    "x509-cert",
    "ssh-key",
    "ssh-cert",
    "jwk-key",
    "pem-key",
    "private-key",
    "keystore",
    "keystore-private-key",
    "code",
];

/// The glossary anchor for a check (several checks share one entry).
pub fn glossary_anchor(check: &str) -> &str {
    if check.starts_with("code-") {
        "code"
    } else if check.starts_with("outbound-") {
        "outbound"
    } else if check.starts_with("versions-") {
        "versions"
    } else if check.starts_with("mesh-") {
        "mesh"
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
        ("npm outbound", "outbound-npm"),
        ("Yarn outbound", "outbound-yarn"),
        ("pnpm outbound", "outbound-pnpm"),
        ("Bun outbound", "outbound-bun"),
        ("Deno outbound", "outbound-deno"),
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
        ("ike ", "ike"),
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

/// How much of what was judged is post-quantum: a plain count, never a
/// weighted score. Only rows with a verdict count (post-quantum, partial,
/// not PQ); unknown and info rows are outside the denominator, and partial
/// counts as not yet post-quantum. `percent` is rounded down (99.6% is 99%,
/// never 100%) and is `None` when nothing was judged.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    pub pq: u64,
    pub partial: u64,
    pub not_pq: u64,
    pub unknown: u64,
    pub total: u64,
    pub percent: Option<u8>,
}

impl Coverage {
    pub fn new(pq: u64, partial: u64, not_pq: u64, unknown: u64) -> Self {
        let total = pq + partial + not_pq;
        let percent = (total > 0).then(|| (pq * 100 / total) as u8);
        Coverage {
            pq,
            partial,
            not_pq,
            unknown,
            total,
            percent,
        }
    }

    /// Coverage over a command's rows.
    pub fn of(findings: &[Finding]) -> Self {
        let count = |s: Status| findings.iter().filter(|f| f.status == s).count() as u64;
        Coverage::new(
            count(Status::Pq),
            count(Status::Partial),
            count(Status::NotPq),
            count(Status::Unknown),
        )
    }

    /// "17 of 31 judged rows PQ ready (54%)", or None when nothing was
    /// judged. `unit` is the plural noun: "layers", or "connections" for
    /// `logs`.
    pub fn line(&self, unit: &str) -> Option<String> {
        let p = self.percent?;
        let unit = if self.total == 1 {
            unit.strip_suffix('s').unwrap_or(unit)
        } else {
            unit
        };
        Some(format!(
            "{} of {} {unit} {} ({p}%)",
            self.pq,
            self.total,
            Status::Pq.word()
        ))
    }

    /// `--min-coverage`: below the threshold? Nothing judged is not below;
    /// the caller handles that case (exit 3).
    pub fn below(&self, min: u8) -> bool {
        self.percent.is_some_and(|p| p < min)
    }
}

/// The version of the report's JSON shape (`docs/reference/report.schema.json`).
/// Additive changes bump the minor, breaking ones the major.
pub const SCHEMA_VERSION: &str = "1.16";

/// Rows by status: every row, info included.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub pq: u64,
    pub partial: u64,
    pub not_pq: u64,
    pub unknown: u64,
    pub info: u64,
    pub total: u64,
}

impl Counts {
    pub fn of(findings: &[Finding]) -> Self {
        let count = |s: Status| findings.iter().filter(|f| f.status == s).count() as u64;
        Counts {
            pq: count(Status::Pq),
            partial: count(Status::Partial),
            not_pq: count(Status::NotPq),
            unknown: count(Status::Unknown),
            info: count(Status::Info),
            total: findings.len() as u64,
        }
    }
}

/// One declared target that could not be tested, for the report's `gate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateUnreachable {
    pub target: String,
    pub reason: String,
    pub detail: String,
}

/// The gate decision in JSON, Markdown, GitHub summaries and SARIF.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gate {
    pub flags: Vec<String>,
    pub result: String,
    pub exit_code: u8,
    pub min_coverage: Option<u8>,
    pub unreachable: Vec<GateUnreachable>,
    pub allowed_unreachable: bool,
    pub partly_ready_rows: u64,
    pub failed_rows: Vec<String>,
    /// `--profile nist`: rows with a component disallowed for new use.
    #[serde(default)]
    pub nist_disallowed_rows: Vec<String>,
    /// Why the gate failed: "post_quantum" and/or "nist_disallowed".
    #[serde(default)]
    pub reasons: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub schema_version: &'static str,
    pub tool: &'static str,
    pub version: &'static str,
    pub generated_at_unix: u64,
    pub scope: String,
    /// What PQ ready means in this report: `pq` (any ML-KEM) or `cnsa2`
    /// (CNSA 2.0: ML-KEM-1024 only). A fleet whose reports differ is
    /// `mixed`.
    pub profile: String,
    /// The machine pq-doctor ran on (for `probe`, `k8s` and `docker`
    /// too: not the targets).
    #[serde(flatten)]
    pub identity: crate::identity::Identity,
    /// Rows by status.
    pub counts: Counts,
    /// What share of the judged rows is post-quantum (connections, for
    /// `logs`).
    pub coverage: Coverage,
    /// A command's own summary (`pcap`: who to fix).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<serde_json::Value>,
    /// The gate decision, when a gate flag (`--strict`, `--strict-partial`
    /// or `--min-coverage`) was used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gate: Option<Gate>,
    pub findings: Vec<Finding>,
    /// Classical public-key algorithms the rows show in use (left out when
    /// none do).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exposure: Option<crate::exposure::Exposure>,
    /// Every host outside this machine the run contacted, and why (left
    /// out when nothing was).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub contacted: Vec<crate::net::Contact>,
    /// `--profile nist`: the catalog used for the tier fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nist_catalog: Option<serde_json::Value>,
    /// `--profile nist`: the date the tiers were judged for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nist: Option<serde_json::Value>,
}

impl Report {
    /// A report: ids assigned, rows counted. `coverage` is the command's
    /// own (`logs` counts connections); `generated_at_unix` is now.
    pub fn new(
        scope: &str,
        mut findings: Vec<Finding>,
        coverage: Coverage,
        summary: Option<serde_json::Value>,
        identity: crate::identity::Identity,
        generated_at_unix: u64,
    ) -> Report {
        assign_ids(&mut findings);
        Report {
            schema_version: SCHEMA_VERSION,
            tool: "pq-doctor",
            version: env!("CARGO_PKG_VERSION"),
            generated_at_unix,
            scope: scope.to_string(),
            profile: crate::profile::current().id().to_string(),
            identity,
            counts: Counts::of(&findings),
            coverage,
            summary,
            gate: None,
            exposure: crate::exposure::build(&findings),
            findings,
            contacted: Vec::new(),
            nist_catalog: (crate::profile::current() == crate::profile::Profile::Nist)
                .then(crate::nist::catalog_metadata),
            nist: (crate::profile::current() == crate::profile::Profile::Nist)
                .then(|| serde_json::json!({ "as_of": crate::nist::current_as_of() })),
        }
    }
}

/// Give every row its id: `<check>:<slug>`, unique in the report. A slug
/// that is already taken gets `-2`, `-3`, ... in row order.
pub fn assign_ids(findings: &mut [Finding]) {
    let mut seen = std::collections::HashSet::new();
    for f in findings {
        let check = if f.check.is_empty() {
            check_for_layer(&f.layer)
        } else {
            f.check.as_str()
        };
        let base = format!("{check}:{}", layer_slug(&f.layer, check));
        let mut id = base.clone();
        let mut n = 2;
        while !seen.insert(id.clone()) {
            id = format!("{base}-{n}");
            n += 1;
        }
        f.id = id;
    }
}

/// A row about an endpoint: `<protocol> <host>:<port>` (`probe`, `k8s`,
/// `pcap`, `--domain`), where the endpoint is the identity and its port
/// stays in the id.
fn is_endpoint(layer: &str) -> bool {
    let mut words = layer.split_whitespace();
    let (Some(proto), Some(target)) = (words.next(), words.next()) else {
        return false;
    };
    proto
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && target.rsplit_once(':').is_some_and(|(h, p)| {
            !h.is_empty() && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())
        })
}

/// A word that is a version: `3.0.13`, `v1.2`, `120.0.6099.0`, `1.22rc1`, `27`
/// (not `3DES`).
fn is_version(w: &str) -> bool {
    let w = w.strip_prefix(['v', 'V']).unwrap_or(w);
    w.starts_with(|c: char| c.is_ascii_digit())
        && (w.contains('.') || w.bytes().all(|b| b.is_ascii_digit()))
        && w.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
}

/// The part of a row's id after the check: the layer, lower-cased, with
/// what changes between runs on the same machine left out (local ports,
/// pids, paths, versions). Endpoints keep host and port, without a
/// leading protocol word that repeats the check.
pub fn layer_slug(layer: &str, check: &str) -> String {
    let mut words: Vec<String> = Vec::new();
    if is_endpoint(layer) {
        let short = check.rsplit(':').next().unwrap_or(check);
        for (i, w) in layer.split_whitespace().enumerate() {
            if i == 0 && (w.eq_ignore_ascii_case(check) || w.eq_ignore_ascii_case(short)) {
                continue;
            }
            words.push(w.to_string());
        }
    } else {
        let spaced = layer.replace("://", " ");
        let mut skip_pid = false;
        for w in spaced.split_whitespace() {
            let bare = w.trim_matches(|c: char| "()[]{},;".contains(c));
            let lower = bare.to_ascii_lowercase();
            if skip_pid && bare.bytes().all(|b| b.is_ascii_digit()) && !bare.is_empty() {
                skip_pid = false;
                continue;
            }
            skip_pid = false;
            if lower == "pid" {
                skip_pid = true;
                continue;
            }
            if lower.starts_with("pid=") || lower.starts_with("pid:") {
                continue;
            }
            // Paths: /usr/lib/x, ~/.ssh, ./x, C:\x.
            if bare.starts_with(['/', '~']) || bare.starts_with("./") || bare.contains('\\') {
                continue;
            }
            // Ports: ":5432", "(:443)", ":9000,:9003", "+6".
            let no_ports = strip_ports(bare);
            if no_ports.chars().all(|c| !c.is_ascii_alphanumeric()) {
                continue;
            }
            if is_version(&no_ports) {
                continue;
            }
            words.push(no_ports);
        }
    }
    slugify(&words.join(" "))
}

/// Remove `:<digits>` runs and `+<digits>` words.
fn strip_ports(w: &str) -> String {
    if w.starts_with('+') && w[1..].bytes().all(|b| b.is_ascii_digit()) {
        return String::new();
    }
    let mut out = String::new();
    let mut chars = w.chars().peekable();
    while let Some(c) = chars.next() {
        if c == ':' && chars.peek().is_some_and(char::is_ascii_digit) {
            while chars.peek().is_some_and(char::is_ascii_digit) {
                chars.next();
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// Lower-case `a-z 0-9 .`, anything else one `-`, no `-` or `.` at the ends.
fn slugify(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars().flat_map(char::to_lowercase) {
        if c.is_ascii_alphanumeric() || c == '.' {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let out = out.trim_matches(['-', '.']).to_string();
    if out.is_empty() {
        "row".into()
    } else {
        out
    }
}

#[cfg(test)]
mod id_tests {
    use super::*;

    fn ids(fs: &[Finding]) -> Vec<String> {
        let mut fs = fs.to_vec();
        assign_ids(&mut fs);
        fs.into_iter().map(|f| f.id).collect()
    }

    fn row(layer: &str) -> Finding {
        Finding::new(layer, Status::Pq, "")
    }

    #[test]
    fn ids_name_the_check_and_the_layer() {
        let fs = [
            row("curl outbound"),
            row("git over HTTPS").with_check("outbound-curl"),
            row("nvm downloads").with_check("outbound-curl"),
            row("tls db.internal:443"),
            row("postgres db.internal:5432"),
            row("ssh git.example.com:22"),
            row("kafka broker:9093").with_check("maybe-tls:kafka"),
            row("svc shop/db:5432").with_check("postgres"),
            row("tls api.example.com:443").with_check("pcap"),
            row("tls fe80::2 (dynamic ports)").with_check("pcap"),
            row("PostgreSQL (:5432)"),
            row("SSH server (:22)"),
            row("phpstorm :9000 (JVM)").with_check("services"),
            row("Listening services").with_check("services"),
            row("SSH keys (~/.ssh)").with_check("ssh-keys"),
            row("Cronet 120.0.6099.0").with_check("app"),
            row("Go 1.22.3 (in libgojni.so)").with_check("app"),
            row("outside https://shop.example.com"),
            row("shop.example.com: inside vs outside").with_check("inside-outside"),
            row("jl-redis · Redis (:6379)").with_check("redis"),
            row("worker (pid 4242) :8443").with_check("services"),
        ];
        assert_eq!(
            ids(&fs),
            [
                "outbound-curl:curl-outbound",
                "outbound-curl:git-over-https",
                "outbound-curl:nvm-downloads",
                "tls:db.internal-443",
                "postgres:db.internal-5432",
                "ssh:git.example.com-22",
                "maybe-tls:kafka:broker-9093",
                "postgres:svc-shop-db-5432",
                "pcap:tls-api.example.com-443",
                "pcap:tls-fe80-2-dynamic-ports",
                "postgres:postgresql",
                "ssh-server:ssh-server",
                "services:phpstorm-jvm",
                "services:listening-services",
                "ssh-keys:ssh-keys",
                "app:cronet",
                "app:go-in-libgojni.so",
                "tls:outside-https-shop.example.com",
                "inside-outside:shop.example.com-inside-vs-outside",
                "redis:jl-redis-redis",
                "services:worker",
            ]
        );
    }

    #[test]
    fn ids_stay_the_same_when_ports_pids_and_versions_change() {
        let run1 = [
            row("phpstorm :9000 (JVM)").with_check("services"),
            row("SSH server (:22)"),
            row("worker (pid 4242) :8443").with_check("services"),
            row("Cronet 120.0.6099.0").with_check("app"),
            row("Node.js versions installed").with_check("versions-node"),
        ];
        let run2 = [
            row("phpstorm :9003 (JVM)").with_check("services"),
            row("SSH server (:2222)"),
            row("worker (pid 977) :9443").with_check("services"),
            row("Cronet 121.0.6167.2").with_check("app"),
            row("Node.js versions installed").with_check("versions-node"),
        ];
        assert_eq!(ids(&run1), ids(&run2));
    }

    #[test]
    fn ids_are_unique_and_deterministic() {
        let fs = [
            row("phpstorm :9000 (JVM)").with_check("services"),
            row("phpstorm :9003 (JVM)").with_check("services"),
            row("phpstorm :9100 (JVM)").with_check("services"),
            row(""),
            row("::"),
            row("services:phpstorm-jvm-2").with_check("services"),
        ];
        let got = ids(&fs);
        assert_eq!(
            got[..5],
            [
                "services:phpstorm-jvm",
                "services:phpstorm-jvm-2",
                "services:phpstorm-jvm-3",
                "tls:row",
                "tls:row-2",
            ]
        );
        let set: std::collections::HashSet<&String> = got.iter().collect();
        assert_eq!(set.len(), got.len(), "{got:?}");
        assert_eq!(got, ids(&fs));
    }

    #[test]
    fn report_counts_every_status() {
        let fs = vec![
            row("a"),
            Finding::new("b", Status::NotPq, ""),
            Finding::new("c", Status::Info, ""),
        ];
        let r = Report::new(
            "probe",
            fs.clone(),
            Coverage::of(&fs),
            None,
            Default::default(),
            0,
        );
        assert_eq!(
            r.counts,
            Counts {
                pq: 1,
                partial: 0,
                not_pq: 1,
                unknown: 0,
                info: 1,
                total: 3
            }
        );
        assert!(r.findings.iter().all(|f| !f.id.is_empty()));
        assert_eq!(r.schema_version, "1.16");
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    #[test]
    fn counts_only_rows_with_a_verdict() {
        let fs = vec![
            Finding::new("a", Status::Pq, ""),
            Finding::new("b", Status::Pq, ""),
            Finding::new("c", Status::Partial, ""),
            Finding::new("d", Status::NotPq, ""),
            Finding::new("e", Status::Unknown, ""),
            Finding::new("f", Status::Info, ""),
            Finding::new("g", Status::Info, ""),
        ];
        let c = Coverage::of(&fs);
        assert_eq!(
            c,
            Coverage {
                pq: 2,
                partial: 1,
                not_pq: 1,
                unknown: 1,
                total: 4,
                percent: Some(50),
            }
        );
        assert_eq!(c.line("rows").unwrap(), "2 of 4 rows PQ ready (50%)");
    }

    #[test]
    fn partial_is_not_yet_post_quantum() {
        let c = Coverage::new(1, 1, 0, 0);
        assert_eq!(c.percent, Some(50));
        assert!(c.below(51) && !c.below(50));
    }

    #[test]
    fn rounds_down_never_up() {
        // 249 of 250 is 99.6%: 99, not 100.
        assert_eq!(Coverage::new(249, 0, 1, 0).percent, Some(99));
        assert_eq!(Coverage::new(2, 0, 1, 0).percent, Some(66));
        assert_eq!(Coverage::new(1, 0, 2, 0).percent, Some(33));
        assert_eq!(Coverage::new(0, 0, 1, 0).percent, Some(0));
        assert_eq!(Coverage::new(3, 0, 0, 0).percent, Some(100));
        assert!(Coverage::new(249, 0, 1, 0).below(100));
    }

    #[test]
    fn nothing_judged_has_no_percent() {
        let c = Coverage::of(&[Finding::new("x", Status::Info, "")]);
        assert_eq!((c.total, c.percent), (0, None));
        assert_eq!(c.line("layers"), None);
        assert!(!c.below(100));
        assert_eq!(Coverage::of(&[]).percent, None);
        let json = serde_json::to_value(c).unwrap();
        assert!(json["percent"].is_null(), "{json}");
    }

    #[test]
    fn one_row_is_singular() {
        assert_eq!(
            Coverage::new(1, 0, 0, 0).line("rows").unwrap(),
            "1 of 1 row PQ ready (100%)"
        );
    }
}

#[cfg(test)]
mod section_tests {
    use super::*;

    fn row(layer: &str, status: Status) -> Finding {
        Finding::new(layer, status, "")
    }

    #[test]
    fn rows_land_in_their_sections() {
        let cases = [
            (row("System OpenSSL", Status::Pq), Section::Machine),
            (row("nginx config", Status::Pq), Section::Machine),
            (row("SSH server (:22)", Status::Pq), Section::Machine),
            (
                row("Windows Schannel", Status::Pq).with_check("schannel"),
                Section::Machine,
            ),
            (
                row("PowerShell outbound (Schannel)", Status::Pq).with_check("schannel"),
                Section::Outbound,
            ),
            (row("curl outbound", Status::Pq), Section::Outbound),
            (row("SSH client (outbound)", Status::Pq), Section::Outbound),
            (row("Java", Status::Pq), Section::Outbound),
            (
                row("git over HTTPS", Status::Pq).with_check("outbound-curl"),
                Section::Outbound,
            ),
            (row("PostgreSQL (:5432)", Status::Pq), Section::Services),
            (
                row("Vault (:8200)", Status::Pq).with_check("maybe-tls:vault"),
                Section::Services,
            ),
            (
                row("Listening services", Status::Pq).with_check("services"),
                Section::Services,
            ),
            (
                row("Node.js versions installed", Status::Pq).with_check("versions-node"),
                Section::DeveloperTools,
            ),
            (
                row("gh (Go CLI)", Status::Pq).with_check("go-cli"),
                Section::DeveloperTools,
            ),
            (row("Tailscale", Status::Pq), Section::DeveloperTools),
            (
                row("outside https://example.com", Status::Pq),
                Section::Outside,
            ),
            (
                row("example.com: inside vs outside", Status::Pq).with_check("inside-outside"),
                Section::Outside,
            ),
            (
                row("something new", Status::Pq).with_check(String::from("new-check")),
                Section::Other,
            ),
        ];
        for (f, want) in cases {
            assert_eq!(section_for(&f), want, "{}", f.layer);
        }
    }

    #[test]
    fn grouped_puts_red_first_and_keeps_scan_order() {
        let fs = vec![
            row("curl outbound", Status::Pq),
            row("System OpenSSL", Status::Pq),
            row("PHP outbound", Status::Info),
            row("Node.js outbound", Status::NotPq),
            row("nginx config", Status::Unknown),
            row("Python outbound", Status::Partial),
            row("Ruby outbound", Status::NotPq),
            row("Apache config", Status::NotPq),
        ];
        let g = grouped(&fs);
        let names = |i: usize| -> Vec<&str> { g[i].1.iter().map(|f| f.layer.as_str()).collect() };
        assert_eq!(g.len(), 2);
        assert_eq!(g[0].0, Section::Machine);
        assert_eq!(
            names(0),
            ["Apache config", "nginx config", "System OpenSSL"]
        );
        assert_eq!(g[1].0, Section::Outbound);
        assert_eq!(
            names(1),
            [
                "Node.js outbound",
                "Ruby outbound",
                "Python outbound",
                "curl outbound",
                "PHP outbound"
            ]
        );
    }

    #[test]
    fn needs_action_puts_servers_first() {
        let fs = vec![
            row("curl outbound", Status::NotPq),
            row("Tailscale", Status::Partial),
            row("Redis (:6379)", Status::NotPq),
            row("System OpenSSL", Status::NotPq),
            row("Homebrew OpenSSL", Status::Pq),
        ];
        let v: Vec<&str> = needs_action(&fs, true)
            .iter()
            .map(|f| f.layer.as_str())
            .collect();
        assert_eq!(
            v,
            [
                "System OpenSSL",
                "Redis (:6379)",
                "curl outbound",
                "Tailscale"
            ]
        );
        let flat: Vec<&str> = needs_action(&fs, false)
            .iter()
            .map(|f| f.layer.as_str())
            .collect();
        assert_eq!(
            flat,
            [
                "curl outbound",
                "Redis (:6379)",
                "System OpenSSL",
                "Tailscale"
            ]
        );
    }

    #[test]
    fn sections_are_in_json() {
        let mut fs = vec![
            row("System OpenSSL", Status::Pq),
            row("probe x", Status::Pq),
        ];
        let plain = serde_json::to_string(&fs[0]).unwrap();
        assert!(!plain.contains("section"), "{plain}");
        assign_sections(&mut fs);
        assert_eq!(fs[0].section, "machine");
        let json = serde_json::to_string(&fs[0]).unwrap();
        assert!(json.contains("\"section\":\"machine\""), "{json}");
    }
}

#[cfg(test)]
mod glossary_tests {
    use super::*;

    /// Every check id the code produces (format! ids, like
    /// `maybe-tls:{name}`, left out: their families are listed).
    fn emitted_check_ids() -> Vec<String> {
        let src = [
            include_str!("host.rs"),
            include_str!("apache.rs"),
            include_str!("workstation.rs"),
            include_str!("telephony.rs"),
            include_str!("vpn.rs"),
            include_str!("windows.rs"),
            include_str!("docker.rs"),
            include_str!("outside.rs"),
            include_str!("k8s.rs"),
            include_str!("logs.rs"),
            include_str!("pcap.rs"),
            include_str!("services.rs"),
            include_str!("app.rs"),
            include_str!("image.rs"),
            include_str!("ecs.rs"),
            include_str!("cloud/mod.rs"),
            include_str!("cloud/aws.rs"),
            include_str!("cloud/gcp.rs"),
            include_str!("cloud/azure.rs"),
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
            "ike x",
            "ingress x",
        ] {
            ids.push(check_for_layer(layer).to_string());
        }
        ids.retain(|i| !i.is_empty() && !i.contains('{'));
        ids.sort();
        ids.dedup();
        ids
    }

    #[test]
    fn every_check_is_in_the_json_reference() {
        let doc = include_str!("../docs/reference/json.md");
        for id in emitted_check_ids() {
            let listed = doc.contains(&format!("`{id}`"))
                || (id.starts_with("maybe-tls:") && doc.contains("`maybe-tls:<service>`"));
            assert!(listed, "docs/reference/json.md doesn't list check `{id}`");
        }
    }

    #[test]
    fn every_check_has_a_glossary_entry() {
        let doc = include_str!("../docs/reference/findings.md");
        for a in GLOSSARY {
            assert!(
                doc.contains(&format!("{{#{a}}}")),
                "docs/reference/findings.md has no {{#{a}}}"
            );
        }
        for id in emitted_check_ids() {
            assert!(
                GLOSSARY.contains(&glossary_anchor(&id)),
                "check {id} has no glossary entry"
            );
        }
    }
}
