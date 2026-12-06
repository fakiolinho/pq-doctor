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
    /// Which part of the host audit the row belongs to (`machine`,
    /// `outbound`, `services`, `developer-tools`, `outside`, `other`). Set
    /// for `scan` reports; empty (and left out of JSON) elsewhere.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub section: String,
    /// Every connection behind a `pcap` row (items group identical ones).
    /// Only in `--json`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connections: Vec<serde_json::Value>,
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
            section: String::new(),
            connections: Vec::new(),
        }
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
        | "freeswitch-sip" | "freeswitch-media" | "kamailio-sip" => Section::Machine,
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
    /// A command's own summary (`pcap`: who to fix).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<serde_json::Value>,
    pub findings: Vec<Finding>,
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
