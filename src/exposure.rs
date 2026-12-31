//! Classical public-key exposure: where the rows show ECDH, finite-field
//! DH, RSA, ECDSA, EdDSA or DSA in use, counted per algorithm, with the
//! rows that use each.
//!
//! It is an inventory, built from the evidence the rows already carry (the
//! same evidence the CBOM is built from, so the two agree), and makes no
//! claim about which algorithms are weakened. It points to the 2 December
//! 2026 ONCD/NSA/CISA joint statement, which names none.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::report::{Evidence, Finding};

/// The joint statement the summary points to (ONCD, NSA and CISA,
/// 2 December 2026).
pub const STATEMENT_URL: &str = "https://www.whitehouse.gov/briefings-statements/2026/12/joint-statement-on-recent-advances-in-cryptographic-and-cybersecurity-capabilities/";

/// The NIST timelines guide linked from the exposure section under --profile nist.
pub const NIST_TIMELINES_URL: &str =
    "https://fakiolinho.github.io/pq-doctor/guides/nist-timelines/";

/// The note the summary carries: what it is and what it is not.
pub const NOTE: &str = "An inventory of the classical public-key algorithms these rows show in use. It makes no claim about which algorithms are weakened.";

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Exposure {
    /// What this is (and is not).
    pub note: String,
    /// The ONCD/NSA/CISA joint statement of 2 December 2026.
    pub statement: String,
    /// Key exchange where only a classical group or method is used (no
    /// ML-KEM accepted): TLS groups, SSH key exchange methods.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_exchange: Vec<Use>,
    /// Classical signatures: certificate keys and signatures, handshake
    /// signature schemes, SSH host keys.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<Use>,
    /// The certificates behind those, with key and expiry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certificates: Vec<Cert>,
    /// `--profile nist`: the NIST timelines guide for context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nist_timelines: Option<String>,
    /// `--profile nist`: the catalog dataset version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nist_catalog_version: Option<String>,
}

/// One algorithm and the rows that use it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Use {
    /// ECDH, X25519, X448, FFDH; RSA, ECDSA, EdDSA, DSA.
    pub family: String,
    /// The name as the evidence (and the CBOM) gives it.
    pub algorithm: String,
    /// certificate key, certificate signature, handshake signature, SSH
    /// host key; key exchange rows leave it out.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role: String,
    /// Rows using it.
    pub count: u64,
    /// Their ids.
    pub rows: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cert {
    pub subject: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub issuer: String,
    /// leaf, intermediate or root (by position and basicConstraints).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role: String,
    /// "RSA-2048", "EC P-256", "Ed25519".
    pub key: String,
    pub family: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_algorithm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after_unix: Option<i64>,
    /// SHA-256 fingerprint, or `<provider>:<id>` for a cloud certificate
    /// without one.
    pub id: String,
    pub rows: Vec<String>,
}

/// The family of a classical key exchange name; `None` for a
/// post-quantum one or a name that isn't a key exchange.
pub fn kex_family(name: &str) -> Option<&'static str> {
    let n = name.to_ascii_lowercase();
    if crate::tls::is_pq_group(name) || n.contains("sntrup") || n.contains("mlkem") {
        return None;
    }
    if n.starts_with("ext-info") || n.starts_with("kex-strict") {
        return None;
    }
    Some(if n.contains("25519") {
        "X25519"
    } else if n.contains("448") {
        "X448"
    } else if n.contains("ffdhe") || n.contains("diffie-hellman") || n.starts_with("dh") {
        "FFDH"
    } else if n.contains("secp")
        || n.contains("nistp")
        || n.contains("ecdh")
        || n.contains("p-256")
        || n.contains("p-384")
        || n.contains("p-521")
        || n.contains("brainpool")
    {
        "ECDH"
    } else {
        return None;
    })
}

/// The family of a classical signature or key name; `None` for a
/// post-quantum one or one pq-doctor doesn't know.
pub fn sig_family(name: &str) -> Option<&'static str> {
    let n = name.to_ascii_lowercase();
    if crate::cert::is_pq_signature(name) || n.contains("mldsa") || n.contains("slh") {
        return None;
    }
    Some(
        if n.contains("ed25519") || n.contains("ed448") || n.contains("eddsa") {
            "EdDSA"
        } else if n.contains("ecdsa") || n.starts_with("ec ") || n == "ec" {
            "ECDSA"
        } else if n.contains("rsa") {
            "RSA"
        } else if n.contains("dss") || n.contains("dsa") {
            "DSA"
        } else {
            return None;
        },
    )
}

/// Whether a row's evidence shows only classical key exchange: what it
/// negotiated (TLS) or offers (SSH), with no ML-KEM accepted.
fn classical_kex(e: &Evidence) -> Vec<String> {
    if e.protocol == "ssh" {
        let real: Vec<&String> = e
            .ssh_kex
            .iter()
            .filter(|k| !k.starts_with("ext-info") && !k.starts_with("kex-strict"))
            .collect();
        if real.is_empty() || real.iter().any(|k| kex_family(k).is_none()) {
            return Vec::new();
        }
        return real.into_iter().cloned().collect();
    }
    if e.pq_key_exchange.is_some()
        || e.mlkem768_key_exchange.is_some()
        || e.mlkem1024_key_exchange.is_some()
    {
        return Vec::new();
    }
    e.key_exchange
        .iter()
        .filter(|k| kex_family(k).is_some())
        .cloned()
        .collect()
}

#[derive(Default)]
struct Tally {
    // (family, algorithm, role) -> row ids, in row order.
    map: BTreeMap<(String, String, String), Vec<String>>,
}

impl Tally {
    fn add(&mut self, family: &str, alg: &str, role: &str, row: &str) {
        let rows = self
            .map
            .entry((family.to_string(), alg.to_string(), role.to_string()))
            .or_default();
        if !rows.iter().any(|r| r == row) {
            rows.push(row.to_string());
        }
    }

    fn uses(self) -> Vec<Use> {
        let mut v: Vec<Use> = self
            .map
            .into_iter()
            .map(|((family, algorithm, role), rows)| Use {
                family,
                algorithm,
                role,
                count: rows.len() as u64,
                rows,
            })
            .collect();
        // Most used first; then by family and name.
        v.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| a.family.cmp(&b.family))
                .then_with(|| a.algorithm.cmp(&b.algorithm))
                .then_with(|| a.role.cmp(&b.role))
        });
        v
    }
}

/// The exposure for these rows (their ids must be set), or `None` when
/// no row shows a classical public-key algorithm.
pub fn build(findings: &[Finding]) -> Option<Exposure> {
    let mut kex = Tally::default();
    let mut sig = Tally::default();
    let mut certs: BTreeMap<String, Cert> = BTreeMap::new();
    for f in findings {
        let Some(e) = &f.evidence else { continue };
        let row = if f.id.is_empty() { &f.layer } else { &f.id };
        for k in classical_kex(e) {
            if let Some(fam) = kex_family(&k) {
                kex.add(fam, &k, "", row);
            }
        }
        if let Some(s) = &e.signature {
            if let Some(fam) = sig_family(s) {
                sig.add(fam, s, "handshake signature", row);
            }
        }
        for h in &e.ssh_host_keys {
            if let Some(fam) = sig_family(h) {
                sig.add(fam, h, "SSH host key", row);
            }
        }
        for s in &e.client_auth_signatures {
            if let Some(fam) = sig_family(s) {
                sig.add(fam, s, "client certificate signature", row);
            }
        }
        if let Some(c) = &e.cert {
            let key = c.key_label();
            let Some(fam) = sig_family(&key).or_else(|| sig_family(&c.key_algorithm)) else {
                continue;
            };
            sig.add(fam, &key, "certificate key", row);
            if let Some(sf) = sig_family(&c.signature_algorithm) {
                sig.add(sf, &c.signature_algorithm, "certificate signature", row);
            }
            let entry = certs.entry(c.sha256.clone()).or_insert_with(|| Cert {
                subject: c.subject.clone(),
                issuer: c.issuer.clone(),
                role: "leaf".into(),
                key: key.clone(),
                family: fam.to_string(),
                signature_algorithm: Some(c.signature_algorithm.clone()),
                not_after_unix: Some(c.not_after_unix),
                id: c.sha256.clone(),
                rows: Vec::new(),
            });
            if !entry.rows.iter().any(|r| r == row) {
                entry.rows.push(row.to_string());
            }
        }
        for (ci, c) in e.chain.iter().enumerate() {
            let key = c.info.key_label();
            let Some(fam) = sig_family(&key).or_else(|| sig_family(&c.info.key_algorithm)) else {
                continue;
            };
            sig.add(fam, &key, "certificate key", row);
            if let Some(sf) = sig_family(&c.info.signature_algorithm) {
                sig.add(
                    sf,
                    &c.info.signature_algorithm,
                    "certificate signature",
                    row,
                );
            }
            let role = if !c.ca || ci == 0 {
                "leaf"
            } else if c.self_signed || c.info.issuer == c.info.subject {
                "root"
            } else {
                "intermediate"
            };
            let entry = certs.entry(c.info.sha256.clone()).or_insert_with(|| Cert {
                subject: c.info.subject.clone(),
                issuer: c.info.issuer.clone(),
                role: role.into(),
                key: key.clone(),
                family: fam.to_string(),
                signature_algorithm: Some(c.info.signature_algorithm.clone()),
                not_after_unix: Some(c.info.not_after_unix),
                id: c.info.sha256.clone(),
                rows: Vec::new(),
            });
            if entry.role.is_empty() {
                entry.role = role.into();
            }
            if entry.issuer.is_empty() {
                entry.issuer = c.info.issuer.clone();
            }
            if !entry.rows.iter().any(|r| r == row) {
                entry.rows.push(row.to_string());
            }
        }
        if let Some(pk) = &e.public_key {
            let key = pk.key_label();
            if let Some(fam) = sig_family(&key) {
                sig.add(fam, &key, "public key", row);
            }
        }
        if let Some(j) = &e.jwk {
            let key = j.algorithm_label();
            if let Some(fam) = sig_family(&key) {
                sig.add(fam, &key, "JWK key", row);
            }
        }
        if let Some(c) = &e.cloud_cert {
            if c.key_algorithm.is_empty() {
                continue;
            }
            let key = c.key_label();
            let Some(fam) = sig_family(&key).or_else(|| sig_family(&c.key_algorithm)) else {
                continue;
            };
            sig.add(fam, &key, "certificate key", row);
            let id = c
                .sha256
                .clone()
                .unwrap_or_else(|| format!("{}:{}", c.provider, c.id));
            let entry = certs.entry(id.clone()).or_insert_with(|| Cert {
                subject: c.domain.clone(),
                issuer: String::new(),
                role: "leaf".into(),
                key: key.clone(),
                family: fam.to_string(),
                signature_algorithm: None,
                not_after_unix: c.not_after_unix,
                id,
                rows: Vec::new(),
            });
            if !entry.rows.iter().any(|r| r == row) {
                entry.rows.push(row.to_string());
            }
        }
    }
    let mut certificates: Vec<Cert> = certs.into_values().collect();
    // Soonest to expire first.
    certificates.sort_by_key(|c| (c.not_after_unix.unwrap_or(i64::MAX), c.subject.clone()));
    let nist_profile = crate::profile::current() == crate::profile::Profile::Nist;
    let x = Exposure {
        note: NOTE.into(),
        statement: STATEMENT_URL.into(),
        key_exchange: kex.uses(),
        signatures: sig.uses(),
        certificates,
        nist_timelines: nist_profile.then(|| NIST_TIMELINES_URL.to_string()),
        nist_catalog_version: nist_profile.then(crate::nist::catalog_version),
    };
    (!x.key_exchange.is_empty() || !x.signatures.is_empty() || !x.certificates.is_empty())
        .then_some(x)
}

/// "a, b, c (+2 more)".
fn rows_text(rows: &[String], shown: usize) -> String {
    let mut t = rows
        .iter()
        .take(shown)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if rows.len() > shown {
        t.push_str(&format!(" (+{} more)", rows.len() - shown));
    }
    t
}

fn use_line(u: &Use, shown: usize) -> String {
    let role = if u.role.is_empty() {
        String::new()
    } else {
        format!(", {}", u.role)
    };
    format!(
        "{} ({}{role}): {} row{}: {}",
        u.algorithm,
        u.family,
        u.count,
        if u.count == 1 { "" } else { "s" },
        rows_text(&u.rows, shown)
    )
}

/// The certificate line: subject, key, expiry.
fn cert_line(c: &Cert, now: i64) -> String {
    let exp = match c.not_after_unix {
        Some(t) => {
            let days = (t - now).div_euclid(86_400);
            if days < 0 {
                format!("EXPIRED {}", crate::cert::date(t))
            } else {
                format!("expires {} ({days} days)", crate::cert::date(t))
            }
        }
        None => "expiry not given".into(),
    };
    let role = if c.role.is_empty() {
        String::new()
    } else {
        format!(" ({})", c.role)
    };
    let issuer = if c.issuer.is_empty() || c.role == "root" {
        String::new()
    } else {
        format!(" · signed by {}", c.issuer)
    };
    format!(
        "{}{role} · {} · {exp}{issuer}: {}",
        c.subject,
        c.key,
        rows_text(&c.rows, 3)
    )
}

fn cert_signature_lines(x: &Exposure) -> Vec<String> {
    x.certificates
        .iter()
        .filter_map(|c| {
            let alg = c.signature_algorithm.as_deref()?;
            sig_family(alg)?;
            let role = if c.role.is_empty() {
                String::new()
            } else {
                format!(" ({})", c.role)
            };
            let issuer = if c.issuer.is_empty() {
                String::new()
            } else {
                format!(", signed by {}", c.issuer)
            };
            Some(format!(
                "{alg}: on {}{role}{issuer}: {}",
                c.subject,
                rows_text(&c.rows, 3)
            ))
        })
        .collect()
}

/// The summary as plain lines (heading first), for the table and Markdown.
/// `now` is Unix seconds, for days to expiry.
pub fn lines(x: &Exposure, now: i64) -> Vec<(u8, String)> {
    lines_for(x, now, None)
}

/// Like [`lines`], with an optional NIST catalog version for `--profile nist`.
pub fn lines_for(x: &Exposure, now: i64, nist: Option<&str>) -> Vec<(u8, String)> {
    let mut out = vec![(0, "Classical public-key exposure".to_string())];
    out.push((
        1,
        match nist {
            Some(version) => format!(
                "{} Context: NIST timelines {}. NIST catalog {version}.",
                x.note, NIST_TIMELINES_URL
            ),
            None => format!("{} Context: {}", x.note, x.statement),
        },
    ));
    if !x.key_exchange.is_empty() {
        out.push((1, "Key exchange, classical only (no ML-KEM):".into()));
        out.extend(x.key_exchange.iter().map(|u| (2, use_line(u, 3))));
    }
    let non_cert_sigs: Vec<&Use> = x
        .signatures
        .iter()
        .filter(|u| u.role != "certificate signature")
        .collect();
    if !non_cert_sigs.is_empty() {
        out.push((1, "Signatures and keys:".into()));
        out.extend(non_cert_sigs.iter().map(|u| (2, use_line(u, 3))));
    }
    let cert_sigs = cert_signature_lines(x);
    if !cert_sigs.is_empty() {
        out.push((1, "Certificate signatures:".into()));
        out.extend(cert_sigs.iter().map(|l| (2, l.clone())));
    }
    if !x.certificates.is_empty() {
        out.push((1, "Certificates:".into()));
        out.extend(x.certificates.iter().map(|c| (2, cert_line(c, now))));
    }
    out
}

/// The summary as Markdown: a heading, the note, then lists. `cell`
/// escapes text for Markdown.
pub fn markdown(x: &Exposure, now: i64, cell: &dyn Fn(&str) -> String) -> Vec<String> {
    markdown_for(x, now, cell, None)
}

/// Like [`markdown`], with an optional NIST catalog version for `--profile nist`.
pub fn markdown_for(
    x: &Exposure,
    now: i64,
    cell: &dyn Fn(&str) -> String,
    nist: Option<&str>,
) -> Vec<String> {
    let mut o = vec![
        String::new(),
        "## Classical public-key exposure".to_string(),
        String::new(),
        match nist {
            Some(version) => format!(
                "{} Context: [NIST timelines]({}). NIST catalog `{version}`.",
                x.note, NIST_TIMELINES_URL
            ),
            None => format!(
                "{} Context: [joint statement, 2 December 2026]({}).",
                x.note, x.statement
            ),
        },
    ];
    if !x.key_exchange.is_empty() {
        o.push(String::new());
        o.push("### Key exchange, classical only (no ML-KEM)".into());
        o.push(String::new());
        o.extend(
            x.key_exchange
                .iter()
                .map(|u| format!("- {}", cell(&use_line(u, usize::MAX)))),
        );
    }
    let non_cert_sigs: Vec<&Use> = x
        .signatures
        .iter()
        .filter(|u| u.role != "certificate signature")
        .collect();
    if !non_cert_sigs.is_empty() {
        o.push(String::new());
        o.push("### Signatures and keys".into());
        o.push(String::new());
        o.extend(
            non_cert_sigs
                .iter()
                .map(|u| format!("- {}", cell(&use_line(u, usize::MAX)))),
        );
    }
    let cert_sigs = cert_signature_lines(x);
    if !cert_sigs.is_empty() {
        o.push(String::new());
        o.push("### Certificate signatures".into());
        o.push(String::new());
        o.extend(cert_sigs.iter().map(|l| format!("- {}", cell(l))));
    }
    if !x.certificates.is_empty() {
        o.push(String::new());
        o.push("### Certificates".into());
        o.push(String::new());
        o.extend(
            x.certificates
                .iter()
                .map(|c| format!("- {}", cell(&cert_line(c, now)))),
        );
    }
    o
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::cert::CertInfo;
    use crate::report::{assign_ids, Status};

    fn cert(sha: &str, key: &str, size: Option<u32>, curve: Option<&str>) -> CertInfo {
        CertInfo {
            subject: format!("{sha}.example"),
            issuer: "CA".into(),
            key_algorithm: key.into(),
            key_size: size,
            curve: curve.map(String::from),
            signature_algorithm: "sha256WithRSAEncryption".into(),
            eku: Vec::new(),
            sans: Vec::new(),
            key_usage: Vec::new(),
            is_ca: None,
            path_len: None,
            ski: None,
            aki: None,
            policies: Vec::new(),
            crl_urls: Vec::new(),
            ocsp_urls: Vec::new(),
            ca_issuer_urls: Vec::new(),
            not_before_unix: 0,
            not_after_unix: 1_900_000_000,
            sha256: sha.into(),
            pq: false,
        }
    }

    /// TLS: one classical-only, one PQ with an RSA cert, one partial; SSH:
    /// one classical-only, one with ML-KEM.
    pub(crate) fn sample() -> Vec<Finding> {
        let mut fs = vec![
            Finding::new("tls a:443", Status::NotPq, "classical").with_evidence(Evidence {
                protocol: "tls".into(),
                key_exchange: Some("X25519".into()),
                signature: Some("ECDSA_NISTP256_SHA256".into()),
                cert: Some(cert("aa", "EC", Some(256), Some("P-256"))),
                ..Default::default()
            }),
            Finding::new("tls b:443", Status::Pq, "pq").with_evidence(Evidence {
                protocol: "tls".into(),
                key_exchange: Some("X25519MLKEM768".into()),
                pq_key_exchange: Some("X25519MLKEM768".into()),
                signature: Some("RSA_PSS_SHA256".into()),
                cert: Some(cert("bb", "RSA", Some(2048), None)),
                ..Default::default()
            }),
            Finding::new("tls c:443", Status::Partial, "partial").with_evidence(Evidence {
                protocol: "tls".into(),
                key_exchange: Some("secp256r1".into()),
                pq_key_exchange: Some("X25519MLKEM768".into()),
                cert: Some(cert("bb", "RSA", Some(2048), None)),
                ..Default::default()
            }),
            Finding::new("tls d:443", Status::NotPq, "classical").with_evidence(Evidence {
                protocol: "tls".into(),
                key_exchange: Some("secp384r1".into()),
                ..Default::default()
            }),
            Finding::new("ssh e:22", Status::NotPq, "classical").with_evidence(Evidence {
                protocol: "ssh".into(),
                ssh_kex: vec![
                    "curve25519-sha256".into(),
                    "diffie-hellman-group14-sha256".into(),
                    "ext-info-s".into(),
                ],
                ssh_host_keys: vec!["rsa-sha2-512".into(), "ssh-ed25519".into()],
                ..Default::default()
            }),
            Finding::new("ssh f:22", Status::Pq, "pq").with_evidence(Evidence {
                protocol: "ssh".into(),
                key_exchange: Some("mlkem768x25519-sha256".into()),
                ssh_kex: vec!["mlkem768x25519-sha256".into(), "curve25519-sha256".into()],
                ssh_host_keys: vec!["ssh-ed25519".into()],
                ..Default::default()
            }),
            Finding::new("Tailscale", Status::Pq, "no evidence"),
        ];
        assign_ids(&mut fs);
        fs
    }

    fn find<'a>(v: &'a [Use], alg: &str, role: &str) -> &'a Use {
        v.iter()
            .find(|u| u.algorithm == alg && u.role == role)
            .unwrap_or_else(|| panic!("{alg} {role} not in {v:?}"))
    }

    #[test]
    fn counts_chain_certificates_too() {
        use crate::cert::{ChainCert, ChainReport};
        let issuer = cert("cc", "RSA", Some(2048), None);
        let leaf = cert("aa", "EC", Some(256), Some("P-256"));
        let mut f = Finding::new("tls a:443", Status::NotPq, "classical").with_evidence(
            Evidence {
                protocol: "tls".into(),
                cert: Some(leaf),
                ..Default::default()
            }
            .with_chain(ChainReport {
                chain: vec![
                    ChainCert {
                        info: cert("aa", "EC", Some(256), Some("P-256")),
                        ca: false,
                        self_signed: false,
                        issuer_name_matches: Some(true),
                        signature_verified: Some(true),
                        expired: false,
                        not_yet_valid: false,
                    },
                    ChainCert {
                        info: issuer,
                        ca: true,
                        self_signed: false,
                        issuer_name_matches: None,
                        signature_verified: None,
                        expired: false,
                        not_yet_valid: false,
                    },
                ],
                chain_valid: Some(true),
                chain_issues: Vec::new(),
                hostname_matches: Some(true),
            }),
        );
        f.id = "tls:a-443".into();
        let x = build(&[f]).unwrap();
        assert_eq!(x.certificates.len(), 2);
        assert_eq!(
            find(&x.signatures, "RSA-2048", "certificate key").rows,
            ["tls:a-443"]
        );
        assert_eq!(
            find(
                &x.signatures,
                "sha256WithRSAEncryption",
                "certificate signature"
            )
            .family,
            "RSA"
        );
        let rsa_cert = x.certificates.iter().find(|c| c.id == "cc").unwrap();
        assert_eq!(rsa_cert.issuer, "CA");
        assert_eq!(rsa_cert.role, "intermediate");
        let text: String = lines(&x, 0).into_iter().map(|(_, l)| l + "\n").collect();
        assert!(
            text.contains(
                "sha256WithRSAEncryption: on cc.example (intermediate), signed by CA: tls:a-443"
            ),
            "{text}"
        );
    }

    #[test]
    fn counts_per_algorithm_with_rows() {
        let x = build(&sample()).unwrap();
        let kex: Vec<(&str, &str, u64)> = x
            .key_exchange
            .iter()
            .map(|u| (u.family.as_str(), u.algorithm.as_str(), u.count))
            .collect();
        assert_eq!(
            kex,
            [
                ("ECDH", "secp384r1", 1),
                ("FFDH", "diffie-hellman-group14-sha256", 1),
                ("X25519", "X25519", 1),
                ("X25519", "curve25519-sha256", 1),
            ]
        );
        assert_eq!(x.key_exchange[2].rows, ["tls:a-443"]);
        // The PQ SSH server's curve25519 is not "classical only".
        assert_eq!(x.key_exchange[3].rows, ["ssh:e-22"]);

        let ed = find(&x.signatures, "ssh-ed25519", "SSH host key");
        assert_eq!((ed.family.as_str(), ed.count), ("EdDSA", 2));
        assert_eq!(ed.rows, ["ssh:e-22", "ssh:f-22"]);
        let rsa = find(&x.signatures, "RSA-2048", "certificate key");
        assert_eq!(rsa.rows, ["tls:b-443", "tls:c-443"]);
        assert_eq!(
            find(&x.signatures, "EC P-256", "certificate key").family,
            "ECDSA"
        );
        assert_eq!(
            find(
                &x.signatures,
                "ECDSA_NISTP256_SHA256",
                "handshake signature"
            )
            .family,
            "ECDSA"
        );
        assert_eq!(
            find(&x.signatures, "rsa-sha2-512", "SSH host key").family,
            "RSA"
        );
        // Certificates: one per fingerprint, every row that served it.
        assert_eq!(x.certificates.len(), 2);
        let bb = x.certificates.iter().find(|c| c.id == "bb").unwrap();
        assert_eq!(bb.rows, ["tls:b-443", "tls:c-443"]);
        assert_eq!(bb.key, "RSA-2048");
        assert_eq!(x.statement, STATEMENT_URL);
    }

    /// The summary and the CBOM come from the same evidence: every
    /// algorithm the summary lists is a CBOM algorithm with NIST quantum
    /// security level 0, every certificate is a CBOM certificate, and every
    /// level-0 algorithm in the CBOM is in the summary, except the classical
    /// groups of rows that also accept ML-KEM (not "classical only").
    #[test]
    fn summary_and_cbom_agree() {
        let fs = sample();
        let x = build(&fs).unwrap();
        let bom = crate::cbom::build(&fs, "probe", 0, "urn:uuid:x");
        let comps = bom["components"].as_array().unwrap();
        let level0: std::collections::BTreeSet<String> = comps
            .iter()
            .filter(|c| c["cryptoProperties"]["assetType"] == "algorithm")
            .filter(|c| {
                let a = &c["cryptoProperties"]["algorithmProperties"];
                // SSH's ext-info-s and kex-strict markers are "other".
                a["nistQuantumSecurityLevel"] == 0 && a["primitive"] != "other"
            })
            .map(|c| c["name"].as_str().unwrap().to_string())
            .collect();
        let listed: std::collections::BTreeSet<String> = x
            .key_exchange
            .iter()
            .chain(&x.signatures)
            .map(|u| u.algorithm.clone())
            .collect();
        for a in &listed {
            assert!(level0.contains(a), "{a} is not a level-0 CBOM algorithm");
        }
        let not_listed: Vec<&String> = level0.difference(&listed).collect();
        assert_eq!(not_listed, ["secp256r1"], "only the partial row's group");
        let certs: Vec<&str> = comps
            .iter()
            .filter(|c| c["cryptoProperties"]["assetType"] == "certificate")
            .map(|c| c["bom-ref"].as_str().unwrap())
            .collect();
        assert_eq!(certs.len(), x.certificates.len());
        for c in &x.certificates {
            assert!(certs.contains(&format!("crypto/certificate/{}", c.id).as_str()));
        }
    }

    #[test]
    fn nothing_classical_is_none() {
        let mut fs = vec![Finding::new("x", Status::Pq, "").with_evidence(Evidence {
            protocol: "tls".into(),
            key_exchange: Some("X25519MLKEM768".into()),
            pq_key_exchange: Some("X25519MLKEM768".into()),
            signature: Some("ML_DSA_65".into()),
            ..Default::default()
        })];
        assign_ids(&mut fs);
        assert_eq!(build(&fs), None);
        assert_eq!(build(&[]), None);
    }

    #[test]
    fn families() {
        assert_eq!(kex_family("ffdhe2048"), Some("FFDH"));
        assert_eq!(kex_family("ecdh-sha2-nistp256"), Some("ECDH"));
        assert_eq!(kex_family("X448"), Some("X448"));
        assert_eq!(kex_family("X25519MLKEM768"), None);
        assert_eq!(kex_family("sntrup761x25519-sha512"), None);
        assert_eq!(kex_family("sntrup761x25519-sha512@openssh.com"), None);
        assert_eq!(sig_family("ssh-dss"), Some("DSA"));
        assert_eq!(sig_family("ED25519"), Some("EdDSA"));
        assert_eq!(sig_family("RSA_PKCS1_SHA256"), Some("RSA"));
        assert_eq!(sig_family("ML-DSA-65"), None);
        assert_eq!(sig_family("EC P-384"), Some("ECDSA"));
    }

    #[test]
    fn both_sntrup761_names_are_not_classical() {
        for name in [
            "sntrup761x25519-sha512",
            "sntrup761x25519-sha512@openssh.com",
        ] {
            assert_eq!(kex_family(name), None, "{name}");
            let ev = Evidence {
                protocol: "ssh".into(),
                ssh_kex: vec![name.into(), "curve25519-sha256".into()],
                ..Default::default()
            };
            assert!(classical_kex(&ev).is_empty(), "{name}");
        }
    }

    #[test]
    fn lines_are_neutral_and_link_the_statement() {
        let x = build(&sample()).unwrap();
        let text: String = lines(&x, 0).into_iter().map(|(_, l)| l + "\n").collect();
        assert!(text.contains(STATEMENT_URL));
        assert!(text.contains("makes no claim"));
        for word in ["broken", "vulnerable", "insecure", "weak "] {
            assert!(!text.to_lowercase().contains(word), "{word}: {text}");
        }
        assert!(text.contains("X25519 (X25519): 1 row: tls:a-443"), "{text}");
    }
}
