//! Binary-side NIST tier annotation. The tier rules and catalog live in the
//! pq-doctor library (`pq_doctor::nist`), shared with pq-lab.

#[allow(unused_imports)]
pub use pq_doctor::nist::{
    catalog_metadata, catalog_version, catalog_warning, cli_main, configure, current_as_of,
    existing_signature_tier, short_label, tier, tier_current, VENDORED_DATASET_VERSION,
};

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};

use crate::report::{Finding, Status};

fn cert_key_label(cert: &crate::cert::CertInfo) -> String {
    cert.key_label()
}

fn cert_params(cert: &crate::cert::CertInfo) -> Map<String, Value> {
    let mut map = Map::new();
    if cert.key_algorithm == "EC" {
        if let Some(curve) = &cert.curve {
            map.insert("curve".into(), json!(curve));
        }
    } else if cert.key_algorithm == "RSA" {
        if let Some(bits) = cert.key_size {
            map.insert("modulus_bits".into(), json!(bits));
        }
    }
    map
}

fn add_component(
    components: &mut Vec<Value>,
    role: &str,
    namespace: &str,
    identifier: &str,
    use_: &str,
    parameters: Map<String, Value>,
) -> Value {
    let tier = tier_current(namespace, identifier, Some(use_), &parameters);
    components.push(json!({
        "role": role,
        "namespace": namespace,
        "identifier": identifier,
        "tier": tier,
    }));
    tier
}

fn add_signature_component(
    components: &mut Vec<Value>,
    role: &str,
    namespace: &str,
    identifier: &str,
    parameters: Map<String, Value>,
    not_before_unix: i64,
) -> Value {
    let not_before = crate::cert::date(not_before_unix);
    let tier = existing_signature_tier(
        namespace,
        identifier,
        &current_as_of(),
        &parameters,
        &not_before,
    );
    components.push(json!({
        "role": role,
        "namespace": namespace,
        "identifier": identifier,
        "tier": tier,
    }));
    tier
}

fn tier_response_rank(status: &str) -> i32 {
    match status {
        "disallowed" => 6,
        "legacy_use" => 5,
        "deprecated" => 4,
        "not_determined" => 3,
        "unknown_identifier" => 2,
        "not_in_nist_catalog" => 1,
        "acceptable" => 0,
        _ => 0,
    }
}

fn worst_component(components: &[Value]) -> Option<&Value> {
    components
        .iter()
        .filter_map(|c| c.get("tier"))
        .max_by_key(|tier| {
            tier_response_rank(tier.get("status").and_then(Value::as_str).unwrap_or(""))
        })
}

fn is_issuer_not_presented(tier: &Value) -> bool {
    tier.get("reason").and_then(Value::as_str) == Some("issuer key not presented")
}

fn mark_issuer_not_presented(components: &mut [Value], tier: &mut Value) {
    if tier.get("status").and_then(Value::as_str) != Some("not_determined") {
        return;
    }
    let Some(obj) = tier.as_object_mut() else {
        return;
    };
    obj.insert("reason".into(), json!("issuer key not presented"));
    if let Some(last) = components.last_mut() {
        if let Some(tier_obj) = last.get_mut("tier").and_then(Value::as_object_mut) {
            tier_obj.insert("reason".into(), json!("issuer key not presented"));
        }
    }
}

fn headline_worst(components: &[Value]) -> (Option<&Value>, Option<String>) {
    let mut worst: Option<&Value> = None;
    let mut undetermined_signatures = 0usize;
    for component in components {
        let Some(tier) = component.get("tier") else {
            continue;
        };
        if is_issuer_not_presented(tier) {
            let role = component.get("role").and_then(Value::as_str).unwrap_or("");
            if role.ends_with("signature") {
                undetermined_signatures += 1;
            }
            continue;
        }
        let worse = worst.is_none_or(|current| {
            tier_response_rank(tier.get("status").and_then(Value::as_str).unwrap_or(""))
                > tier_response_rank(current.get("status").and_then(Value::as_str).unwrap_or(""))
        });
        if worse {
            worst = Some(tier);
        }
    }
    let note = (undetermined_signatures > 0).then(|| {
        format!(
            "{undetermined_signatures} signature{} not determined: issuer key not presented",
            if undetermined_signatures == 1 {
                ""
            } else {
                "s"
            }
        )
    });
    (worst, note)
}

fn parse_openssh_version(text: &str) -> Option<(u32, u32)> {
    let idx = text.find("OpenSSH_")?;
    let rest = &text[idx + "OpenSSH_".len()..];
    let mut parts = rest.split(|c: char| !c.is_ascii_digit());
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next().unwrap_or("0").parse().unwrap_or(0);
    Some((major, minor))
}

fn installed_openssh_version(findings: &[Finding]) -> Option<(u32, u32)> {
    for f in findings {
        if (f.check == "ssh-client" || f.layer.contains("SSH client"))
            && parse_openssh_version(&f.detail).is_some()
        {
            return parse_openssh_version(&f.detail);
        }
    }
    let output = std::process::Command::new("ssh").arg("-V").output().ok()?;
    let mut text = String::from_utf8_lossy(&output.stderr).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stdout));
    parse_openssh_version(&text)
}

fn ssh_key_params(kind: &str, detail: &str) -> Map<String, Value> {
    let mut map = Map::new();
    if kind == "ssh-rsa" || kind.starts_with("ssh-rsa") {
        if let Some(bits) = detail
            .split_whitespace()
            .skip(1)
            .find_map(|token| token.parse::<u64>().ok())
        {
            map.insert("modulus_bits".into(), json!(bits));
        }
    }
    map
}

/// Attach the `nist` tier object to every finding under `--profile nist`.
pub fn annotate_findings(findings: &mut [Finding]) {
    let openssh = installed_openssh_version(findings);
    let openssh_support = match openssh {
        Some((major, minor)) if (major, minor) >= (10, 6) => "yes",
        Some(_) => "no",
        None => "unknown",
    };
    let catalog_version = catalog_version();
    let as_of = current_as_of();
    for f in findings.iter_mut() {
        if f.nist.is_some() {
            continue;
        }
        let mut components: Vec<Value> = Vec::new();
        let mut chain_lines: Vec<String> = Vec::new();
        let mut p256_ca = false;
        let mut expected_cert_chain: Vec<&crate::cert::ChainCert> = Vec::new();
        if let Some(e) = &f.evidence {
            if e.protocol == "tls" {
                let mut seen_groups: Vec<&str> = Vec::new();
                if let Some(identifier) = &e.key_exchange {
                    seen_groups.push(identifier.as_str());
                    add_component(
                        &mut components,
                        "key_exchange",
                        "tls_named_groups",
                        identifier,
                        "ke-initiate",
                        Map::new(),
                    );
                }
                if let Some(identifier) = &e.tls12_key_exchange {
                    let duplicate = seen_groups.contains(&identifier.as_str());
                    let only_tls13 = e.version.as_deref() == Some("1.3");
                    if !duplicate && !only_tls13 {
                        add_component(
                            &mut components,
                            "tls12_key_exchange",
                            "tls_named_groups",
                            identifier,
                            "ke-initiate",
                            Map::new(),
                        );
                    }
                }
                let leaf_params = e.cert.as_ref().map(cert_params).unwrap_or_default();
                if let Some(identifier) = &e.signature {
                    add_component(
                        &mut components,
                        "handshake_signature",
                        "handshake_signature_algorithms",
                        identifier,
                        "sign",
                        leaf_params.clone(),
                    );
                }
                for identifier in &e.client_auth_signatures {
                    add_component(
                        &mut components,
                        "client_auth_signature",
                        "handshake_signature_algorithms",
                        identifier,
                        "sign",
                        Map::new(),
                    );
                }
                if let Some(cert) = &e.cert {
                    let label = cert_key_label(cert);
                    add_component(
                        &mut components,
                        "certificate_key",
                        "certificate_key_types",
                        &label,
                        "sign",
                        Map::new(),
                    );
                    let issuer_present =
                        e.chain.get(1).is_some() || e.chain.first().is_some_and(|c| c.self_signed);
                    let issuer_params = e
                        .chain
                        .get(1)
                        .map(|c| cert_params(&c.info))
                        .or_else(|| {
                            e.chain
                                .first()
                                .is_some_and(|c| c.self_signed)
                                .then(|| cert_params(cert))
                        })
                        .unwrap_or_default();
                    let mut sig_tier = add_signature_component(
                        &mut components,
                        "certificate_signature",
                        "certificate_signature_algorithms",
                        &cert.signature_algorithm,
                        issuer_params,
                        cert.not_before_unix,
                    );
                    if !issuer_present {
                        mark_issuer_not_presented(&mut components, &mut sig_tier);
                    }
                }
                expected_cert_chain.extend(e.chain.iter());
                for (index, cert) in e.chain.iter().enumerate() {
                    let label = cert_key_label(&cert.info);
                    let key_tier = add_component(
                        &mut components,
                        "chain_key",
                        "certificate_key_types",
                        &label,
                        "sign",
                        Map::new(),
                    );
                    let issuer_present = e.chain.get(index + 1).is_some() || cert.self_signed;
                    let issuer_params = e
                        .chain
                        .get(index + 1)
                        .map(|c| cert_params(&c.info))
                        .or_else(|| cert.self_signed.then(|| cert_params(&cert.info)))
                        .unwrap_or_default();
                    let mut sig_tier = add_signature_component(
                        &mut components,
                        "chain_signature",
                        "certificate_signature_algorithms",
                        &cert.info.signature_algorithm,
                        issuer_params,
                        cert.info.not_before_unix,
                    );
                    if !issuer_present {
                        mark_issuer_not_presented(&mut components, &mut sig_tier);
                    }
                    let is_ca = cert.ca || cert.info.is_ca == Some(true);
                    if is_ca && label == "EC P-256" {
                        p256_ca = true;
                    }
                    chain_lines.push(format!(
                        "certificate {} {} (key {}: {}, signed with {}: {})",
                        index,
                        cert.info.subject,
                        label,
                        short_label(&key_tier),
                        cert.info.signature_algorithm,
                        short_label(&sig_tier),
                    ));
                }
            } else if e.protocol == "ssh" {
                for identifier in &e.ssh_kex {
                    add_component(
                        &mut components,
                        "ssh_kex",
                        "ssh_kex_methods",
                        identifier,
                        "ke-initiate",
                        Map::new(),
                    );
                }
                if let Some(identifier) = &e.key_exchange {
                    add_component(
                        &mut components,
                        "key_exchange",
                        "ssh_kex_methods",
                        identifier,
                        "ke-initiate",
                        Map::new(),
                    );
                }
                for identifier in &e.ssh_host_keys {
                    add_component(
                        &mut components,
                        "ssh_host_key",
                        "ssh_host_key_types",
                        identifier,
                        "sign",
                        Map::new(),
                    );
                }
            } else if e.protocol == "ike" {
                for (role, identifier) in [
                    ("key_exchange", e.key_exchange.as_deref()),
                    ("pq_key_exchange", e.pq_key_exchange.as_deref()),
                ] {
                    if let Some(identifier) = identifier {
                        add_component(
                            &mut components,
                            role,
                            "ike_groups",
                            identifier,
                            "ke-initiate",
                            Map::new(),
                        );
                    }
                }
            } else {
                if let Some(cert) = &e.cert {
                    let label = cert_key_label(cert);
                    add_component(
                        &mut components,
                        "certificate_key",
                        "certificate_key_types",
                        &label,
                        "sign",
                        Map::new(),
                    );
                    let issuer_params = e
                        .chain
                        .get(1)
                        .map(|c| cert_params(&c.info))
                        .or_else(|| {
                            (e.chain.first().is_some_and(|c| c.self_signed)
                                || (e.chain.is_empty() && cert.subject == cert.issuer))
                                .then(|| cert_params(cert))
                        })
                        .unwrap_or_default();
                    add_signature_component(
                        &mut components,
                        "certificate_signature",
                        "certificate_signature_algorithms",
                        &cert.signature_algorithm,
                        issuer_params,
                        cert.not_before_unix,
                    );
                }
                if let Some(pk) = &e.public_key {
                    let label = pk.key_label();
                    add_component(
                        &mut components,
                        "public_key",
                        "certificate_key_types",
                        &label,
                        "sign",
                        Map::new(),
                    );
                }
                if let Some(jwk) = &e.jwk {
                    let label = jwk.algorithm_label();
                    if !matches!(label.as_str(), "oct" | "OKP" | "RSA" | "EC" | "AKP") {
                        add_component(
                            &mut components,
                            "jwk_key",
                            "certificate_key_types",
                            &label,
                            "sign",
                            Map::new(),
                        );
                    }
                }
                if let Some(crl) = &e.crl {
                    add_component(
                        &mut components,
                        "crl_signature",
                        "certificate_signature_algorithms",
                        &crl.signature_algorithm,
                        "sign",
                        Map::new(),
                    );
                }
                if e.protocol == "blockchain" {
                    if let Some(identifier) = &e.signature {
                        add_component(
                            &mut components,
                            "blockchain_signature",
                            "certificate_signature_algorithms",
                            identifier,
                            "sign",
                            Map::new(),
                        );
                    }
                }
                expected_cert_chain.extend(e.chain.iter());
                for (index, cert) in e.chain.iter().enumerate() {
                    let label = cert_key_label(&cert.info);
                    let key_tier = add_component(
                        &mut components,
                        "chain_key",
                        "certificate_key_types",
                        &label,
                        "sign",
                        Map::new(),
                    );
                    let issuer_params = e
                        .chain
                        .get(index + 1)
                        .map(|c| cert_params(&c.info))
                        .or_else(|| cert.self_signed.then(|| cert_params(&cert.info)))
                        .unwrap_or_default();
                    let sig_tier = add_signature_component(
                        &mut components,
                        "chain_signature",
                        "certificate_signature_algorithms",
                        &cert.info.signature_algorithm,
                        issuer_params,
                        cert.info.not_before_unix,
                    );
                    let is_ca = cert.ca || cert.info.is_ca == Some(true);
                    if is_ca && label == "EC P-256" {
                        p256_ca = true;
                    }
                    chain_lines.push(format!(
                        "certificate {} {} (key {}: {}, signed with {}: {})",
                        index,
                        cert.info.subject,
                        label,
                        short_label(&key_tier),
                        cert.info.signature_algorithm,
                        short_label(&sig_tier),
                    ));
                }
            }
        }
        if f.check == "ssh-keys" {
            for item in &f.items {
                let detail = item.detail.clone();
                let kind = detail.split_whitespace().next().unwrap_or("");
                if kind.starts_with("ssh-")
                    || kind.starts_with("ecdsa-")
                    || kind.starts_with("sk-ssh-")
                    || kind.starts_with("sk-ecdsa-")
                {
                    add_component(
                        &mut components,
                        "user_ssh_key",
                        "ssh_host_key_types",
                        kind,
                        "sign",
                        ssh_key_params(kind, &detail),
                    );
                }
            }
            f.detail.push_str(&format!(
                "; installed OpenSSH supports ssh-mldsa44-ed25519: {openssh_support}"
            ));
        }
        if !chain_lines.is_empty() {
            f.detail.push_str("; certificates presented, leaf first: ");
            f.detail.push_str(&chain_lines.join("; "));
            if let Some(last) = expected_cert_chain.last() {
                f.detail.push_str(&format!(
                    "; the server does not send the root; the last presented certificate is issued by {}",
                    last.info.issuer
                ));
            }
            if p256_ca {
                f.detail.push_str(
                    "; P-256 CA key. Chrome intends to stop trusting such chains to Chrome Root Store roots on 15 March 2027. Private PKI is exempt.",
                );
            }
        }
        if f.check == "code-crypto-inventory" {
            for item in &f.items {
                let is_jose = item.detail.contains("JWT signing algorithm (JWT/JOSE)");
                let is_cose = item.detail.contains("COSE signing algorithm (COSE)");
                if !is_jose && !is_cose {
                    continue;
                }
                let first = item.detail.split_whitespace().next().unwrap_or("");
                let (namespace, role) = if is_cose {
                    ("cose_algorithms", "cose_algorithm")
                } else {
                    ("jose_algorithms", "jose_algorithm")
                };
                let tier = tier_current(namespace, first, None, &Map::new());
                components.push(json!({
                    "role": role,
                    "namespace": namespace,
                    "identifier": first,
                    "tier": tier,
                }));
            }
        }
        let (headline_tier, headline_note) = headline_worst(&components);
        let worst = headline_tier
            .cloned()
            .or_else(|| worst_component(&components).cloned());
        let (status, changes_on, changes_to, record_id) = match worst {
            Some(tier) => (
                tier.get("status").cloned().unwrap_or(Value::Null),
                tier.get("changes_on").cloned().unwrap_or(Value::Null),
                tier.get("changes_to").cloned().unwrap_or(Value::Null),
                tier.get("record_id").cloned().unwrap_or(Value::Null),
            ),
            None => (
                json!("not_in_nist_catalog"),
                Value::Null,
                Value::Null,
                Value::Null,
            ),
        };
        let mut obj = Map::new();
        obj.insert("status".into(), status);
        obj.insert("changes_on".into(), changes_on);
        obj.insert("changes_to".into(), changes_to);
        obj.insert("record_id".into(), record_id);
        obj.insert("catalog_version".into(), json!(catalog_version));
        obj.insert("as_of".into(), json!(as_of));
        obj.insert("components".into(), json!(components));
        if let Some(note) = headline_note {
            obj.insert("headline_note".into(), json!(note));
        }
        if f.check == "ssh-keys" {
            obj.insert(
                "ssh_mldsa44_ed25519_supported".into(),
                json!(openssh_support),
            );
        }
        if p256_ca {
            obj.insert("p256_ca_in_chain".into(), json!(true));
        }
        f.nist = Some(Value::Object(obj));
    }
}

/// Two-sentence closing line: one for the post-quantum axis, one for the classical tier.
pub fn closing_line(findings: &[Finding]) -> String {
    let judged: Vec<&Finding> = findings
        .iter()
        .filter(|f| matches!(f.status, Status::Pq | Status::Partial | Status::NotPq))
        .collect();
    let n = judged.len();
    let pq = judged.iter().filter(|f| f.status == Status::Pq).count();
    let mut counts = BTreeMap::<&str, usize>::new();
    for f in &judged {
        let status = f
            .nist
            .as_ref()
            .and_then(|nist| nist.get("status"))
            .and_then(Value::as_str)
            .unwrap_or("not_in_nist_catalog");
        *counts.entry(status).or_default() += 1;
    }
    let singular = n == 1;
    let post_quantum = format!(
        "Post-quantum axis: {pq} of {n} judged row{} {} PQ ready.",
        if singular { "" } else { "s" },
        if singular { "is" } else { "are" }
    );
    let classical = format!(
        "Classical tier: {} disallowed, {} deprecated, {} legacy use, {} not determined, {} unknown, {} not in the NIST catalog, {} acceptable across {n} judged row{} as of {}.",
        counts.get("disallowed").copied().unwrap_or(0),
        counts.get("deprecated").copied().unwrap_or(0),
        counts.get("legacy_use").copied().unwrap_or(0),
        counts.get("not_determined").copied().unwrap_or(0),
        counts.get("unknown_identifier").copied().unwrap_or(0),
        counts.get("not_in_nist_catalog").copied().unwrap_or(0),
        counts.get("acceptable").copied().unwrap_or(0),
        if singular { "" } else { "s" },
        current_as_of()
    );
    let mut notes = std::collections::BTreeMap::<String, usize>::new();
    for f in &judged {
        if let Some(note) = f
            .nist
            .as_ref()
            .and_then(|nist| nist.get("headline_note"))
            .and_then(Value::as_str)
        {
            *notes.entry(note.to_string()).or_default() += 1;
        }
    }
    let suffix = if notes.is_empty() {
        String::new()
    } else {
        let mut parts = Vec::new();
        for (note, count) in notes {
            parts.push(if count == 1 {
                note
            } else {
                format!("{count} rows: {note}")
            });
        }
        format!(" {}", parts.join("; ")) + "."
    };
    format!("{post_quantum} {classical}{suffix}")
}

/// True when any component of a finding's NIST tier is disallowed for new use.
pub fn finding_disallowed(f: &Finding) -> bool {
    f.nist
        .as_ref()
        .map(|nist| {
            let component_disallowed = nist
                .get("components")
                .and_then(Value::as_array)
                .is_some_and(|components| {
                    components
                        .iter()
                        .any(|component| component["tier"]["status"].as_str() == Some("disallowed"))
                });
            component_disallowed || nist["status"].as_str() == Some("disallowed")
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(namespace: &str, identifier: &str, use_: Option<&str>, as_of: &str) -> Value {
        tier(namespace, identifier, use_, as_of, &Map::new())
    }

    fn cert_info_fixture(subject: &str, key_alg: &str, sig: &str) -> crate::cert::CertInfo {
        crate::cert::CertInfo {
            subject: subject.into(),
            issuer: "Root".into(),
            key_algorithm: key_alg.into(),
            key_size: if key_alg == "RSA" { Some(2048) } else { None },
            curve: match key_alg {
                "EC" => Some("P-256".into()),
                "Ed25519" => Some("edwards25519".into()),
                _ => None,
            },
            signature_algorithm: sig.into(),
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
            not_after_unix: 1,
            sha256: "00".repeat(32),
            pq: false,
        }
    }

    fn chain_cert_fixture(
        subject: &str,
        key_alg: &str,
        sig: &str,
        ca: bool,
    ) -> crate::cert::ChainCert {
        let mut info = cert_info_fixture(subject, key_alg, sig);
        info.is_ca = Some(ca);
        info.issuer = if ca { "Root".into() } else { "CA".into() };
        crate::cert::ChainCert {
            info,
            ca,
            self_signed: false,
            issuer_name_matches: Some(true),
            signature_verified: Some(true),
            expired: false,
            not_yet_valid: false,
        }
    }

    #[test]
    fn annotate_findings_signatures_chain_p256_ca_note_and_keys_dates() {
        configure(Some("2026-12-31"), None).unwrap();
        let leaf = chain_cert_fixture("leaf.example", "EC", "ecdsa-with-SHA256", false);
        let ca = chain_cert_fixture("Example CA", "EC", "ecdsa-with-SHA384", true);
        let mut findings = vec![
            Finding::new("tls leaf.example:443", crate::report::Status::NotPq, "x")
                .with_check("tls-signature")
                .with_evidence(crate::report::Evidence {
                    protocol: "tls".into(),
                    cert: Some(leaf.info.clone()),
                    chain: vec![leaf.clone(), ca.clone()],
                    signature: Some("ECDSA_NISTP256_SHA256".into()),
                    ..Default::default()
                }),
            Finding::new("certificate example", crate::report::Status::NotPq, "x")
                .with_check("x509-cert")
                .with_evidence(crate::report::Evidence {
                    protocol: "x509".into(),
                    cert: Some(cert_info_fixture("example", "Ed25519", "Ed25519")),
                    ..Default::default()
                }),
            Finding::new(
                "SSH keys (~/.ssh)",
                crate::report::Status::Info,
                "ssh-ed25519",
            )
            .with_check("ssh-keys")
            .with_items(vec![crate::report::Item {
                name: "id_ed25519.pub".into(),
                status: Some(crate::report::Status::Info),
                detail: "ssh-ed25519 · test".into(),
            }]),
            Finding::new(
                "SSH client (outbound)",
                crate::report::Status::Pq,
                "OpenSSH_10.6p1",
            )
            .with_check("ssh-client"),
        ];
        annotate_findings(&mut findings);
        let sig = &findings[0];
        assert!(
            sig.detail.contains("P-256 CA key. Chrome intends to stop trusting such chains to Chrome Root Store roots on 15 March 2027. Private PKI is exempt."),
            "{}",
            sig.detail
        );
        assert!(sig.detail.contains("the server does not send the root"));
        assert!(sig
            .detail
            .contains("the last presented certificate is issued by Root"));
        assert!(sig.detail.contains("certificates presented, leaf first"));
        let nist = sig.nist.as_ref().unwrap();
        assert!(nist["components"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["tier"]["status"] == "deprecated"));

        let key_nist = findings[1].nist.as_ref().unwrap();
        assert_eq!(key_nist["changes_on"], "2028-01-01", "{key_nist}");
        assert_eq!(key_nist["status"], "deprecated", "{key_nist}");

        let ssh_nist = findings[2].nist.as_ref().unwrap();
        assert_eq!(
            ssh_nist["ssh_mldsa44_ed25519_supported"], "yes",
            "{ssh_nist}"
        );
        assert_eq!(ssh_nist["changes_on"], "2028-01-01", "{ssh_nist}");
        assert!(findings[2]
            .detail
            .contains("installed OpenSSH supports ssh-mldsa44-ed25519: yes"));
        configure(None, None).unwrap();
    }

    #[test]
    fn annotate_findings_covers_ike_tls12_dhe_and_dsa() {
        configure(Some("2026-12-31"), None).unwrap();
        let mut findings = vec![
            Finding::new("ike vpn.example", crate::report::Status::Pq, "x")
                .with_check("ike")
                .with_evidence(crate::report::Evidence {
                    protocol: "ike".into(),
                    key_exchange: Some("ecp384".into()),
                    pq_key_exchange: Some("mlkem768".into()),
                    ..Default::default()
                }),
            Finding::new("tls legacy", crate::report::Status::Pq, "x")
                .with_check("tls")
                .with_evidence(crate::report::Evidence {
                    protocol: "tls".into(),
                    key_exchange: Some("X25519MLKEM768".into()),
                    tls12_key_exchange: Some("ffdhe2048".into()),
                    signature: Some("ECDSA_NISTP256_SHA256".into()),
                    ..Default::default()
                }),
            Finding::new("certificate dsa", crate::report::Status::NotPq, "x")
                .with_check("x509-cert")
                .with_evidence(crate::report::Evidence {
                    protocol: "x509".into(),
                    cert: Some(cert_info_fixture("dsa.example", "DSA", "DSA")),
                    ..Default::default()
                }),
        ];
        annotate_findings(&mut findings);

        let ike = findings[0].nist.as_ref().unwrap();
        let comps = ike["components"].as_array().unwrap();
        let ecp = comps.iter().find(|c| c["role"] == "key_exchange").unwrap();
        assert_eq!(ecp["namespace"], "ike_groups");
        assert_eq!(ecp["tier"]["status"], "acceptable");
        assert_eq!(ecp["tier"]["changes_on"], "2029-01-01");
        let pq = comps
            .iter()
            .find(|c| c["role"] == "pq_key_exchange")
            .unwrap();
        assert_eq!(pq["identifier"], "mlkem768");
        assert_eq!(pq["tier"]["status"], "acceptable");

        let tls = findings[1].nist.as_ref().unwrap();
        let tls12 = tls["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["role"] == "tls12_key_exchange")
            .unwrap();
        assert_eq!(tls12["identifier"], "ffdhe2048");
        assert_eq!(tls12["tier"]["status"], "acceptable");
        assert_eq!(tls12["tier"]["changes_on"], "2029-01-01");
        assert_eq!(tls["status"], "deprecated");

        let dsa = findings[2].nist.as_ref().unwrap();
        assert_eq!(dsa["status"], "disallowed");
        assert_eq!(dsa["changes_on"], Value::Null);
        let components = dsa["components"].as_array().unwrap();
        assert!(components
            .iter()
            .any(|c| c["identifier"] == "DSA" && c["tier"]["status"] == "disallowed"));
        configure(None, None).unwrap();
    }

    #[test]
    fn issuer_not_presented_signature_stays_out_of_headline() {
        let components = vec![
            json!({"role": "chain_key", "tier": {"status": "acceptable", "changes_on": "2029-01-01"}}),
            json!({"role": "chain_signature", "tier": {"status": "not_determined", "reason": "issuer key not presented"}}),
        ];
        let (worst, note) = headline_worst(&components);
        assert_eq!(worst.unwrap()["status"], "acceptable");
        assert_eq!(
            note.as_deref(),
            Some("1 signature not determined: issuer key not presented")
        );
        let label = short_label(&json!({
            "status": "acceptable",
            "changes_on": "2029-01-01",
            "headline_note": note.unwrap(),
        }));
        assert!(label.contains("acceptable (changes 2029-01-01)"), "{label}");
        assert!(
            label.contains("1 signature not determined: issuer key not presented"),
            "{label}"
        );
        let mut finding = Finding::new("tls example", Status::Pq, "x");
        finding.nist = Some(json!({
            "status": "acceptable",
            "headline_note": "1 signature not determined: issuer key not presented",
        }));
        let line = closing_line(&[finding]);
        assert!(
            line.contains("1 signature not determined: issuer key not presented"),
            "{line}"
        );
    }

    #[test]
    fn closing_line_has_pq_axis_and_classical_tier_counts() {
        let mut a = Finding::new("a", Status::Pq, "x");
        a.nist = Some(json!({ "status": "acceptable" }));
        let mut b = Finding::new("b", Status::NotPq, "x");
        b.nist = Some(json!({ "status": "deprecated" }));
        let mut c = Finding::new("c", Status::Partial, "x");
        c.nist = Some(json!({ "status": "disallowed" }));
        let info = Finding::new("d", Status::Info, "x");
        let line = closing_line(&[a, b, c, info]);
        assert!(
            line.contains("Post-quantum axis: 1 of 3 judged rows are PQ ready."),
            "{line}"
        );
        assert!(line.contains("1 disallowed"), "{line}");
        assert!(line.contains("1 deprecated"), "{line}");
        assert!(line.contains("1 acceptable"), "{line}");
        assert!(
            line.contains(&format!("across 3 judged rows as of {}.", current_as_of())),
            "{line}"
        );
        assert!(!line.contains("info"), "{line}");
    }

    #[test]
    fn finding_disallowed_checks_every_component() {
        let mut f = Finding::new("tls example", Status::Pq, "x");
        f.nist = Some(json!({
            "status": "acceptable",
            "components": [
                {"role": "key_exchange", "tier": {"status": "acceptable"}},
                {"role": "certificate_key", "tier": {"status": "disallowed"}}
            ]
        }));
        assert!(finding_disallowed(&f));
        f.nist = Some(json!({"status": "deprecated", "components": []}));
        assert!(!finding_disallowed(&f));
        f.nist = Some(json!({"status": "disallowed", "components": []}));
        assert!(finding_disallowed(&f));
    }

    #[test]
    fn hybrids_are_acceptable_in_2028_and_not_disallowed() {
        for identifier in ["X25519MLKEM768", "SecP256r1MLKEM768"] {
            let tier = query(
                "tls_named_groups",
                identifier,
                Some("ke-initiate"),
                "2028-01-01",
            );
            assert_eq!(tier["status"], "acceptable", "{identifier}: {tier}");
            assert_ne!(tier["status"], "disallowed", "{identifier}: {tier}");
        }
        let mut finding = Finding::new("tls example:443", Status::Pq, "x");
        finding.nist = Some(json!({
            "status": "acceptable",
            "components": [
                {"role": "key_exchange", "tier": {"status": "acceptable"}}
            ]
        }));
        assert!(!finding_disallowed(&finding));
    }

    #[test]
    fn existing_signatures_use_legacy_use_until_late_issuance() {
        let mut params = Map::new();
        params.insert("curve".into(), json!("P-256"));
        let old = existing_signature_tier(
            "certificate_signature_algorithms",
            "ecdsa-with-SHA256",
            "2028-06-01",
            &params,
            "2027-06-01",
        );
        assert_eq!(old["status"], "legacy_use", "{old}");
        let late = existing_signature_tier(
            "certificate_signature_algorithms",
            "ecdsa-with-SHA256",
            "2028-06-01",
            &params,
            "2028-02-01",
        );
        assert_eq!(late["status"], "disallowed", "{late}");
        assert_eq!(
            late["note"],
            "issued after signing with this algorithm was disallowed"
        );
        let mut rsa = Map::new();
        rsa.insert("modulus_bits".into(), json!(2048));
        let sha1_old = existing_signature_tier(
            "certificate_signature_algorithms",
            "sha1WithRSAEncryption",
            "2031-06-01",
            &rsa,
            "2030-06-01",
        );
        assert_eq!(sha1_old["status"], "legacy_use", "{sha1_old}");
        let sha1_late = existing_signature_tier(
            "certificate_signature_algorithms",
            "sha1WithRSAEncryption",
            "2031-06-01",
            &rsa,
            "2031-02-01",
        );
        assert_eq!(sha1_late["status"], "disallowed", "{sha1_late}");
        assert_eq!(
            sha1_late["note"],
            "issued after signing with this algorithm was disallowed"
        );
        let mut legacy = Finding::new("tls legacy", Status::Pq, "x");
        legacy.nist = Some(json!({
            "status": "legacy_use",
            "components": [{"tier": {"status": "legacy_use"}}]
        }));
        assert!(!finding_disallowed(&legacy));
    }

    #[test]
    fn tls12_component_is_not_reported_for_a_tls13_only_handshake() {
        configure(Some("2026-12-31"), None).unwrap();
        let mut findings = vec![
            Finding::new("tls modern", Status::Pq, "x")
                .with_check("tls")
                .with_evidence(crate::report::Evidence {
                    protocol: "tls".into(),
                    version: Some("1.3".into()),
                    key_exchange: Some("X25519MLKEM768".into()),
                    tls12_key_exchange: Some("X25519".into()),
                    ..Default::default()
                }),
            Finding::new("tls legacy", Status::Pq, "x")
                .with_check("tls")
                .with_evidence(crate::report::Evidence {
                    protocol: "tls".into(),
                    version: Some("1.2".into()),
                    key_exchange: Some("X25519".into()),
                    tls12_key_exchange: Some("X25519".into()),
                    ..Default::default()
                }),
        ];
        annotate_findings(&mut findings);
        let modern = findings[0].nist.as_ref().unwrap()["components"]
            .as_array()
            .unwrap();
        assert!(modern.iter().any(|c| c["role"] == "key_exchange"));
        assert!(!modern.iter().any(|c| c["role"] == "tls12_key_exchange"));
        let legacy = findings[1].nist.as_ref().unwrap()["components"]
            .as_array()
            .unwrap();
        assert_eq!(
            legacy
                .iter()
                .filter(|c| c["identifier"] == "X25519")
                .count(),
            1,
            "{legacy:?}"
        );
        configure(None, None).unwrap();
    }
}
