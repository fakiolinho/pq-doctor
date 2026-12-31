//! CycloneDX 1.6 CBOM (cryptography bill of materials) from findings.
//!
//! Every TLS/SSH endpoint becomes a `protocol` asset that references the
//! algorithms it negotiated and the certificate it presented; certificates
//! reference their public key and signature algorithm. The NIST quantum
//! security level of each algorithm makes the classical ones easy to query.

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};

use crate::cert::{rfc3339, CertInfo};
use crate::cloud::CloudCert;
use crate::report::{Finding, Status};

/// (primitive, crypto functions, NIST quantum security level) for an
/// algorithm name pq-doctor reports.
fn classify(name: &str) -> (&'static str, &'static [&'static str], u8) {
    let n = name.to_ascii_uppercase();
    if n.contains("MLKEM1024") || n.contains("MLKEM_1024") {
        ("kem", &["encapsulate", "decapsulate"], 5)
    } else if n.contains("MLKEM") || n.contains("KYBER") || n.contains("SNTRUP") {
        ("kem", &["encapsulate", "decapsulate"], 3)
    } else if n.contains("ML-DSA-44") || n.contains("ML_DSA_44") {
        ("signature", &["sign", "verify"], 2)
    } else if n.contains("ML-DSA-65") || n.contains("ML_DSA_65") {
        ("signature", &["sign", "verify"], 3)
    } else if n.contains("ML-DSA-87") || n.contains("ML_DSA_87") || n.contains("SLH-DSA") {
        ("signature", &["sign", "verify"], 5)
    } else if n.contains("X25519")
        || n.contains("CURVE25519")
        || n.contains("SECP")
        || n.contains("P-256")
        || n.contains("P-384")
        || n.contains("P-521")
        || n.contains("NISTP")
        || n.contains("ECDH")
        || n.contains("DIFFIE-HELLMAN")
        || n == "X448"
        || n.starts_with("ECP")
        || n.starts_with("MODP")
    {
        ("key-agree", &["keygen", "keyderive"], 0)
    } else if n.contains("RSA")
        || n.contains("ECDSA")
        || n.contains("ED25519")
        || n.contains("ED448")
        || n.contains("SSH-")
        || n.contains("SHA2-")
    {
        ("signature", &["sign", "verify"], 0)
    } else {
        ("other", &["unknown"], 0)
    }
}

#[derive(Default)]
struct Builder {
    components: BTreeMap<String, Value>,
    deps: BTreeMap<String, Vec<String>>,
    tiers: BTreeMap<String, Value>,
}

fn nist_props_from_tier(tier: &Value) -> Vec<Value> {
    let status = tier["status"].as_str().unwrap_or("not_determined");
    let changes = tier["changes_on"].as_str().unwrap_or("");
    let version = tier["catalog_version"].as_str().unwrap_or("");
    vec![
        json!({ "name": "pq-doctor:nist-status", "value": status }),
        json!({ "name": "pq-doctor:nist-changes-on", "value": changes }),
        json!({ "name": "pq-doctor:nist-catalog-version", "value": version }),
    ]
}

fn tier_rank(status: &str) -> i32 {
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

fn worse_tier(current: Option<Value>, candidate: &Value) -> Option<Value> {
    match current {
        None => Some(candidate.clone()),
        Some(old) => {
            let old_rank = tier_rank(old["status"].as_str().unwrap_or(""));
            let new_rank = tier_rank(candidate["status"].as_str().unwrap_or(""));
            if new_rank > old_rank {
                Some(candidate.clone())
            } else {
                Some(old)
            }
        }
    }
}

fn key_params(
    key_algorithm: &str,
    curve: Option<&str>,
    key_size: Option<u32>,
) -> Map<String, Value> {
    let mut map = Map::new();
    if key_algorithm == "EC" {
        if let Some(curve) = curve {
            map.insert("curve".into(), json!(curve));
        }
    } else if key_algorithm == "RSA" {
        if let Some(bits) = key_size {
            map.insert("modulus_bits".into(), json!(bits));
        }
    }
    map
}

fn add_alg(
    b: &mut Builder,
    refs: &mut Vec<String>,
    name: &str,
    namespace: &str,
    use_: &str,
    parameters: &Map<String, Value>,
) {
    refs.push(b.algorithm_in(name, namespace, use_, parameters));
}

impl Builder {
    fn algorithm_in(
        &mut self,
        name: &str,
        namespace: &str,
        use_: &str,
        parameters: &Map<String, Value>,
    ) -> String {
        let r = format!("crypto/algorithm/{name}");
        if !self.components.contains_key(&r) {
            let tier = crate::nist::tier_current(namespace, name, Some(use_), parameters);
            let (primitive, functions, level) = classify(name);
            self.components.insert(
                r.clone(),
                json!({
                    "type": "cryptographic-asset",
                    "bom-ref": r,
                    "name": name,
                    "cryptoProperties": {
                        "assetType": "algorithm",
                        "algorithmProperties": {
                            "primitive": primitive,
                            "executionEnvironment": "unknown",
                            "implementationPlatform": "unknown",
                            "cryptoFunctions": functions,
                            "nistQuantumSecurityLevel": level
                        }
                    },
                    "properties": nist_props_from_tier(&tier)
                }),
            );
            self.tiers.insert(r.clone(), tier);
        }
        r
    }

    fn certificate(&mut self, c: &CertInfo, issuer_params: &Map<String, Value>) -> String {
        let r = format!("crypto/certificate/{}", c.sha256);
        if self.components.contains_key(&r) {
            return r;
        }
        let key_alg =
            self.algorithm_in(&c.key_label(), "certificate_key_types", "sign", &Map::new());
        let sig_alg = self.algorithm_in(
            &c.signature_algorithm,
            "certificate_signature_algorithms",
            "sign",
            issuer_params,
        );
        let key_tier = self.tiers.get(&key_alg).cloned();
        let sig_tier = self.tiers.get(&sig_alg).cloned();
        let key_ref = format!("crypto/key/{}", c.sha256);
        let mut key_props = json!({
            "type": "public-key",
            "algorithmRef": key_alg,
        });
        if let Some(bits) = c.key_size {
            key_props["size"] = json!(bits);
        }
        let key_nist = key_tier
            .as_ref()
            .map(nist_props_from_tier)
            .unwrap_or_default();
        self.components.insert(
            key_ref.clone(),
            json!({
                "type": "cryptographic-asset",
                "bom-ref": key_ref,
                "name": format!("{} public key of {}", c.key_label(), c.subject),
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": key_props
                },
                "properties": key_nist
            }),
        );
        if let Some(tier) = &key_tier {
            self.tiers.insert(key_ref.clone(), tier.clone());
        }

        let mut cert_tier = key_tier;
        if let Some(tier) = &sig_tier {
            cert_tier = worse_tier(cert_tier, tier);
        }
        let mut cert_props_list = vec![json!({ "name": "pq-doctor:sha256", "value": c.sha256 })];
        if let Some(tier) = &cert_tier {
            cert_props_list.extend(nist_props_from_tier(tier));
        }
        self.components.insert(
            r.clone(),
            json!({
                "type": "cryptographic-asset",
                "bom-ref": r,
                "name": c.subject,
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "subjectName": c.subject,
                        "issuerName": c.issuer,
                        "notValidBefore": rfc3339(c.not_before_unix),
                        "notValidAfter": rfc3339(c.not_after_unix),
                        "signatureAlgorithmRef": sig_alg,
                        "subjectPublicKeyRef": key_ref,
                        "certificateFormat": "X.509",
                        "certificateExtension": "crt"
                    }
                },
                "properties": cert_props_list
            }),
        );
        if let Some(tier) = cert_tier {
            self.tiers.insert(r.clone(), tier);
        }
        self.deps.insert(r.clone(), vec![key_ref, sig_alg]);
        r
    }
}

impl Builder {
    /// A managed certificate from a cloud's inventory (`cloud`): what the
    /// cloud says about it, no handshake behind it.
    fn cloud_certificate(&mut self, c: &CloudCert) -> String {
        let id = match &c.sha256 {
            Some(h) => h.clone(),
            None => format!("{}:{}", c.provider, c.id),
        };
        let r = format!("crypto/certificate/{id}");
        if self.components.contains_key(&r) {
            return r;
        }
        let mut cert_props = json!({
            "subjectName": c.domain,
            "certificateFormat": "X.509",
        });
        let mut deps = vec![];
        let mut key_tier = None;
        if !c.key_algorithm.is_empty() {
            let params = key_params(&c.key_algorithm, c.curve.as_deref(), c.key_size);
            let alg = self.algorithm_in(&c.key_label(), "certificate_key_types", "sign", &params);
            let key_ref = format!("crypto/key/{id}");
            let mut key_props = json!({ "type": "public-key", "algorithmRef": alg });
            if let Some(bits) = c.key_size {
                key_props["size"] = json!(bits);
            }
            key_tier = self.tiers.get(&alg).cloned();
            let key_nist = key_tier
                .as_ref()
                .map(nist_props_from_tier)
                .unwrap_or_default();
            self.components.insert(
                key_ref.clone(),
                json!({
                    "type": "cryptographic-asset",
                    "bom-ref": key_ref,
                    "name": format!("{} public key of {}", c.key_label(), c.domain),
                    "cryptoProperties": {
                        "assetType": "related-crypto-material",
                        "relatedCryptoMaterialProperties": key_props
                    },
                    "properties": key_nist
                }),
            );
            if let Some(tier) = &key_tier {
                self.tiers.insert(key_ref.clone(), tier.clone());
            }
            cert_props["subjectPublicKeyRef"] = json!(key_ref);
            deps.push(key_ref);
        }
        if let Some(i) = &c.issuer {
            cert_props["issuerName"] = json!(i);
        }
        if let Some(t) = c.not_before_unix {
            cert_props["notValidBefore"] = json!(rfc3339(t));
        }
        if let Some(t) = c.not_after_unix {
            cert_props["notValidAfter"] = json!(rfc3339(t));
        }
        let mut props = vec![
            json!({ "name": "pq-doctor:provider", "value": c.provider }),
            json!({ "name": "pq-doctor:resource", "value": c.id }),
        ];
        for san in &c.sans {
            props.push(json!({ "name": "pq-doctor:san", "value": san }));
        }
        if let Some(h) = &c.sha256 {
            props.push(json!({ "name": "pq-doctor:sha256", "value": h }));
        }
        if let Some(u) = c.in_use {
            props.push(json!({ "name": "pq-doctor:in-use", "value": u.to_string() }));
        }
        if let Some(tier) = &key_tier {
            props.extend(nist_props_from_tier(tier));
        }
        self.components.insert(
            r.clone(),
            json!({
                "type": "cryptographic-asset",
                "bom-ref": r,
                "name": c.domain,
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": cert_props
                },
                "properties": props
            }),
        );
        if let Some(tier) = key_tier {
            self.tiers.insert(r.clone(), tier);
        }
        self.deps.insert(r.clone(), deps);
        r
    }
}
fn status_word(s: Status) -> &'static str {
    match s {
        Status::Pq => "pq",
        Status::Partial => "partial",
        Status::NotPq => "not_pq",
        Status::Unknown => "unknown",
        Status::Info => "info",
    }
}

/// The CBOM for these findings. `generated_at` is Unix seconds.
pub fn build(findings: &[Finding], scope: &str, generated_at: i64, serial: &str) -> Value {
    let mut b = Builder::default();
    for f in findings {
        let Some(e) = &f.evidence else { continue };
        if let Some(c) = &e.cloud_cert {
            b.cloud_certificate(c);
            continue;
        }
        let mut refs = Vec::new();
        let leaf_params = e
            .cert
            .as_ref()
            .map(|c| key_params(&c.key_algorithm, c.curve.as_deref(), c.key_size))
            .unwrap_or_default();
        match e.protocol.as_str() {
            "tls" => {
                for name in [
                    e.key_exchange.as_deref(),
                    e.pq_key_exchange.as_deref(),
                    e.mlkem768_key_exchange.as_deref(),
                    e.mlkem1024_key_exchange.as_deref(),
                ]
                .into_iter()
                .flatten()
                {
                    add_alg(
                        &mut b,
                        &mut refs,
                        name,
                        "tls_named_groups",
                        "ke-initiate",
                        &Map::new(),
                    );
                }
                if let Some(name) = e.tls12_key_exchange.as_deref() {
                    let duplicate = e.key_exchange.as_deref() == Some(name);
                    let only_tls13 = e.version.as_deref() == Some("1.3");
                    if !duplicate && !only_tls13 {
                        add_alg(
                            &mut b,
                            &mut refs,
                            name,
                            "tls_named_groups",
                            "ke-initiate",
                            &Map::new(),
                        );
                    }
                }
                if let Some(name) = &e.signature {
                    add_alg(
                        &mut b,
                        &mut refs,
                        name,
                        "handshake_signature_algorithms",
                        "sign",
                        &leaf_params,
                    );
                }
                for name in &e.client_auth_signatures {
                    add_alg(
                        &mut b,
                        &mut refs,
                        name,
                        "handshake_signature_algorithms",
                        "sign",
                        &Map::new(),
                    );
                }
            }
            "ssh" => {
                for name in &e.ssh_kex {
                    add_alg(
                        &mut b,
                        &mut refs,
                        name,
                        "ssh_kex_methods",
                        "ke-initiate",
                        &Map::new(),
                    );
                }
                if let Some(name) = &e.key_exchange {
                    add_alg(
                        &mut b,
                        &mut refs,
                        name,
                        "ssh_kex_methods",
                        "ke-initiate",
                        &Map::new(),
                    );
                }
                for name in &e.ssh_host_keys {
                    add_alg(
                        &mut b,
                        &mut refs,
                        name,
                        "ssh_host_key_types",
                        "sign",
                        &Map::new(),
                    );
                }
            }
            "ike" => {
                for name in [e.key_exchange.as_deref(), e.pq_key_exchange.as_deref()]
                    .into_iter()
                    .flatten()
                {
                    add_alg(
                        &mut b,
                        &mut refs,
                        name,
                        "ike_groups",
                        "ke-initiate",
                        &Map::new(),
                    );
                }
            }
            _ => {
                if let Some(name) = &e.signature {
                    add_alg(
                        &mut b,
                        &mut refs,
                        name,
                        "certificate_signature_algorithms",
                        "sign",
                        &Map::new(),
                    );
                }
            }
        }
        if let Some(c) = &e.cert {
            let issuer_params = e
                .chain
                .get(1)
                .map(|x| {
                    key_params(
                        &x.info.key_algorithm,
                        x.info.curve.as_deref(),
                        x.info.key_size,
                    )
                })
                .or_else(|| {
                    (e.chain.is_empty() && c.subject == c.issuer)
                        .then(|| key_params(&c.key_algorithm, c.curve.as_deref(), c.key_size))
                })
                .unwrap_or_default();
            refs.push(b.certificate(c, &issuer_params));
        }
        for (idx, c) in e.chain.iter().enumerate() {
            let issuer_params = e
                .chain
                .get(idx + 1)
                .map(|x| {
                    key_params(
                        &x.info.key_algorithm,
                        x.info.curve.as_deref(),
                        x.info.key_size,
                    )
                })
                .or_else(|| {
                    c.self_signed.then(|| {
                        key_params(
                            &c.info.key_algorithm,
                            c.info.curve.as_deref(),
                            c.info.key_size,
                        )
                    })
                })
                .unwrap_or_default();
            refs.push(b.certificate(&c.info, &issuer_params));
        }
        if let Some(j) = &e.jwk {
            let label = j.algorithm_label();
            if !label.is_empty() && label != "oct" {
                add_alg(
                    &mut b,
                    &mut refs,
                    &label,
                    "certificate_key_types",
                    "sign",
                    &Map::new(),
                );
            }
        }
        if let Some(pk) = &e.public_key {
            let params = key_params(&pk.key_algorithm, pk.curve.as_deref(), pk.key_size);
            add_alg(
                &mut b,
                &mut refs,
                &pk.key_label(),
                "certificate_key_types",
                "sign",
                &params,
            );
        }
        if let Some(crl) = &e.crl {
            add_alg(
                &mut b,
                &mut refs,
                &crl.signature_algorithm,
                "certificate_signature_algorithms",
                "sign",
                &Map::new(),
            );
        }
        refs.sort();
        refs.dedup();

        let target = e.endpoint.clone().unwrap_or_else(|| f.layer.clone());
        let r = format!("crypto/protocol/{}/{}", e.protocol, f.layer);
        let mut proto = json!({
            "type": e.protocol,
            "cryptoRefArray": refs.iter().filter(|x| !x.starts_with("crypto/certificate/")).collect::<Vec<_>>()
        });
        if let Some(v) = &e.version {
            proto["version"] = json!(v);
        }
        let mut protocol_tier: Option<Value> = None;
        for reference in &refs {
            if let Some(tier) = b.tiers.get(reference) {
                protocol_tier = worse_tier(protocol_tier, tier);
            }
        }
        let mut protocol_props = vec![
            json!({ "name": "pq-doctor:status", "value": status_word(f.status) }),
            json!({ "name": "pq-doctor:check", "value": f.check }),
            json!({ "name": "pq-doctor:detail", "value": f.detail }),
        ];
        if let Some(tier) = &protocol_tier {
            protocol_props.extend(nist_props_from_tier(tier));
        }
        b.components.insert(
            r.clone(),
            json!({
                "type": "cryptographic-asset",
                "bom-ref": r,
                "name": format!("{} {}", e.protocol.to_uppercase(), target),
                "description": f.layer,
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": proto
                },
                "properties": protocol_props
            }),
        );
        if let Some(tier) = protocol_tier {
            b.tiers.insert(r.clone(), tier);
        }
        b.deps.insert(r, refs);
    }

    let mut metadata_props = vec![json!({ "name": "pq-doctor:scope", "value": scope })];
    if let Some(warning) = crate::nist::catalog_warning() {
        metadata_props.push(json!({ "name": "pq-doctor:nist-catalog-warning", "value": warning }));
    }
    json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": rfc3339(generated_at),
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "pq-doctor",
                    "version": env!("CARGO_PKG_VERSION"),
                    "externalReferences": [
                        { "type": "website", "url": "https://fakiolinho.github.io/pq-doctor/" }
                    ]
                }]
            },
            "properties": metadata_props
        },
        "components": b.components.into_values().collect::<Vec<_>>(),
        "dependencies": b.deps.into_iter().map(|(r, d)| json!({"ref": r, "dependsOn": d})).collect::<Vec<_>>()
    })
}

/// An RFC 4122 version-4 UUID URN for the BOM serial number.
pub fn serial() -> String {
    let mut b = [0u8; 16];
    // Not security-sensitive; any unique value will do.
    aws_lc_rs::rand::fill(&mut b).expect("random bytes");
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Evidence;

    fn sample() -> Vec<Finding> {
        let cert = crate::cert::parse(
            rcgen::generate_simple_self_signed(vec!["db.internal".into()])
                .unwrap()
                .cert
                .der(),
        )
        .unwrap();
        vec![
            Finding::new("tls db.internal:5432", Status::NotPq, "classical").with_evidence(
                Evidence {
                    protocol: "tls".into(),
                    endpoint: Some("db.internal:5432".into()),
                    version: Some("1.3".into()),
                    key_exchange: Some("secp256r1".into()),
                    signature: Some("ECDSA_NISTP384_SHA384".into()),
                    cert: Some(cert),
                    ..Default::default()
                },
            ),
            Finding::new("ssh git:22", Status::Pq, "ok").with_evidence(Evidence {
                protocol: "ssh".into(),
                endpoint: Some("git:22".into()),
                ssh_kex: vec!["mlkem768x25519-sha256".into(), "curve25519-sha256".into()],
                ssh_host_keys: vec!["ssh-ed25519".into()],
                ..Default::default()
            }),
            Finding::new("Tailscale", Status::Partial, "no evidence"),
        ]
    }

    #[test]
    fn builds_a_cbom() {
        let bom = build(&sample(), "probe", 1_796_489_003, &serial());
        assert_eq!(bom["specVersion"], "1.6");
        let comps = bom["components"].as_array().unwrap();
        let by = |kind: &str| {
            comps
                .iter()
                .filter(|c| c["cryptoProperties"]["assetType"] == kind)
                .count()
        };
        assert_eq!(by("protocol"), 2);
        assert_eq!(by("certificate"), 1);
        assert_eq!(by("related-crypto-material"), 1);
        let level = |name: &str| {
            comps.iter().find(|c| c["name"] == name).unwrap()["cryptoProperties"]
                ["algorithmProperties"]["nistQuantumSecurityLevel"]
                .as_u64()
                .unwrap()
        };
        assert_eq!(level("mlkem768x25519-sha256"), 3);
        assert_eq!(level("secp256r1"), 0);
        assert_eq!(level("EC P-384"), 0);
        let algorithm = comps.iter().find(|c| c["name"] == "secp256r1").unwrap();
        assert!(algorithm["properties"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "pq-doctor:nist-status" && p["value"] == "deprecated"));
        assert!(algorithm["properties"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "pq-doctor:nist-changes-on" && p["value"] == "2028-01-01"));
        // Every reference points at a component.
        let refs: std::collections::HashSet<&str> = comps
            .iter()
            .map(|c| c["bom-ref"].as_str().unwrap())
            .collect();
        for d in bom["dependencies"].as_array().unwrap() {
            assert!(refs.contains(d["ref"].as_str().unwrap()));
            for x in d["dependsOn"].as_array().unwrap() {
                assert!(refs.contains(x.as_str().unwrap()), "dangling {x}");
            }
        }
    }

    #[test]
    fn cloud_certificates_are_metadata_only() {
        let c = CloudCert {
            provider: "aws-acm".into(),
            id: "arn:aws:acm:eu-west-1:123456789012:certificate/1".into(),
            domain: "shop.example.com".into(),
            sans: vec!["www.shop.example.com".into()],
            key_algorithm: "RSA".into(),
            key_size: Some(2048),
            not_after_unix: Some(1_800_057_599),
            in_use: Some(true),
            ..Default::default()
        };
        let unknown_key = CloudCert {
            provider: "azure-key-vault".into(),
            id: "https://shop-kv.vault.azure.net/certificates/old".into(),
            domain: "old".into(),
            ..Default::default()
        };
        let rows = vec![c.finding("ACM", 0), unknown_key.finding("Key Vault", 0)];
        let bom = build(&rows, "cloud-aws", 1_796_489_003, &serial());
        let comps = bom["components"].as_array().unwrap();
        let certs: Vec<&Value> = comps
            .iter()
            .filter(|c| c["cryptoProperties"]["assetType"] == "certificate")
            .collect();
        assert_eq!(certs.len(), 2);
        assert!(!comps
            .iter()
            .any(|c| c["cryptoProperties"]["assetType"] == "protocol"));
        let acm = certs
            .iter()
            .find(|c| c["name"] == "shop.example.com")
            .unwrap();
        assert_eq!(
            acm["cryptoProperties"]["certificateProperties"]["notValidAfter"],
            "2027-01-15T23:59:59Z"
        );
        let key = comps
            .iter()
            .find(|c| c["cryptoProperties"]["assetType"] == "related-crypto-material")
            .unwrap();
        assert_eq!(
            key["cryptoProperties"]["relatedCryptoMaterialProperties"]["size"],
            2048
        );
        // Nothing secret: no private key material anywhere.
        let all = bom.to_string();
        assert!(!all.contains("private"), "{all}");
        let refs: std::collections::HashSet<&str> = comps
            .iter()
            .map(|c| c["bom-ref"].as_str().unwrap())
            .collect();
        for d in bom["dependencies"].as_array().unwrap() {
            for x in d["dependsOn"].as_array().unwrap() {
                assert!(refs.contains(x.as_str().unwrap()), "dangling {x}");
            }
        }
    }

    #[test]
    fn serial_is_a_v4_uuid() {
        let s = serial();
        assert!(s.starts_with("urn:uuid:") && s.len() == 45, "{s}");
        assert_eq!(&s[23..24], "4");
    }
}
