//! CycloneDX 1.6 CBOM (cryptography bill of materials) from findings.
//!
//! Every TLS/SSH endpoint becomes a `protocol` asset that references the
//! algorithms it negotiated and the certificate it presented; certificates
//! reference their public key and signature algorithm. The NIST quantum
//! security level of each algorithm makes the classical ones easy to query.

use std::collections::BTreeMap;

use serde_json::{json, Value};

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
}

impl Builder {
    fn algorithm(&mut self, name: &str) -> String {
        let r = format!("crypto/algorithm/{name}");
        self.components.entry(r.clone()).or_insert_with(|| {
            let (primitive, functions, level) = classify(name);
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
                }
            })
        });
        r
    }

    fn certificate(&mut self, c: &CertInfo) -> String {
        let r = format!("crypto/certificate/{}", c.sha256);
        if self.components.contains_key(&r) {
            return r;
        }
        let key_alg = self.algorithm(&c.key_label());
        let sig_alg = self.algorithm(&c.signature_algorithm);
        let key_ref = format!("crypto/key/{}", c.sha256);
        let mut key_props = json!({
            "type": "public-key",
            "algorithmRef": key_alg,
        });
        if let Some(bits) = c.key_size {
            key_props["size"] = json!(bits);
        }
        self.components.insert(
            key_ref.clone(),
            json!({
                "type": "cryptographic-asset",
                "bom-ref": key_ref,
                "name": format!("{} public key of {}", c.key_label(), c.subject),
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": key_props
                }
            }),
        );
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
                "properties": [
                    { "name": "pq-doctor:sha256", "value": c.sha256 }
                ]
            }),
        );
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
        if !c.key_algorithm.is_empty() {
            let alg = self.algorithm(&c.key_label());
            let key_ref = format!("crypto/key/{id}");
            let mut key_props = json!({ "type": "public-key", "algorithmRef": alg });
            if let Some(bits) = c.key_size {
                key_props["size"] = json!(bits);
            }
            self.components.insert(
                key_ref.clone(),
                json!({
                    "type": "cryptographic-asset",
                    "bom-ref": key_ref,
                    "name": format!("{} public key of {}", c.key_label(), c.domain),
                    "cryptoProperties": {
                        "assetType": "related-crypto-material",
                        "relatedCryptoMaterialProperties": key_props
                    }
                }),
            );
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
        for alg in [
            &e.key_exchange,
            &e.pq_key_exchange,
            &e.mlkem768_key_exchange,
            &e.mlkem1024_key_exchange,
            &e.signature,
        ]
        .into_iter()
        .flatten()
        {
            refs.push(b.algorithm(alg));
        }
        for alg in e.ssh_kex.iter().chain(e.ssh_host_keys.iter()) {
            refs.push(b.algorithm(alg));
        }
        for alg in &e.client_auth_signatures {
            refs.push(b.algorithm(alg));
        }
        if let Some(c) = &e.cert {
            refs.push(b.certificate(c));
        }
        for c in &e.chain {
            refs.push(b.certificate(&c.info));
        }
        if let Some(j) = &e.jwk {
            refs.push(b.algorithm(&j.algorithm_label()));
        }
        if let Some(pk) = &e.public_key {
            refs.push(b.algorithm(&pk.key_label()));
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
                "properties": [
                    { "name": "pq-doctor:status", "value": status_word(f.status) },
                    { "name": "pq-doctor:check", "value": f.check },
                    { "name": "pq-doctor:detail", "value": f.detail }
                ]
            }),
        );
        b.deps.insert(r, refs);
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
            "properties": [
                { "name": "pq-doctor:scope", "value": scope }
            ]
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
