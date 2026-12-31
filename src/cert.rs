//! What a server's certificate says about its keys: the inventory that
//! NIST IR 8547 (RSA and elliptic curves deprecated after 2030) and PCI DSS
//! 12.3.3 (documented cryptography) ask for.

use std::net::IpAddr;

use aws_lc_rs::signature::{self, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use x509_parser::prelude::*;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    /// "RSA", "EC", "Ed25519", "Ed448", "ML-DSA-65", "SLH-DSA", ...
    pub key_algorithm: String,
    /// Key size in bits (RSA modulus, EC curve size).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_size: Option<u32>,
    /// "P-256", "P-384", ... for EC keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub curve: Option<String>,
    /// Signature on the certificate, e.g. "sha256WithRSAEncryption".
    pub signature_algorithm: String,
    /// Extended Key Usage purposes (e.g. `serverAuth`, `codeSigning`,
    /// `emailProtection`); other OIDs are kept as strings. Empty when absent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub eku: Vec<String>,
    /// Subject Alternative Names (DNS names, IP addresses, URIs, email).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sans: Vec<String>,
    /// Key Usage purposes (`digitalSignature`, `keyEncipherment`,
    /// `keyCertSign`, ...). Empty when absent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_usage: Vec<String>,
    /// Basic Constraints `CA` flag; `None` when the extension is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_ca: Option<bool>,
    /// Basic Constraints `pathLenConstraint`, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_len: Option<u32>,
    /// Subject Key Identifier (hex), when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ski: Option<String>,
    /// Authority Key Identifier keyIdentifier (hex), when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aki: Option<String>,
    /// Certificate Policies OIDs (`1.2.3...`). Empty when absent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policies: Vec<String>,
    /// CRL Distribution Point URIs/names (reported metadata; not fetched).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crl_urls: Vec<String>,
    /// OCSP responder URIs from Authority Information Access (not queried).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ocsp_urls: Vec<String>,
    /// CA Issuers URIs from Authority Information Access (not fetched).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ca_issuer_urls: Vec<String>,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    /// SHA-256 fingerprint, lowercase hex.
    pub sha256: String,
    /// The key and the signature are post-quantum.
    pub pq: bool,
}

impl CertInfo {
    /// "RSA-2048", "EC P-256", "Ed25519", "ML-DSA-65".
    pub fn key_label(&self) -> String {
        match (self.key_algorithm.as_str(), &self.curve, self.key_size) {
            ("EC", Some(c), _) => format!("EC {c}"),
            ("RSA", _, Some(n)) => format!("RSA-{n}"),
            (alg, _, _) => alg.to_string(),
        }
    }

    pub fn days_left(&self, now_unix: i64) -> i64 {
        (self.not_after_unix - now_unix).div_euclid(86_400)
    }
}

/// One certificate in the chain a TLS server presented.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainCert {
    #[serde(flatten)]
    pub info: CertInfo,
    /// BasicConstraints says this certificate is a CA.
    pub ca: bool,
    /// Subject equals issuer and the certificate's signature verifies with
    /// its own public key.
    pub self_signed: bool,
    /// This certificate's issuer name equals the next presented
    /// certificate's subject (or its own for a self-issued last
    /// certificate).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_name_matches: Option<bool>,
    /// This certificate's signature verified with the next presented
    /// certificate's key (or its own for a self-issued last certificate).
    /// `None` when no issuer was presented or the algorithm is unsupported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_verified: Option<bool>,
    /// Expired at probe time.
    pub expired: bool,
    /// Not yet valid at probe time.
    pub not_yet_valid: bool,
}

/// What a TLS handshake's presented certificate chain shows: linkage,
/// signatures, validity and hostname, without a trust-anchor lookup.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainReport {
    /// Presented certificates, leaf first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chain: Vec<ChainCert>,
    /// `true` when every presented certificate is in its validity period and
    /// each presented link has a matching issuer name, a verified signature
    /// and a CA issuer. `None` when no certificate was presented. Trust
    /// anchors, revocation and name constraints are not checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_valid: Option<bool>,
    /// Problems in the presented chain (expiry, broken issuer links, failed
    /// or unsupported signatures, non-CA issuers).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chain_issues: Vec<String>,
    /// Whether the checked hostname matches the leaf certificate's
    /// SAN/CN. `None` when no leaf certificate or hostname was available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname_matches: Option<bool>,
}

impl ChainReport {
    /// Whether any presented certificate has a key or signature algorithm
    /// that is not post-quantum (unknown counts as not PQ).
    pub fn has_non_pq_cert(&self) -> bool {
        self.chain.iter().any(|c| {
            !is_pq_signature(&c.info.key_algorithm) || !is_pq_signature(&c.info.signature_algorithm)
        })
    }

    /// A short human summary for a finding's detail, when there is anything
    /// to say beyond the leaf certificate.
    pub fn note(&self) -> Option<String> {
        if self.chain.is_empty() {
            return None;
        }
        let n = self.chain.len();
        let mut parts: Vec<String> = Vec::new();
        if n > 1 {
            parts.push(format!("{n} certificates"));
        } else if self.chain[0].self_signed {
            parts.push("self-signed certificate".into());
        }
        if !self.chain_issues.is_empty() {
            parts.push(format!("issues: {}", self.chain_issues.join("; ")));
        } else if n > 1 && self.chain_valid == Some(true) {
            parts.push("links verified".into());
        }
        if self.hostname_matches == Some(false) {
            parts.push("hostname does not match certificate".into());
        }
        (!parts.is_empty()).then(|| format!("chain: {}", parts.join(", ")))
    }
}

fn key_algorithm(oid: &str) -> &'static str {
    match oid {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => "RSA",
        "1.2.840.10045.2.1" => "EC",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        "1.2.840.10040.4.1" => "DSA",
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        o if o.starts_with("2.16.840.1.101.3.4.3.") => "SLH-DSA",
        "2.16.840.1.101.3.4.4.1" => "ML-KEM-512",
        "2.16.840.1.101.3.4.4.2" => "ML-KEM-768",
        "2.16.840.1.101.3.4.4.3" => "ML-KEM-1024",
        _ => "unknown",
    }
}

fn curve(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "1.2.840.10045.3.1.7" => "P-256",
        "1.3.132.0.34" => "P-384",
        "1.3.132.0.35" => "P-521",
        "1.3.36.3.3.2.8.1.1.7" => "brainpoolP256r1",
        _ => return None,
    })
}

pub fn signature_algorithm(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.10" => "RSASSA-PSS",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        "1.2.840.10040.4.1" | "2.16.840.1.101.3.4.3.2" => "DSA",
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        other => return other.to_string(),
    }
    .to_string()
}

pub fn is_pq_signature(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    n.contains("ML-DSA") || n.contains("SLH-DSA") || n.contains("ML_DSA")
}

/// Whether a public-key algorithm name is post-quantum (ML-DSA, SLH-DSA or
/// ML-KEM). Unlike `is_pq_signature`, this includes key-encapsulation keys.
pub fn is_pq_public_key(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    is_pq_signature(name)
        || n.contains("ML-KEM")
        || n.contains("ML_KEM")
        || n.contains("MLKEM")
        || n.contains("SLH_DSA")
}

fn name(n: &X509Name<'_>) -> String {
    n.iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok().map(str::to_string))
        .unwrap_or_else(|| n.to_string())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn general_name_value(gn: &GeneralName<'_>) -> Option<String> {
    match gn {
        GeneralName::DNSName(d) => Some((*d).to_string()),
        GeneralName::RFC822Name(e) => Some((*e).to_string()),
        GeneralName::URI(u) => Some((*u).to_string()),
        GeneralName::IPAddress(b) => match b.len() {
            4 => Some(std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string()),
            16 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(b);
                Some(std::net::Ipv6Addr::from(a).to_string())
            }
            _ => None,
        },
        _ => None,
    }
}

fn cert_info(cert: &X509Certificate<'_>, der: &[u8]) -> CertInfo {
    let spki = cert.public_key();
    let key_oid = spki.algorithm.algorithm.to_id_string();
    let alg = key_algorithm(&key_oid);
    let mut key_size = None;
    let mut curve_name = None;
    match spki.parsed() {
        Ok(x509_parser::public_key::PublicKey::RSA(rsa)) => key_size = Some(rsa.key_size() as u32),
        Ok(x509_parser::public_key::PublicKey::EC(ec)) => key_size = Some(ec.key_size() as u32),
        _ => {}
    }
    if alg == "EC" {
        if let Some(params) = &spki.algorithm.parameters {
            if let Ok(oid) = params.as_oid() {
                curve_name = curve(&oid.to_id_string()).map(str::to_string);
            }
        }
    }
    let sig = signature_algorithm(&cert.signature_algorithm.algorithm.to_id_string());
    let eku = cert
        .extended_key_usage()
        .ok()
        .flatten()
        .map(|ext| {
            let e = ext.value;
            let mut v = Vec::new();
            if e.any {
                v.push("any".to_string());
            }
            if e.server_auth {
                v.push("serverAuth".to_string());
            }
            if e.client_auth {
                v.push("clientAuth".to_string());
            }
            if e.code_signing {
                v.push("codeSigning".to_string());
            }
            if e.email_protection {
                v.push("emailProtection".to_string());
            }
            if e.time_stamping {
                v.push("timeStamping".to_string());
            }
            if e.ocsp_signing {
                v.push("ocspSigning".to_string());
            }
            for oid in &e.other {
                v.push(oid.to_id_string());
            }
            v
        })
        .unwrap_or_default();
    let sans = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|ext| {
            let mut v = Vec::new();
            for gn in &ext.value.general_names {
                match gn {
                    GeneralName::DNSName(d) => v.push((*d).to_string()),
                    GeneralName::RFC822Name(e) => v.push((*e).to_string()),
                    GeneralName::URI(u) => v.push((*u).to_string()),
                    GeneralName::IPAddress(b) => match b.len() {
                        4 => v.push(std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string()),
                        16 => {
                            let mut a = [0u8; 16];
                            a.copy_from_slice(b);
                            v.push(std::net::Ipv6Addr::from(a).to_string());
                        }
                        _ => {}
                    },
                    _ => {}
                }
            }
            v
        })
        .unwrap_or_default();
    let key_usage = cert
        .key_usage()
        .ok()
        .flatten()
        .map(|ext| {
            let k = ext.value;
            let mut v = Vec::new();
            if k.digital_signature() {
                v.push("digitalSignature".to_string());
            }
            if k.non_repudiation() {
                v.push("contentCommitment".to_string());
            }
            if k.key_encipherment() {
                v.push("keyEncipherment".to_string());
            }
            if k.data_encipherment() {
                v.push("dataEncipherment".to_string());
            }
            if k.key_agreement() {
                v.push("keyAgreement".to_string());
            }
            if k.key_cert_sign() {
                v.push("keyCertSign".to_string());
            }
            if k.crl_sign() {
                v.push("cRLSign".to_string());
            }
            if k.encipher_only() {
                v.push("encipherOnly".to_string());
            }
            if k.decipher_only() {
                v.push("decipherOnly".to_string());
            }
            v
        })
        .unwrap_or_default();
    let mut is_ca = None;
    let mut path_len = None;
    let mut ski = None;
    let mut aki = None;
    let mut policies = Vec::new();
    let mut crl_urls = Vec::new();
    let mut ocsp_urls = Vec::new();
    let mut ca_issuer_urls = Vec::new();
    for ext in cert.extensions() {
        match ext.parsed_extension() {
            ParsedExtension::BasicConstraints(bc) => {
                is_ca = Some(bc.ca);
                path_len = bc.path_len_constraint;
            }
            ParsedExtension::SubjectKeyIdentifier(ki) => ski = Some(hex(ki.0)),
            ParsedExtension::AuthorityKeyIdentifier(a) => {
                if let Some(ki) = &a.key_identifier {
                    aki = Some(hex(ki.0));
                }
            }
            ParsedExtension::CertificatePolicies(ps) => {
                for policy in ps {
                    let oid = policy.policy_id.to_id_string();
                    if !policies.contains(&oid) {
                        policies.push(oid);
                    }
                }
            }
            ParsedExtension::CRLDistributionPoints(points) => {
                for point in &points.points {
                    if let Some(DistributionPointName::FullName(names)) = &point.distribution_point
                    {
                        for name in names {
                            if let Some(value) = general_name_value(name) {
                                if !crl_urls.contains(&value) {
                                    crl_urls.push(value);
                                }
                            }
                        }
                    }
                }
            }
            ParsedExtension::AuthorityInfoAccess(aia) => {
                for desc in aia.iter() {
                    let Some(value) = general_name_value(&desc.access_location) else {
                        continue;
                    };
                    let target = match desc.access_method.to_id_string().as_str() {
                        "1.3.6.1.5.5.7.48.1" => &mut ocsp_urls,
                        "1.3.6.1.5.5.7.48.2" => &mut ca_issuer_urls,
                        _ => continue,
                    };
                    if !target.contains(&value) {
                        target.push(value);
                    }
                }
            }
            _ => {}
        }
    }
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der);
    CertInfo {
        subject: name(cert.subject()),
        issuer: name(cert.issuer()),
        key_algorithm: alg.to_string(),
        key_size,
        curve: curve_name,
        pq: is_pq_signature(alg) && is_pq_signature(&sig),
        signature_algorithm: sig,
        eku,
        sans,
        key_usage,
        is_ca,
        path_len,
        ski,
        aki,
        policies,
        crl_urls,
        ocsp_urls,
        ca_issuer_urls,
        not_before_unix: cert.validity().not_before.timestamp(),
        not_after_unix: cert.validity().not_after.timestamp(),
        sha256: hex(digest.as_ref()),
    }
}

/// Parse a DER certificate. `None` if it isn't one.
pub fn parse(der: &[u8]) -> Option<CertInfo> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    Some(cert_info(&cert, der))
}

/// Parsed X.509 certificate revocation list metadata (signature algorithm,
/// issuer, update times and revoked count). The CRL signature is not verified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrlInfo {
    pub issuer: String,
    pub signature_algorithm: String,
    #[serde(default)]
    pub revoked_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crl_number: Option<String>,
    pub this_update_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_update_unix: Option<i64>,
    pub sha256: String,
    pub pq: bool,
}

/// Parse a DER X.509 CRL. `None` if it isn't one.
pub fn parse_crl(der: &[u8]) -> Option<CrlInfo> {
    use x509_parser::revocation_list::CertificateRevocationList;
    let (_, crl) = CertificateRevocationList::from_der(der).ok()?;
    let sig = signature_algorithm(&crl.signature_algorithm.algorithm.to_id_string());
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der);
    Some(CrlInfo {
        issuer: name(crl.issuer()),
        signature_algorithm: sig.clone(),
        revoked_count: crl.iter_revoked_certificates().count(),
        crl_number: crl.crl_number().map(|n| n.to_string()),
        this_update_unix: crl.last_update().timestamp(),
        next_update_unix: crl.next_update().map(|t| t.timestamp()),
        sha256: hex(digest.as_ref()),
        pq: is_pq_signature(&sig),
    })
}

/// Public-key algorithm, size, curve and PQ flag for an X.509
/// SubjectPublicKeyInfo or PKCS#1 RSA public key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKeyInfo {
    pub key_algorithm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_size: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub curve: Option<String>,
    pub pq: bool,
}

impl PublicKeyInfo {
    pub fn key_label(&self) -> String {
        match (self.key_algorithm.as_str(), &self.curve, self.key_size) {
            ("EC", Some(c), _) => format!("EC {c}"),
            ("RSA", _, Some(n)) => format!("RSA-{n}"),
            (alg, _, _) => alg.to_string(),
        }
    }
}

/// Parse a DER SubjectPublicKeyInfo (`BEGIN PUBLIC KEY`). `None` if it isn't one.
pub fn parse_public_key_der(der: &[u8]) -> Option<PublicKeyInfo> {
    let (_, spki) = x509_parser::x509::SubjectPublicKeyInfo::from_der(der).ok()?;
    let key_oid = spki.algorithm.algorithm.to_id_string();
    let alg = key_algorithm(&key_oid);
    let mut key_size = None;
    let mut curve_name = None;
    match spki.parsed() {
        Ok(x509_parser::public_key::PublicKey::RSA(rsa)) => key_size = Some(rsa.key_size() as u32),
        Ok(x509_parser::public_key::PublicKey::EC(ec)) => key_size = Some(ec.key_size() as u32),
        _ => {}
    }
    if alg == "EC" {
        if let Some(params) = &spki.algorithm.parameters {
            if let Ok(oid) = params.as_oid() {
                curve_name = curve(&oid.to_id_string()).map(str::to_string);
            }
        }
    }
    Some(PublicKeyInfo {
        key_algorithm: alg.to_string(),
        key_size,
        curve: curve_name,
        pq: is_pq_public_key(alg),
    })
}

/// Parse a DER PKCS#1 RSA public key (`BEGIN RSA PUBLIC KEY`).
pub fn parse_rsa_public_key_der(der: &[u8]) -> Option<PublicKeyInfo> {
    let (_, rsa) = x509_parser::public_key::RSAPublicKey::from_der(der).ok()?;
    let size = rsa.key_size();
    Some(PublicKeyInfo {
        key_algorithm: "RSA".into(),
        key_size: (size > 0).then_some(size as u32),
        curve: None,
        pq: false,
    })
}

/// Verify one certificate's signature with the given issuer public key
/// (itself for a self-signed certificate). `None` when the algorithm is not
/// supported; `Some(false)` when the signature does not verify.
fn verify_cert_signature(
    cert: &X509Certificate<'_>,
    issuer: &SubjectPublicKeyInfo<'_>,
) -> Option<bool> {
    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    let pq_alg: Option<&'static dyn signature::VerificationAlgorithm> = match sig_oid.as_str() {
        "2.16.840.1.101.3.4.3.17" => Some(&signature::ML_DSA_44),
        "2.16.840.1.101.3.4.3.18" => Some(&signature::ML_DSA_65),
        "2.16.840.1.101.3.4.3.19" => Some(&signature::ML_DSA_87),
        _ => None,
    };
    if let Some(alg) = pq_alg {
        let key = UnparsedPublicKey::new(alg, issuer.raw);
        return Some(
            key.verify(cert.tbs_certificate.as_ref(), &cert.signature_value.data)
                .is_ok(),
        );
    }
    match cert.verify_signature(Some(issuer)) {
        Ok(()) => Some(true),
        Err(X509Error::SignatureUnsupportedAlgorithm) => None,
        Err(_) => Some(false),
    }
}

fn role(i: usize) -> &'static str {
    if i == 0 {
        "leaf certificate"
    } else if i == 1 {
        "issuer certificate"
    } else {
        "chain certificate"
    }
}

fn dns_matches(pattern: &str, host: &str) -> bool {
    let p = pattern.trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = p.strip_prefix("*.") {
        host.strip_suffix(suffix)
            .and_then(|prefix| prefix.strip_suffix('.'))
            .is_some_and(|label| !label.is_empty() && !label.contains('.'))
    } else {
        p == host
    }
}

fn ip_matches(ip: IpAddr, bytes: &[u8]) -> bool {
    match ip {
        IpAddr::V4(v4) => bytes == v4.octets(),
        IpAddr::V6(v6) => bytes == v6.octets(),
    }
}

fn hostname_matches(host: &str, cert: &X509Certificate<'_>) -> bool {
    let host = host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    let ip = host.parse::<IpAddr>().ok();
    let mut saw_name = false;
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for name in &ext.value.general_names {
            match name {
                GeneralName::DNSName(d) => {
                    saw_name = true;
                    if ip.is_none() && dns_matches(d, &host) {
                        return true;
                    }
                }
                GeneralName::IPAddress(b) => {
                    saw_name = true;
                    if ip.is_some_and(|ip| ip_matches(ip, b)) {
                        return true;
                    }
                }
                _ => {}
            }
        }
    }
    if saw_name {
        return false;
    }
    // No DNS/IP SAN: fall back to the common name (legacy certificates).
    cert.subject()
        .iter_common_name()
        .next()
        .and_then(|a| a.as_str().ok())
        .is_some_and(|cn| match ip {
            Some(ip) => cn.parse::<IpAddr>().is_ok_and(|c| c == ip),
            None => dns_matches(cn, &host),
        })
}

/// Order a local certificate bundle into a single chain, leaf first. Returns
/// `None` when the bundle is not one linked chain (for example a CA bundle
/// with several unrelated roots, or a single certificate).
pub fn order_chain(ders: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
    if ders.len() < 2 {
        return None;
    }
    struct Meta<'a> {
        der: &'a [u8],
        subject: &'a [u8],
        issuer: &'a [u8],
        self_issued: bool,
    }
    let mut meta = Vec::with_capacity(ders.len());
    for der in ders {
        let (_, cert) = X509Certificate::from_der(der).ok()?;
        let subject = cert.tbs_certificate.subject.as_raw();
        let issuer = cert.tbs_certificate.issuer.as_raw();
        meta.push(Meta {
            der,
            subject,
            issuer,
            self_issued: subject == issuer,
        });
    }
    // A certificate that issues another one (other than itself) is a CA, not
    // the leaf. One leaf means the bundle can describe a single chain.
    let leaves: Vec<usize> = (0..meta.len())
        .filter(|&i| {
            !meta
                .iter()
                .enumerate()
                .any(|(j, m)| j != i && m.issuer == meta[i].subject)
        })
        .collect();
    if leaves.len() != 1 {
        return None;
    }
    let mut order = Vec::with_capacity(meta.len());
    let mut used = vec![false; meta.len()];
    let mut cur = leaves[0];
    loop {
        if used[cur] {
            return None;
        }
        used[cur] = true;
        order.push(meta[cur].der.to_vec());
        if meta[cur].self_issued || order.len() == meta.len() {
            break;
        }
        cur = meta
            .iter()
            .enumerate()
            .find(|(j, m)| !used[*j] && m.subject == meta[cur].issuer)
            .map(|(j, _)| j)?;
    }
    (order.len() == meta.len()).then_some(order)
}

/// Validate the certificate chain a TLS server presented (leaf first):
/// expiry, issuer/subject links, signatures under the next certificate's
/// key, CA constraints and hostname match. No trust-anchor lookup or
/// revocation check is done.
pub fn chain_report(chain_der: &[Vec<u8>], host: Option<&str>, now: i64) -> ChainReport {
    if chain_der.is_empty() {
        return ChainReport::default();
    }
    let mut issues: Vec<String> = Vec::new();
    let mut parsed: Vec<(X509Certificate<'_>, CertInfo)> = Vec::with_capacity(chain_der.len());
    for (i, der) in chain_der.iter().enumerate() {
        match X509Certificate::from_der(der) {
            Ok((_, cert)) => {
                let info = cert_info(&cert, der);
                parsed.push((cert, info));
            }
            Err(_) => {
                issues.push(format!("{} could not be parsed", role(i)));
            }
        }
    }
    if parsed.is_empty() {
        return ChainReport {
            chain: Vec::new(),
            chain_valid: Some(false),
            chain_issues: issues,
            hostname_matches: None,
        };
    }
    let n = parsed.len();
    let mut chain = Vec::with_capacity(n);
    for i in 0..n {
        let (cert, info) = &parsed[i];
        let expired = now > info.not_after_unix;
        if expired {
            issues.push(format!(
                "{} ({}) expired {}",
                role(i),
                info.subject,
                date(info.not_after_unix)
            ));
        }
        let not_yet_valid = now < info.not_before_unix;
        if not_yet_valid {
            issues.push(format!(
                "{} ({}) not yet valid until {}",
                role(i),
                info.subject,
                date(info.not_before_unix)
            ));
        }
        if matches!(
            info.signature_algorithm.as_str(),
            "md5WithRSAEncryption" | "sha1WithRSAEncryption" | "ecdsa-with-SHA1" | "dsa-with-sha1"
        ) {
            issues.push(format!(
                "{} ({}) uses legacy signature algorithm {}",
                role(i),
                info.subject,
                info.signature_algorithm
            ));
        }
        if i == 0 && cert.is_ca() {
            issues.push(format!(
                "leaf certificate ({}) has CA:TRUE; servers should present a non-CA end-entity certificate",
                info.subject
            ));
        }
        if i == 0
            && host.is_some()
            && !info.eku.is_empty()
            && !info.eku.iter().any(|e| e == "serverAuth" || e == "any")
        {
            issues.push(format!(
                "leaf certificate ({}) EKU does not include serverAuth",
                info.subject
            ));
        }
        for ext in cert.extensions() {
            if ext.critical
                && matches!(
                    ext.parsed_extension(),
                    ParsedExtension::UnsupportedExtension { .. }
                        | ParsedExtension::ParseError { .. }
                )
            {
                issues.push(format!(
                    "{} ({}) has an unsupported critical extension {}",
                    role(i),
                    info.subject,
                    ext.oid
                ));
            }
        }
        let self_issued = cert.subject().as_raw() == cert.issuer().as_raw();
        let (issuer_name_matches, signature_verified, self_signed) = if i + 1 < n {
            let (next, next_info) = &parsed[i + 1];
            let name_match = cert.issuer().as_raw() == next.subject().as_raw();
            if !name_match {
                issues.push(format!(
                    "{} ({}) issuer does not match the next certificate's subject ({})",
                    role(i),
                    info.subject,
                    next_info.subject
                ));
            }
            let sig = verify_cert_signature(cert, next.public_key());
            match sig {
                Some(true) => {}
                Some(false) => issues.push(format!(
                    "{} ({}) signature does not verify with the next certificate's key",
                    role(i),
                    info.subject
                )),
                None => issues.push(format!(
                    "{} ({}) signature algorithm {} could not be verified",
                    role(i),
                    info.subject,
                    info.signature_algorithm
                )),
            }
            if !next.is_ca() {
                issues.push(format!(
                    "{} ({}) is not a CA but signs {} ({})",
                    role(i + 1),
                    next_info.subject,
                    role(i),
                    info.subject
                ));
            }
            if !next_info.key_usage.is_empty()
                && !next_info.key_usage.iter().any(|u| u == "keyCertSign")
            {
                issues.push(format!(
                    "{} ({}) has a Key Usage extension without keyCertSign but signs {} ({})",
                    role(i + 1),
                    next_info.subject,
                    role(i),
                    info.subject
                ));
            }
            if let Some(limit) = next_info.path_len {
                if i as u32 > limit {
                    issues.push(format!(
                        "{} ({}) pathLenConstraint {} is exceeded by {} intermediate CA(s) below it",
                        role(i + 1),
                        next_info.subject,
                        limit,
                        i
                    ));
                }
            }
            (Some(name_match), sig, false)
        } else if self_issued {
            let sig = verify_cert_signature(cert, cert.public_key());
            match sig {
                Some(true) => {}
                Some(false) => issues.push(format!(
                    "{} ({}) self-signature does not verify",
                    role(i),
                    info.subject
                )),
                None => issues.push(format!(
                    "{} ({}) signature algorithm {} could not be verified",
                    role(i),
                    info.subject,
                    info.signature_algorithm
                )),
            }
            (Some(true), sig, sig == Some(true))
        } else {
            // A normal server omits the root; the presented chain stops here.
            (None, None, false)
        };
        chain.push(ChainCert {
            info: info.clone(),
            ca: cert.is_ca(),
            self_signed,
            issuer_name_matches,
            signature_verified,
            expired,
            not_yet_valid,
        });
    }
    let hostname_matches = host
        .filter(|h| !h.trim().is_empty())
        .map(|h| hostname_matches(h, &parsed[0].0));
    ChainReport {
        chain,
        chain_valid: Some(issues.is_empty()),
        chain_issues: issues,
        hostname_matches,
    }
}

/// Unix seconds as YYYY-MM-DD (UTC).
pub fn date(unix: i64) -> String {
    // Civil-from-days, Howard Hinnant's algorithm.
    let z = unix.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

/// Unix seconds as an RFC 3339 timestamp (UTC).
pub fn rfc3339(unix: i64) -> String {
    let secs = unix.rem_euclid(86_400);
    format!(
        "{}T{:02}:{:02}:{:02}Z",
        date(unix),
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_an_ecdsa_certificate() {
        let c = rcgen::generate_simple_self_signed(vec!["db.internal".into()]).unwrap();
        let info = parse(c.cert.der()).unwrap();
        assert_eq!(info.key_algorithm, "EC");
        // rcgen's default key is ECDSA P-384.
        assert_eq!(info.curve.as_deref(), Some("P-384"));
        assert_eq!(info.key_label(), "EC P-384");
        assert_eq!(info.signature_algorithm, "ecdsa-with-SHA384");
        assert!(!info.pq);
        assert_eq!(info.sha256.len(), 64);
        assert!(info.not_after_unix > info.not_before_unix);
    }

    #[test]
    fn garbage_is_not_a_certificate() {
        assert!(parse(b"not a certificate").is_none());
    }

    #[test]
    fn dates() {
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(1_796_489_003), "2026-12-05");
        assert_eq!(rfc3339(1_796_489_003), "2026-12-05T16:43:23Z");
        assert_eq!(date(951_782_400), "2000-02-29");
    }

    fn chain_for_leaf(leaf_san: &str) -> Vec<Vec<u8>> {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
            KeyUsagePurpose,
        };
        let root_key = KeyPair::generate().unwrap();
        let mut root_params = CertificateParams::new(Vec::new()).unwrap();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let mut root_dn = DistinguishedName::new();
        root_dn.push(DnType::CommonName, "Test Root CA");
        root_params.distinguished_name = root_dn;
        let _root = root_params.self_signed(&root_key).unwrap();

        let inter_key = KeyPair::generate().unwrap();
        let mut inter_params = CertificateParams::new(Vec::new()).unwrap();
        inter_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        inter_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let mut inter_dn = DistinguishedName::new();
        inter_dn.push(DnType::CommonName, "Test Intermediate CA");
        inter_params.distinguished_name = inter_dn;
        let inter = inter_params
            .signed_by(&inter_key, &Issuer::from_params(&root_params, &root_key))
            .unwrap();

        let leaf_key = KeyPair::generate().unwrap();
        let leaf_params = CertificateParams::new(vec![leaf_san.to_string()]).unwrap();
        let leaf = leaf_params
            .signed_by(&leaf_key, &Issuer::from_params(&inter_params, &inter_key))
            .unwrap();
        vec![
            leaf.der().to_vec(),
            inter.der().to_vec(),
            _root.der().to_vec(),
        ]
    }

    #[test]
    fn validates_a_presented_chain() {
        let chain = chain_for_leaf("localhost");
        let r = chain_report(&chain, Some("localhost"), 1_800_000_000);
        assert_eq!(r.chain.len(), 3);
        assert_eq!(r.chain_valid, Some(true), "{:?}", r.chain_issues);
        assert!(r.chain_issues.is_empty());
        assert_eq!(r.hostname_matches, Some(true));
        assert!(r.chain[0].issuer_name_matches == Some(true));
        assert!(r.chain[0].signature_verified == Some(true));
        assert!(!r.chain[0].ca && !r.chain[0].expired);
        assert!(r.chain[1].ca && !r.chain[1].self_signed);
        assert!(r.chain[2].ca && r.chain[2].self_signed);
        assert!(r.note().unwrap().contains("3 certificates"));
        assert!(r.note().unwrap().contains("links verified"));

        let bad_host = chain_report(&chain, Some("shop.example.com"), 1_800_000_000);
        assert_eq!(bad_host.chain_valid, Some(true));
        assert_eq!(bad_host.hostname_matches, Some(false));
        assert!(bad_host.note().unwrap().contains("hostname does not match"));

        // A leaf and its intermediate alone still verify; the root is omitted.
        let two = chain_report(&chain[..2], Some("localhost"), 1_800_000_000);
        assert_eq!(two.chain_valid, Some(true));
        assert_eq!(two.chain[1].issuer_name_matches, None);
        assert_eq!(two.chain[1].signature_verified, None);
        assert!(!two.chain[1].self_signed);
    }

    #[test]
    fn flags_broken_chains_and_expiry() {
        let leaf = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let unrelated = rcgen::generate_simple_self_signed(vec!["other.example".into()]).unwrap();
        let r = chain_report(
            &[leaf.cert.der().to_vec(), unrelated.cert.der().to_vec()],
            Some("localhost"),
            1_800_000_000,
        );
        assert_eq!(r.chain_valid, Some(false));
        assert!(r
            .chain_issues
            .iter()
            .any(|i| i.contains("signature does not verify")));
        assert!(r.chain_issues.iter().any(|i| i.contains("is not a CA")));

        use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
        let other_key = KeyPair::generate().unwrap();
        let mut other_params = CertificateParams::new(Vec::new()).unwrap();
        let mut other_dn = DistinguishedName::new();
        other_dn.push(DnType::CommonName, "Different CA");
        other_params.distinguished_name = other_dn;
        let other = other_params.self_signed(&other_key).unwrap();
        let r = chain_report(
            &[leaf.cert.der().to_vec(), other.der().to_vec()],
            Some("localhost"),
            1_800_000_000,
        );
        assert_eq!(r.chain_valid, Some(false));
        assert!(r
            .chain_issues
            .iter()
            .any(|i| i.contains("issuer does not match")));

        use rcgen::date_time_ymd;
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.not_before = date_time_ymd(2020, 1, 1);
        params.not_after = date_time_ymd(2021, 1, 1);
        let old = params.self_signed(&key).unwrap();
        let r = chain_report(&[old.der().to_vec()], Some("localhost"), 1_800_000_000);
        assert!(r.chain[0].expired);
        assert_eq!(r.chain_valid, Some(false));
        assert!(r.chain_issues.iter().any(|i| i.contains("expired")));
        assert_eq!(r.hostname_matches, Some(true));
    }

    #[test]
    fn matches_hostnames_and_wildcards() {
        assert!(dns_matches("api.example.com", "api.example.com"));
        assert!(dns_matches("API.Example.com.", "api.example.com"));
        assert!(dns_matches("*.example.com", "api.example.com"));
        assert!(!dns_matches("*.example.com", "example.com"));
        assert!(!dns_matches("*.example.com", "a.b.example.com"));
        assert!(!dns_matches("api.example.com", "evil-api.example.com"));

        let made = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])
            .unwrap();
        let der = made.cert.der().to_vec();
        assert_eq!(
            chain_report(std::slice::from_ref(&der), Some("127.0.0.1"), 1_800_000_000)
                .hostname_matches,
            Some(true)
        );
        assert_eq!(
            chain_report(std::slice::from_ref(&der), Some("localhost"), 1_800_000_000)
                .hostname_matches,
            Some(true)
        );
        assert_eq!(
            chain_report(&[der], Some("other.example"), 1_800_000_000).hostname_matches,
            Some(false)
        );
    }

    #[test]
    fn orders_local_bundles_into_one_chain() {
        let chain = chain_for_leaf("localhost");
        let mut reversed = chain.clone();
        reversed.reverse();
        let ordered = order_chain(&reversed).unwrap();
        assert_eq!(ordered, chain);
        assert!(order_chain(&chain[..1]).is_none());
        let mut with_unrelated = chain.clone();
        let other = rcgen::generate_simple_self_signed(vec!["other.example".into()]).unwrap();
        with_unrelated.push(other.cert.der().to_vec());
        assert!(order_chain(&with_unrelated).is_none());
    }

    #[test]
    fn names_and_pq() {
        assert_eq!(
            signature_algorithm("1.2.840.113549.1.1.11"),
            "sha256WithRSAEncryption"
        );
        assert!(is_pq_signature("ML-DSA-65"));
        assert!(!is_pq_signature("ecdsa-with-SHA256"));
    }
}
