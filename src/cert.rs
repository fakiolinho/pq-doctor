//! What a server's certificate says about its keys: the inventory that
//! NIST IR 8547 (RSA and elliptic curves deprecated after 2030) and PCI DSS
//! 12.3.3 (documented cryptography) ask for.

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

fn key_algorithm(oid: &str) -> &'static str {
    match oid {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => "RSA",
        "1.2.840.10045.2.1" => "EC",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        o if o.starts_with("2.16.840.1.101.3.4.3.") => "SLH-DSA",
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

fn name(n: &X509Name<'_>) -> String {
    n.iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok().map(str::to_string))
        .unwrap_or_else(|| n.to_string())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parse a DER certificate. `None` if it isn't one.
pub fn parse(der: &[u8]) -> Option<CertInfo> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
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
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der);
    Some(CertInfo {
        subject: name(cert.subject()),
        issuer: name(cert.issuer()),
        key_algorithm: alg.to_string(),
        key_size,
        curve: curve_name,
        pq: is_pq_signature(alg) && is_pq_signature(&sig),
        signature_algorithm: sig,
        not_before_unix: cert.validity().not_before.timestamp(),
        not_after_unix: cert.validity().not_after.timestamp(),
        sha256: hex(digest.as_ref()),
    })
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
