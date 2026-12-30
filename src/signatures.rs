//! `pq-doctor signatures`: grade the authentication and signature algorithms
//! a live TLS or SSH endpoint actually presents.
//!
//! `probe` grades transport key exchange. This command answers the other half
//! of the handshake: the certificate public key, the signature on the
//! certificate and the TLS handshake signature (or the SSH host-key algorithms
//! an SSH server offers). It is read-only: it completes the same handshakes as
//! `probe`, sends no application data, and checks the presented certificate
//! chain's links, signatures, validity and hostname without a trust-anchor
//! lookup.

use std::time::Duration;

use anyhow::Result;

use crate::cert::{self, CertInfo};
use crate::report::{Evidence, Finding, Status};
use crate::target::{Kind, Target};
use crate::tls::{StartTls, TlsProbe};

pub fn is_pq_auth_scheme(s: &str) -> bool {
    let n = s.to_ascii_uppercase();
    n.contains("ML_DSA") || n.contains("ML-DSA") || n.contains("MLDSA") || n.contains("SLH")
}

fn pq_word(pq: bool) -> &'static str {
    if pq {
        "PQ"
    } else {
        "classical"
    }
}

/// One TLS (or QUIC/TDS/STARTTLS) endpoint's signature readiness.
pub fn probe(t: &Target, timeout: Duration) -> Finding {
    let label = t.label();
    let sni = t.sni.as_deref();
    match t.kind {
        Kind::Ssh => ssh_hit(&label, crate::ssh::probe(&t.host, t.port, timeout)),
        Kind::Ike => {
            let note = match crate::ike::probe(&t.host, t.port, timeout) {
                Ok(_) => "IKEv2 responder answered IKE_SA_INIT; peer authentication (IKE_AUTH certificates and signatures) is not exchanged, so it is not graded".to_string(),
                Err(e) => format!(
                    "{e:#}; IKEv2 peer authentication is not graded (no IKE_AUTH is sent)"
                ),
            };
            Finding::new(label, Status::Unknown, note).with_check("ike")
        }
        Kind::Quic => tls_hit(
            &label,
            crate::quic::probe(&t.host, t.port, sni, timeout),
        ),
        Kind::Tls(mode) | Kind::Service(_, mode) => {
            tls_hit(
                &label,
                crate::tls::probe_auth(&t.host, t.port, sni, mode, timeout),
            )
        }
        Kind::MaybeTls("redis") if crate::tls::answers_redis_ping(&t.host, t.port) => {
            Finding::new(
                label,
                Status::NotPq,
                "no TLS on this port: plaintext Redis (it answered PING); no certificate or authenticated handshake signature",
            )
            .with_check("tls-signature")
        }
        Kind::MaybeTls(name) => maybe_tls_hit(
            &label,
            name,
            crate::tls::probe_auth(&t.host, t.port, sni, StartTls::None, timeout),
        ),
    }
}

/// Probe many targets, a bounded number at a time, keeping input order.
pub fn probe_all(targets: &[Target], timeout: Duration, parallel: usize) -> Vec<Finding> {
    let mut out = Vec::with_capacity(targets.len());
    let n = targets.len();
    for chunk in targets.chunks(parallel.max(1)) {
        crate::progress::step(if n == 1 {
            format!("Probing signatures for {}", chunk[0].label())
        } else {
            format!("Probing signatures for {n} endpoints ({} done)", out.len())
        });
        let results: Vec<Finding> = std::thread::scope(|s| {
            let handles: Vec<_> = chunk
                .iter()
                .map(|t| s.spawn(move || probe(t, timeout)))
                .collect();
            handles
                .into_iter()
                .zip(chunk)
                .map(|(h, t)| {
                    h.join().unwrap_or_else(|_| {
                        Finding::new(t.label(), Status::Unknown, "probe panicked")
                            .with_check(check_for(t))
                    })
                })
                .collect()
        });
        out.extend(results);
    }
    out
}

fn check_for(t: &Target) -> &'static str {
    match t.kind {
        Kind::Ssh => "ssh-host-key",
        Kind::Ike => "ike",
        _ => "tls-signature",
    }
}

fn tls_hit(layer: &str, r: Result<TlsProbe>) -> Finding {
    let p = match r {
        Ok(p) => p,
        Err(e) => {
            let msg = format!("{e:#}");
            if msg.contains("SSL turned off") {
                return Finding::new(
                    layer,
                    Status::NotPq,
                    "SSL turned off: connections are plaintext; no certificate or authenticated handshake signature",
                )
                .with_check("tls-signature");
            }
            return Finding::new(layer, Status::Unknown, msg).with_check("tls-signature");
        }
    };
    let evidence = Evidence {
        protocol: "tls".into(),
        endpoint: Some(p.endpoint.clone()),
        version: p
            .protocol
            .as_deref()
            .map(|v| v.replace("TLSv1_", "1.").replace("TLSv", "")),
        signature: p.auth_scheme.clone(),
        cert: p.cert.clone(),
        ..Default::default()
    }
    .with_chain(p.chain.clone())
    .with_client_auth((!p.quic).then_some(p.client_auth_schemes.as_deref()));
    if p.quic {
        return Finding::new(
            layer,
            Status::Unknown,
            "QUIC: the certificate and handshake signature are inside the encrypted handshake and were not inspected; use `pq-doctor probe` for the key exchange",
        )
        .with_check("tls-signature")
        .with_evidence(evidence);
    }
    let (status, verdict) = tls_verdict(
        p.cert.as_ref(),
        p.auth_scheme.as_deref(),
        &p.chain,
        p.client_auth_schemes.as_deref(),
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut parts = Vec::new();
    if let Some(c) = &p.cert {
        let days = c.days_left(now);
        let expiry = if days < 0 {
            format!(", EXPIRED {}", cert::date(c.not_after_unix))
        } else if days < 30 {
            format!(", expires in {days} days")
        } else {
            String::new()
        };
        parts.push(format!(
            "certificate key {} ({}){expiry}",
            c.key_label(),
            pq_word(cert::is_pq_signature(&c.key_algorithm))
        ));
        parts.push(format!(
            "certificate signed with {} ({})",
            c.signature_algorithm,
            pq_word(cert::is_pq_signature(&c.signature_algorithm))
        ));
    }
    if let Some(s) = &p.auth_scheme {
        parts.push(format!(
            "handshake signature {s} ({})",
            pq_word(is_pq_auth_scheme(s))
        ));
    }
    if let Some(note) = p.chain.note() {
        parts.push(note);
    }
    if let Some(note) = p.client_auth_note() {
        parts.push(note);
    }
    if parts.is_empty() {
        parts.push("no certificate or handshake signature observed".into());
    }
    let detail = format!("{}: {}; {verdict}", p.endpoint, parts.join(", "));
    Finding::new(layer, status, detail)
        .with_check("tls-signature")
        .with_evidence(evidence)
}

fn maybe_tls_hit(layer: &str, name: &str, r: Result<TlsProbe>) -> Finding {
    let e = match r {
        Ok(p) => return tls_hit(layer, Ok(p)),
        Err(e) => e,
    };
    let msg = format!("{e:#}");
    if let Some(hf) = crate::tls::handshake_failure(&e) {
        let unknown = matches!(
            hf.outcome,
            crate::tls::HandshakeOutcome::ClosedBeforeReply
                | crate::tls::HandshakeOutcome::ResetBeforeReply
                | crate::tls::HandshakeOutcome::ClosedAfterBytes(_)
                | crate::tls::HandshakeOutcome::ResetAfterBytes(_)
                | crate::tls::HandshakeOutcome::TimedOut(_)
                | crate::tls::HandshakeOutcome::Alert(_)
                | crate::tls::HandshakeOutcome::WrongVersion
        );
        if unknown {
            let detail = if matches!(
                hf.outcome,
                crate::tls::HandshakeOutcome::Alert(_) | crate::tls::HandshakeOutcome::WrongVersion
            ) {
                format!("speaks TLS, but the handshake failed: {msg}")
            } else {
                msg.clone()
            };
            let mut f =
                Finding::new(layer, Status::Unknown, detail.clone()).with_check("tls-signature");
            f.row_detail = Some(detail);
            f.failure_reason = Some(hf.outcome.reason_code().to_string());
            f.failure_text = Some(match &hf.outcome {
                crate::tls::HandshakeOutcome::TimedOut(secs) => {
                    format!("timed out after {secs} s")
                }
                crate::tls::HandshakeOutcome::NotTls(_) => "not a TLS service".into(),
                other => other.message(hf.tls_version),
            });
            return f;
        }
    }
    if msg.contains("connecting to") || msg.contains("resolving") {
        return Finding::new(layer, Status::Unknown, msg).with_check("tls-signature");
    }
    if msg.contains("handshake_failure") || msg.contains("fatal alert") || msg.contains("TLS 1.3") {
        return Finding::new(
            layer,
            Status::Unknown,
            format!("speaks TLS, but the handshake failed: {msg}"),
        )
        .with_check("tls-signature");
    }
    Finding::new(
        layer,
        Status::NotPq,
        format!(
            "no TLS handshake on this port (plaintext {name}?): no certificate or authenticated handshake signature"
        ),
    )
    .with_check("tls-signature")
}

/// Grade a TLS leaf certificate, handshake signature and presented chain.
fn tls_verdict(
    cert: Option<&CertInfo>,
    scheme: Option<&str>,
    chain: &cert::ChainReport,
    client_auth: Option<&[String]>,
) -> (Status, &'static str) {
    let (mut status, mut verdict) = auth_verdict(cert, scheme);
    if status == Status::Pq && chain.has_non_pq_cert() {
        status = Status::Partial;
        verdict = "post-quantum leaf key, certificate signature and handshake signature, but the presented chain includes a certificate that is not PQ ready; not fully PQ ready";
    } else if status == Status::Pq
        && client_auth.is_some_and(|schemes| {
            !schemes.is_empty() && schemes.iter().any(|s| !is_pq_auth_scheme(s))
        })
    {
        status = Status::Partial;
        verdict = "post-quantum server authentication, but the server's client-certificate request accepts classical signature algorithms; mTLS client authentication is not fully PQ ready";
    }
    (status, verdict)
}

/// Grade a certificate and handshake signature from live evidence.
fn auth_verdict(cert: Option<&CertInfo>, scheme: Option<&str>) -> (Status, &'static str) {
    let key_pq = cert.and_then(|c| {
        (c.key_algorithm != "unknown").then(|| cert::is_pq_signature(&c.key_algorithm))
    });
    let sig_pq = cert.and_then(|c| {
        let unknown_oid = c
            .signature_algorithm
            .starts_with(|ch: char| ch.is_ascii_digit());
        (!unknown_oid).then(|| cert::is_pq_signature(&c.signature_algorithm))
    });
    let scheme_pq = scheme.and_then(|s| (!s.contains("Unknown")).then(|| is_pq_auth_scheme(s)));

    let values = [key_pq, sig_pq, scheme_pq];
    let any_pq = values.contains(&Some(true));
    let all_pq = match (cert, scheme) {
        (Some(_), _) => key_pq == Some(true) && sig_pq == Some(true) && scheme_pq != Some(false),
        (None, Some(_)) => scheme_pq == Some(true),
        (None, None) => false,
    };
    if all_pq {
        return (
            Status::Pq,
            "post-quantum certificate key, certificate signature and handshake signature",
        );
    }
    if any_pq {
        return (
            Status::Partial,
            "some of the certificate key, certificate signature or handshake signature is post-quantum; not fully PQ ready",
        );
    }
    if cert.is_some() && key_pq == Some(false) && sig_pq == Some(false) {
        return (
            Status::NotPq,
            "classical certificate key and signature; not PQ ready",
        );
    }
    if values.contains(&Some(false)) {
        return (
            Status::NotPq,
            "classical signature algorithm observed; not PQ ready",
        );
    }
    (
        Status::Unknown,
        "algorithm unknown; cannot judge PQ readiness",
    )
}

fn ssh_hit(layer: &str, r: Result<crate::ssh::SshProbe>) -> Finding {
    let p = match r {
        Ok(p) => p,
        Err(e) => {
            return Finding::new(layer, Status::Unknown, format!("{e:#}"))
                .with_check("ssh-host-key")
        }
    };
    let evidence = Evidence {
        protocol: "ssh".into(),
        endpoint: Some(p.endpoint.clone()),
        version: Some("2.0".into()),
        ssh_host_keys: p.host_keys.clone(),
        ..Default::default()
    };
    let server = p
        .banner
        .trim_start_matches("SSH-2.0-")
        .split_whitespace()
        .next()
        .unwrap_or("SSH server")
        .to_string();
    let mut pq = Vec::new();
    let mut classical = Vec::new();
    let mut unknown = Vec::new();
    for k in &p.host_keys {
        match classify_ssh_host_key(k) {
            Some(true) => pq.push(k.clone()),
            Some(false) => classical.push(k.clone()),
            None => unknown.push(k.clone()),
        }
    }
    let list = |v: &[String]| {
        if v.is_empty() {
            "none".to_string()
        } else if v.len() <= 8 {
            v.join(", ")
        } else {
            format!("{} (+{} more)", v[..8].join(", "), v.len() - 8)
        }
    };
    let status = if !pq.is_empty() && classical.is_empty() {
        Status::Pq
    } else if !pq.is_empty() {
        Status::Partial
    } else if !classical.is_empty() {
        Status::NotPq
    } else {
        Status::Unknown
    };
    let verdict = match status {
        Status::Pq => "offers post-quantum host-key algorithms; PQ ready",
        Status::Partial => {
            "offers post-quantum host-key algorithms alongside classical ones; the client's choice decides which is used"
        }
        Status::NotPq => "classical host-key algorithms only; not PQ ready",
        _ => "no recognised host-key algorithm; cannot judge PQ readiness",
    };
    let mut parts = vec![
        format!("offers host key algorithms {}", list(&p.host_keys)),
        format!("PQ: {}", list(&pq)),
        format!("classical: {}", list(&classical)),
    ];
    if !unknown.is_empty() {
        parts.push(format!("unknown: {}", list(&unknown)));
    }
    let detail = format!("{server}: {}; {verdict}", parts.join("; "));
    Finding::new(layer, status, detail)
        .with_check("ssh-host-key")
        .with_evidence(evidence)
}

fn classify_ssh_host_key(name: &str) -> Option<bool> {
    let n = name.to_ascii_lowercase();
    if n.contains("ml-dsa")
        || n.contains("mldsa")
        || n.contains("slh-dsa")
        || n.contains("slhdsa")
        || n.contains("xmss")
        || n.contains("sphincs")
    {
        return Some(true);
    }
    if n.starts_with("ssh-rsa")
        || n.starts_with("rsa-sha2-")
        || n.starts_with("ssh-dss")
        || n.starts_with("ssh-ed25519")
        || n.starts_with("ssh-ed448")
        || n.starts_with("ecdsa-sha2-")
        || n.starts_with("sk-ssh-ed25519")
        || n.starts_with("sk-ecdsa-")
    {
        return Some(false);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert_info(key: &str, sig: &str) -> CertInfo {
        CertInfo {
            subject: "test".into(),
            issuer: "test".into(),
            key_algorithm: key.into(),
            key_size: None,
            curve: None,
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
            not_after_unix: 0,
            sha256: String::new(),
            pq: cert::is_pq_signature(key) && cert::is_pq_signature(sig),
        }
    }

    #[test]
    fn grades_tls_signatures() {
        let pq = cert_info("ML-DSA-65", "ML-DSA-65");
        assert_eq!(auth_verdict(Some(&pq), Some("ML_DSA_65")).0, Status::Pq);
        let mixed = cert_info("ML-DSA-65", "sha256WithRSAEncryption");
        assert_eq!(
            auth_verdict(Some(&mixed), Some("ML_DSA_65")).0,
            Status::Partial
        );
        let classical = cert_info("EC", "ecdsa-with-SHA384");
        assert_eq!(
            auth_verdict(Some(&classical), Some("ECDSA_NISTP384_SHA384")).0,
            Status::NotPq
        );
        let unknown = cert_info("unknown", "sha256WithRSAEncryption");
        assert_eq!(
            auth_verdict(Some(&unknown), Some("ECDSA_NISTP384_SHA384")).0,
            Status::NotPq
        );
        assert_eq!(auth_verdict(None, Some("ML_DSA_65")).0, Status::Pq);
        assert_eq!(auth_verdict(None, Some("ED25519")).0, Status::NotPq);
        assert_eq!(auth_verdict(None, None).0, Status::Unknown);
    }

    #[test]
    fn chain_grade_requires_pq_certificates_too() {
        use crate::cert::{ChainCert, ChainReport};
        let pq = cert_info("ML-DSA-65", "ML-DSA-65");
        let classical = cert_info("EC", "ecdsa-with-SHA256");
        let chain = |c: CertInfo| ChainReport {
            chain: vec![ChainCert {
                info: c,
                ca: false,
                self_signed: false,
                issuer_name_matches: None,
                signature_verified: None,
                expired: false,
                not_yet_valid: false,
            }],
            chain_valid: Some(true),
            chain_issues: Vec::new(),
            hostname_matches: Some(true),
        };
        let (status, verdict) = tls_verdict(Some(&pq), Some("ML_DSA_65"), &chain(pq.clone()), None);
        assert_eq!(status, Status::Pq, "{verdict}");
        let (status, verdict) = tls_verdict(Some(&pq), Some("ML_DSA_65"), &chain(classical), None);
        assert_eq!(status, Status::Partial);
        assert!(verdict.contains("presented chain"));
        // No chain report (e.g. QUIC) leaves the leaf verdict alone.
        let (status, _) = tls_verdict(Some(&pq), Some("ML_DSA_65"), &ChainReport::default(), None);
        assert_eq!(status, Status::Pq);
        let (status, verdict) = tls_verdict(
            Some(&pq),
            Some("ML_DSA_65"),
            &chain(pq.clone()),
            Some(&["RSA_PSS_SHA256".to_string(), "ML_DSA_65".to_string()]),
        );
        assert_eq!(status, Status::Partial);
        assert!(verdict.contains("client-certificate"), "{verdict}");
        let (status, _) = tls_verdict(
            Some(&pq),
            Some("ML_DSA_65"),
            &chain(pq.clone()),
            Some(&["ML_DSA_65".to_string()]),
        );
        assert_eq!(status, Status::Pq);
    }

    #[test]
    fn grades_ssh_host_key_lists() {
        assert_eq!(classify_ssh_host_key("ssh-ed25519"), Some(false));
        assert_eq!(classify_ssh_host_key("rsa-sha2-512"), Some(false));
        assert_eq!(classify_ssh_host_key("ssh-mldsa65"), Some(true));
        assert_eq!(classify_ssh_host_key("xmss-sha2_10_256"), Some(true));
        assert_eq!(classify_ssh_host_key("something-new"), None);
    }
}
