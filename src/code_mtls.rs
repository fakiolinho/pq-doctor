//! Server-side mTLS / client-certificate configuration inventory for
//! `pq-doctor code`.
//!
//! Source/config evidence only: it records where a server or deployment asks
//! for client certificates (and whether verification is required or optional),
//! but never opens CA/client certificate files or verifies runtime enforcement.

use crate::code::{strip_hash_comment, strip_line_comment};
use crate::heal::{Remedy, Step};
use crate::report::{Finding, Item, Status};

const MAX_ITEMS: usize = 100;
const MAX_USES: usize = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Use {
    pub path: String,
    pub line: usize,
    pub label: String,
    pub detail: String,
}

impl Use {
    fn name(&self) -> String {
        if self.line == 0 {
            self.path.clone()
        } else {
            format!("{}:{}", self.path, self.line)
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct Inventory {
    pub uses: Vec<Use>,
    pub files_scanned: usize,
}

fn detect(l: &str, lower_path: &str) -> Option<(&'static str, &'static str)> {
    let is_haproxy = lower_path.contains("haproxy") || lower_path.contains(".haproxy");
    if l.contains("ssl_verify_client") {
        if l.contains("off") {
            return None;
        }
        if l.contains("optional") {
            return Some((
                "nginx optional client certificate verification",
                "nginx ssl_verify_client optional: the server requests a client certificate but accepts none; CA/client certificate algorithms are not inspected here",
            ));
        }
        return Some((
            "nginx required client certificate verification",
            "nginx ssl_verify_client on: clients must present a certificate; CA/client certificate algorithms and trust store are not inspected here",
        ));
    }
    if l.contains("ssl_client_certificate") || l.contains("ssl_trusted_certificate") {
        return Some((
            "nginx client CA configuration",
            "nginx ssl_client_certificate/ssl_trusted_certificate names the CA bundle used to verify client certificates; inspect its certificates with `pq-doctor keys`",
        ));
    }
    if l.contains("sslverifyclient") {
        if l.contains("none") {
            return None;
        }
        if l.contains("optional") {
            return Some((
                "Apache optional client certificate verification",
                "Apache SSLVerifyClient optional: the server requests a client certificate but accepts none; CA/client certificate algorithms are not inspected here",
            ));
        }
        return Some((
            "Apache required client certificate verification",
            "Apache SSLVerifyClient require: clients must present a certificate; CA/client certificate algorithms and trust store are not inspected here",
        ));
    }
    if (is_haproxy || l.contains("bind") || l.contains("ssl"))
        && (l.contains("verify required") || l.contains("verify optional"))
    {
        let required = l.contains("verify required");
        return Some((
            if required {
                "HAProxy required client certificate verification"
            } else {
                "HAProxy optional client certificate verification"
            },
            if required {
                "HAProxy verify required: clients must present a certificate; CA/client certificate algorithms are not inspected here"
            } else {
                "HAProxy verify optional: a client certificate is requested when offered; CA/client certificate algorithms are not inspected here"
            },
        ));
    }
    if l.contains("auth-tls-verify-client") {
        if l.contains("\"off\"") || l.contains("'off'") || l.contains(": off") {
            return None;
        }
        if l.contains("optional") {
            return Some((
                "Kubernetes Ingress optional client certificate verification",
                "ingress-nginx auth-tls-verify-client optional: requests a client certificate but accepts none; inspect auth-tls-secret certificates with `pq-doctor keys`",
            ));
        }
        return Some((
            "Kubernetes Ingress client certificate verification",
            "ingress-nginx auth-tls-verify-client is enabled: clients are verified against the auth-tls-secret CA; inspect its certificates with `pq-doctor keys`",
        ));
    }
    if l.contains("require_client_certificate") && l.contains("true") {
        return Some((
            "Envoy/Istio required client certificate authentication",
            "require_client_certificate: true asks clients for a certificate; the client CA/certificate algorithms and enforcement are not inspected here",
        ));
    }
    if l.contains("requestcert") && l.contains("true") {
        return Some((
            "Node.js TLS client certificate request",
            "Node.js requestCert: true asks clients for a certificate; verify rejectUnauthorized/CA settings and the client-certificate algorithms",
        ));
    }
    if l.contains("cert_required") || l.contains("cert_optional") {
        return Some((
            "Python TLS client certificate verification",
            "Python ssl verify_mode CERT_REQUIRED/CERT_OPTIONAL configures client-certificate verification; CA/client certificate algorithms are not inspected here",
        ));
    }
    if l.contains("requireandverifyclientcert")
        || l.contains("verifyclientcertifgiven")
        || l.contains("requireanyclientcert")
        || l.contains("requestclientcert")
    {
        return Some((
            "Go TLS client certificate authentication",
            "Go crypto/tls ClientAuth configures client-certificate requests/verification; CA/client certificate algorithms are not inspected here",
        ));
    }
    if l.contains("setneedclientauth(true)") || l.contains("setwantclientauth(true)") {
        return Some((
            "Java TLS client certificate authentication",
            "Java setNeedClientAuth/setWantClientAuth configures client-certificate authentication; trust-store and client-certificate algorithms are not inspected here",
        ));
    }
    if l.contains("with_client_cert_verifier") || l.contains("webpkiclientverifier") {
        return Some((
            "Rustls client certificate verifier",
            "Rustls with_client_cert_verifier configures client-certificate verification; client CA/certificate algorithms are not inspected here",
        ));
    }
    if l.contains("ssl_verify_peer") || l.contains("ssl_verify_fail_if_no_peer_cert") {
        return Some((
            "OpenSSL client certificate verification",
            "OpenSSL SSL_VERIFY_PEER/SSL_VERIFY_FAIL_IF_NO_PEER_CERT configures client-certificate verification; CA/client certificate algorithms are not inspected here",
        ));
    }
    None
}

/// Scan one source/config file for mTLS/client-certificate configuration.
pub(crate) fn scan_file(rel: &str, text: &str, lower_path: &str, inv: &mut Inventory) {
    if inv.files_scanned >= 20_000 || inv.uses.len() >= MAX_USES {
        return;
    }
    inv.files_scanned += 1;
    let hash_style = lower_path.ends_with(".py")
        || lower_path.ends_with(".rb")
        || lower_path.ends_with(".rake")
        || lower_path.ends_with(".sh")
        || lower_path.ends_with(".bash")
        || lower_path.ends_with(".tf")
        || lower_path.ends_with(".tf.json")
        || lower_path.ends_with(".yaml")
        || lower_path.ends_with(".yml")
        || lower_path.ends_with(".properties")
        || lower_path.ends_with(".toml");
    let php = lower_path.ends_with(".php")
        || lower_path.ends_with(".phtml")
        || lower_path.ends_with(".inc");
    let mut in_block = false;
    let lines: Vec<String> = text
        .lines()
        .map(|raw| {
            let unblocked = crate::code_crypto::strip_block_comments(raw, &mut in_block);
            let a = if hash_style {
                strip_hash_comment(&unblocked)
            } else {
                strip_line_comment(&unblocked)
            };
            let b = if php { strip_hash_comment(a) } else { a };
            b.to_string()
        })
        .collect();
    for (i, line) in lines.iter().enumerate() {
        if inv.uses.len() >= MAX_USES {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with('*')
            || trimmed.starts_with("/*")
            || trimmed.starts_with("<!--")
        {
            continue;
        }
        let l = line.to_ascii_lowercase();
        if let Some((label, detail)) = detect(&l, lower_path) {
            inv.uses.push(Use {
                path: rel.to_string(),
                line: i + 1,
                label: label.to_string(),
                detail: detail.to_string(),
            });
        }
    }
}

fn summary(uses: &[Use]) -> String {
    let mut groups: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for u in uses {
        *groups.entry(u.label.clone()).or_default() += 1;
    }
    groups
        .into_iter()
        .map(|(label, n)| {
            if n == 1 {
                label
            } else {
                format!("{n} {label}")
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

pub(crate) fn code_mtls_row(inv: &Inventory) -> Option<Finding> {
    if inv.uses.is_empty() {
        return None;
    }
    let mut uses = inv.uses.clone();
    uses.sort_by(|a, b| a.path.cmp(&b.path).then(a.line.cmp(&b.line)));
    let detail = format!(
        "{} mTLS/client-certificate configuration reference(s): {}. Static source/config evidence only: CA/client-certificate files, their algorithms, trust stores and whether mTLS is enforced at runtime are not verified; inspect certificates with `pq-doctor keys`, and observe client-certificate requests with `pq-doctor signatures` or `probe`.",
        uses.len(),
        summary(&uses)
    );
    let items: Vec<Item> = uses
        .iter()
        .take(MAX_ITEMS)
        .map(|u| Item {
            name: u.name(),
            status: Some(Status::Info),
            detail: format!("{}: {}", u.label, u.detail),
        })
        .collect();
    let fix = remedy(
        "mTLS authenticates clients with certificate signatures and a CA trust chain; their NIST classical tier and change dates are reported separately with --profile nist.",
        vec![
            step("Inventory each CA bundle and client-certificate/key store referenced by the mTLS configuration; inspect certificate key and signature algorithms with `pq-doctor keys`."),
            step("Migrate client certificates and the issuing CA to ML-DSA/SLH-DSA where the TLS stack and clients support them; dual-certify during migration."),
            step("Keep client private keys in an HSM/KMS or protected store, rotate certificates, and make sure optional client authentication does not silently accept missing/invalid certificates."),
            step("Confirm the server really sends a TLS CertificateRequest and which signature schemes it accepts with `pq-doctor signatures` or `pq-doctor probe`."),
            code("Re-scan the source after changes:", "pq-doctor code . --fix"),
        ],
        "pq-doctor code . --strict",
    );
    let mut f = Finding::new(
        "mTLS client certificate configuration",
        Status::Info,
        detail,
    )
    .with_check("code-mtls")
    .with_items(items);
    f.fix = Some(fix);
    Some(f)
}

fn remedy(summary: &str, steps: Vec<Step>, verify: &str) -> Remedy {
    Remedy {
        summary: summary.to_string(),
        steps,
        verify: Some(verify.to_string()),
    }
}

fn step(text: impl Into<String>) -> Step {
    Step {
        text: text.into(),
        code: None,
    }
}

fn code(text: impl Into<String>, code: impl Into<String>) -> Step {
    Step {
        text: text.into(),
        code: Some(code.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inv(rel: &str, text: &str) -> Inventory {
        let mut i = Inventory::default();
        scan_file(rel, text, &rel.to_ascii_lowercase(), &mut i);
        i
    }

    #[test]
    fn detects_mtls_configuration_in_servers_and_code() {
        let i = inv(
            "deploy/nginx.conf",
            "server {\n  ssl_verify_client optional;\n  # ssl_verify_client on;\n  ssl_client_certificate /etc/ssl/client-ca.pem;\n}\n",
        );
        assert_eq!(i.uses.len(), 2, "{:?}", i.uses);
        assert!(i.uses[0].label.contains("optional"));
        assert!(i.uses[1].label.contains("client CA"));
        let row = code_mtls_row(&i).unwrap();
        assert_eq!(row.status, Status::Info);
        assert!(row.detail.contains("2 mTLS/client-certificate"));
        assert!(row.fix.is_some());

        let i = inv(
            "deploy/haproxy.cfg",
            "bind :443 ssl crt /etc/cert.pem verify required ca-file /etc/ca.pem\n",
        );
        assert_eq!(i.uses.len(), 1);
        assert!(i.uses[0].label.contains("HAProxy required"));

        let i = inv(
            "k8s/ingress.yaml",
            "nginx.ingress.kubernetes.io/auth-tls-verify-client: \"optional_no_ca\"\n",
        );
        assert_eq!(i.uses.len(), 1);
        assert!(i.uses[0].label.contains("Ingress"));

        let i = inv("src/server.py", "ctx.verify_mode = ssl.CERT_REQUIRED\n");
        assert_eq!(i.uses.len(), 1);
        let i = inv(
            "src/server.go",
            "ClientAuth: tls.RequireAndVerifyClientCert,\n",
        );
        assert_eq!(i.uses.len(), 1);
        let i = inv("src/Server.java", "context.setNeedClientAuth(true);\n");
        assert_eq!(i.uses.len(), 1);

        let i = inv("nginx.conf", "ssl_verify_client off;\n");
        assert!(i.uses.is_empty());
        let i = inv("notes.txt", "# ssl_verify_client on\n");
        assert!(i.uses.is_empty());
    }
}
