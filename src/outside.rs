//! The outside view (`--domain`): reach this host the way clients do, through
//! public DNS and whatever is in front of it (CDN, load balancer, proxy), and
//! compare with what the host itself negotiates.

use std::time::Duration;

use crate::report::{Finding, Status};
use crate::target::{probe_all, Kind, Target};
use crate::tls::StartTls;

/// HTTPS and SSH on each public name.
pub fn probe(domains: &[String], timeout: Duration) -> Vec<Finding> {
    let mut targets = Vec::new();
    for d in domains {
        let mut https = Target::new(Kind::Tls(StartTls::None), d.clone(), 443);
        https.label = Some(format!("outside https://{d}"));
        https.sni = Some(d.clone());
        targets.push(https);
        let mut ssh = Target::new(Kind::Ssh, d.clone(), 22);
        ssh.label = Some(format!("outside ssh://{d}"));
        targets.push(ssh);
    }
    probe_all(&targets, timeout, 8)
        .into_iter()
        .map(|mut f| {
            // SSH closed to the internet is good news, not a gap.
            if f.layer.starts_with("outside ssh://")
                && f.status == Status::Unknown
                && (f.detail.contains("connecting to") || f.detail.contains("timed out"))
            {
                f.status = Status::Pq;
                f.detail =
                    "not reachable from outside (closed or firewalled): nothing to protect here"
                        .into();
            }
            f
        })
        .collect()
}

/// A row for each protocol whose inside and outside verdicts differ.
pub fn compare(inside: &[Finding], outside: &[Finding]) -> Vec<Finding> {
    let pick = |rows: &[Finding], prefix: &str| -> Option<Finding> {
        rows.iter().find(|f| f.layer.starts_with(prefix)).cloned()
    };
    let mut out = Vec::new();
    for (name, inside_prefix, outside_prefix) in [
        ("HTTPS", "HTTPS on this box", "outside https://"),
        ("SSH", "SSH server", "outside ssh://"),
    ] {
        let (Some(i), Some(o)) = (pick(inside, inside_prefix), pick(outside, outside_prefix))
        else {
            continue;
        };
        if o.detail.starts_with("not reachable from outside") || o.status == Status::Unknown {
            continue;
        }
        let kex = |f: &Finding| {
            f.evidence
                .as_ref()
                .and_then(|e| e.key_exchange.clone())
                .unwrap_or_else(|| match f.status {
                    Status::Pq => "a post-quantum key exchange".into(),
                    Status::NotPq => "a classical key exchange".into(),
                    s => s.word().to_string(),
                })
        };
        if i.status == o.status {
            continue;
        }
        // The outside row may already name an appliance from its default
        // certificate or a BIGipServer/NSC_ cookie; carry that here.
        let note = crate::vpn::appliance_note(&o.detail)
            .map(|n| format!("; the edge shows {n}"))
            .unwrap_or_default();
        let (status, detail) = match (i.status, o.status) {
            (Status::Pq, _) => (
                Status::NotPq,
                format!(
                    "inside negotiates {}, outside gets {}: something in front (CDN, load balancer, TLS proxy) terminates {name} classically{note}",
                    kex(&i),
                    kex(&o)
                ),
            ),
            (_, Status::Pq) => (
                Status::Partial,
                format!(
                    "outside gets {} (the edge is PQ), but this box negotiates {}: the edge-to-origin leg is classical{note}",
                    kex(&o),
                    kex(&i)
                ),
            ),
            _ => (
                Status::Partial,
                format!(
                    "inside: {}, outside: {}{note}",
                    i.status.word(),
                    o.status.word()
                ),
            ),
        };
        out.push(
            Finding::new(format!("{name}: inside vs outside"), status, detail)
                .with_check("inside-outside"),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Evidence;

    fn row(layer: &str, status: Status, kex: &str) -> Finding {
        Finding::new(layer, status, "").with_evidence(Evidence {
            protocol: "tls".into(),
            key_exchange: Some(kex.into()),
            ..Default::default()
        })
    }

    #[test]
    fn edge_classical_while_origin_pq() {
        let inside = [row(
            "HTTPS on this box (:443)",
            Status::Pq,
            "X25519MLKEM768",
        )];
        let outside = [row(
            "outside https://shop.example.com",
            Status::NotPq,
            "X25519",
        )];
        let c = compare(&inside, &outside);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].status, Status::NotPq);
        assert!(
            c[0].detail.contains("terminates HTTPS classically"),
            "{}",
            c[0].detail
        );
    }

    #[test]
    fn an_appliance_is_named_in_the_compare_row() {
        let inside = [row(
            "HTTPS on this box (:443)",
            Status::Pq,
            "X25519MLKEM768",
        )];
        let mut outside = row("outside https://shop.example.com", Status::NotPq, "X25519");
        outside.detail =
            "TLS 1.3, classical only: X25519; likely F5 BIG-IP (BIGipServer cookie): check the vendor's firmware"
                .into();
        let c = compare(&inside, &[outside]);
        assert_eq!(c.len(), 1);
        assert!(
            c[0].detail
                .contains("the edge shows F5 BIG-IP (BIGipServer cookie)"),
            "{}",
            c[0].detail
        );
    }

    #[test]
    fn edge_pq_while_origin_classical() {
        let inside = [row("HTTPS on this box (:443)", Status::NotPq, "X25519")];
        let outside = [row(
            "outside https://shop.example.com",
            Status::Pq,
            "X25519MLKEM768",
        )];
        let c = compare(&inside, &outside);
        assert_eq!(c[0].status, Status::Partial);
        assert!(c[0].detail.contains("edge-to-origin leg is classical"));
    }

    #[test]
    fn same_verdict_means_no_row() {
        let inside = [row(
            "HTTPS on this box (:443)",
            Status::Pq,
            "X25519MLKEM768",
        )];
        let outside = [row(
            "outside https://shop.example.com",
            Status::Pq,
            "X25519MLKEM768",
        )];
        assert!(compare(&inside, &outside).is_empty());
    }
}
