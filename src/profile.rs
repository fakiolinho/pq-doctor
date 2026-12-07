//! `--profile`: what "PQ ready" means.
//!
//! `pq` (the default) is today's verdict: any ML-KEM key exchange counts.
//! `cnsa2` is stricter: only ML-KEM-1024 key establishment counts, as NSA's
//! Commercial National Security Algorithm Suite 2.0 requires. A row that is
//! post-quantum with ML-KEM-768 (X25519MLKEM768, SecP256r1MLKEM768,
//! mlkem768x25519-sha256) is partly ready under `cnsa2`, with the reason; a
//! row pq-doctor can't tell about is unknown, never a guess.
//!
//! The verdicts are re-judged here, from what the rows already say (their
//! evidence and detail), after every check has run. TLS probes add one
//! handshake under `cnsa2` that offers only ML-KEM-1024 groups
//! ([`crate::tls::probe`]); its answer is in the evidence
//! (`mlkem1024_key_exchange` / `mlkem1024_refused`).
//!
//! Sources: NSA, "Announcing the Commercial National Security Algorithm
//! Suite 2.0" and the CNSA 2.0 FAQ; RFC 10024 (SecP384r1MLKEM1024);
//! RFC 10042 (mlkem1024nistp384-sha384). See docs/guides/cnsa2.md.

use std::sync::atomic::{AtomicU8, Ordering};

use crate::report::{Finding, Status};

/// Which verdict rules apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum Profile {
    /// Any ML-KEM key exchange is PQ ready (the default).
    #[default]
    Pq,
    /// CNSA 2.0 key establishment: only ML-KEM-1024 is PQ ready.
    Cnsa2,
}

impl Profile {
    /// The `profile` value in JSON.
    pub fn id(self) -> &'static str {
        match self {
            Profile::Pq => "pq",
            Profile::Cnsa2 => "cnsa2",
        }
    }

    /// How the table, the verdict line and the HTML header name it.
    pub fn title(self) -> &'static str {
        match self {
            Profile::Pq => "PQ",
            Profile::Cnsa2 => "CNSA 2.0",
        }
    }
}

static CURRENT: AtomicU8 = AtomicU8::new(0);

/// Set the run's profile (once, from the command line).
pub fn set(p: Profile) {
    CURRENT.store(p as u8, Ordering::Relaxed);
}

/// The run's profile: the probes ask, to know whether to offer ML-KEM-1024.
pub fn current() -> Profile {
    match CURRENT.load(Ordering::Relaxed) {
        1 => Profile::Cnsa2,
        _ => Profile::Pq,
    }
}

/// The guide, cited in rows and remedies.
pub const GUIDE_URL: &str = "https://fakiolinho.github.io/pq-doctor/guides/cnsa2/";

/// An ML-KEM-1024 key exchange name: TLS `SecP384r1MLKEM1024` and pure
/// `MLKEM1024`, SSH `mlkem1024nistp384-sha384` and `mlkem1024-sha384`.
pub fn is_mlkem1024(name: &str) -> bool {
    let n = name.to_ascii_uppercase().replace(['-', '_'], "");
    n.contains("MLKEM1024")
}

/// The post-quantum key exchange a row names that is not ML-KEM-1024
/// (X25519MLKEM768, mlkem768x25519-sha256, sntrup761x25519-sha512, ...).
fn other_pq_group(f: &Finding) -> Option<String> {
    if let Some(e) = &f.evidence {
        let named = [&e.pq_key_exchange, &e.key_exchange]
            .into_iter()
            .flatten()
            .chain(e.ssh_kex.iter())
            .find(|g| crate::tls::is_pq_group(g) || g.contains("sntrup"));
        if let Some(g) = named {
            return Some(g.clone());
        }
    }
    const NAMES: [&str; 7] = [
        "X25519MLKEM768",
        "SecP256r1MLKEM768",
        "MLKEM768",
        "mlkem768x25519-sha256",
        "mlkem768nistp256-sha256",
        "sntrup761x25519-sha512",
        "X25519Kyber768Draft00",
    ];
    NAMES
        .iter()
        .find(|n| {
            f.detail
                .to_ascii_lowercase()
                .contains(&n.to_ascii_lowercase())
        })
        .map(|n| n.to_string())
}

/// Whether a row shows ML-KEM-1024: in its evidence (negotiated, accepted,
/// or offered by an SSH server), or in a policy row's detail (an AWS ELB
/// policy that lists SecP384r1MLKEM1024 or MLKEM1024).
fn shows_mlkem1024(f: &Finding) -> Option<String> {
    if let Some(e) = &f.evidence {
        let named = [
            &e.mlkem1024_key_exchange,
            &e.key_exchange,
            &e.pq_key_exchange,
        ]
        .into_iter()
        .flatten()
        .chain(e.ssh_kex.iter())
        .find(|g| is_mlkem1024(g));
        if let Some(g) = named {
            return Some(g.clone());
        }
    }
    f.detail
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .find(|w| is_mlkem1024(w))
        .map(str::to_string)
}

/// The ML-KEM-1024 handshake failed because the server said no (an alert,
/// a dropped connection, no TLS 1.3), not for want of an answer.
fn refused(why: &str) -> bool {
    why.starts_with("refused")
        || why.contains("handshake_failure")
        || why.contains("does not speak TLS 1.3")
        || why.contains("stops at TLS 1.2")
}

const NEEDS_1024: &str = "CNSA 2.0 requires ML-KEM-1024";

/// Re-judge rows under `p`. The default profile leaves them as they are.
/// Idempotent: a row it changed is not post-quantum any more, so a second
/// pass leaves it alone.
pub fn apply(findings: &mut [Finding], p: Profile, os: &crate::heal::Os) {
    if p == Profile::Pq {
        return;
    }
    for f in findings.iter_mut() {
        judge_cnsa2(f);
        if f.fix.is_none() && matches!(f.status, Status::Partial | Status::Unknown) {
            f.fix = crate::heal::cnsa2_remedy(f, os);
        }
    }
}

/// One row under CNSA 2.0.
fn judge_cnsa2(f: &mut Finding) {
    // A TLS probe that offered only ML-KEM-1024 groups has the answer.
    let probed = f.evidence.as_ref().and_then(|e| {
        e.mlkem1024_key_exchange
            .clone()
            .map(Ok)
            .or_else(|| e.mlkem1024_refused.clone().map(Err))
    });
    match (probed, f.status) {
        (Some(Ok(g)), Status::Pq | Status::NotPq) => {
            if !f.detail.contains("ML-KEM-1024") {
                f.detail = format!("{}; accepts {g} (ML-KEM-1024)", f.detail);
            }
            // A server that takes only ML-KEM-1024 (AWS's CNSA 2.0
            // policies: pure MLKEM1024) refuses the default profile's
            // ML-KEM-768 probe, but is what CNSA 2.0 asks for.
            if f.status == Status::NotPq && f.detail.contains("classical only") {
                f.detail = f.detail.replacen(
                    "classical only",
                    "no ML-KEM-768 and a classical group when offered both",
                    1,
                );
            }
            f.status = Status::Pq;
            return;
        }
        (Some(Err(why)), Status::Pq) => {
            let pq = other_pq_group(f).unwrap_or_else(|| "ML-KEM-768".into());
            if refused(&why) {
                f.status = Status::Partial;
                f.detail = format!(
                    "{}; PQ ({pq}), but {NEEDS_1024}: {} when offered only SecP384r1MLKEM1024 and MLKEM1024",
                    f.detail,
                    why.strip_prefix("refused").map(|r| format!("refused{r}")).unwrap_or(why.clone())
                );
            } else {
                f.status = Status::Unknown;
                f.detail = format!(
                    "{}; PQ ({pq}), but the ML-KEM-1024 handshake (CNSA 2.0) failed: {why}",
                    f.detail
                );
            }
            return;
        }
        (Some(_), _) => return,
        (None, _) => {}
    }
    if f.status != Status::Pq {
        return;
    }
    if shows_mlkem1024(f).is_some() {
        return;
    }
    if let Some(g) = other_pq_group(f) {
        f.status = Status::Partial;
        let fix = if f.inferred() {
            " (inferred: the default offers ML-KEM-768; configure the groups to prefer SecP384r1MLKEM1024)"
        } else {
            ""
        };
        f.detail = format!("{}; PQ ({g}), but {NEEDS_1024}{fix}", f.detail);
        return;
    }
    f.status = Status::Unknown;
    f.detail = format!(
        "{}; PQ ready under the default profile, but pq-doctor can't tell whether ML-KEM-1024 (CNSA 2.0) is used",
        f.detail
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Evidence;

    fn tls(status: Status, detail: &str, e: Evidence) -> Finding {
        Finding::new("tls a:443", status, detail).with_evidence(e)
    }

    fn run(mut fs: Vec<Finding>) -> Vec<Finding> {
        apply(&mut fs, Profile::Cnsa2, &crate::heal::Os::Remote);
        fs
    }

    #[test]
    fn default_profile_changes_nothing() {
        let mut fs = vec![Finding::new("x", Status::Pq, "X25519MLKEM768")];
        apply(&mut fs, Profile::Pq, &crate::heal::Os::Remote);
        assert_eq!(fs[0].status, Status::Pq);
        assert_eq!(fs[0].detail, "X25519MLKEM768");
    }

    #[test]
    fn probe_rows_follow_the_ml_kem_1024_handshake() {
        let accepted = Evidence {
            protocol: "tls".into(),
            key_exchange: Some("X25519MLKEM768".into()),
            pq_key_exchange: Some("X25519MLKEM768".into()),
            mlkem1024_key_exchange: Some("SecP384r1MLKEM1024".into()),
            ..Default::default()
        };
        let refused = Evidence {
            mlkem1024_key_exchange: None,
            mlkem1024_refused: Some("refused (handshake_failure)".into()),
            ..accepted.clone()
        };
        let only_1024 = Evidence {
            protocol: "tls".into(),
            key_exchange: Some("secp384r1".into()),
            mlkem1024_key_exchange: Some("MLKEM1024".into()),
            ..Default::default()
        };
        let fs = run(vec![
            tls(Status::Pq, "TLS 1.3, negotiates X25519MLKEM768", accepted),
            tls(Status::Pq, "TLS 1.3, negotiates X25519MLKEM768", refused),
            tls(
                Status::NotPq,
                "TLS 1.3, classical only: secp384r1",
                only_1024,
            ),
            tls(
                Status::Partial,
                "accepts X25519MLKEM768 but chose X25519",
                Evidence {
                    protocol: "tls".into(),
                    mlkem1024_refused: Some("refused".into()),
                    ..Default::default()
                },
            ),
        ]);
        assert_eq!(fs[0].status, Status::Pq);
        assert!(fs[0]
            .detail
            .contains("accepts SecP384r1MLKEM1024 (ML-KEM-1024)"));
        assert_eq!(fs[1].status, Status::Partial);
        assert!(
            fs[1]
                .detail
                .contains("PQ (X25519MLKEM768), but CNSA 2.0 requires ML-KEM-1024"),
            "{}",
            fs[1].detail
        );
        assert!(fs[1].fix.is_some());
        assert_eq!(fs[2].status, Status::Pq);
        assert!(!fs[2].detail.contains("classical only"), "{}", fs[2].detail);
        assert_eq!(fs[3].status, Status::Partial);
        assert_eq!(fs[3].detail, "accepts X25519MLKEM768 but chose X25519");
    }

    #[test]
    fn rows_without_the_handshake_go_by_what_they_name() {
        let fs = run(vec![
            // A policy that lists ML-KEM-1024.
            Finding::new(
                "ALB a:443 TLS policy",
                Status::Pq,
                "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09: X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 on TLS 1.3",
            )
            .with_check("aws-elb-policy"),
            // Inferred from a version: ML-KEM-768 by default.
            Finding::new(
                "System OpenSSL",
                Status::Pq,
                "OpenSSL 3.5.1 offers X25519MLKEM768 by default (inferred)",
            ),
            // SSH: mlkem768x25519 only.
            Finding::new("ssh a:22", Status::Pq, "OpenSSH_10.0").with_evidence(Evidence {
                protocol: "ssh".into(),
                key_exchange: Some("mlkem768x25519-sha256".into()),
                ssh_kex: vec!["mlkem768x25519-sha256".into(), "curve25519-sha256".into()],
                ..Default::default()
            }),
            // SSH with the CNSA 2.0 method.
            Finding::new("ssh b:22", Status::Pq, "x").with_evidence(Evidence {
                protocol: "ssh".into(),
                ssh_kex: vec!["mlkem1024nistp384-sha384".into()],
                ..Default::default()
            }),
            // Nothing to go by.
            Finding::new("Tailscale", Status::Pq, "post-quantum"),
            Finding::new("b", Status::NotPq, "classical"),
            Finding::new("c", Status::Info, "note"),
        ]);
        let st: Vec<Status> = fs.iter().map(|f| f.status).collect();
        assert_eq!(
            st,
            [
                Status::Pq,
                Status::Partial,
                Status::Partial,
                Status::Pq,
                Status::Unknown,
                Status::NotPq,
                Status::Info
            ]
        );
        assert!(fs[1].detail.contains("prefer SecP384r1MLKEM1024"));
        assert!(fs[2].detail.contains("PQ (mlkem768x25519-sha256)"));
        assert!(fs[4].detail.contains("can't tell"));
        assert!(fs[1].fix.is_some() && fs[2].fix.is_some());
    }

    #[test]
    fn applying_twice_is_applying_once() {
        let mk = || {
            vec![
                Finding::new(
                    "System OpenSSL",
                    Status::Pq,
                    "offers X25519MLKEM768 by default (inferred)",
                ),
                Finding::new("t", Status::Pq, "x").with_evidence(Evidence {
                    protocol: "tls".into(),
                    mlkem1024_key_exchange: Some("MLKEM1024".into()),
                    ..Default::default()
                }),
            ]
        };
        let once = run(mk());
        let twice = run(once.clone());
        for (a, b) in once.iter().zip(&twice) {
            assert_eq!((a.status, &a.detail), (b.status, &b.detail));
        }
    }

    #[test]
    fn names() {
        assert!(is_mlkem1024("SecP384r1MLKEM1024"));
        assert!(is_mlkem1024("MLKEM1024"));
        assert!(is_mlkem1024("mlkem1024nistp384-sha384"));
        assert!(is_mlkem1024("ML-KEM-1024"));
        assert!(!is_mlkem1024("X25519MLKEM768"));
    }
}
