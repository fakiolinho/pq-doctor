//! `--profile`: what "PQ ready" means.
//!
//! `pq` (the default) is today's verdict: any ML-KEM key exchange counts.
//! `cnsa2` is strict: a row is PQ ready only when it meets CNSA 2.0 key
//! establishment as NSA's protocol profiles state it, and not PQ ready
//! otherwise, with the reason, so `--strict` fails it. A row pq-doctor
//! can't tell about is unknown, never a guess. There is no "partly ready"
//! under `cnsa2`.
//!
//! - TLS: TLS 1.3 with pure ML-KEM-1024 (`MLKEM1024`), which the server
//!   MUST select whenever a client offers it (draft-becker-cnsa2-tls-profile,
//!   7.2). Hybrids such as SecP384r1MLKEM1024 don't count. A probe adds a
//!   handshake offering only MLKEM1024 and, if accepted, one offering it
//!   first among other groups ([`crate::tls::probe`]; evidence
//!   `mlkem1024_key_exchange`, `mlkem1024_refused`, `mlkem1024_preferred`).
//! - SSH: `mlkem1024-sha384` first in the server's KEXINIT list
//!   (draft-becker-cnsa2-ssh-profile, 5.2).
//! - IKEv2: ECP-384 plus an ML-KEM-1024 additional key exchange (RFC 9370).
//! - Rows inferred from versions are never ready: a library that can do
//!   ML-KEM-1024 doesn't show that it's configured to.
//!
//! Sources: NSA, "Announcing the Commercial National Security Algorithm
//! Suite 2.0" and the CNSA 2.0 FAQ; the drafts above. See
//! docs/guides/cnsa2.md.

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

/// Pure ML-KEM-1024, the only key establishment NSA's CNSA 2.0 profiles
/// accept: TLS `MLKEM1024` (draft-becker-cnsa2-tls-profile) and SSH
/// `mlkem1024-sha384` (draft-becker-cnsa2-ssh-profile). Hybrids such as
/// SecP384r1MLKEM1024 don't count.
pub fn is_pure_mlkem1024(name: &str) -> bool {
    let n = name.trim().to_ascii_uppercase().replace('_', "-");
    n == "MLKEM1024" || n == "MLKEM-1024" || n == "MLKEM1024-SHA384"
}

/// Any ML-KEM-1024 name, hybrid included (to explain how close a row is).
pub fn is_mlkem1024(name: &str) -> bool {
    let n = name.to_ascii_uppercase().replace(['-', '_'], "");
    n.contains("MLKEM1024")
}

/// What CNSA 2.0 asks for, per protocol, in one line for row details.
const TLS_RULE: &str = "the CNSA 2.0 TLS profile asks for TLS 1.3 with pure ML-KEM-1024, which the server MUST select whenever a client offers it";
const SSH_RULE: &str =
    "the CNSA 2.0 SSH profile asks for mlkem1024-sha384 as the server's first key exchange method";
const IKE_RULE: &str =
    "CNSA 2.0 asks IKEv2 for ECP-384 plus an ML-KEM-1024 additional key exchange";

/// Re-judge rows under `p`. The default profile leaves them as they are.
/// Under `cnsa2`, "PQ ready" means the row meets CNSA 2.0 key establishment
/// as NSA's protocol profiles describe it; everything else is not, with the
/// reason; what pq-doctor can't test is unknown. Idempotent.
pub fn apply(findings: &mut [Finding], p: Profile, os: &crate::heal::Os) {
    if p == Profile::Pq {
        return;
    }
    for f in findings.iter_mut() {
        let before = f.status;
        judge_cnsa2(f);
        // This runs before the default fixes are attached. The CNSA 2.0 fix
        // is the one to give for a row that was PQ or partly ready, a row
        // with a handshake (its groups are what to change), or a cloud
        // policy. A row that was already not ready for another reason (no
        // TLS at all, a library too old for ML-KEM) keeps the default
        // fix: that first step comes before any group setting.
        let handshake = f
            .evidence
            .as_ref()
            .is_some_and(|e| matches!(e.protocol.as_str(), "tls" | "ssh" | "ike"));
        let policy = ["aws-", "gcp-", "azure-", "mesh"]
            .iter()
            .any(|p| f.check.starts_with(p));
        let replace =
            matches!(before, Status::Pq | Status::Partial | Status::Unknown) || handshake || policy;
        if replace && matches!(f.status, Status::NotPq | Status::Unknown) {
            if let Some(r) = crate::heal::cnsa2_remedy(f, os) {
                f.fix = Some(r);
            }
        }
    }
}

/// Mark a row: once judged, a second pass leaves it alone.
const MARK: &str = " [CNSA 2.0]";

fn verdict(f: &mut Finding, status: Status, why: String) {
    f.status = status;
    f.detail = format!("{}; {why}{MARK}", f.detail);
}

fn is_ssh(f: &Finding) -> bool {
    f.evidence.as_ref().is_some_and(|e| e.protocol == "ssh") || f.check.starts_with("ssh")
}

fn is_ike(f: &Finding) -> bool {
    matches!(
        f.check.as_str(),
        "ike" | "strongswan" | "libreswan" | "ipsec"
    ) || f.layer.starts_with("ike ")
}

/// One row under CNSA 2.0.
fn judge_cnsa2(f: &mut Finding) {
    if f.detail.ends_with(MARK) || matches!(f.status, Status::Info) {
        return;
    }
    let e = f.evidence.clone().unwrap_or_default();

    // TLS, probed: the extra handshake offered only pure MLKEM1024.
    if let Some(r) = e
        .mlkem1024_key_exchange
        .clone()
        .map(Ok)
        .or_else(|| e.mlkem1024_refused.clone().map(Err))
    {
        match r {
            Ok(g) if is_pure_mlkem1024(&g) => match e.mlkem1024_preferred.as_deref() {
                Some(p) if is_pure_mlkem1024(p) => {
                    // What clients that don't offer ML-KEM-1024 get is
                    // outside a CNSA-compliant connection; say it anyway.
                    let others = [&e.key_exchange, &e.pq_key_exchange]
                        .into_iter()
                        .flatten()
                        .find(|x| !is_pure_mlkem1024(x))
                        .map(|o| format!("; clients that don't offer ML-KEM-1024 get {o}, which isn't a CNSA-compliant connection"))
                        .unwrap_or_default();
                    verdict(
                        f,
                        Status::Pq,
                        format!("selects pure ML-KEM-1024 whenever a client offers it (CNSA 2.0 TLS profile){others}"),
                    )
                }
                Some(p) => verdict(
                    f,
                    Status::NotPq,
                    format!("accepts pure ML-KEM-1024, but selects {p} when a client offers ML-KEM-1024 first among other groups: {TLS_RULE}"),
                ),
                None => verdict(
                    f,
                    Status::Unknown,
                    "accepts pure ML-KEM-1024, but the handshake offering ML-KEM-1024 first among other groups didn't complete, so whether it selects ML-KEM-1024 is unknown".into(),
                ),
            },
            Ok(g) => verdict(
                f,
                Status::NotPq,
                format!("negotiated {g}, not pure ML-KEM-1024: {TLS_RULE}"),
            ),
            Err(why) if why.starts_with("refused") || why.contains("stops at TLS 1.2") => {
                verdict(f, Status::NotPq, format!("{why}: {TLS_RULE}"))
            }
            // The server chose TLS 1.2 when offered 1.3: no ML-KEM at all,
            // whatever the extra handshake did.
            Err(why) if e.version.as_deref() == Some("1.2") => verdict(
                f,
                Status::NotPq,
                format!("the server chose TLS 1.2 when offered TLS 1.3 ({why}): {TLS_RULE}"),
            ),
            Err(why) => verdict(
                f,
                Status::Unknown,
                format!("the ML-KEM-1024 handshake (CNSA 2.0) didn't complete: {why}"),
            ),
        }
        return;
    }

    if f.status == Status::Unknown {
        return;
    }

    // SSH: the server's KEXINIT list, in its order.
    if is_ssh(f) {
        if e.ssh_kex.is_empty() {
            if f.status != Status::NotPq {
                verdict(
                    f,
                    Status::Unknown,
                    format!("the server's key exchange list wasn't read; {SSH_RULE}"),
                );
            }
            return;
        }
        match e.ssh_kex.iter().position(|k| is_pure_mlkem1024(k)) {
            Some(0) => verdict(
                f,
                Status::Pq,
                "offers mlkem1024-sha384 first (CNSA 2.0 SSH profile)".into(),
            ),
            Some(_) => verdict(
                f,
                Status::NotPq,
                format!("offers mlkem1024-sha384, but not first: {SSH_RULE}"),
            ),
            None => verdict(
                f,
                Status::NotPq,
                format!("doesn't offer mlkem1024-sha384: {SSH_RULE}"),
            ),
        }
        return;
    }

    // IKEv2: classical ECP-384 plus an ML-KEM-1024 additional key exchange.
    if is_ike(f) {
        let kem = e.pq_key_exchange.as_deref().is_some_and(is_mlkem1024);
        let p384 = e.key_exchange.as_deref().is_some_and(|k| k.contains("384"));
        match (kem, p384) {
            (true, true) => verdict(
                f,
                Status::Pq,
                "ECP-384 with an ML-KEM-1024 additional key exchange (CNSA 2.0)".into(),
            ),
            _ => verdict(
                f,
                Status::NotPq,
                format!(
                    "selected {} + {}: {IKE_RULE}",
                    e.key_exchange.as_deref().unwrap_or("?"),
                    e.pq_key_exchange.as_deref().unwrap_or("no ML-KEM")
                ),
            ),
        }
        return;
    }

    // WireGuard: Curve25519, optionally mixed with a pre-shared key. There
    // is no ECP-384 or ML-KEM transform to configure.
    if f.check == "wireguard" {
        verdict(
            f,
            Status::NotPq,
            "WireGuard's key exchange is Curve25519; CNSA 2.0 asks for ECP-384 plus an ML-KEM-1024 additional key exchange".into(),
        );
        return;
    }

    // Rows judged without a handshake of their own: versions, configs,
    // policies. Only an explicit pure ML-KEM-1024-only statement counts.
    if f.status == Status::NotPq {
        verdict(f, Status::NotPq, format!("classical: {TLS_RULE}"));
        return;
    }
    let words: Vec<&str> = f
        .detail
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .filter(|w| !w.is_empty())
        .collect();
    let pure = words.iter().any(|w| is_pure_mlkem1024(w));
    // Another PQ group next to it might be the one selected; a classical
    // one only serves clients that don't offer ML-KEM-1024.
    let other_pq = words
        .iter()
        .any(|w| crate::tls::is_pq_group(w) && !is_pure_mlkem1024(w));
    // Cloud and mesh policy rows are judged by the policy's name and
    // carry "(inferred)" for that; they aren't inferred from versions.
    let by_policy = ["aws-", "gcp-", "azure-", "mesh"]
        .iter()
        .any(|p| f.check.starts_with(p));
    let from_versions = f.inferred() && !by_policy;
    if pure && !other_pq && !from_versions {
        verdict(f, Status::Pq, "offers pure ML-KEM-1024 and no other PQ group (CNSA 2.0); a probe with --profile cnsa2 confirms the server selects it".into());
        return;
    }
    let why = if from_versions {
        format!("inferred from versions; a library can be configured for pure ML-KEM-1024, but nothing shows it is: {TLS_RULE}")
    } else if words.iter().any(|w| is_mlkem1024(w)) {
        format!("ML-KEM-1024 only as a hybrid or alongside other PQ groups: {TLS_RULE}")
    } else {
        format!("no pure ML-KEM-1024 shown: {TLS_RULE}")
    };
    verdict(f, Status::NotPq, why);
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
        let tls_e = |kx: Option<&str>, r: Result<&str, &str>, pref: Option<&str>| Evidence {
            protocol: "tls".into(),
            key_exchange: kx.map(Into::into),
            pq_key_exchange: kx.filter(|k| crate::tls::is_pq_group(k)).map(Into::into),
            mlkem1024_key_exchange: r.ok().map(Into::into),
            mlkem1024_refused: r.err().map(Into::into),
            mlkem1024_preferred: pref.map(Into::into),
            ..Default::default()
        };
        let hybrid_only = "refused (handshake_failure) when offered only pure MLKEM1024; it accepts only the hybrid SecP384r1MLKEM1024";
        let fs = run(vec![
            // Only ML-KEM-1024: the default handshakes fail.
            tls(
                Status::Unknown,
                "refused every group offered",
                tls_e(None, Ok("MLKEM1024"), Some("MLKEM1024")),
            ),
            // ML-KEM-1024 for clients that offer it, secp384r1 for others.
            tls(
                Status::NotPq,
                "TLS 1.3, classical only: secp384r1",
                tls_e(Some("secp384r1"), Ok("MLKEM1024"), Some("MLKEM1024")),
            ),
            // Accepts ML-KEM-1024 alone, but prefers ML-KEM-768.
            tls(
                Status::Pq,
                "TLS 1.3, negotiates X25519MLKEM768",
                tls_e(
                    Some("X25519MLKEM768"),
                    Ok("MLKEM1024"),
                    Some("X25519MLKEM768"),
                ),
            ),
            // The preference handshake failed.
            tls(Status::Pq, "x", tls_e(None, Ok("MLKEM1024"), None)),
            // Only the hybrid.
            tls(
                Status::Pq,
                "TLS 1.3, negotiates X25519MLKEM768",
                tls_e(Some("X25519MLKEM768"), Err(hybrid_only), None),
            ),
            // A timeout isn't a verdict.
            tls(
                Status::Pq,
                "TLS 1.3, negotiates X25519MLKEM768",
                tls_e(Some("X25519MLKEM768"), Err("timed out"), None),
            ),
            // TDS 7.x can't do TLS 1.3 at all.
            tls(
                Status::NotPq,
                "TDS 7.4",
                tls_e(
                    None,
                    Err("TDS 7.x encryption stops at TLS 1.2; ML-KEM-1024 needs TDS 8.0 strict"),
                    None,
                ),
            ),
        ]);
        let st: Vec<Status> = fs.iter().map(|f| f.status).collect();
        assert_eq!(
            st,
            [
                Status::Pq,
                Status::Pq,
                Status::NotPq,
                Status::Unknown,
                Status::NotPq,
                Status::Unknown,
                Status::NotPq
            ]
        );
        assert!(
            fs[0].detail.contains("selects pure ML-KEM-1024 whenever"),
            "{}",
            fs[0].detail
        );
        assert!(
            !fs[0].detail.contains("clients that don't"),
            "{}",
            fs[0].detail
        );
        assert!(
            fs[1]
                .detail
                .contains("clients that don't offer ML-KEM-1024 get secp384r1"),
            "{}",
            fs[1].detail
        );
        assert!(
            fs[2]
                .detail
                .contains("selects X25519MLKEM768 when a client offers ML-KEM-1024 first"),
            "{}",
            fs[2].detail
        );
        assert!(
            fs[4].detail.contains("accepts only the hybrid"),
            "{}",
            fs[4].detail
        );
        assert!(
            fs[4].detail.contains("MUST select whenever"),
            "{}",
            fs[4].detail
        );
        assert!(fs[2].fix.is_some() && fs[4].fix.is_some());
    }

    #[test]
    fn a_tls_1_2_server_is_not_ready_even_if_the_extra_handshake_timed_out() {
        let e = Evidence {
            protocol: "tls".into(),
            version: Some("1.2".into()),
            key_exchange: Some("secp256r1".into()),
            mlkem1024_refused: Some("timed out: no answer within the timeout".into()),
            ..Default::default()
        };
        let fs = run(vec![tls(
            Status::NotPq,
            "TLS 1.2, classical only: secp256r1",
            e.clone(),
        )]);
        assert_eq!(fs[0].status, Status::NotPq);
        assert!(fs[0].detail.contains("chose TLS 1.2"), "{}", fs[0].detail);
        // On TLS 1.3, a timeout is still unknown.
        let e13 = Evidence {
            version: Some("1.3".into()),
            ..e
        };
        let fs = run(vec![tls(
            Status::NotPq,
            "TLS 1.3, classical only: X25519",
            e13,
        )]);
        assert_eq!(fs[0].status, Status::Unknown);
    }

    #[test]
    fn a_plaintext_row_keeps_its_fix() {
        let plain = Finding::new(
            "svc pqtest/cache:6379",
            Status::NotPq,
            "no TLS on this port: plaintext Redis (it answered PING)",
        )
        .with_check("redis")
        .with_evidence(Evidence {
            endpoint: Some("cache.pqtest.svc:6379".into()),
            ..Default::default()
        });
        // Fixes are attached after the profile: it must leave none here.
        let fs = run(vec![plain]);
        assert_eq!(fs[0].status, Status::NotPq);
        assert!(fs[0].fix.is_none(), "{:?}", fs[0].fix);
    }

    #[test]
    fn ssh_wants_mlkem1024_sha384_first() {
        let ssh = |kex: &[&str]| {
            Finding::new("ssh a:22", Status::Pq, "x").with_evidence(Evidence {
                protocol: "ssh".into(),
                ssh_kex: kex.iter().map(|k| k.to_string()).collect(),
                ..Default::default()
            })
        };
        let fs = run(vec![
            ssh(&["mlkem1024-sha384", "ecdh-sha2-nistp384"]),
            ssh(&["mlkem768x25519-sha256", "mlkem1024-sha384"]),
            ssh(&["mlkem768x25519-sha256", "curve25519-sha256"]),
            ssh(&["mlkem1024nistp384-sha384"]),
            ssh(&[]),
        ]);
        let st: Vec<Status> = fs.iter().map(|f| f.status).collect();
        assert_eq!(
            st,
            [
                Status::Pq,
                Status::NotPq,
                Status::NotPq,
                Status::NotPq,
                Status::Unknown
            ]
        );
        assert!(fs[1].detail.contains("but not first"), "{}", fs[1].detail);
        assert!(
            fs[2].detail.contains("doesn't offer mlkem1024-sha384"),
            "{}",
            fs[2].detail
        );
    }

    #[test]
    fn ike_wants_p384_plus_ml_kem_1024() {
        let ike = |kx: &str, pq: Option<&str>| {
            Finding::new("ike vpn:500", Status::Pq, "IKEv2")
                .with_check("ike")
                .with_evidence(Evidence {
                    protocol: "ike".into(),
                    key_exchange: Some(kx.into()),
                    pq_key_exchange: pq.map(Into::into),
                    ..Default::default()
                })
        };
        let fs = run(vec![
            ike("ecp384", Some("mlkem1024")),
            ike("ecp256", Some("mlkem1024")),
            ike("ecp384", Some("mlkem768")),
            ike("ecp384", None),
        ]);
        let st: Vec<Status> = fs.iter().map(|f| f.status).collect();
        assert_eq!(
            st,
            [Status::Pq, Status::NotPq, Status::NotPq, Status::NotPq]
        );
    }

    #[test]
    fn rows_without_the_handshake_go_by_what_they_name() {
        let fs = run(vec![
            // A policy that lists ML-KEM-1024 among others.
            Finding::new(
                "ALB a:443 TLS policy",
                Status::Pq,
                "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09: X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 on TLS 1.3",
            )
            .with_check("aws-elb-policy"),
            // A policy with pure ML-KEM-1024 only.
            Finding::new(
                "ALB b:443 TLS policy",
                Status::Pq,
                "SSL policy ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07: a post-quantum policy, offers MLKEM1024 (pure ML-KEM, no hybrid) and secp384r1 on TLS 1.3 (ECS: web) (inferred)",
            )
            .with_check("aws-elb-policy"),
            // Inferred from a version.
            Finding::new(
                "System OpenSSL",
                Status::Pq,
                "OpenSSL 3.5.1 offers X25519MLKEM768 by default (inferred)",
            ),
            Finding::new("Tailscale", Status::Pq, "post-quantum"),
            Finding::new("partly", Status::Partial, "accepts X25519MLKEM768 but chose X25519"),
            Finding::new("b", Status::NotPq, "classical"),
            Finding::new("c", Status::Info, "note"),
        ]);
        let st: Vec<Status> = fs.iter().map(|f| f.status).collect();
        assert_eq!(
            st,
            [
                Status::NotPq,
                Status::Pq,
                Status::NotPq,
                Status::NotPq,
                Status::NotPq,
                Status::NotPq,
                Status::Info
            ]
        );
        assert!(
            fs[0]
                .detail
                .contains("only as a hybrid or alongside other PQ groups"),
            "{}",
            fs[0].detail
        );
        assert!(fs[2].detail.contains("inferred"), "{}", fs[2].detail);
        assert!(fs[0].fix.is_some() && fs[2].fix.is_some());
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
        assert!(is_pure_mlkem1024("MLKEM1024"));
        assert!(is_pure_mlkem1024("mlkem1024-sha384"));
        assert!(!is_pure_mlkem1024("SecP384r1MLKEM1024"));
        assert!(!is_pure_mlkem1024("mlkem1024nistp384-sha384"));
    }
}
