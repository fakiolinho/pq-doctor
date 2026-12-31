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
//!   (draft-becker-cnsa2-ssh-profile-08, 5.2). OpenSSH 10.6p1 does not list it.
//! - IKEv2: ECP-384 plus an ML-KEM-1024 additional key exchange (RFC 9370).
//! - Rows inferred from versions are never ready: a library that can do
//!   ML-KEM-1024 doesn't show that it's configured to.
//!
//! `fips` is the FIPS 203 algorithm profile: ML-KEM must be the final
//! standardised ML-KEM (FIPS 203), not draft Kyber, and must be evidenced by
//! a real handshake or explicit configuration, not inferred from a version.
//! It checks the algorithm/group names only; it does not verify CMVP
//! validation, a FIPS provider being active, or symmetric algorithms.
//!
//! Sources: NSA, "Announcing the Commercial National Security Algorithm
//! Suite 2.0" and the CNSA 2.0 FAQ; the drafts above. See
//! docs/guides/cnsa2.md and docs/guides/fips.md.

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
    /// FIPS 203 algorithm profile: final ML-KEM only, evidenced by handshake or config.
    Fips,
    /// NIST catalog classical-tier status on every finding; verdicts unchanged.
    Nist,
}

impl Profile {
    /// The `profile` value in JSON.
    pub fn id(self) -> &'static str {
        match self {
            Profile::Pq => "pq",
            Profile::Cnsa2 => "cnsa2",
            Profile::Fips => "fips",
            Profile::Nist => "nist",
        }
    }

    /// How the table, the verdict line and the HTML header name it.
    pub fn title(self) -> &'static str {
        match self {
            Profile::Pq => "PQ",
            Profile::Cnsa2 => "CNSA 2.0",
            Profile::Fips => "FIPS 203",
            Profile::Nist => "NIST",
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
        2 => Profile::Fips,
        3 => Profile::Nist,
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
    if p == Profile::Fips {
        for f in findings.iter_mut() {
            judge_fips(f);
        }
        return;
    }
    if p == Profile::Nist {
        crate::nist::annotate_findings(findings);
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
    f.check == "ike" || f.layer.starts_with("ike ")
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
            Err(why)
                if why.contains("handshake_failure")
                    || why.contains("insufficient_security")
                    || why.contains("stops at TLS 1.2") =>
            {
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

const FIPS_MARK: &str = " [FIPS]";

/// Final FIPS 203 ML-KEM name, not a pre-standard Kyber draft.
fn is_final_mlkem(name: &str) -> bool {
    let n = name.to_ascii_uppercase().replace(['-', '_'], "");
    n.contains("MLKEM") && !n.contains("KYBER") && !n.contains("DRAFT") && !n.contains("SNTRUP")
}

fn fips_verdict(f: &mut Finding, status: Status, why: String) {
    f.status = status;
    f.detail = format!("{}; {why}{FIPS_MARK}", f.detail);
}

fn judge_fips(f: &mut Finding) {
    if f.detail.ends_with(FIPS_MARK) || matches!(f.status, Status::Info) {
        return;
    }
    let e = f.evidence.clone().unwrap_or_default();
    let note = "FIPS 203 algorithm profile only; CMVP validation and an active FIPS provider are not verified";
    if e.protocol == "tls" {
        if let Some(kx) = e.key_exchange.as_deref() {
            if is_final_mlkem(kx) {
                fips_verdict(
                    f,
                    Status::Pq,
                    format!("negotiates final ML-KEM {kx} ({note})"),
                );
            } else if kx.to_ascii_uppercase().contains("KYBER") {
                fips_verdict(
                    f,
                    Status::NotPq,
                    format!(
                        "negotiated draft Kyber group {kx}, not final FIPS 203 ML-KEM ({note})"
                    ),
                );
            } else {
                fips_verdict(
                    f,
                    Status::NotPq,
                    format!("negotiated {kx}, not final FIPS 203 ML-KEM ({note})"),
                );
            }
            return;
        }
        if let Some(kx) = e.pq_key_exchange.as_deref() {
            if is_final_mlkem(kx) {
                fips_verdict(f, Status::NotPq, format!("default handshake is not final ML-KEM; only PQ-only clients get {kx} ({note})"));
            } else {
                fips_verdict(
                    f,
                    Status::NotPq,
                    format!("PQ-only handshake offered {kx}, not final FIPS 203 ML-KEM ({note})"),
                );
            }
            return;
        }
        if f.status == Status::Unknown {
            return;
        }
    }
    if e.protocol == "ssh" || f.check.starts_with("ssh") {
        if e.ssh_kex.is_empty() {
            if f.status != Status::Unknown {
                fips_verdict(
                    f,
                    Status::Unknown,
                    format!("the server's key exchange list wasn't read ({note})"),
                );
            }
            return;
        }
        if let Some(kex) = e.ssh_kex.iter().find(|k| is_final_mlkem(k)) {
            fips_verdict(f, Status::Pq, format!("offers final ML-KEM {kex} ({note})"));
        } else if let Some(kex) = e
            .ssh_kex
            .iter()
            .find(|k| k.to_ascii_uppercase().contains("KYBER"))
        {
            fips_verdict(
                f,
                Status::NotPq,
                format!("offers only draft Kyber {kex}, not final FIPS 203 ML-KEM ({note})"),
            );
        } else {
            fips_verdict(
                f,
                Status::NotPq,
                format!("does not offer final FIPS 203 ML-KEM ({note})"),
            );
        }
        return;
    }
    if f.status == Status::Unknown {
        return;
    }
    let words: Vec<String> = f
        .detail
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .filter(|w| !w.is_empty())
        .map(|w| w.to_string())
        .collect();
    let final_mlkem = words.iter().any(|w| is_final_mlkem(w));
    let draft_kyber = words
        .iter()
        .any(|w| w.to_ascii_uppercase().contains("KYBER"));
    let detail_lower = f.detail.to_ascii_lowercase();
    let negative = [
        "doesn't support",
        "does not support",
        "doesn't offer",
        "does not offer",
        "no ml-kem",
        "no supported named groups",
        "lacks",
        "without ml-kem",
        "without the ml-kem",
        "not offer",
        "unsupported",
    ]
    .iter()
    .any(|p| detail_lower.contains(p));
    if f.inferred() {
        fips_verdict(
            f,
            Status::Unknown,
            format!("inferred from versions; FIPS mode needs a handshake or explicit configuration, not a version guess ({note})"),
        );
    } else if final_mlkem && !negative {
        fips_verdict(
            f,
            Status::Pq,
            format!("configuration offers final ML-KEM ({note})"),
        );
    } else if draft_kyber {
        fips_verdict(
            f,
            Status::NotPq,
            format!("offers draft Kyber, not final FIPS 203 ML-KEM ({note})"),
        );
    } else {
        fips_verdict(
            f,
            Status::NotPq,
            format!("no final FIPS 203 ML-KEM shown ({note})"),
        );
    }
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
    fn fips_profile_accepts_only_final_mlkem_evidence() {
        let tls_ev = |kx: &str, pq: Option<&str>| Evidence {
            protocol: "tls".into(),
            key_exchange: Some(kx.into()),
            pq_key_exchange: pq.map(Into::into),
            ..Default::default()
        };
        let mut fs = vec![
            Finding::new("tls a", Status::Pq, "x").with_evidence(tls_ev("X25519MLKEM768", None)),
            Finding::new("tls b", Status::Pq, "x")
                .with_evidence(tls_ev("X25519Kyber768Draft00", None)),
            Finding::new("tls c", Status::NotPq, "x").with_evidence(tls_ev("X25519", None)),
            Finding::new(
                "tls d",
                Status::Pq,
                "OpenSSL 3.5 supports X25519MLKEM768 (inferred)",
            ),
            Finding::new("host", Status::Pq, "Groups = X25519MLKEM768"),
            Finding::new("host2", Status::NotPq, "OpenSSL 3.3.7: doesn't support X25519MLKEM768 (tested)"),
            Finding::new("host3", Status::NotPq, "OpenSSL 3.5.8 supports X25519MLKEM768, but the crypto policy DEFAULT doesn't offer it"),
            Finding::new(
                "ike a",
                Status::NotPq,
                "IKEv2 key exchange ecp256 only: it chose a proposal without the ML-KEM additional key exchanges pq-doctor offered (RFC 9370); aes128, prfsha256",
            ),
        ];
        apply(&mut fs, Profile::Fips, &crate::heal::Os::Remote);
        assert_eq!(fs[0].status, Status::Pq);
        assert!(fs[0].detail.contains("[FIPS]"));
        assert_eq!(fs[1].status, Status::NotPq);
        assert_eq!(fs[2].status, Status::NotPq);
        assert_eq!(fs[3].status, Status::Unknown);
        assert_eq!(fs[4].status, Status::Pq);
        assert_eq!(fs[5].status, Status::NotPq);
        assert_eq!(fs[6].status, Status::NotPq);
        assert_eq!(fs[7].status, Status::NotPq);
        assert!(fs[7].detail.contains("[FIPS]"));
    }

    #[test]
    fn fips_profile_rejects_sntrup_and_names_the_mlkem_offer() {
        let ssh = |kex: &[&str]| {
            Finding::new("ssh a:22", Status::Pq, "x").with_evidence(Evidence {
                protocol: "ssh".into(),
                ssh_kex: kex.iter().map(|k| k.to_string()).collect(),
                ..Default::default()
            })
        };
        let mut fs = vec![
            ssh(&["sntrup761x25519-sha512", "curve25519-sha256"]),
            ssh(&["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"]),
            ssh(&[
                "sntrup761x25519-sha512",
                "mlkem768x25519-sha256",
                "curve25519-sha256",
            ]),
        ];
        apply(&mut fs, Profile::Fips, &crate::heal::Os::Remote);
        assert_eq!(fs[0].status, Status::NotPq);
        assert!(!fs[0].detail.contains("offers final ML-KEM"));
        assert_eq!(fs[1].status, Status::NotPq);
        assert_eq!(fs[2].status, Status::Pq);
        assert!(
            fs[2]
                .detail
                .contains("offers final ML-KEM mlkem768x25519-sha256"),
            "{}",
            fs[2].detail
        );
    }

    #[test]
    fn both_sntrup761_names_are_not_mlkem_in_profiles() {
        for name in [
            "sntrup761x25519-sha512",
            "sntrup761x25519-sha512@openssh.com",
        ] {
            assert!(!is_final_mlkem(name), "{name}");
            assert!(!is_mlkem1024(name), "{name}");
            assert!(!is_pure_mlkem1024(name), "{name}");
        }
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
        let hybrid_only = "server sent handshake_failure to a hello offering only PQ groups when offered only pure MLKEM1024; it accepts only the hybrid SecP384r1MLKEM1024";
        let fs = run(vec![
            // Only ML-KEM-1024: the default handshakes fail.
            tls(
                Status::Unknown,
                "server sent handshake_failure to a hello offering only PQ groups",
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
