//! Live re-verification of the endpoints recorded in an attestation
//! (`pq-doctor verify --live --online`).
//!
//! Probes every endpoint in `attestation.subject.targets` again and compares
//! the live verdict with the status attested at signing time.

use std::time::Duration;

use anyhow::Result;
use serde::Serialize;

use crate::attestation::TargetClaim;
use crate::net;
use crate::target;

#[derive(Debug, Serialize)]
pub struct LiveTarget {
    pub target: String,
    pub label: String,
    pub attested: String,
    pub live: String,
    pub matches: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct LiveOut {
    pub passed: bool,
    pub checked: usize,
    pub matched: usize,
    pub targets: Vec<LiveTarget>,
}

/// Re-probe the attested targets. Returns the live result and every
/// mismatch problem.
pub fn reverify(targets: &[TargetClaim], timeout: Duration) -> Result<(LiveOut, Vec<String>)> {
    let mut parsed = Vec::new();
    let mut problems = Vec::new();
    for claim in targets {
        match target::parse_target(&claim.target) {
            Ok(t) => parsed.push((claim, t)),
            Err(e) => problems.push(format!(
                "live: attested target {:?} is not valid: {e}",
                claim.target
            )),
        }
    }
    if parsed.is_empty() {
        if problems.is_empty() {
            problems.push("live: the attestation records no target endpoints to re-verify".into());
        }
        return Ok((
            LiveOut {
                passed: false,
                checked: 0,
                matched: 0,
                targets: Vec::new(),
            },
            problems,
        ));
    }
    let why = net::Why::Target("live verification");
    net::refuse_targets(parsed.iter().map(|(_, t)| (t.host.as_str(), t.port)), why)?;
    net::set_purpose(why);
    let list: Vec<target::Target> = parsed.iter().map(|(_, t)| t.clone()).collect();
    let findings = target::probe_all(&list, timeout, 16);
    let mut live_targets = Vec::new();
    let mut matched = 0usize;
    for ((claim, _), finding) in parsed.iter().zip(findings.iter()) {
        let live = finding.status.id().to_string();
        let matches = live == claim.status;
        if matches {
            matched += 1;
        } else {
            problems.push(format!(
                "live: target {} is {live} now, attested as {}",
                claim.target, claim.status
            ));
        }
        live_targets.push(LiveTarget {
            target: claim.target.clone(),
            label: claim.label.clone(),
            attested: claim.status.clone(),
            live,
            matches,
            detail: finding.detail.clone(),
        });
    }
    let checked = parsed.len();
    let passed = problems.is_empty() && matched == checked;
    Ok((
        LiveOut {
            passed,
            checked,
            matched,
            targets: live_targets,
        },
        problems,
    ))
}
