//! OpenSSH server/client configuration inventory for `pq-doctor code`.
//!
//! Source/config evidence only: it records explicit `KexAlgorithms`,
//! `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms` (and related settings) in
//! `sshd_config`/`ssh_config` files, but never proves what a deployed OpenSSH
//! runtime negotiates or which host keys are actually loaded.

use crate::code::strip_hash_comment;
use crate::heal::{Remedy, Step};
use crate::report::{Finding, Item, Status};

const MAX_ITEMS: usize = 100;
const MAX_USES: usize = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Use {
    pub path: String,
    pub line: usize,
    pub directive: String,
    pub value: String,
    pub status: Status,
    pub note: String,
}

impl Use {
    fn name(&self) -> String {
        format!("{}:{}", self.path, self.line)
    }
}

#[derive(Debug, Default)]
pub(crate) struct Inventory {
    pub uses: Vec<Use>,
    pub files: Vec<String>,
}

pub(crate) fn is_config_file(lower_path: &str) -> bool {
    let p = lower_path.replace('\\', "/");
    let name = p.rsplit('/').next().unwrap_or(&p);
    name == "sshd_config"
        || name == "ssh_config"
        || name.starts_with("sshd_config.")
        || name.starts_with("ssh_config.")
        || p.contains("/sshd_config.d/")
        || p.contains("/ssh_config.d/")
}

fn is_pq_kex(algo: &str) -> bool {
    algo.contains("mlkem")
        || algo.contains("ml-kem")
        || algo.contains("sntrup")
        || algo.contains("kyber")
}

fn is_classical_kex(algo: &str) -> bool {
    algo.contains("curve25519")
        || algo.contains("curve448")
        || algo.contains("ecdh")
        || algo.contains("diffie-hellman")
        || algo.contains("dh-")
        || algo.contains("group14")
        || algo.contains("group16")
        || algo.contains("group18")
}

fn is_pq_sig(algo: &str) -> bool {
    algo.contains("ml-dsa")
        || algo.contains("ml_dsa")
        || algo.contains("mldsa")
        || algo.contains("slh-dsa")
        || algo.contains("slh_dsa")
        || algo.contains("slhdsa")
        || algo.contains("xmss")
        || algo.contains("sphincs")
}

fn is_classical_sig(algo: &str) -> bool {
    algo.starts_with("ssh-rsa")
        || algo.starts_with("rsa-sha2-")
        || algo.starts_with("ssh-dss")
        || algo.starts_with("ssh-ed25519")
        || algo.starts_with("ssh-ed448")
        || algo.starts_with("ecdsa-sha2-")
        || algo.starts_with("sk-ssh-ed25519")
        || algo.starts_with("sk-ecdsa-")
}

fn classify_list(value: &str, kex: bool) -> (Status, String) {
    let trimmed = value.trim();
    let (modifier, body) = match trimmed.chars().next() {
        Some('+') => (Some('+'), &trimmed[1..]),
        Some('-') => (Some('-'), &trimmed[1..]),
        Some('^') => (Some('^'), &trimmed[1..]),
        _ => (None, trimmed),
    };
    if let Some(m) = modifier {
        let kind = match m {
            '+' => "appends to",
            '-' => "removes from",
            _ => "prepends to",
        };
        return (
            Status::Info,
            format!(
                "starts with `{m}` so it {kind} the OpenSSH runtime default algorithm list; the effective list depends on the deployed OpenSSH version and defaults, verify with `pq-doctor scan` or `probe`"
            ),
        );
    }
    let algos: Vec<String> = body
        .split(',')
        .map(|a| a.trim().to_ascii_lowercase())
        .filter(|a| !a.is_empty())
        .collect();
    if algos.is_empty() {
        return (Status::Info, "empty algorithm list".into());
    }
    let is_pq = |a: &str| if kex { is_pq_kex(a) } else { is_pq_sig(a) };
    let is_classical = |a: &str| {
        if kex {
            is_classical_kex(a)
        } else {
            is_classical_sig(a)
        }
    };
    let pq: Vec<&str> = algos
        .iter()
        .map(String::as_str)
        .filter(|a| is_pq(a))
        .collect();
    let classical: Vec<&str> = algos
        .iter()
        .map(String::as_str)
        .filter(|a| is_classical(a))
        .collect();
    let unknown: Vec<&str> = algos
        .iter()
        .map(String::as_str)
        .filter(|a| !is_pq(a) && !is_classical(a))
        .collect();
    if !pq.is_empty() && classical.is_empty() && unknown.is_empty() {
        (
            Status::Pq,
            format!("only PQ algorithm(s) listed first: {}", pq.join(", ")),
        )
    } else if !pq.is_empty() {
        (
            Status::Partial,
            format!(
                "PQ algorithm(s) listed ({}) alongside classical ({}) or unknown ({}) algorithms; preference order and peer support still matter",
                pq.join(", "),
                if classical.is_empty() {
                    "none".into()
                } else {
                    classical.join(", ")
                },
                if unknown.is_empty() {
                    "none".into()
                } else {
                    unknown.join(", ")
                },
            ),
        )
    } else if !classical.is_empty() {
        (
            Status::NotPq,
            format!(
                "only classical algorithm(s) listed: {}",
                classical.join(", ")
            ),
        )
    } else {
        (
            Status::Unknown,
            format!("unrecognised algorithm name(s): {}", unknown.join(", ")),
        )
    }
}

/// Scan one source/config file for explicit OpenSSH algorithm configuration.
pub(crate) fn scan_file(rel: &str, text: &str, lower_path: &str, inv: &mut Inventory) {
    if !is_config_file(lower_path) || inv.uses.len() >= MAX_USES {
        return;
    }
    if !inv.files.iter().any(|f| f == rel) {
        inv.files.push(rel.to_string());
    }
    let mut pending: Option<(usize, String)> = None;
    for (i, raw) in text.lines().enumerate() {
        let unblocked = strip_hash_comment(raw).trim();
        let (line_no, line_owned) = match pending.take() {
            Some((n, mut acc)) => {
                acc.push(' ');
                acc.push_str(unblocked);
                (n, acc)
            }
            None => (i + 1, unblocked.to_string()),
        };
        let mut line = line_owned.trim().to_string();
        if line.ends_with('\\') {
            line.pop();
            pending = Some((line_no, line.trim_end().to_string()));
            continue;
        }
        if line.is_empty() {
            continue;
        }
        let kw_end = line
            .find(|c: char| c.is_whitespace() || c == '=')
            .unwrap_or(line.len());
        let keyword = &line[..kw_end];
        let value = line[kw_end..]
            .trim_start_matches(|c: char| c.is_whitespace() || c == '=')
            .trim();
        if keyword.is_empty() || value.is_empty() || inv.uses.len() >= MAX_USES {
            continue;
        }
        let kw = keyword.to_ascii_lowercase();
        let (directive, kex, is_list) = match kw.as_str() {
            "kexalgorithms" => ("KexAlgorithms", true, true),
            "hostkeyalgorithms" => ("HostKeyAlgorithms", false, true),
            "pubkeyacceptedalgorithms" | "pubkeyacceptedkeytypes" => {
                ("PubkeyAcceptedAlgorithms", false, true)
            }
            "hostkey" => ("HostKey", false, false),
            _ => continue,
        };
        let (status, note) = if is_list {
            classify_list(value, kex)
        } else {
            let v = value.to_ascii_lowercase();
            let status = if is_pq_sig(&v) {
                Status::Pq
            } else if is_classical_sig(&v) || v.contains("ssh_host_") || v.ends_with("_key") {
                Status::NotPq
            } else {
                Status::Info
            };
            (
                status,
                format!(
                    "host key file path; inspect the key algorithm with `pq-doctor keys` ({value})"
                ),
            )
        };
        inv.uses.push(Use {
            path: rel.to_string(),
            line: line_no,
            directive: directive.to_string(),
            value: value.to_string(),
            status,
            note,
        });
    }
}

fn overall_status(uses: &[Use]) -> Status {
    let graded: Vec<&Use> = uses.iter().filter(|u| u.status != Status::Info).collect();
    if graded.is_empty() {
        return Status::Info;
    }
    if graded.iter().all(|u| u.status == Status::Pq) {
        Status::Pq
    } else if graded
        .iter()
        .any(|u| u.status == Status::Pq || u.status == Status::Partial)
    {
        Status::Partial
    } else if graded.iter().any(|u| u.status == Status::NotPq) {
        Status::NotPq
    } else {
        Status::Unknown
    }
}

pub(crate) fn code_ssh_row(inv: &Inventory) -> Option<Finding> {
    if inv.files.is_empty() {
        return None;
    }
    let mut uses = inv.uses.clone();
    uses.sort_by(|a, b| a.path.cmp(&b.path).then(a.line.cmp(&b.line)));
    if uses.is_empty() {
        let detail = format!(
            "SSH configuration file(s) found ({}), but no explicit KexAlgorithms, HostKeyAlgorithms, PubkeyAcceptedAlgorithms or HostKey lines were found. OpenSSH defaults depend on the runtime version (newer OpenSSH enables hybrid ML-KEM key exchange by default); confirm the deployed server with `pq-doctor scan` or `probe`.",
            inv.files.join(", ")
        );
        let items: Vec<Item> = inv
            .files
            .iter()
            .take(MAX_ITEMS)
            .map(|f| Item {
                name: f.clone(),
                status: Some(Status::Info),
                detail: "SSH config file; no explicit algorithm directives found".into(),
            })
            .collect();
        let mut f = Finding::new("SSH configuration", Status::Info, detail)
            .with_check("code-ssh")
            .with_items(items);
        f.fix = Some(remedy(
            "OpenSSH config files were found without explicit algorithm pins; runtime defaults and deployed host keys are not verified here.",
            vec![step("Confirm the deployed sshd version and negotiated key exchange/host key with `pq-doctor scan` or `pq-doctor probe`.")],
            "pq-doctor code . --strict",
        ));
        return Some(f);
    }
    let status = overall_status(&uses);
    let summary = uses
        .iter()
        .map(|u| format!("{} {} ({})", u.path, u.directive, u.status.id()))
        .collect::<Vec<_>>()
        .join("; ");
    let detail = format!(
        "{} SSH algorithm/config directive(s) across {} file(s): {}. Static source/config evidence only: OpenSSH version defaults, deployed sshd/ssh behavior and host-key files are not verified; confirm live key exchange/host keys with `pq-doctor scan` or `probe` and inspect key files with `pq-doctor keys`.",
        uses.len(),
        inv.files.len(),
        summary
    );
    let items: Vec<Item> = uses
        .iter()
        .take(MAX_ITEMS)
        .map(|u| Item {
            name: u.name(),
            status: Some(u.status),
            detail: format!("{} = {}: {}", u.directive, u.value, u.note),
        })
        .collect();
    let fix = remedy(
        "OpenSSH key exchange uses hybrid post-quantum groups (mlkem768x25519-sha256 or sntrup761x25519-sha512) and host/user authentication migrates to post-quantum keys where supported.",
        vec![
            step("Put `mlkem768x25519-sha256` first in `KexAlgorithms` (or use an OpenSSH release that enables it by default); keep classical fallbacks temporarily for compatibility."),
            step("Add post-quantum host/user keys (`ssh-mldsa44-ed25519`) alongside existing keys and move `HostKeyAlgorithms`/`PubkeyAcceptedAlgorithms` toward them where clients support it."),
            step("Keep HostKey files protected and rotate keys regularly; remove legacy RSA/DSA host keys and small DH groups once clients migrate."),
            code("Verify the deployed endpoint:", "pq-doctor scan"),
        ],
        "pq-doctor code . --strict",
    );
    let mut f = Finding::new("SSH algorithm configuration", status, detail)
        .with_check("code-ssh")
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
    fn detects_ssh_configuration_and_grades_explicit_algorithms() {
        let i = inv(
            "deploy/sshd_config",
            "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nHostKeyAlgorithms ssh-ed25519\n",
        );
        assert_eq!(i.uses.len(), 2, "{:?}", i.uses);
        assert_eq!(i.uses[0].status, Status::Partial);
        assert_eq!(i.uses[1].status, Status::NotPq);
        let row = code_ssh_row(&i).unwrap();
        assert_eq!(row.status, Status::Partial);
        assert!(row.detail.contains("KexAlgorithms"));
        assert!(row.fix.is_some());

        let i = inv(
            "etc/ssh/sshd_config.d/pq.conf",
            "KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ssh-mldsa44-ed25519\nPubkeyAcceptedAlgorithms ssh-mldsa44-ed25519\n",
        );
        let row = code_ssh_row(&i).unwrap();
        assert_eq!(row.status, Status::Pq, "{row:?}");

        let i = inv(
            "ssh_config",
            "KexAlgorithms curve25519-sha256\nHostKeyAlgorithms ssh-ed25519\n",
        );
        let row = code_ssh_row(&i).unwrap();
        assert_eq!(row.status, Status::NotPq);

        let i = inv("deploy/sshd_config", "PermitRootLogin no\n");
        let row = code_ssh_row(&i).unwrap();
        assert_eq!(row.status, Status::Info);
        assert!(row.detail.contains("no explicit KexAlgorithms"));

        let i = inv("src/ssh.go", "KexAlgorithms curve25519-sha256\n");
        assert!(code_ssh_row(&i).is_none());
    }

    #[test]
    fn treats_openssh_list_modifiers_as_runtime_default_modifications() {
        let i = inv(
            "sshd_config",
            "KexAlgorithms -diffie-hellman-group14-sha1\nHostKeyAlgorithms +ssh-mldsa44-ed25519\n",
        );
        assert_eq!(i.uses.len(), 2, "{:?}", i.uses);
        assert_eq!(i.uses[0].status, Status::Info);
        assert!(i.uses[0].note.contains("removes from"));
        assert_eq!(i.uses[1].status, Status::Info);
        assert!(i.uses[1].note.contains("appends to"));
        let row = code_ssh_row(&i).unwrap();
        assert_eq!(row.status, Status::Info);
    }

    const PINNED_SSH_Q_KEY: &str = include_str!("../tests/fixtures/openssh-10.6p1-ssh-q-key.txt");
    const PINNED_SSH_Q_KEX: &str = include_str!("../tests/fixtures/openssh-10.6p1-ssh-q-kex.txt");

    fn fix_plan_algorithm_tokens(text: &str) -> Vec<String> {
        text.split(|c: char| {
            c.is_whitespace() || matches!(c, '`' | ',' | ';' | ':' | '(' | ')' | '[' | ']' | '"')
        })
        .map(|token| {
            token.trim_matches(|c: char| {
                !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '@' | '.' | '+' | '^'))
            })
        })
        .map(|token| token.trim_end_matches('.'))
        .filter(|token| {
            let lower = token.to_ascii_lowercase();
            lower.contains("mlkem")
                || lower.contains("sntrup")
                || lower.starts_with("ssh-")
                || lower.starts_with("rsa-sha2-")
                || lower.starts_with("ecdsa-sha2-")
                || lower.starts_with("sk-ssh-")
                || lower.starts_with("sk-ecdsa-")
                || lower.starts_with("diffie-hellman-")
                || lower.starts_with("curve")
                || lower.contains("mldsa")
                || lower.contains("ml-dsa")
                || lower.contains("slh-dsa")
                || lower.contains("xmss")
        })
        .map(String::from)
        .collect()
    }

    #[test]
    fn fix_plan_algorithm_names_exist_in_pinned_openssh_10_6_q_output() {
        use std::collections::BTreeSet;

        let pinned: BTreeSet<&str> = PINNED_SSH_Q_KEY
            .lines()
            .chain(PINNED_SSH_Q_KEX.lines())
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect();
        assert!(pinned.contains("ssh-mldsa44-ed25519"));
        assert!(!pinned.contains("ssh-mldsa65"));

        let i = inv(
            "sshd_config",
            "KexAlgorithms curve25519-sha256\nHostKeyAlgorithms ssh-ed25519\n",
        );
        let row = code_ssh_row(&i).unwrap();
        let fix = row.fix.as_ref().unwrap();
        let mut text = fix.summary.clone();
        for step in &fix.steps {
            text.push(' ');
            text.push_str(&step.text);
            if let Some(code) = &step.code {
                text.push(' ');
                text.push_str(code);
            }
        }
        if let Some(verify) = &fix.verify {
            text.push(' ');
            text.push_str(verify);
        }
        let tokens = fix_plan_algorithm_tokens(&text);
        assert!(
            tokens.iter().any(|t| t == "mlkem768x25519-sha256"),
            "{tokens:?}"
        );
        assert!(
            tokens.iter().any(|t| t == "ssh-mldsa44-ed25519"),
            "{tokens:?}"
        );
        for token in &tokens {
            assert!(
                pinned.contains(token.as_str()),
                "fix plan names {token}, not in pinned OpenSSH 10.6p1 ssh -Q output"
            );
        }
        assert!(!text.contains("ssh-mldsa65"));
    }

    #[test]
    fn joins_continuation_lines_and_marks_host_keys_info() {
        let i = inv(
            "sshd_config",
            "KexAlgorithms \\\n  mlkem768x25519-sha256\nHostKey /etc/ssh/ssh_host_ed25519_key\n",
        );
        assert_eq!(i.uses.len(), 2, "{:?}", i.uses);
        assert_eq!(i.uses[0].status, Status::Pq);
        assert_eq!(i.uses[1].status, Status::NotPq);
    }
}
