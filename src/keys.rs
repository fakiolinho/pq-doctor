//! `pq-doctor keys`: audit certificate and SSH public-key files for
//! post-quantum authentication/signature readiness.
//!
//! This is a file inventory: PEM certificates (`BEGIN CERTIFICATE`), DER
//! certificates, and SSH public-key lines (known_hosts, authorized_keys,
//! `*.pub`). It never reads a private key as an output, never prints key
//! material, and contacts nothing.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use base64::Engine as _;
use serde::Serialize;

use crate::cert::{self, CertInfo};
use crate::report::{Evidence, Finding, Status};

const MAX_FILE: u64 = 1 << 20;
const MAX_FILES: usize = 5_000;
const MAX_TOTAL_BYTES: u64 = 64 << 20;
const BASE64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
const BEGIN_CERT: &str = "-----BEGIN CERTIFICATE-----";
const END_CERT: &str = "-----END CERTIFICATE-----";
const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    "vendor",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".terraform",
];

#[derive(Debug, Default, Serialize)]
pub struct Scan {
    pub findings: Vec<Finding>,
    pub files: usize,
    pub bytes_read: u64,
    pub skipped_large: usize,
}

pub fn scan(paths: &[PathBuf]) -> Result<Scan> {
    let mut scanner = Scanner::default();
    if paths.is_empty() {
        scanner.visit(Path::new("."))?;
    } else {
        for path in paths {
            scanner.visit(path)?;
        }
    }
    let mut out = scanner.out;
    out.findings
        .sort_by(|a, b| a.layer.cmp(&b.layer).then(a.detail.cmp(&b.detail)));
    Ok(out)
}

#[derive(Default)]
struct Scanner {
    out: Scan,
    seen_files: usize,
}

impl Scanner {
    fn visit(&mut self, path: &Path) -> Result<()> {
        let meta =
            fs::symlink_metadata(path).with_context(|| format!("reading {}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Ok(());
        }
        if meta.is_dir() {
            let mut entries: Vec<PathBuf> = fs::read_dir(path)
                .with_context(|| format!("reading directory {}", path.display()))?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .collect();
            entries.sort();
            for entry in entries {
                let Some(name) = entry.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if SKIP_DIRS.contains(&name) {
                    continue;
                }
                self.visit(&entry)?;
                if self.seen_files >= MAX_FILES || self.out.bytes_read >= MAX_TOTAL_BYTES {
                    break;
                }
            }
        } else if meta.is_file() {
            self.scan_file(path, meta.len())?;
        }
        Ok(())
    }

    fn scan_file(&mut self, path: &Path, len: u64) -> Result<()> {
        if self.seen_files >= MAX_FILES || self.out.bytes_read >= MAX_TOTAL_BYTES {
            return Ok(());
        }
        if len == 0 || len > MAX_FILE {
            if len > MAX_FILE {
                self.out.skipped_large += 1;
            }
            return Ok(());
        }
        self.seen_files += 1;
        let bytes = fs::read(path)?;
        self.out.bytes_read += bytes.len() as u64;
        self.out.files += 1;
        let rel = path.display().to_string();
        let text = String::from_utf8_lossy(&bytes);
        let mut found = false;

        // PEM certificates. A bundle can contain several blocks.
        let mut rest = text.as_ref();
        while let Some(start) = rest.find(BEGIN_CERT) {
            let after = &rest[start + BEGIN_CERT.len()..];
            let Some(end) = after.find(END_CERT) else {
                break;
            };
            let b64: String = after[..end]
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if let Ok(der) = BASE64.decode(b64) {
                if let Some(info) = cert::parse(&der) {
                    self.out.findings.push(cert_finding(&rel, &info));
                    found = true;
                }
            }
            rest = &after[end + END_CERT.len()..];
        }

        // A single DER certificate.
        if !found && bytes.first() == Some(&0x30) {
            if let Some(info) = cert::parse(&bytes) {
                self.out.findings.push(cert_finding(&rel, &info));
            }
        }

        // SSH public-key lines. Skip files with NUL bytes; they are binary.
        if !bytes.contains(&0) {
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Some(kind) = ssh_key_type(line) {
                    self.out.findings.push(ssh_finding(&rel, kind));
                }
            }
        }

        Ok(())
    }
}

fn cert_finding(path: &str, info: &CertInfo) -> Finding {
    let key_pq = cert::is_pq_signature(&info.key_algorithm);
    let sig_pq = cert::is_pq_signature(&info.signature_algorithm);
    let sig_known = !info
        .signature_algorithm
        .starts_with(|c: char| c.is_ascii_digit());
    let status = if info.key_algorithm == "unknown" || !sig_known {
        Status::Unknown
    } else if key_pq && sig_pq {
        Status::Pq
    } else if key_pq || sig_pq {
        Status::Partial
    } else {
        Status::NotPq
    };
    let verdict = match status {
        Status::Pq => "post-quantum key and signature",
        Status::Partial => "one of key or signature is post-quantum; not fully PQ ready",
        Status::NotPq => "classical key and signature; not PQ ready",
        _ => "algorithm unknown; cannot judge PQ readiness",
    };
    let detail = format!(
        "{} certificate at {path}: key {}, certificate signed with {}; {verdict}",
        info.subject,
        info.key_label(),
        info.signature_algorithm,
    );
    Finding::new(format!("certificate {}", info.subject), status, detail)
        .with_check("x509-cert")
        .with_evidence(Evidence {
            protocol: "x509".into(),
            cert: Some(info.clone()),
            ..Default::default()
        })
}

fn ssh_key_type(line: &str) -> Option<&str> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    for i in 0..tokens.len().saturating_sub(1) {
        let kind = tokens[i].trim_matches(|c| c == '"' || c == '\'');
        if is_ssh_key_type(kind) && looks_like_base64(tokens[i + 1]) {
            return Some(kind);
        }
    }
    None
}

fn looks_like_base64(s: &str) -> bool {
    s.len() >= 20
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

fn is_ssh_key_type(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.starts_with("ssh-")
        || lower.starts_with("ecdsa-")
        || lower.starts_with("sk-ssh-")
        || lower.starts_with("sk-ecdsa-")
        || lower.contains("ml-dsa")
        || lower.contains("mldsa")
        || lower.contains("slh-dsa")
        || lower.contains("slhdsa")
}

fn ssh_status(kind: &str) -> Status {
    let lower = kind.to_ascii_lowercase();
    if lower.contains("ml-dsa")
        || lower.contains("mldsa")
        || lower.contains("slh-dsa")
        || lower.contains("slhdsa")
    {
        Status::Pq
    } else if lower.starts_with("ssh-")
        || lower.starts_with("ecdsa-")
        || lower.starts_with("sk-ssh-")
        || lower.starts_with("sk-ecdsa-")
    {
        Status::NotPq
    } else {
        Status::Unknown
    }
}

fn ssh_finding(path: &str, kind: &str) -> Finding {
    let status = ssh_status(kind);
    let verdict = match status {
        Status::Pq => "post-quantum signature key",
        Status::NotPq => "classical signature key; not PQ ready",
        _ => "unknown signature algorithm",
    };
    Finding::new(
        format!("ssh key {kind}"),
        status,
        format!("{kind} public key at {path}: {verdict}"),
    )
    .with_check("ssh-key")
    .with_evidence(Evidence {
        protocol: "ssh".into(),
        ssh_host_keys: vec![kind.to_string()],
        ..Default::default()
    })
}

pub fn footer(scan: &Scan) -> String {
    let mut s = format!(
        "Scanned {} file(s) ({} bytes) for certificates and SSH public keys. Certificates are graded by their public-key and certificate-signature algorithms; SSH keys by their key type. Code-signing keys, private keys, keystores, key custody and data at rest are outside this command.",
        scan.files, scan.bytes_read
    );
    if scan.skipped_large > 0 {
        s.push_str(&format!(
            " {} file(s) over {} MiB were skipped.",
            scan.skipped_large,
            MAX_FILE >> 20
        ));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pq-doctor-keys-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn grades_der_and_pem_certificates() {
        let c = rcgen::generate_simple_self_signed(vec!["db.internal".into()]).unwrap();
        let der = c.cert.der();
        let info = cert::parse(der.as_ref()).unwrap();
        assert_eq!(cert_finding("db.der", &info).status, Status::NotPq);
        let pem = c.cert.pem();
        let d = tmp("pem");
        fs::write(d.join("db.pem"), pem).unwrap();
        let out = scan(&[d]).unwrap();
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].check, "x509-cert");
        assert_eq!(out.findings[0].status, Status::NotPq);
        assert_eq!(out.findings[0].evidence.as_ref().unwrap().protocol, "x509");
    }

    #[test]
    fn finds_ssh_public_keys_and_ignores_prose() {
        let d = tmp("ssh");
        fs::write(
            d.join("known_hosts"),
            "git.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeFakeFakeFakeFakeFakeFakeFake\n# ssh-rsa is a key type\n",
        )
        .unwrap();
        fs::write(
            d.join("pq.pub"),
            "ssh-mldsa65 AAAAthisIsAFakePostQuantumPublicKey1234567890 test@example\n",
        )
        .unwrap();
        let out = scan(&[d]).unwrap();
        assert_eq!(out.findings.len(), 2);
        let ed = out
            .findings
            .iter()
            .find(|f| f.layer == "ssh key ssh-ed25519")
            .unwrap();
        assert_eq!(ed.status, Status::NotPq);
        let pq = out
            .findings
            .iter()
            .find(|f| f.layer == "ssh key ssh-mldsa65")
            .unwrap();
        assert_eq!(pq.status, Status::Pq);
        assert!(pq
            .evidence
            .as_ref()
            .unwrap()
            .ssh_host_keys
            .contains(&"ssh-mldsa65".to_string()));
    }
}
