//! `pq-doctor blockchain`: grade blockchain public keys and signatures for
//! post-quantum readiness.
//!
//! This is an offline inventory of blockchain signing evidence in JSON signing
//! reports and text files. It recognises secp256k1 public keys and compact
//! signatures, Ed25519 public keys and signatures in common encodings, DER
//! ECDSA signatures and explicit signature-scheme fields (including
//! post-quantum names such as ML-DSA, SLH-DSA, XMSS, Falcon and SPHINCS+).
//! It never reads private keys, never signs anything and contacts nothing.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use base64::Engine as _;
use serde::Serialize;
use serde_json::Value;

use crate::report::{Evidence, Finding, Status};

const MAX_FILE: u64 = 1 << 20;
const MAX_FILES: usize = 5_000;
const MAX_TOTAL_BYTES: u64 = 64 << 20;
const BASE64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
const BASE58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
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
}

impl Scanner {
    fn visit(&mut self, path: &Path) -> Result<()> {
        if self.out.files >= MAX_FILES || self.out.bytes_read >= MAX_TOTAL_BYTES {
            return Ok(());
        }
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(_) => return Ok(()),
        };
        if meta.file_type().is_symlink() {
            return Ok(());
        }
        if meta.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if SKIP_DIRS.contains(&name) {
                    return Ok(());
                }
            }
            let mut entries: Vec<PathBuf> = fs::read_dir(path)?
                .filter_map(|entry| entry.ok().map(|e| e.path()))
                .collect();
            entries.sort();
            for entry in entries {
                self.visit(&entry)?;
                if self.out.files >= MAX_FILES || self.out.bytes_read >= MAX_TOTAL_BYTES {
                    break;
                }
            }
            return Ok(());
        }
        if !meta.is_file() {
            return Ok(());
        }
        if meta.len() > MAX_FILE {
            self.out.skipped_large += 1;
            return Ok(());
        }
        let bytes = match fs::read(path) {
            Ok(b) => b,
            Err(_) => return Ok(()),
        };
        self.out.files += 1;
        self.out.bytes_read += bytes.len() as u64;
        let text = String::from_utf8_lossy(&bytes);
        self.scan_text(path, &text);
        Ok(())
    }

    fn scan_text(&mut self, path: &Path, text: &str) {
        let trimmed = text.trim();
        if (trimmed.starts_with('{') || trimmed.starts_with('['))
            && serde_json::from_str::<Value>(trimmed).is_ok()
        {
            let value: Value = serde_json::from_str(trimmed).unwrap_or(Value::Null);
            scan_json(&value, path, &mut self.out.findings, 0);
            return;
        }
        for (index, line) in text.lines().enumerate() {
            let token = line.trim();
            if token.is_empty() || token.starts_with('#') {
                continue;
            }
            let source = format!("{}:{}", path.display(), index + 1);
            if let Some((scheme, kind, is_sig)) = infer_public(token) {
                self.out
                    .findings
                    .push(scheme_finding(&source, &scheme, kind, is_sig));
            } else if let Some((scheme, kind, is_sig)) = infer_signature(token) {
                self.out
                    .findings
                    .push(scheme_finding(&source, &scheme, kind, is_sig));
            }
        }
    }
}

fn scan_json(value: &Value, path: &Path, out: &mut Vec<Finding>, depth: usize) {
    if depth > 32 {
        return;
    }
    match value {
        Value::Array(items) => {
            for item in items {
                scan_json(item, path, out, depth + 1);
            }
        }
        Value::Object(map) => {
            if let Some(test) = map.get("signing_test").and_then(Value::as_object) {
                let explicit = map
                    .get("signature")
                    .or_else(|| map.get("scheme"))
                    .or_else(|| map.get("algorithm"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let public = test
                    .get("public_key")
                    .or_else(|| test.get("public_key_hex"))
                    .or_else(|| test.get("public_key_base58"))
                    .and_then(Value::as_str);
                let signature = test
                    .get("signature")
                    .or_else(|| test.get("signature_hex"))
                    .or_else(|| test.get("signature_base64"))
                    .or_else(|| test.get("signature_base58"))
                    .and_then(Value::as_str);
                if let Some(finding) = json_finding(path, explicit, public, signature) {
                    out.push(finding);
                }
                return;
            }
            let explicit = map
                .get("scheme")
                .or_else(|| map.get("algorithm"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let public = map
                .get("public_key_hex")
                .or_else(|| map.get("public_key_base58"))
                .or_else(|| map.get("public_key_base64"))
                .or_else(|| map.get("public_key"))
                .and_then(Value::as_str);
            let signature = map
                .get("signature_hex")
                .or_else(|| map.get("signature_base64"))
                .or_else(|| map.get("signature_base58"))
                .and_then(Value::as_str);
            if explicit.is_some() || (public.is_some() && signature.is_some()) {
                if let Some(finding) = json_finding(path, explicit, public, signature) {
                    out.push(finding);
                    return;
                }
            }
            for child in map.values() {
                scan_json(child, path, out, depth + 1);
            }
        }
        _ => {}
    }
}

fn json_finding(
    path: &Path,
    explicit: Option<&str>,
    public: Option<&str>,
    signature: Option<&str>,
) -> Option<Finding> {
    let public_info = public.and_then(infer_public);
    let signature_info = signature.and_then(infer_signature);
    let scheme = explicit
        .map(str::to_string)
        .or_else(|| public_info.as_ref().map(|x| x.0.clone()))
        .or_else(|| signature_info.as_ref().map(|x| x.0.clone()))?;
    let is_sig = signature.is_some() || signature_info.is_some();
    let kind = if let Some((_, kind, _)) = signature_info.as_ref() {
        kind.clone()
    } else if let Some((_, kind, _)) = public_info.as_ref() {
        kind.clone()
    } else if signature.is_some() && public.is_some() {
        "public key and signature".to_string()
    } else if signature.is_some() {
        "signature".to_string()
    } else {
        "public key".to_string()
    };
    Some(scheme_finding(
        &path.display().to_string(),
        &scheme,
        kind,
        is_sig,
    ))
}

fn infer_public(value: &str) -> Option<(String, String, bool)> {
    let v = value.trim().trim_matches('"');
    if let Some(bytes) = hex_decode(v) {
        if bytes.len() == 33 && (bytes[0] == 0x02 || bytes[0] == 0x03) {
            return Some((
                "ECDSA secp256k1".into(),
                "33-byte compressed public key".into(),
                false,
            ));
        }
        if bytes.len() == 65 && bytes[0] == 0x04 {
            return Some((
                "ECDSA secp256k1".into(),
                "65-byte uncompressed public key".into(),
                false,
            ));
        }
        if bytes.len() == 32 {
            return Some(("Ed25519".into(), "32-byte public key".into(), false));
        }
    }
    if let Some(bytes) = base58_decode(v) {
        if bytes.len() == 32 {
            return Some(("Ed25519".into(), "32-byte Base58 public key".into(), false));
        }
    }
    None
}

fn infer_signature(value: &str) -> Option<(String, String, bool)> {
    let v = value.trim().trim_matches('"');
    if let Some(bytes) = hex_decode(v) {
        if bytes.len() == 65 {
            return Some(("ECDSA secp256k1".into(), "65-byte signature".into(), true));
        }
        if bytes.len() == 64 {
            return Some(("Ed25519".into(), "64-byte signature".into(), true));
        }
        if bytes.len() >= 8 && bytes[0] == 0x30 {
            return Some(("ECDSA (DER)".into(), "DER signature".into(), true));
        }
    }
    if let Ok(bytes) = BASE64.decode(v) {
        if bytes.len() == 65 {
            return Some((
                "ECDSA secp256k1".into(),
                "65-byte compact signature".into(),
                true,
            ));
        }
        if bytes.len() == 64 {
            return Some(("Ed25519".into(), "64-byte signature".into(), true));
        }
        if bytes.len() >= 8 && bytes[0] == 0x30 {
            return Some(("ECDSA (DER)".into(), "DER signature".into(), true));
        }
    }
    if let Some(bytes) = base58_decode(v) {
        if bytes.len() == 64 {
            return Some(("Ed25519".into(), "64-byte Base58 signature".into(), true));
        }
    }
    None
}

fn scheme_finding(source: &str, scheme: &str, kind: String, is_sig: bool) -> Finding {
    let class = classify_scheme(scheme);
    let (status, verdict) = match class {
        SchemeClass::Pq => (Status::Pq, "post-quantum signature scheme; PQ ready"),
        SchemeClass::Partial => (
            Status::Partial,
            "some of the scheme is post-quantum; partially PQ ready",
        ),
        SchemeClass::Classical => (Status::NotPq, "classical signature scheme; not PQ ready"),
        SchemeClass::Unknown => (
            Status::Unknown,
            "signature scheme unknown; cannot judge PQ readiness",
        ),
    };
    let detail = format!("{scheme} {kind} at {source}: {verdict}");
    Finding::new(source.to_string(), status, detail)
        .with_check(if is_sig {
            "blockchain-signature"
        } else {
            "blockchain-key"
        })
        .with_evidence(Evidence {
            protocol: "blockchain".into(),
            signature: Some(scheme.to_string()),
            ..Default::default()
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SchemeClass {
    Pq,
    Partial,
    Classical,
    Unknown,
}

fn classify_scheme(name: &str) -> SchemeClass {
    let lower = name.to_ascii_lowercase();
    let pq = [
        "ml-dsa",
        "ml_dsa",
        "mldsa",
        "dilithium",
        "slh-dsa",
        "slh_dsa",
        "slhdsa",
        "sphincs",
        "xmss",
        "falcon",
        "lms",
    ]
    .iter()
    .any(|token| lower.contains(token));
    let classical = [
        "ecdsa",
        "secp256k1",
        "schnorr",
        "ed25519",
        "eddsa",
        "ed448",
        "bls",
        "rsa",
        "ecdh",
        "x25519",
        "curve25519",
    ]
    .iter()
    .any(|token| lower.contains(token));
    match (pq, classical) {
        (true, false) => SchemeClass::Pq,
        (true, true) => SchemeClass::Partial,
        (false, true) => SchemeClass::Classical,
        (false, false) => SchemeClass::Unknown,
    }
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

fn base58_decode(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() {
        return None;
    }
    let mut bytes: Vec<u8> = Vec::new();
    for ch in text.bytes() {
        let val = BASE58.iter().position(|b| *b == ch)? as u32;
        let mut carry = val;
        for b in bytes.iter_mut().rev() {
            let x = (*b as u32) * 58 + carry;
            *b = (x & 0xff) as u8;
            carry = x >> 8;
        }
        while carry > 0 {
            bytes.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let leading = text.bytes().take_while(|b| *b == b'1').count();
    let mut out = vec![0u8; leading];
    out.extend(bytes);
    Some(out)
}

pub fn probe(kind: &str) -> Result<Vec<Finding>> {
    match kind {
        "bitcoin" | "bitcoin-core" => probe_bitcoin(),
        "ethereum" | "geth" => probe_ethereum(),
        "solana" => probe_solana(),
        _ => Err(anyhow!(
            "unknown blockchain probe: {kind} (use bitcoin, ethereum or solana)"
        )),
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Result<Self> {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path =
            std::env::temp_dir().join(format!("pq-doctor-{tag}-{}-{stamp}", std::process::id()));
        fs::create_dir_all(&path).with_context(|| format!("create {}", path.display()))?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_cmd(program: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("run {program}"))?;
    if !out.status.success() {
        return Err(anyhow!(
            "{program} failed ({}): {}",
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn run_cmd_env(program: &str, args: &[&str], env_key: &str, env_value: &str) -> Result<String> {
    let out = Command::new(program)
        .args(args)
        .env(env_key, env_value)
        .output()
        .with_context(|| format!("run {program}"))?;
    if !out.status.success() {
        return Err(anyhow!(
            "{program} failed ({}): {}",
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn run_discard(program: &str, args: &[&str], env_key: Option<(&str, &str)>) -> Result<()> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    if let Some((k, v)) = env_key {
        cmd.env(k, v);
    }
    let out = cmd.output().with_context(|| format!("run {program}"))?;
    if !out.status.success() {
        return Err(anyhow!(
            "{program} failed ({}): {}",
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

fn probe_bitcoin() -> Result<Vec<Finding>> {
    let dir = TempDir::new("bitcoin")?;
    let datadir = format!("-datadir={}", dir.0.display());
    struct Node {
        datadir: String,
    }
    impl Drop for Node {
        fn drop(&mut self) {
            let _ = Command::new("bitcoin-cli")
                .args(["-regtest", &self.datadir, "stop"])
                .output();
        }
    }
    run_cmd(
        "bitcoind",
        &[
            "-regtest",
            &datadir,
            "-daemonwait",
            "-fallbackfee=0.0001",
            "-listen=0",
        ],
    )
    .context("start bitcoind in regtest mode")?;
    let _node = Node {
        datadir: datadir.clone(),
    };
    run_cmd(
        "bitcoin-cli",
        &["-regtest", &datadir, "createwallet", "pqtest"],
    )?;
    let address = run_cmd(
        "bitcoin-cli",
        &[
            "-regtest",
            &datadir,
            "-rpcwallet=pqtest",
            "getnewaddress",
            "",
            "legacy",
        ],
    )?;
    let info_text = run_cmd(
        "bitcoin-cli",
        &[
            "-regtest",
            &datadir,
            "-rpcwallet=pqtest",
            "getaddressinfo",
            &address,
        ],
    )?;
    let info: Value = serde_json::from_str(&info_text).context("parse getaddressinfo JSON")?;
    let public = info
        .get("pubkey")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("getaddressinfo did not return a public key"))?;
    let message = "pq index signature test";
    let signature = run_cmd(
        "bitcoin-cli",
        &[
            "-regtest",
            &datadir,
            "-rpcwallet=pqtest",
            "signmessage",
            &address,
            message,
        ],
    )?;
    let verified = run_cmd(
        "bitcoin-cli",
        &[
            "-regtest",
            &datadir,
            "-rpcwallet=pqtest",
            "verifymessage",
            &address,
            &signature,
            message,
        ],
    )?;
    if verified.trim() != "true" {
        return Err(anyhow!("bitcoin-cli verifymessage returned {verified}"));
    }
    let public_info =
        infer_public(public).ok_or_else(|| anyhow!("unrecognised public key format"))?;
    let sig_info =
        infer_signature(&signature).ok_or_else(|| anyhow!("unrecognised signature format"))?;
    Ok(vec![probe_finding(
        "Bitcoin Core",
        &public_info.0,
        &format!("public key: {}; signature: {}", public_info.1, sig_info.1),
    )])
}

fn probe_ethereum() -> Result<Vec<Finding>> {
    let dir = TempDir::new("ethereum")?;
    let pass = dir.0.join("pass");
    let keyfile = dir.0.join("key.json");
    fs::write(&pass, "pq-index-test-pass").context("write ethkey password file")?;
    let pass_arg = pass.display().to_string();
    let key_arg = keyfile.display().to_string();
    run_discard(
        "ethkey",
        &[
            "generate",
            "--passwordfile",
            &pass_arg,
            "--lightkdf",
            "--json",
            &key_arg,
        ],
        None,
    )?;
    let inspect = run_cmd(
        "ethkey",
        &["inspect", "--passwordfile", &pass_arg, "--json", &key_arg],
    )?;
    let inspect_json: Value =
        serde_json::from_str(&inspect).context("parse ethkey inspect JSON")?;
    let public = inspect_json
        .get("PublicKey")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("ethkey inspect did not return a public key"))?;
    let address = inspect_json
        .get("Address")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("ethkey inspect did not return an address"))?;
    let message = "pq index signature test";
    let signed = run_cmd(
        "ethkey",
        &[
            "signmessage",
            "--passwordfile",
            &pass_arg,
            "--json",
            &key_arg,
            message,
        ],
    )?;
    let signed_json: Value =
        serde_json::from_str(&signed).context("parse ethkey signmessage JSON")?;
    let signature = signed_json
        .get("Signature")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("ethkey signmessage did not return a signature"))?;
    let verified = run_cmd(
        "ethkey",
        &["verifymessage", "--json", address, signature, message],
    )?;
    let verified_json: Value =
        serde_json::from_str(&verified).context("parse ethkey verifymessage JSON")?;
    if verified_json.get("Success").and_then(Value::as_bool) != Some(true) {
        return Err(anyhow!("ethkey verifymessage did not verify the signature"));
    }
    let public_info =
        infer_public(public).ok_or_else(|| anyhow!("unrecognised public key format"))?;
    let sig_info =
        infer_signature(signature).ok_or_else(|| anyhow!("unrecognised signature format"))?;
    Ok(vec![probe_finding(
        "Ethereum (Geth)",
        &public_info.0,
        &format!("public key: {}; signature: {}", public_info.1, sig_info.1),
    )])
}

fn probe_solana() -> Result<Vec<Finding>> {
    let dir = TempDir::new("solana")?;
    let home = dir.0.display().to_string();
    let keypair = dir.0.join("keypair.json").display().to_string();
    run_discard(
        "solana-keygen",
        &["new", "--no-bip39-passphrase", "--force", "-o", &keypair],
        Some(("HOME", &home)),
    )?;
    run_discard(
        "solana",
        &["config", "set", "--keypair", &keypair],
        Some(("HOME", &home)),
    )?;
    let public = run_cmd_env("solana-keygen", &["pubkey", &keypair], "HOME", &home)?;
    let message = "pq index signature test";
    let signature = run_cmd_env("solana", &["sign-offchain-message", message], "HOME", &home)?;
    let public_info =
        infer_public(&public).ok_or_else(|| anyhow!("unrecognised public key format"))?;
    let sig_info =
        infer_signature(&signature).ok_or_else(|| anyhow!("unrecognised signature format"))?;
    Ok(vec![probe_finding(
        "Solana CLI",
        &public_info.0,
        &format!("public key: {}; signature: {}", public_info.1, sig_info.1),
    )])
}

fn probe_finding(label: &str, scheme: &str, form: &str) -> Finding {
    let class = classify_scheme(scheme);
    let (status, verdict) = match class {
        SchemeClass::Pq => (Status::Pq, "post-quantum signature scheme; PQ ready"),
        SchemeClass::Partial => (
            Status::Partial,
            "some of the scheme is post-quantum; partially PQ ready",
        ),
        SchemeClass::Classical => (Status::NotPq, "classical signature scheme; not PQ ready"),
        SchemeClass::Unknown => (
            Status::Unknown,
            "signature scheme unknown; cannot judge PQ readiness",
        ),
    };
    let detail = format!("{label} test message signed with {scheme} ({form}): {verdict}");
    Finding::new(format!("{label} signing probe"), status, detail)
        .with_check("blockchain-signature")
        .with_evidence(Evidence {
            protocol: "blockchain".into(),
            signature: Some(scheme.to_string()),
            ..Default::default()
        })
}

pub fn footer(scan: &Scan) -> String {
    let mut s = format!(
        "Scanned {} file(s) ({} bytes) for blockchain public keys, signatures and signing reports. Graded schemes include secp256k1 ECDSA, Ed25519, DER ECDSA and explicit post-quantum scheme names (ML-DSA, SLH-DSA, XMSS, Falcon, SPHINCS+). Offline and read-only; private keys are never parsed or printed, and wallet key custody, consensus rules and live transaction security are outside this command.",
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
        let d = std::env::temp_dir().join(format!(
            "pq-doctor-blockchain-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn grades_index_signing_report_and_scheme_fields() {
        let dir = tmp("json");
        fs::write(
            dir.join("bitcoin.json"),
            r#"{"findings":[{"evidence":{"protocol":"blockchain","signature":"ECDSA secp256k1","signing_test":{"public_key":"0372fb5a80a5834e9fd90b270ad114046864f9c7c4f2c8e4c94ad8100d01212017","signature":"IOHq+WJtNUzR0/dFRf8wgx8kjGw2LWI37RvR6YZ2GPukN25PynCQ5ZATQqy4V6PwAHpW+GkajM35DkmtF74/iuo=","message":"test","verified":true}}}]}"#,
        )
        .unwrap();
        fs::write(
            dir.join("solana.json"),
            r#"{"public_key_base58":"CnYPeiDCjpJFbzopMocpJyBxZd51a3yxZS17b3zgKttk","signature_base58":"5J2G4LZjqsH3gnjgt5DAbLKAJTfFJSX1QA4Ds96Ln4H6oibxha3UK6nAQxvPbp2G1zuuboSazCngLKisATTPsLTA"}"#,
        )
        .unwrap();
        fs::write(
            dir.join("pq.json"),
            r#"{"scheme":"ML-DSA-65","public_key":"aa"}"#,
        )
        .unwrap();
        let out = scan(std::slice::from_ref(&dir)).unwrap();
        assert_eq!(out.findings.len(), 3);
        assert!(out
            .findings
            .iter()
            .any(|f| f.check == "blockchain-signature"
                && f.status == Status::NotPq
                && f.detail.contains("ECDSA secp256k1")));
        assert!(out
            .findings
            .iter()
            .any(|f| f.detail.contains("Ed25519") && f.status == Status::NotPq));
        assert!(out
            .findings
            .iter()
            .any(|f| f.status == Status::Pq && f.detail.contains("ML-DSA-65")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn grades_text_public_keys() {
        let dir = tmp("text");
        fs::write(
            dir.join("keys.txt"),
            "0372fb5a80a5834e9fd90b270ad114046864f9c7c4f2c8e4c94ad8100d01212017\nCnYPeiDCjpJFbzopMocpJyBxZd51a3yxZS17b3zgKttk\nnot-a-key\n",
        )
        .unwrap();
        let out = scan(std::slice::from_ref(&dir)).unwrap();
        assert_eq!(out.findings.len(), 2);
        assert!(out.findings.iter().all(|f| f.status == Status::NotPq));
        assert!(out
            .findings
            .iter()
            .any(|f| f.check == "blockchain-key" && f.detail.contains("secp256k1")));
        assert!(out.findings.iter().any(|f| f.detail.contains("Ed25519")));
        let _ = fs::remove_dir_all(&dir);
    }
}
