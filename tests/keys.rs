use std::fs;
use std::process::Command;

use serde_json::Value;

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pq-doctor"));
    c.env("NO_COLOR", "1");
    c
}

#[test]
fn keys_command_reports_certificates_and_cbom() {
    let dir = std::env::temp_dir().join(format!("pq-doctor-keys-it-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["db.internal".into()]).unwrap();
    fs::write(dir.join("db.pem"), cert.cert.pem()).unwrap();
    fs::write(
        dir.join("known_hosts"),
        "git.internal ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeFakeFakeFakeFakeFakeFakeFake\n",
    )
    .unwrap();

    let out = bin()
        .args(["keys", dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["scope"], "keys");
    let findings = v["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2);
    assert!(findings.iter().all(|f| f["status"] == "not_pq"));
    assert!(findings.iter().any(|f| f["check"] == "x509-cert"));
    assert!(findings.iter().any(|f| f["check"] == "ssh-key"));

    let out = bin()
        .args(["keys", dir.to_str().unwrap(), "--cbom"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bom: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(bom["bomFormat"], "CycloneDX");
    assert!(bom["components"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["cryptoProperties"]["assetType"] == "certificate"));

    let out = bin()
        .args(["keys", dir.to_str().unwrap(), "--strict"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn keys_plan_contacts_nothing() {
    let out = bin()
        .args(["keys", "examples/policies", "--plan", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["command"], "keys");
    assert_eq!(v["outbound"], serde_json::json!(["none"]));
}

fn push_u16(out: &mut Vec<u8>, n: u16) {
    out.extend_from_slice(&n.to_be_bytes());
}
fn push_u32(out: &mut Vec<u8>, n: u32) {
    out.extend_from_slice(&n.to_be_bytes());
}
fn push_u64(out: &mut Vec<u8>, n: u64) {
    out.extend_from_slice(&n.to_be_bytes());
}
fn push_utf(out: &mut Vec<u8>, s: &str) {
    push_u16(out, s.len() as u16);
    out.extend_from_slice(s.as_bytes());
}
fn make_jks(leaf: &[u8], trusted: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_u32(&mut out, 0xFEED_FEED);
    push_u32(&mut out, 2);
    push_u32(&mut out, 2);
    push_u32(&mut out, 1);
    push_utf(&mut out, "signing");
    push_u64(&mut out, 0);
    let key = b"SECRETKEYBYTES";
    push_u32(&mut out, key.len() as u32);
    out.extend_from_slice(key);
    push_u32(&mut out, 1);
    push_utf(&mut out, "X.509");
    push_u32(&mut out, leaf.len() as u32);
    out.extend_from_slice(leaf);
    push_u32(&mut out, 2);
    push_utf(&mut out, "trusted");
    push_u64(&mut out, 0);
    push_utf(&mut out, "X.509");
    push_u32(&mut out, trusted.len() as u32);
    out.extend_from_slice(trusted);
    out
}

#[test]
fn keys_inventories_jks_and_other_keystores() {
    let dir = std::env::temp_dir().join(format!("pq-doctor-keys-ks-it-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let leaf = rcgen::generate_simple_self_signed(vec!["leaf.internal".into()]).unwrap();
    let trusted = rcgen::generate_simple_self_signed(vec!["root.internal".into()]).unwrap();
    fs::write(
        dir.join("app.jks"),
        make_jks(leaf.cert.der().as_ref(), trusted.cert.der().as_ref()),
    )
    .unwrap();
    fs::write(dir.join("legacy.p12"), b"not-a-real-p12").unwrap();
    fs::write(dir.join("store.bcfks"), b"not-a-real-bcfks").unwrap();

    let out = bin()
        .args(["keys", dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!String::from_utf8_lossy(&out.stdout).contains("SECRETKEYBYTES"));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = v["findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|f| f["check"] == "x509-cert"),
        "{findings:?}"
    );
    let priv_row = findings
        .iter()
        .find(|f| f["check"] == "keystore-private-key")
        .unwrap();
    assert_eq!(priv_row["layer"], "keystore private key signing");
    assert_eq!(priv_row["status"], "not_pq");
    assert!(priv_row["detail"]
        .as_str()
        .unwrap()
        .contains("not decrypted"));
    let keystores: Vec<&Value> = findings
        .iter()
        .filter(|f| f["check"] == "keystore")
        .collect();
    assert!(keystores
        .iter()
        .any(|f| f["layer"].as_str().unwrap().contains("PKCS#12")));
    assert!(keystores
        .iter()
        .any(|f| f["layer"].as_str().unwrap().contains("BCFKS")));
    assert!(keystores
        .iter()
        .any(|f| f["layer"].as_str().unwrap().contains("JKS keystore") && f["status"] == "info"));

    let out = bin()
        .args(["keys", dir.to_str().unwrap(), "--strict"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    let out = bin()
        .args(["keys", dir.to_str().unwrap(), "--cbom"])
        .output()
        .unwrap();
    let bom: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(bom["components"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["cryptoProperties"]["assetType"] == "certificate"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn keys_reports_code_signing_eku() {
    use rcgen::{CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair};
    let dir = std::env::temp_dir().join(format!("pq-doctor-keys-eku-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["signer.internal".into()]).unwrap();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Release Signer");
    params.distinguished_name = dn;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
    let cert = params.self_signed(&key).unwrap();
    fs::write(dir.join("signer.pem"), cert.pem()).unwrap();
    let out = bin()
        .args(["keys", dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let row = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "x509-cert")
        .unwrap();
    assert!(row["detail"]
        .as_str()
        .unwrap()
        .contains("code-signing EKU codeSigning"));
    assert_eq!(row["evidence"]["cert"]["eku"][0], "codeSigning");
    let _ = fs::remove_dir_all(&dir);
}
