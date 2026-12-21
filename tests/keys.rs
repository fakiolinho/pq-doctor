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
