use std::fs;
use std::process::Command;

use serde_json::Value;

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pq-doctor"));
    c.env("NO_COLOR", "1");
    c
}

#[test]
fn blockchain_command_grades_json_and_text_and_exits_strict() {
    let dir = std::env::temp_dir().join(format!("pq-doctor-blockchain-it-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("bitcoin.json"),
        r#"{"findings":[{"evidence":{"protocol":"blockchain","signature":"ECDSA secp256k1","signing_test":{"public_key":"0372fb5a80a5834e9fd90b270ad114046864f9c7c4f2c8e4c94ad8100d01212017","signature":"IOHq+WJtNUzR0/dFRf8wgx8kjGw2LWI37RvR6YZ2GPukN25PynCQ5ZATQqy4V6PwAHpW+GkajM35DkmtF74/iuo=","message":"test","verified":true}}}]}"#,
    )
    .unwrap();
    fs::write(
        dir.join("keys.txt"),
        "CnYPeiDCjpJFbzopMocpJyBxZd51a3yxZS17b3zgKttk\n",
    )
    .unwrap();

    let out = bin()
        .args(["blockchain", dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["scope"], "blockchain");
    let findings = v["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2);
    assert!(findings.iter().all(|f| f["status"] == "not_pq"));
    assert!(findings
        .iter()
        .any(|f| f["check"] == "blockchain-signature"));
    assert!(findings.iter().any(|f| f["check"] == "blockchain-key"));
    assert!(findings
        .iter()
        .any(|f| f["evidence"]["signature"] == "ECDSA secp256k1"));

    let out = bin()
        .args(["blockchain", dir.to_str().unwrap(), "--strict"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    let out = bin()
        .args(["blockchain", dir.to_str().unwrap(), "--plan", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["command"], "blockchain");
    assert_eq!(v["outbound"], serde_json::json!(["none"]));

    let out = bin()
        .args(["blockchain", "--probe", "bitcoin", "--plan", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v["runs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r.as_str().unwrap_or("").contains("bitcoin signing probe")));

    let _ = fs::remove_dir_all(&dir);
}
