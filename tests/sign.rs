//! Signed reports: `--sign-key`, `verify-report` and `merge` signature status.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _, PqdsaKeyPair, ML_DSA_65_SIGNING};
use base64::Engine as _;
use serde_json::Value;

const SCHEMA: &str = include_str!("../docs/reference/report.schema.json");
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pq-doctor"));
    c.env("NO_COLOR", "1").env_remove("PQ_DOCTOR_REDACT_KEY");
    c
}

fn dir() -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("pq-doctor-sign-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&str]) -> Output {
    bin().args(args).output().unwrap()
}

fn json_of(o: &Output) -> Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| {
        panic!(
            "{e}\n{}\n{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
    })
}

fn schema_check(v: &Value) {
    let schema: Value = serde_json::from_str(SCHEMA).unwrap();
    let validator = jsonschema::draft202012::new(&schema).expect("schema compiles");
    let errors: Vec<String> = validator
        .iter_errors(v)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

fn log_file(d: &Path) -> PathBuf {
    let p = d.join("access.log");
    std::fs::write(
        &p,
        "1.2.3.4 \"GET / HTTP/2.0\" 200 TLSv1.3 X25519MLKEM768\n1.2.3.4 \"GET / HTTP/2.0\" 200 TLSv1.3 x25519\n",
    )
    .unwrap();
    p
}

fn ed_key(d: &Path, name: &str) -> (PathBuf, String) {
    let k = Ed25519KeyPair::generate().unwrap();
    let doc = k.to_pkcs8().unwrap();
    let p = d.join(name);
    std::fs::write(&p, doc.as_ref()).unwrap();
    (p, B64.encode(k.public_key().as_ref()))
}

fn pq_key(d: &Path) -> PathBuf {
    let k = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let doc = k.to_pkcs8v1().unwrap();
    let p = d.join("pq.der");
    std::fs::write(&p, doc.as_ref()).unwrap();
    p
}

fn signed_log(d: &Path, asset: &str, key: &Path, pq: Option<&Path>) -> Value {
    let log = log_file(d);
    let mut args = vec![
        "logs".to_string(),
        log.to_string_lossy().into_owned(),
        "--json".to_string(),
        "--asset".to_string(),
        asset.to_string(),
        "--sign-key".to_string(),
        key.to_string_lossy().into_owned(),
    ];
    if let Some(pq) = pq {
        args.push("--sign-pq-key".into());
        args.push(pq.to_string_lossy().into_owned());
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let o = run(&refs);
    assert!(
        matches!(o.status.code(), Some(0 | 2)),
        "{refs:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    let v = json_of(&o);
    schema_check(&v);
    v
}

fn verify_report(path: &Path, key: Option<&str>) -> Output {
    let mut args = vec![
        "verify-report".to_string(),
        path.to_string_lossy().into_owned(),
    ];
    args.push("--json".into());
    if let Some(k) = key {
        args.push("--key".into());
        args.push(k.to_string());
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run(&refs)
}

#[test]
fn sign_and_verify_report_offline() {
    let d = dir();
    let (key, pubkey) = ed_key(&d, "ed.der");
    let signed = signed_log(&d, "logs.example", &key, None);
    assert_eq!(signed["schema_version"], "1.11");
    assert_eq!(
        signed["signature"]["format"],
        "pq-doctor-report-signature/1"
    );
    assert_eq!(signed["signature"]["algorithm"], "Ed25519");
    let path = d.join("signed.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&signed).unwrap()).unwrap();

    let o = verify_report(&path, Some(&pubkey));
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let v = json_of(&o);
    assert!(v["verified"].as_bool().unwrap());
    assert!(v["signed"].as_bool().unwrap());
    assert_eq!(v["signer"]["algorithm"], "Ed25519");
    assert!(v["signer"]["signature_verified"].as_bool().unwrap());
    assert!(v["signer"]["pinned"].as_bool().unwrap());
    assert!(v["pq_cosignature"].is_null());

    // Without --key the embedded key is used and the table says it is not pinned.
    let o = run(&["verify-report", path.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(0));
    let t = String::from_utf8_lossy(&o.stdout);
    assert!(t.contains("Verified: signed by Ed25519"), "{t}");
    assert!(t.contains("not pinned"), "{t}");

    // The same report, compacted (no whitespace), still verifies.
    let compact = serde_json::to_vec(&signed).unwrap();
    let path2 = d.join("compact.json");
    std::fs::write(&path2, compact).unwrap();
    let o = verify_report(&path2, Some(&pubkey));
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn tampering_and_wrong_keys_fail_with_exit_2() {
    let d = dir();
    let (key, pubkey) = ed_key(&d, "ed.der");
    let signed = signed_log(&d, "logs.example", &key, None);
    let path = d.join("signed.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&signed).unwrap()).unwrap();

    // Change one byte of a signed value.
    let text = std::fs::read_to_string(&path).unwrap();
    let tampered = text.replacen("\"logs.example\"", "\"logs.examplf\"", 1);
    assert_ne!(text, tampered);
    let bad = d.join("tampered.json");
    std::fs::write(&bad, tampered).unwrap();
    let o = verify_report(&bad, Some(&pubkey));
    assert_eq!(o.status.code(), Some(2));
    let v = json_of(&o);
    assert!(!v["verified"].as_bool().unwrap());
    assert!(v["problems"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p.as_str().unwrap().contains("does not match")));
    let o = run(&["verify-report", bad.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stdout).contains("NOT verified"));

    // A different Ed25519 key.
    let (_, other) = ed_key(&d, "other.der");
    let o = verify_report(&path, Some(&other));
    assert_eq!(o.status.code(), Some(2));
    let v = json_of(&o);
    assert!(!v["verified"].as_bool().unwrap());
    assert!(v["problems"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p.as_str().unwrap().contains("not the expected key")));
}

#[test]
fn optional_ml_dsa_65_co_signature() {
    let d = dir();
    let (key, pubkey) = ed_key(&d, "ed.der");
    let pq = pq_key(&d);
    let signed = signed_log(&d, "logs.example", &key, Some(&pq));
    let sig = &signed["signature"];
    assert_eq!(sig["pq"]["algorithm"], "ML-DSA-65");
    let path = d.join("signed-pq.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&signed).unwrap()).unwrap();

    let o = verify_report(&path, Some(&pubkey));
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let v = json_of(&o);
    assert!(v["verified"].as_bool().unwrap());
    assert!(v["pq_cosignature"]["verified"].as_bool().unwrap());
    assert_eq!(v["pq_cosignature"]["algorithm"], "ML-DSA-65");
    let o = run(&["verify-report", path.to_str().unwrap()]);
    assert!(String::from_utf8_lossy(&o.stdout).contains("ML-DSA-65 co-signature verified"));

    // Tamper with the co-signature while leaving the Ed25519 signature valid.
    let mut bad = signed.clone();
    let val = bad["signature"]["pq"]["value"]
        .as_str()
        .unwrap()
        .to_string();
    let mut bytes = val.into_bytes();
    let last = bytes.len() - 1;
    bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
    bad["signature"]["pq"]["value"] = Value::String(String::from_utf8(bytes).unwrap());
    let bad_path = d.join("bad-pq.json");
    std::fs::write(&bad_path, serde_json::to_vec_pretty(&bad).unwrap()).unwrap();
    let o = verify_report(&bad_path, Some(&pubkey));
    assert_eq!(o.status.code(), Some(2));
    let v = json_of(&o);
    assert!(v["signer"]["signature_verified"].as_bool().unwrap());
    assert!(!v["pq_cosignature"]["verified"].as_bool().unwrap());
    assert!(v["problems"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p.as_str().unwrap().contains("ML-DSA-65")));
}

#[test]
fn unsigned_reports_and_usage_errors() {
    let d = dir();
    let log = log_file(&d);
    let o = run(&[
        "logs",
        log.to_str().unwrap(),
        "--json",
        "--asset",
        "plain.example",
    ]);
    let unsigned = d.join("unsigned.json");
    std::fs::write(&unsigned, &o.stdout).unwrap();
    let o = verify_report(&unsigned, None);
    assert_eq!(o.status.code(), Some(2));
    let v = json_of(&o);
    assert!(!v["signed"].as_bool().unwrap());
    assert!(v["problems"][0].as_str().unwrap().contains("not signed"));

    let not_report = d.join("not.json");
    std::fs::write(&not_report, r#"{"findings":[]}"#).unwrap();
    let o = verify_report(&not_report, None);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("not a pq-doctor report"));

    // --sign-key only signs JSON reports.
    let (key, _) = ed_key(&d, "ed.der");
    let o = run(&[
        "logs",
        log.to_str().unwrap(),
        "--sign-key",
        key.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("--sign-key"));
    let o = run(&[
        "logs",
        log.to_str().unwrap(),
        "--json",
        "--sign-pq-key",
        key.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(1));
}

#[test]
fn merge_reports_signature_status_and_can_sign_its_output() {
    let d = dir();
    let (key, pubkey) = ed_key(&d, "ed.der");
    let pq = pq_key(&d);
    let signed = signed_log(&d, "signed.example", &key, None);
    let signed_pq = signed_log(&d, "pq.example", &key, Some(&pq));
    let log = log_file(&d);
    let o = run(&[
        "logs",
        log.to_str().unwrap(),
        "--json",
        "--asset",
        "plain.example",
    ]);
    let plain: Value = json_of(&o);
    let mut tampered = signed.clone();
    tampered["asset"] = Value::String("bad.example".into());
    let files = [
        ("signed.json", signed),
        ("pq.json", signed_pq),
        ("plain.json", plain),
        ("bad.json", tampered),
    ];
    let mut args: Vec<&str> = vec!["merge"];
    let paths: Vec<String> = files
        .iter()
        .map(|(name, v)| {
            let p = d.join(name);
            std::fs::write(&p, serde_json::to_vec_pretty(v).unwrap()).unwrap();
            p.to_string_lossy().into_owned()
        })
        .collect();
    for p in &paths {
        args.push(p);
    }
    let json_args = {
        let mut a = args.clone();
        a.push("--json");
        a
    };
    let o = run(&json_args);
    assert!(
        matches!(o.status.code(), Some(0 | 2)),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let merged = json_of(&o);
    schema_check(&merged);
    let asset_sig = |name: &str| {
        merged["assets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["asset"] == name)
            .unwrap()["signature"]
            .clone()
    };
    let s = asset_sig("signed.example");
    assert_eq!(s["status"], "verified");
    assert_eq!(s["pq"], false);
    assert!(s["signer"].is_string());
    let s = asset_sig("pq.example");
    assert_eq!(s["status"], "verified");
    assert_eq!(s["pq"], true);
    let s = asset_sig("plain.example");
    assert_eq!(s["status"], "unsigned");
    assert_eq!(s["pq"], false);
    let s = asset_sig("bad.example");
    assert_eq!(s["status"], "invalid");

    let o = run(&args);
    let t = String::from_utf8_lossy(&o.stdout);
    assert!(t.contains("verified+pq"), "{t}");
    assert!(t.contains("unsigned"), "{t}");
    assert!(t.contains("invalid"), "{t}");
    let md_args = {
        let mut a = args.clone();
        a.push("--format");
        a.push("markdown");
        a
    };
    let o = run(&md_args);
    let md = String::from_utf8_lossy(&o.stdout);
    assert!(md.contains("| signature |"), "{md}");
    assert!(md.contains("| verified+pq |"), "{md}");

    // Signing the merged fleet report: verify-report checks the whole document.
    let mut sign_args = json_args;
    sign_args.push("--sign-key");
    sign_args.push(key.to_str().unwrap());
    let o = run(&sign_args);
    assert!(
        matches!(o.status.code(), Some(0 | 2)),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let signed_merge = json_of(&o);
    schema_check(&signed_merge);
    let merged_path = d.join("merged.json");
    std::fs::write(
        &merged_path,
        serde_json::to_vec_pretty(&signed_merge).unwrap(),
    )
    .unwrap();
    let o = verify_report(&merged_path, Some(&pubkey));
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(json_of(&o)["verified"].as_bool().unwrap());
}

#[test]
fn verify_report_redaction_hides_path_and_asset() {
    let d = dir();
    let (key, pubkey) = ed_key(&d, "ed.der");
    let signed = signed_log(&d, "secret-asset.example", &key, None);
    let path = d.join("secret-report.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&signed).unwrap()).unwrap();
    let o = run(&[
        "verify-report",
        path.to_str().unwrap(),
        "--key",
        &pubkey,
        "--redact",
        "--redact-key",
        "test-key",
        "--json",
    ]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(!text.contains("secret-report.json"), "{text}");
    assert!(!text.contains("secret-asset.example"), "{text}");
    assert!(!text.contains(&d.display().to_string()), "{text}");
    let o = run(&[
        "verify-report",
        path.to_str().unwrap(),
        "--key",
        &pubkey,
        "--redact",
        "--redact-key",
        "test-key",
    ]);
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(!text.contains("secret-report.json"), "{text}");
    assert!(!text.contains("secret-asset.example"), "{text}");
}
