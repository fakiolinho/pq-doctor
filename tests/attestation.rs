//! `pq-doctor attest`: a PQ-signed readiness attestation inside an evidence
//! pack, checked by `pq-doctor verify`.

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use aws_lc_rs::signature::{Ed25519KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
use serde_json::Value;

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pq-doctor"));
    c.env("NO_COLOR", "1").env_remove("PQ_DOCTOR_REDACT_KEY");
    c
}

fn dir() -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!(
        "pq-doctor-attestation-it-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn project() -> PathBuf {
    let root = dir().join("project");
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("Dockerfile"),
        "FROM node:22\nENV NODE_OPTIONS=\"--tls-max 1.2\"\n",
    )
    .unwrap();
    fs::write(root.join("package.json"), r#"{"engines":{"node":">=22"}}"#).unwrap();
    root
}

fn ed_key(d: &Path) -> PathBuf {
    let k = Ed25519KeyPair::generate().unwrap();
    let p = d.join("ed.der");
    fs::write(&p, k.to_pkcs8().unwrap().as_ref()).unwrap();
    p
}

fn pq_key(d: &Path) -> PathBuf {
    let k = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let p = d.join("pq.der");
    fs::write(&p, k.to_pkcs8v1().unwrap().as_ref()).unwrap();
    p
}

fn run(args: &[&str]) -> Output {
    bin().args(args).output().unwrap()
}

fn read_bytes(zip: &Path, name: &str) -> Vec<u8> {
    let mut z = zip::ZipArchive::new(fs::File::open(zip).unwrap()).unwrap();
    let mut f = z.by_name(name).unwrap();
    let mut out = Vec::new();
    f.read_to_end(&mut out).unwrap();
    out
}

#[test]
fn attestation_verifies_with_pq_signature_claims_and_subject() {
    let d = dir();
    let project = project();
    let key = ed_key(&d);
    let pq = pq_key(&d);
    let out = d.join("acme-attestation.zip");
    let o = run(&[
        "attest",
        project.to_str().unwrap(),
        "--no-host",
        "-o",
        out.to_str().unwrap(),
        "--sign-key",
        key.to_str().unwrap(),
        "--sign-pq-key",
        pq.to_str().unwrap(),
        "--valid-days",
        "30",
        "--nonce",
        "bank-challenge-42",
        "--supplier",
        "Acme Payments",
        "--owner",
        "Platform Security",
        "--environment",
        "production",
        "--asset",
        "Acme Payments API",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(
        stderr.contains("post-quantum readiness attestation"),
        "{stderr}"
    );

    let att: Value = serde_json::from_slice(&read_bytes(&out, "attestation.json")).unwrap();
    assert_eq!(att["format"], "pq-doctor-attestation/1");
    assert_eq!(att["subject"]["asset"], "Acme Payments API");
    assert_eq!(att["subject"]["scope"], "audit");
    assert_eq!(att["subject"]["labels"]["supplier"], "Acme Payments");
    assert_eq!(att["subject"]["labels"]["owner"], "Platform Security");
    assert_eq!(att["subject"]["labels"]["environment"], "production");
    assert_eq!(att["nonce"], "bank-challenge-42");
    assert_eq!(att["ruleset"]["id"], "pq-doctor-readiness/1");
    assert_eq!(att["ruleset"]["tool"], "pq-doctor");
    assert_eq!(att["ruleset"]["profile"], "pq");

    let report: Value = serde_json::from_slice(&read_bytes(&out, "report.json")).unwrap();
    assert_eq!(report["labels"]["supplier"], "Acme Payments");
    assert_eq!(
        att["subject"]["generated_at_unix"],
        report["generated_at_unix"]
    );
    assert_eq!(att["created_at_unix"], report["generated_at_unix"]);
    assert_eq!(
        att["valid_until_unix"].as_i64().unwrap() - att["created_at_unix"].as_i64().unwrap(),
        30 * 86_400
    );
    assert!(
        report["signature"].get("pq").is_some(),
        "report is PQ co-signed"
    );
    assert_eq!(att["claims"].as_array().unwrap().len(), 4);
    let claim = |id: &str| {
        att["claims"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
            .unwrap_or_else(|| panic!("missing claim {id}"))
    };
    let transport = claim("transport-key-exchange");
    assert_eq!(transport["counts"], report["counts"]);
    assert_eq!(transport["coverage"], report["coverage"]);
    assert!(transport["status"].as_str().unwrap() != "pq");
    assert_eq!(claim("authentication-signatures")["status"], "not_assessed");
    assert_eq!(
        claim("symmetric-and-data-at-rest")["status"],
        "not_assessed"
    );
    assert_eq!(claim("cryptographic-inventory")["status"], "reported");
    assert!(!att["limitations"].as_array().unwrap().is_empty());
    let evidence: Vec<&str> = att["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["path"].as_str().unwrap())
        .collect();
    for expected in [
        "README.txt",
        "cbom.json",
        "report.html",
        "report.json",
        "report.md",
    ] {
        assert!(
            evidence.contains(&expected),
            "{expected} not in {evidence:?}"
        );
    }
    assert!(!evidence.contains(&"attestation.json"));
    assert_eq!(att["evidence"].as_array().unwrap().len(), 5);

    let fp = report["signature"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    let verify = run(&["verify", out.to_str().unwrap(), "--key", &fp, "--json"]);
    assert!(
        verify.status.success(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let v: Value = serde_json::from_slice(&verify.stdout).unwrap();
    assert_eq!(v["verified"], true);
    assert_eq!(v["pq_cosignature"]["algorithm"], "ML-DSA-65");
    assert_eq!(v["pq_cosignature"]["verified"], true);
    assert_eq!(v["files"].as_array().unwrap().len(), 6);
    assert_eq!(v["attestation"]["format"], "pq-doctor-attestation/1");
    assert_eq!(v["attestation"]["asset"], "Acme Payments API");
    assert_eq!(v["attestation"]["scope"], "audit");
    assert_eq!(v["attestation"]["nonce"], "bank-challenge-42");
    assert_eq!(v["attestation"]["expired"], false);
    assert_eq!(v["attestation"]["claims"].as_array().unwrap().len(), 4);
    assert_eq!(v["attestation"]["labels"]["environment"], "production");

    // The terminal output names the attestation and its subject.
    let text = run(&["verify", out.to_str().unwrap(), "--key", &fp]);
    assert!(text.status.success());
    let out_text = String::from_utf8_lossy(&text.stdout);
    assert!(out_text.contains("Attestation"), "{out_text}");
    assert!(out_text.contains("Acme Payments API"), "{out_text}");
    assert!(out_text.contains("bank-challenge-42"), "{out_text}");
}

#[test]
fn attestation_requires_pq_signature_and_valid_options() {
    let d = dir();
    let project = project();
    let key = ed_key(&d);
    let out = d.join("no-pq.zip");
    let o = run(&[
        "attest",
        project.to_str().unwrap(),
        "--no-host",
        "-o",
        out.to_str().unwrap(),
        "--sign-key",
        key.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("--sign-pq-key"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!out.exists());

    let pq = pq_key(&d);
    for args in [
        vec![
            "attest",
            project.to_str().unwrap(),
            "--no-host",
            "-o",
            out.to_str().unwrap(),
            "--sign-key",
            key.to_str().unwrap(),
            "--sign-pq-key",
            pq.to_str().unwrap(),
            "--valid-days",
            "0",
        ],
        vec![
            "attest",
            project.to_str().unwrap(),
            "--no-host",
            "-o",
            out.to_str().unwrap(),
            "--sign-key",
            key.to_str().unwrap(),
            "--sign-pq-key",
            pq.to_str().unwrap(),
            "--valid-days",
            "3651",
        ],
        vec![
            "attest",
            project.to_str().unwrap(),
            "--no-host",
            "-o",
            out.to_str().unwrap(),
            "--sign-key",
            key.to_str().unwrap(),
            "--sign-pq-key",
            pq.to_str().unwrap(),
            "--nonce",
            "  ",
        ],
    ] {
        let o = run(&args);
        assert_eq!(o.status.code(), Some(1), "{args:?}");
        assert!(!out.exists(), "{args:?}");
    }

    // Plan works without the run's output and keys.
    let o = run(&[
        "attest",
        project.to_str().unwrap(),
        "--target",
        "https://example.com",
        "--plan",
        "--json",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let plan: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(plan["command"], "attest");
    assert!(plan["outbound"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r.as_str().unwrap().contains("https://example.com")));
    assert!(plan["writes"][0]
        .as_str()
        .unwrap()
        .contains("--sign-pq-key"));
}
