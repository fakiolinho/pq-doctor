//! `pq-doctor bundle`: a signed vendor evidence bundle verifiable with
//! `pq-doctor verify` and containing the signed report, HTML, Markdown, CBOM
//! and methodology.

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use aws_lc_rs::signature::{Ed25519KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
use serde_json::Value;

const SCHEMA: &str = include_str!("../docs/reference/report.schema.json");

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pq-doctor"));
    c.env("NO_COLOR", "1").env_remove("PQ_DOCTOR_REDACT_KEY");
    c
}

fn dir() -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("pq-doctor-bundle-it-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn write(root: &Path, rel: &str, body: &str) {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, body).unwrap();
}

fn project() -> PathBuf {
    let root = dir().join("project");
    fs::create_dir_all(&root).unwrap();
    write(
        &root,
        "Dockerfile",
        "FROM node:22\nENV NODE_OPTIONS=\"--tls-max 1.2\"\n",
    );
    write(&root, "package.json", r#"{"engines":{"node":">=22"}}"#);
    root
}

fn ed_key(d: &Path, name: &str) -> PathBuf {
    let k = Ed25519KeyPair::generate().unwrap();
    let p = d.join(name);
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

#[test]
fn bundle_verifies_contains_signed_report_and_labels() {
    let d = dir();
    let project = project();
    let key = ed_key(&d, "ed.der");
    let out = d.join("acme-evidence.zip");
    let o = run(&[
        "bundle",
        project.to_str().unwrap(),
        "--no-host",
        "-o",
        out.to_str().unwrap(),
        "--sign-key",
        key.to_str().unwrap(),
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
    assert!(out.is_file());
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(stderr.contains("vendor evidence bundle"), "{stderr}");

    let names: Vec<String> = {
        let mut z = zip::ZipArchive::new(fs::File::open(&out).unwrap()).unwrap();
        (0..z.len())
            .map(|i| z.by_index(i).unwrap().name().unwrap().to_string())
            .collect()
    };
    for expected in [
        "MANIFEST.json",
        "MANIFEST.json.sig",
        "README.txt",
        "report.json",
        "report.html",
        "report.md",
        "cbom.json",
    ] {
        assert!(
            names.iter().any(|n| n == expected),
            "{expected} not in {names:?}"
        );
    }
    let readme = String::from_utf8(read_bytes(&out, "README.txt")).unwrap();
    assert!(readme.contains("Acme Payments"), "{readme}");
    assert!(readme.contains("supplier: Acme Payments"), "{readme}");
    assert!(readme.contains("Platform Security"), "{readme}");
    assert!(readme.contains("production"), "{readme}");

    let report_bytes = read_bytes(&out, "report.json");
    let report: Value = serde_json::from_slice(&report_bytes).unwrap();
    let schema: Value = serde_json::from_str(SCHEMA).unwrap();
    let validator = jsonschema::draft202012::new(&schema).unwrap();
    let errors: Vec<String> = validator
        .iter_errors(&report)
        .map(|e| format!("{e} at {}", e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    assert_eq!(report["asset"], "Acme Payments API");
    assert_eq!(report["labels"]["supplier"], "Acme Payments");
    assert_eq!(report["labels"]["owner"], "Platform Security");
    assert_eq!(report["labels"]["environment"], "production");
    assert!(report.get("signature").is_some(), "{}", report);
    let fp = report["signature"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["check"] == "code-deploy-tls"));

    let bom: Value = serde_json::from_slice(&read_bytes(&out, "cbom.json")).unwrap();
    assert_eq!(bom["bomFormat"], "CycloneDX");
    assert!(bom["metadata"]["properties"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["name"] == "pq-doctor:label:supplier" && p["value"] == "Acme Payments"));

    let verify = run(&["verify", out.to_str().unwrap(), "--key", &fp, "--json"]);
    assert!(
        verify.status.success(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let v: Value = serde_json::from_slice(&verify.stdout).unwrap();
    assert_eq!(v["verified"], true);
    assert_eq!(v["files"].as_array().unwrap().len(), 5);
    assert_eq!(v["pq_cosignature"], Value::Null);

    let report_path = d.join("report.json");
    fs::write(&report_path, &report_bytes).unwrap();
    let vr = run(&[
        "verify-report",
        report_path.to_str().unwrap(),
        "--key",
        &fp,
        "--json",
    ]);
    assert!(
        vr.status.success(),
        "{}",
        String::from_utf8_lossy(&vr.stderr)
    );
    let vr: Value = serde_json::from_slice(&vr.stdout).unwrap();
    assert_eq!(vr["verified"], true);
}

#[test]
fn bundle_with_pq_cosignature_verifies_and_requires_signing_key() {
    let d = dir();
    let project = project();
    let key = ed_key(&d, "ed.der");
    let pq = pq_key(&d);
    let out = d.join("pq-evidence.zip");
    let o = run(&[
        "bundle",
        project.to_str().unwrap(),
        "--no-host",
        "-o",
        out.to_str().unwrap(),
        "--sign-key",
        key.to_str().unwrap(),
        "--sign-pq-key",
        pq.to_str().unwrap(),
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let verify = run(&["verify", out.to_str().unwrap(), "--json"]);
    assert!(
        verify.status.success(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let v: Value = serde_json::from_slice(&verify.stdout).unwrap();
    assert_eq!(v["verified"], true);
    assert_eq!(v["pq_cosignature"]["algorithm"], "ML-DSA-65");
    assert_eq!(v["pq_cosignature"]["verified"], true);

    // A bundle needs a signing key and an output file.
    let o = run(&["bundle", project.to_str().unwrap(), "--no-host"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("--output")
            || String::from_utf8_lossy(&o.stderr).contains("-o"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let bad_out = d.join("no-key.zip");
    let o = run(&[
        "bundle",
        project.to_str().unwrap(),
        "--no-host",
        "-o",
        bad_out.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("--sign-key"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

fn read_bytes(zip: &Path, name: &str) -> Vec<u8> {
    let mut z = zip::ZipArchive::new(fs::File::open(zip).unwrap()).unwrap();
    let mut f = z.by_name(name).unwrap();
    let mut out = Vec::new();
    f.read_to_end(&mut out).unwrap();
    out
}

#[test]
fn bundle_plan_lists_reads_outbound_and_writes_without_running() {
    let d = dir();
    let project = project();
    let out = d.join("planned.zip");
    let o = run(&[
        "bundle",
        project.to_str().unwrap(),
        "--target",
        "https://example.com",
        "--plan",
        "--json",
        "-o",
        out.to_str().unwrap(),
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let plan: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(plan["command"], "bundle");
    assert!(plan["reads"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r.as_str().unwrap().contains(project.to_str().unwrap())));
    assert!(plan["outbound"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r.as_str().unwrap().contains("https://example.com")));
    assert!(plan["writes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r.as_str().unwrap().contains(out.to_str().unwrap())));
    assert!(!out.exists(), "--plan must write nothing");

    // A plan also works without the run's -o and --sign-key.
    let o = run(&["bundle", project.to_str().unwrap(), "--plan"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));

    let o = run(&[
        "bundle",
        project.to_str().unwrap(),
        "--no-host",
        "--json",
        "-o",
        out.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("bundle"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}
