//! `pq-doctor attest`: a PQ-signed readiness attestation inside an evidence
//! pack, checked by `pq-doctor verify`.

use std::fs;
use std::io::{Cursor, Read as _, Write as _};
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

fn keys(d: &Path, prefix: &str) -> (PathBuf, PathBuf) {
    let ed = d.join(format!("{prefix}-ed.der"));
    let pq = d.join(format!("{prefix}-pq.der"));
    let k = Ed25519KeyPair::generate().unwrap();
    fs::write(&ed, k.to_pkcs8().unwrap().as_ref()).unwrap();
    let p = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    fs::write(&pq, p.to_pkcs8v1().unwrap().as_ref()).unwrap();
    (ed, pq)
}

fn rewrite_entry(src: &Path, dest: &Path, target: &str, bytes: &[u8]) {
    let mut z = zip::ZipArchive::new(fs::File::open(src).unwrap()).unwrap();
    let mut out = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .unix_permissions(0o644);
    let mut found = false;
    for i in 0..z.len() {
        let mut f = z.by_index(i).unwrap();
        let name = f.name().unwrap().to_string();
        if name.ends_with('/') {
            continue;
        }
        let mut data = Vec::new();
        f.read_to_end(&mut data).unwrap();
        if name == target {
            data = bytes.to_vec();
            found = true;
        }
        out.start_file(name.as_str(), opts).unwrap();
        out.write_all(&data).unwrap();
    }
    if !found {
        out.start_file(target, opts).unwrap();
        out.write_all(bytes).unwrap();
    }
    fs::write(dest, out.finish().unwrap().into_inner()).unwrap();
}

fn make_attestation(d: &Path) -> (PathBuf, PathBuf, PathBuf, String) {
    let project = project();
    let (ed, pq) = keys(d, "operator");
    let out = d.join("operator-attestation.zip");
    let o = run(&[
        "attest",
        project.to_str().unwrap(),
        "--no-host",
        "-o",
        out.to_str().unwrap(),
        "--sign-key",
        ed.to_str().unwrap(),
        "--sign-pq-key",
        pq.to_str().unwrap(),
        "--asset",
        "Acme Payments API",
        "--supplier",
        "Acme Payments",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let report: Value = serde_json::from_slice(&read_bytes(&out, "report.json")).unwrap();
    let fp = report["signature"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    (out, ed, pq, fp)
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
    assert_eq!(att["format"], "pq-doctor-attestation/4");
    assert_eq!(att["subject"]["asset"], "Acme Payments API");
    assert_eq!(att["subject"]["scope"], "audit");
    assert_eq!(att["subject"]["labels"]["supplier"], "Acme Payments");
    assert_eq!(att["subject"]["labels"]["owner"], "Platform Security");
    assert_eq!(att["subject"]["labels"]["environment"], "production");
    assert_eq!(att["nonce"], "bank-challenge-42");
    assert_eq!(att["ruleset"]["id"], "pq-doctor-readiness/4");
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
    let auth = claim("authentication-signatures");
    assert_eq!(auth["status"], "not_assessed");
    assert_eq!(auth["counts"]["total"], 0);
    assert_eq!(auth["coverage"]["total"], 0);
    assert_eq!(auth["evidence"], serde_json::json!(["auth-evidence.json"]));
    let data_claim = claim("symmetric-and-data-at-rest");
    assert_eq!(data_claim["status"], "not_assessed");
    assert_eq!(data_claim["counts"]["total"], 0);
    assert_eq!(data_claim["coverage"]["total"], 0);
    assert_eq!(
        data_claim["evidence"],
        serde_json::json!(["data-evidence.json", "cloud-evidence.json"])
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
        "auth-evidence.json",
        "data-evidence.json",
        "cloud-evidence.json",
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
    assert_eq!(att["evidence"].as_array().unwrap().len(), 8);
    let cloud_ev: Value = serde_json::from_slice(&read_bytes(&out, "cloud-evidence.json")).unwrap();
    assert_eq!(cloud_ev["format"], "pq-doctor-cloud-evidence/1");
    assert_eq!(cloud_ev["provider"], "");
    assert!(cloud_ev["rows"].as_array().unwrap().is_empty());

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
    assert_eq!(v["files"].as_array().unwrap().len(), 9);
    assert_eq!(v["attestation"]["format"], "pq-doctor-attestation/4");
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

#[test]
fn countersign_adds_independent_assessor_endorsement() {
    let d = dir();
    let (att, _, _, op_fp) = make_attestation(&d);
    let (as_ed, as_pq) = keys(&d, "assessor");
    let assessed = d.join("assessed.zip");
    let o = run(&[
        "countersign",
        att.to_str().unwrap(),
        "-o",
        assessed.to_str().unwrap(),
        "--sign-key",
        as_ed.to_str().unwrap(),
        "--sign-pq-key",
        as_pq.to_str().unwrap(),
        "--key",
        &op_fp,
        "--assessor",
        "Independent Audit LLP",
        "--statement",
        "Reviewed evidence and live probes.",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("assessor countersignature"));
    // The operator's signed manifest and evidence are untouched.
    assert_eq!(
        read_bytes(&att, "MANIFEST.json"),
        read_bytes(&assessed, "MANIFEST.json")
    );
    assert_eq!(
        read_bytes(&att, "report.json"),
        read_bytes(&assessed, "report.json")
    );
    let endorsement: Value =
        serde_json::from_slice(&read_bytes(&assessed, "ASSESSOR.json")).unwrap();
    assert_eq!(endorsement["format"], "pq-doctor-assessor-endorsement/1");
    assert_eq!(endorsement["assessor"], "Independent Audit LLP");
    assert_eq!(
        endorsement["statement"],
        "Reviewed evidence and live probes."
    );
    let afp = endorsement["signing"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(endorsement["signing"]["pq"]["value"].is_string());

    let verify = run(&["verify", assessed.to_str().unwrap(), "--json"]);
    assert!(
        verify.status.success(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let v: Value = serde_json::from_slice(&verify.stdout).unwrap();
    assert_eq!(v["verified"], true);
    assert_eq!(v["assessor"]["assessor"], "Independent Audit LLP");
    assert_eq!(
        v["assessor"]["statement"],
        "Reviewed evidence and live probes."
    );
    assert_eq!(v["assessor"]["fingerprint"], afp);
    assert_eq!(v["assessor"]["signature_verified"], true);
    assert_eq!(v["assessor"]["pq_signature_verified"], true);
    assert_eq!(v["assessor"]["pinned"], false);
    let text = run(&["verify", assessed.to_str().unwrap()]);
    let out = String::from_utf8_lossy(&text.stdout);
    assert!(out.contains("Independent Audit LLP"), "{out}");
    assert!(out.contains("Assessor"), "{out}");

    // Pin the assessor's key; a wrong pin fails.
    let pinned = run(&[
        "verify",
        assessed.to_str().unwrap(),
        "--assessor-key",
        &afp,
        "--json",
    ]);
    assert!(
        pinned.status.success(),
        "{}",
        String::from_utf8_lossy(&pinned.stderr)
    );
    let pv: Value = serde_json::from_slice(&pinned.stdout).unwrap();
    assert_eq!(pv["assessor"]["pinned"], true);
    let wrong = run(&[
        "verify",
        assessed.to_str().unwrap(),
        "--assessor-key",
        "0000:0000:0000:0000:0000:0000:0000:0000",
        "--json",
    ]);
    assert_eq!(wrong.status.code(), Some(2));
    let wv: Value = serde_json::from_slice(&wrong.stdout).unwrap();
    assert!(
        wv["problems"]
            .to_string()
            .contains("not the expected assessor key"),
        "{}",
        wv["problems"]
    );
    // Asking for an assessor on an uncountersigned pack fails.
    let none = run(&["verify", att.to_str().unwrap(), "--assessor-key", &afp]);
    assert_eq!(none.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&none.stdout).contains("no ASSESSOR.json endorsement"));

    // A changed assessor statement breaks the signature.
    let mut changed = endorsement.clone();
    changed["statement"] = serde_json::json!("Changed statement.");
    let tampered = d.join("tampered.zip");
    rewrite_entry(
        &assessed,
        &tampered,
        "ASSESSOR.json",
        serde_json::to_vec_pretty(&changed).unwrap().as_slice(),
    );
    let bad = run(&["verify", tampered.to_str().unwrap()]);
    assert_eq!(bad.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad.stdout).contains("Ed25519 signature does not match"));

    // Signing an already countersigned pack is refused.
    let again = run(&[
        "countersign",
        assessed.to_str().unwrap(),
        "-o",
        d.join("again.zip").to_str().unwrap(),
        "--sign-key",
        as_ed.to_str().unwrap(),
        "--sign-pq-key",
        as_pq.to_str().unwrap(),
    ]);
    assert_eq!(again.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&again.stderr).contains("already has an assessor endorsement"));
}

#[test]
fn transparency_statement_logs_and_revokes() {
    let d = dir();
    let (att, _, _, op_fp) = make_attestation(&d);
    let (log_ed, log_pq) = keys(&d, "log");
    let logged = d.join("logged.json");
    let o = run(&[
        "transparency",
        att.to_str().unwrap(),
        "-o",
        logged.to_str().unwrap(),
        "--sign-key",
        log_ed.to_str().unwrap(),
        "--sign-pq-key",
        log_pq.to_str().unwrap(),
        "--key",
        &op_fp,
        "--log",
        "log.example.test",
        "--status",
        "logged",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("transparency statement 'logged'"));
    let st: Value = serde_json::from_slice(&fs::read(&logged).unwrap()).unwrap();
    assert_eq!(st["format"], "pq-doctor-transparency/1");
    assert_eq!(st["status"], "logged");
    assert_eq!(st["log"], "log.example.test");
    let lfp = st["signing"]["fingerprint"].as_str().unwrap().to_string();

    let v = run(&[
        "verify",
        att.to_str().unwrap(),
        "--transparency",
        logged.to_str().unwrap(),
        "--json",
    ]);
    assert!(v.status.success(), "{}", String::from_utf8_lossy(&v.stderr));
    let v: Value = serde_json::from_slice(&v.stdout).unwrap();
    assert_eq!(v["verified"], true);
    assert_eq!(v["transparency"]["status"], "logged");
    assert_eq!(v["transparency"]["log"], "log.example.test");
    assert_eq!(v["transparency"]["fingerprint"], lfp);
    assert_eq!(v["transparency"]["signature_verified"], true);
    assert_eq!(v["transparency"]["pq_signature_verified"], true);
    assert_eq!(v["transparency"]["pinned"], false);
    let text = run(&[
        "verify",
        att.to_str().unwrap(),
        "--transparency",
        logged.to_str().unwrap(),
    ]);
    let out = String::from_utf8_lossy(&text.stdout);
    assert!(out.contains("log.example.test"), "{out}");
    assert!(out.contains("Transparency"), "{out}");

    // Pin the log key; a wrong pin fails.
    let pinned = run(&[
        "verify",
        att.to_str().unwrap(),
        "--transparency",
        logged.to_str().unwrap(),
        "--transparency-key",
        &lfp,
        "--json",
    ]);
    assert!(
        pinned.status.success(),
        "{}",
        String::from_utf8_lossy(&pinned.stderr)
    );
    let pv: Value = serde_json::from_slice(&pinned.stdout).unwrap();
    assert_eq!(pv["transparency"]["pinned"], true);
    let wrong = run(&[
        "verify",
        att.to_str().unwrap(),
        "--transparency",
        logged.to_str().unwrap(),
        "--transparency-key",
        "0000:0000:0000:0000:0000:0000:0000:0000",
        "--json",
    ]);
    assert_eq!(wrong.status.code(), Some(2));
    let wv: Value = serde_json::from_slice(&wrong.stdout).unwrap();
    assert!(
        wv["problems"]
            .to_string()
            .contains("not the expected transparency key"),
        "{}",
        wv["problems"]
    );

    // Revocation fails verification and names the reason.
    let revoked = d.join("revoked.json");
    let o = run(&[
        "transparency",
        att.to_str().unwrap(),
        "-o",
        revoked.to_str().unwrap(),
        "--sign-key",
        log_ed.to_str().unwrap(),
        "--sign-pq-key",
        log_pq.to_str().unwrap(),
        "--status",
        "revoked",
        "--reason",
        "key rotation",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let r = run(&[
        "verify",
        att.to_str().unwrap(),
        "--transparency",
        revoked.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(r.status.code(), Some(2));
    let rv: Value = serde_json::from_slice(&r.stdout).unwrap();
    assert_eq!(rv["verified"], false);
    assert_eq!(rv["transparency"]["status"], "revoked");
    assert_eq!(rv["transparency"]["reason"], "key rotation");
    let problems = rv["problems"].to_string();
    assert!(problems.contains("revoked at"), "{problems}");
    assert!(problems.contains("key rotation"), "{problems}");

    // A tampered statement fails its signature.
    let mut changed = st.clone();
    changed["status"] = serde_json::json!("revoked");
    let tampered = d.join("tampered-statement.json");
    fs::write(&tampered, serde_json::to_vec_pretty(&changed).unwrap()).unwrap();
    let bad = run(&[
        "verify",
        att.to_str().unwrap(),
        "--transparency",
        tampered.to_str().unwrap(),
    ]);
    assert_eq!(bad.status.code(), Some(2));
    let bad_out = String::from_utf8_lossy(&bad.stdout);
    assert!(
        bad_out.contains("Ed25519 signature does not match")
            || bad_out.contains("ML-DSA-65 signature does not match"),
        "{bad_out}"
    );

    // A statement for a different pack fails the manifest hash check.
    let project2 = dir().join("project2");
    fs::create_dir_all(&project2).unwrap();
    fs::write(project2.join("package.json"), "{}").unwrap();
    let (op_ed2, op_pq2) = keys(&d, "operator2");
    let att2 = d.join("att2.zip");
    let o = run(&[
        "attest",
        project2.to_str().unwrap(),
        "--no-host",
        "-o",
        att2.to_str().unwrap(),
        "--sign-key",
        op_ed2.to_str().unwrap(),
        "--sign-pq-key",
        op_pq2.to_str().unwrap(),
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let mismatch = run(&[
        "verify",
        att2.to_str().unwrap(),
        "--transparency",
        logged.to_str().unwrap(),
    ]);
    assert_eq!(mismatch.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&mismatch.stdout).contains("manifest_sha256 does not match"));
}

#[test]
fn countersign_and_transparency_plans_and_validation() {
    let d = dir();
    let (att, _, _, _) = make_attestation(&d);
    let (log_ed, log_pq) = keys(&d, "log");
    let out = d.join("out.json");
    let plan = run(&["transparency", att.to_str().unwrap(), "--plan", "--json"]);
    assert!(
        plan.status.success(),
        "{}",
        String::from_utf8_lossy(&plan.stderr)
    );
    let p: Value = serde_json::from_slice(&plan.stdout).unwrap();
    assert_eq!(p["command"], "transparency");
    assert!(p["writes"][0].as_str().unwrap().contains("--sign-pq-key"));

    let plan = run(&["countersign", att.to_str().unwrap(), "--plan"]);
    assert!(
        plan.status.success(),
        "{}",
        String::from_utf8_lossy(&plan.stderr)
    );
    let p_text = String::from_utf8_lossy(&plan.stdout);
    assert!(p_text.contains("countersign"), "{p_text}");
    assert!(p_text.contains("--sign-pq-key"), "{p_text}");

    // Without --sign-pq-key, both commands are usage errors.
    for args in [
        vec![
            "transparency",
            att.to_str().unwrap(),
            "-o",
            out.to_str().unwrap(),
            "--sign-key",
            log_ed.to_str().unwrap(),
        ],
        vec![
            "countersign",
            att.to_str().unwrap(),
            "-o",
            out.to_str().unwrap(),
            "--sign-key",
            log_ed.to_str().unwrap(),
        ],
    ] {
        let o = run(&args);
        assert_eq!(o.status.code(), Some(1), "{args:?}");
        assert!(String::from_utf8_lossy(&o.stderr).contains("--sign-pq-key"));
    }
    let _ = log_pq;

    // Bundle-only packs (no attestation.json) cannot be countersigned or recorded.
    let project = project();
    let bundle = d.join("bundle-only.zip");
    let o = run(&[
        "bundle",
        project.to_str().unwrap(),
        "--no-host",
        "-o",
        bundle.to_str().unwrap(),
        "--sign-key",
        log_ed.to_str().unwrap(),
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    for args in [
        vec![
            "countersign",
            bundle.to_str().unwrap(),
            "-o",
            out.to_str().unwrap(),
            "--sign-key",
            log_ed.to_str().unwrap(),
            "--sign-pq-key",
            log_pq.to_str().unwrap(),
        ],
        vec![
            "transparency",
            bundle.to_str().unwrap(),
            "-o",
            out.to_str().unwrap(),
            "--sign-key",
            log_ed.to_str().unwrap(),
            "--sign-pq-key",
            log_pq.to_str().unwrap(),
        ],
    ] {
        let o = run(&args);
        assert_eq!(o.status.code(), Some(1), "{args:?}");
        assert!(String::from_utf8_lossy(&o.stderr).contains("attestation.json"));
    }
}

#[test]
fn attestation_v3_grades_signatures_and_data_at_rest_with_policy_gates() {
    let d = dir();
    let project = project();
    fs::write(
        project.join("deploy.pub"),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeFakeFakeFakeFakeFakeFakeFake ops@example\n",
    )
    .unwrap();
    fs::create_dir_all(project.join("src")).unwrap();
    fs::write(
        project.join("src/crypto.js"),
        "const c = crypto.createCipheriv('aes-256-gcm', key, iv);\n",
    )
    .unwrap();
    fs::create_dir_all(project.join("infra")).unwrap();
    fs::write(
        project.join("infra/kms.tf"),
        "resource \"aws_kms_key\" \"classic\" {\n  key_spec = \"RSA_2048\"\n}\n",
    )
    .unwrap();
    let (ed, pq) = keys(&d, "operator");
    let out = d.join("v2-attestation.zip");
    let o = run(&[
        "attest",
        project.to_str().unwrap(),
        "--no-host",
        "-o",
        out.to_str().unwrap(),
        "--sign-key",
        ed.to_str().unwrap(),
        "--sign-pq-key",
        pq.to_str().unwrap(),
        "--asset",
        "Acme API",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));

    let att: Value = serde_json::from_slice(&read_bytes(&out, "attestation.json")).unwrap();
    assert_eq!(att["format"], "pq-doctor-attestation/4");
    assert_eq!(att["ruleset"]["id"], "pq-doctor-readiness/4");
    let claim = |id: &str| {
        att["claims"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
            .unwrap_or_else(|| panic!("missing claim {id}"))
            .clone()
    };
    let auth = claim("authentication-signatures");
    assert_eq!(auth["status"], "not_pq", "{auth}");
    assert_eq!(auth["counts"]["not_pq"], 1, "{auth}");
    assert_eq!(auth["counts"]["total"], 1, "{auth}");
    assert_eq!(auth["coverage"]["total"], 1, "{auth}");
    assert_eq!(auth["evidence"], serde_json::json!(["auth-evidence.json"]));
    assert!(
        auth["summary"]
            .as_str()
            .unwrap()
            .contains("certificate/SSH public-key finding"),
        "{auth}"
    );
    let data = claim("symmetric-and-data-at-rest");
    assert_eq!(data["status"], "partial", "{data}");
    assert_eq!(data["counts"]["pq"], 1, "{data}");
    assert_eq!(data["counts"]["not_pq"], 1, "{data}");
    assert_eq!(data["counts"]["total"], 2, "{data}");
    assert_eq!(data["coverage"]["total"], 2, "{data}");
    assert_eq!(data["coverage"]["percent"], 50, "{data}");
    assert_eq!(
        data["evidence"],
        serde_json::json!(["data-evidence.json", "cloud-evidence.json"])
    );

    let auth_ev: Value = serde_json::from_slice(&read_bytes(&out, "auth-evidence.json")).unwrap();
    assert_eq!(auth_ev["format"], "pq-doctor-auth-evidence/1");
    assert!(auth_ev["live_signatures"].as_array().unwrap().is_empty());
    assert_eq!(auth_ev["key_inventory"].as_array().unwrap().len(), 1);
    assert!(auth_ev["key_files_scanned"].as_u64().unwrap() >= 1);

    let data_ev: Value = serde_json::from_slice(&read_bytes(&out, "data-evidence.json")).unwrap();
    assert_eq!(data_ev["format"], "pq-doctor-data-evidence/1");
    assert_eq!(
        data_ev["symmetric_and_data_at_rest"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(data_ev["symmetric_and_data_at_rest"][0]["status"], "pq");
    assert_eq!(data_ev["key_custody"].as_array().unwrap().len(), 1);
    assert_eq!(data_ev["key_custody"][0]["status"], "not_pq");
    assert!(data_ev["files_scanned"].as_u64().unwrap() >= 2);

    let report: Value = serde_json::from_slice(&read_bytes(&out, "report.json")).unwrap();
    let op_fp = report["signature"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    let write_policy = |name: &str, policy: Value| {
        let path = d.join(name);
        fs::write(&path, serde_json::to_vec_pretty(&policy).unwrap()).unwrap();
        path
    };

    let good_policy = write_policy(
        "good-policy.json",
        serde_json::json!({
            "format": "pq-doctor-policy/1",
            "require_attestation": true,
            "allowed_attestation_formats": ["pq-doctor-attestation/4"],
            "allowed_signature_status": ["not_pq"],
            "allowed_data_at_rest_status": ["partial"]
        }),
    );
    let o = run(&[
        "verify",
        out.to_str().unwrap(),
        "--key",
        &op_fp,
        "--policy",
        good_policy.to_str().unwrap(),
        "--json",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["verified"], true);
    assert_eq!(v["policy"]["passed"], true);

    let sig_policy = write_policy(
        "sig-policy.json",
        serde_json::json!({
            "format": "pq-doctor-policy/1",
            "require_attestation": true,
            "allowed_signature_status": ["pq"]
        }),
    );
    let o = run(&[
        "verify",
        out.to_str().unwrap(),
        "--key",
        &op_fp,
        "--policy",
        sig_policy.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(o.status.code(), Some(2));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    let problems = v["problems"].to_string();
    assert!(
        problems.contains("authentication-signatures status")
            && problems.contains("not in allowed_signature_status"),
        "{problems}"
    );

    let dar_policy = write_policy(
        "dar-policy.json",
        serde_json::json!({
            "format": "pq-doctor-policy/1",
            "require_attestation": true,
            "allowed_data_at_rest_status": ["pq"]
        }),
    );
    let o = run(&[
        "verify",
        out.to_str().unwrap(),
        "--key",
        &op_fp,
        "--policy",
        dar_policy.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(o.status.code(), Some(2));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    let problems = v["problems"].to_string();
    assert!(
        problems.contains("symmetric-and-data-at-rest status")
            && problems.contains("not in allowed_data_at_rest_status"),
        "{problems}"
    );

    let v1_policy = write_policy(
        "v1-policy.json",
        serde_json::json!({
            "format": "pq-doctor-policy/1",
            "require_attestation": true,
            "allowed_attestation_formats": ["pq-doctor-attestation/1"]
        }),
    );
    let o = run(&[
        "verify",
        out.to_str().unwrap(),
        "--key",
        &op_fp,
        "--policy",
        v1_policy.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(o.status.code(), Some(2));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(
        v["problems"]
            .to_string()
            .contains("is not in allowed_attestation_formats"),
        "{}",
        v["problems"]
    );

    let bad_policy = write_policy(
        "bad-format-policy.json",
        serde_json::json!({
            "format": "pq-doctor-policy/1",
            "allowed_attestation_formats": ["pq-doctor-attestation/9"]
        }),
    );
    let o = run(&[
        "verify",
        out.to_str().unwrap(),
        "--policy",
        bad_policy.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("allowed_attestation_formats: unknown format"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn attestation_v3_grades_aes256_data_at_rest_as_pq() {
    let d = dir();
    let project = project();
    fs::create_dir_all(project.join("src")).unwrap();
    fs::write(
        project.join("src/crypto.js"),
        "const c = crypto.createCipheriv('aes-256-gcm', key, iv);\n",
    )
    .unwrap();
    let (ed, pq) = keys(&d, "operator");
    let out = d.join("data-pq.zip");
    let o = run(&[
        "attest",
        project.to_str().unwrap(),
        "--no-host",
        "-o",
        out.to_str().unwrap(),
        "--sign-key",
        ed.to_str().unwrap(),
        "--sign-pq-key",
        pq.to_str().unwrap(),
        "--asset",
        "Acme API",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let att: Value = serde_json::from_slice(&read_bytes(&out, "attestation.json")).unwrap();
    let data = att["claims"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "symmetric-and-data-at-rest")
        .unwrap();
    assert_eq!(data["status"], "pq", "{data}");
    assert_eq!(data["counts"]["pq"], 1, "{data}");
    assert_eq!(data["counts"]["total"], 1, "{data}");
    let report: Value = serde_json::from_slice(&read_bytes(&out, "report.json")).unwrap();
    let fp = report["signature"]["fingerprint"].as_str().unwrap();
    let policy = d.join("data-pq-policy.json");
    fs::write(
        &policy,
        serde_json::to_vec_pretty(&serde_json::json!({
            "format": "pq-doctor-policy/1",
            "require_attestation": true,
            "allowed_attestation_formats": ["pq-doctor-attestation/4"],
            "allowed_data_at_rest_status": ["pq"]
        }))
        .unwrap(),
    )
    .unwrap();
    let o = run(&[
        "verify",
        out.to_str().unwrap(),
        "--key",
        fp,
        "--policy",
        policy.to_str().unwrap(),
        "--json",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["verified"], true);
    assert_eq!(v["policy"]["passed"], true);
}

#[test]
fn attestation_v4_includes_cloud_data_at_rest_evidence() {
    let d = dir();
    let project = project();
    let (ed, pq) = keys(&d, "operator");
    let out = d.join("cloud-evidence-attestation.zip");
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cloud/aws");
    let o = run(&[
        "attest",
        project.to_str().unwrap(),
        "--no-host",
        "--cloud",
        "aws",
        "--cloud-json",
        fixtures.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
        "--sign-key",
        ed.to_str().unwrap(),
        "--sign-pq-key",
        pq.to_str().unwrap(),
        "--asset",
        "Acme Cloud API",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));

    let cloud_ev: Value = serde_json::from_slice(&read_bytes(&out, "cloud-evidence.json")).unwrap();
    assert_eq!(cloud_ev["format"], "pq-doctor-cloud-evidence/1");
    assert_eq!(cloud_ev["provider"], "aws");
    assert_eq!(cloud_ev["rows"].as_array().unwrap().len(), 27, "{cloud_ev}");
    assert!(cloud_ev["rows"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["check"] == "aws-kms-key"));

    let att: Value = serde_json::from_slice(&read_bytes(&out, "attestation.json")).unwrap();
    let data = att["claims"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "symmetric-and-data-at-rest")
        .unwrap();
    assert_eq!(data["status"], "partial", "{data}");
    assert_eq!(data["counts"]["pq"], 15, "{data}");
    assert_eq!(data["counts"]["not_pq"], 10, "{data}");
    assert_eq!(data["counts"]["info"], 2, "{data}");
    assert_eq!(data["counts"]["total"], 27, "{data}");
    assert_eq!(data["coverage"]["total"], 25, "{data}");
    assert_eq!(
        data["evidence"],
        serde_json::json!(["data-evidence.json", "cloud-evidence.json"])
    );

    let report: Value = serde_json::from_slice(&read_bytes(&out, "report.json")).unwrap();
    let fp = report["signature"]["fingerprint"].as_str().unwrap();
    let policy = d.join("cloud-policy.json");
    fs::write(
        &policy,
        serde_json::to_vec_pretty(&serde_json::json!({
            "format": "pq-doctor-policy/1",
            "require_attestation": true,
            "allowed_attestation_formats": ["pq-doctor-attestation/4"],
            "allowed_data_at_rest_status": ["partial"]
        }))
        .unwrap(),
    )
    .unwrap();
    let o = run(&[
        "verify",
        out.to_str().unwrap(),
        "--key",
        fp,
        "--policy",
        policy.to_str().unwrap(),
        "--json",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["verified"], true);
    assert_eq!(v["policy"]["passed"], true);
    assert_eq!(v["attestation"]["cloud_evidence"]["provider"], "aws");
    assert_eq!(v["attestation"]["cloud_evidence"]["rows"], 27);
    let checks = v["attestation"]["cloud_evidence"]["checks"]
        .as_array()
        .unwrap();
    assert!(checks.iter().any(|c| c == "aws-kms-key"), "{checks:?}");
    assert!(checks.iter().any(|c| c == "aws-ebs-volume-encryption"));
    assert_eq!(
        v["attestation"]["cloud_evidence"]["check_statuses"]["aws-opensearch-encryption"],
        serde_json::json!(["not_pq", "pq"])
    );
    assert_eq!(
        v["attestation"]["cloud_evidence"]["check_statuses"]["aws-ecr-encryption"],
        serde_json::json!(["pq"])
    );

    let cloud_ok = d.join("cloud-policy-ok.json");
    fs::write(
        &cloud_ok,
        serde_json::to_vec_pretty(&serde_json::json!({
            "format": "pq-doctor-policy/1",
            "require_attestation": true,
            "require_cloud_evidence": true,
            "allowed_cloud_providers": ["aws"]
        }))
        .unwrap(),
    )
    .unwrap();
    let o = run(&[
        "verify",
        out.to_str().unwrap(),
        "--key",
        fp,
        "--policy",
        cloud_ok.to_str().unwrap(),
        "--json",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["policy"]["passed"], true, "{v}");

    let cloud_bad = d.join("cloud-policy-bad.json");
    fs::write(
        &cloud_bad,
        serde_json::to_vec_pretty(&serde_json::json!({
            "format": "pq-doctor-policy/1",
            "require_attestation": true,
            "allowed_cloud_providers": ["gcp"]
        }))
        .unwrap(),
    )
    .unwrap();
    let o = run(&[
        "verify",
        out.to_str().unwrap(),
        "--key",
        fp,
        "--policy",
        cloud_bad.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(o.status.code(), Some(2));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(v["problems"]
        .to_string()
        .contains("not in allowed_cloud_providers"));

    let checks_ok = d.join("cloud-checks-ok.json");
    fs::write(
        &checks_ok,
        serde_json::to_vec_pretty(&serde_json::json!({
            "format": "pq-doctor-policy/1",
            "require_attestation": true,
            "required_cloud_checks": ["aws-kms-key", "aws-ebs-volume-encryption"]
        }))
        .unwrap(),
    )
    .unwrap();
    let o = run(&[
        "verify",
        out.to_str().unwrap(),
        "--key",
        fp,
        "--policy",
        checks_ok.to_str().unwrap(),
        "--json",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["policy"]["passed"], true, "{v}");

    let checks_missing = d.join("cloud-checks-missing.json");
    fs::write(
        &checks_missing,
        serde_json::to_vec_pretty(&serde_json::json!({
            "format": "pq-doctor-policy/1",
            "require_attestation": true,
            "required_cloud_checks": ["gcp-kms-key"]
        }))
        .unwrap(),
    )
    .unwrap();
    let o = run(&[
        "verify",
        out.to_str().unwrap(),
        "--key",
        fp,
        "--policy",
        checks_missing.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(o.status.code(), Some(2));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(
        v["problems"][0]
            .as_str()
            .unwrap()
            .contains("required cloud check \"gcp-kms-key\" is missing"),
        "{v}"
    );

    let statuses_ok = d.join("cloud-statuses-ok.json");
    fs::write(
        &statuses_ok,
        serde_json::to_vec_pretty(&serde_json::json!({
            "format": "pq-doctor-policy/1",
            "require_attestation": true,
            "cloud_check_statuses": {
                "aws-ecr-encryption": ["pq"],
                "aws-dynamodb-encryption": ["info", "pq"]
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let o = run(&[
        "verify",
        out.to_str().unwrap(),
        "--key",
        fp,
        "--policy",
        statuses_ok.to_str().unwrap(),
        "--json",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["policy"]["passed"], true, "{v}");

    let statuses_bad = d.join("cloud-statuses-bad.json");
    fs::write(
        &statuses_bad,
        serde_json::to_vec_pretty(&serde_json::json!({
            "format": "pq-doctor-policy/1",
            "require_attestation": true,
            "cloud_check_statuses": {"aws-opensearch-encryption": ["pq"]}
        }))
        .unwrap(),
    )
    .unwrap();
    let o = run(&[
        "verify",
        out.to_str().unwrap(),
        "--key",
        fp,
        "--policy",
        statuses_bad.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(o.status.code(), Some(2));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    let problems = v["problems"].to_string();
    assert!(
        problems.contains("aws-opensearch-encryption")
            && problems.contains("disallowed status(es) not_pq"),
        "{problems}"
    );

    let statuses_missing = d.join("cloud-statuses-missing.json");
    fs::write(
        &statuses_missing,
        serde_json::to_vec_pretty(&serde_json::json!({
            "format": "pq-doctor-policy/1",
            "require_attestation": true,
            "cloud_check_statuses": {"gcp-kms-key": ["pq"]}
        }))
        .unwrap(),
    )
    .unwrap();
    let o = run(&[
        "verify",
        out.to_str().unwrap(),
        "--key",
        fp,
        "--policy",
        statuses_missing.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(o.status.code(), Some(2));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    let problem = v["problems"][0].as_str().unwrap();
    assert!(
        problem.contains("cloud check \"gcp-kms-key\" is missing from cloud evidence"),
        "{problem}"
    );
}

#[test]
fn policy_gate_requires_trust_anchors_and_live() {
    let d = dir();
    let project = project();
    let (op_ed, op_pq) = keys(&d, "operator");
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let target = format!("https://127.0.0.1:{port}");
    let att = d.join("policy-att.zip");
    let o = run(&[
        "attest",
        project.to_str().unwrap(),
        "--no-host",
        "--target",
        &target,
        "-o",
        att.to_str().unwrap(),
        "--sign-key",
        op_ed.to_str().unwrap(),
        "--sign-pq-key",
        op_pq.to_str().unwrap(),
        "--asset",
        "Acme API",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let report: Value = serde_json::from_slice(&read_bytes(&att, "report.json")).unwrap();
    let op_fp = report["signature"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    let att_doc: Value = serde_json::from_slice(&read_bytes(&att, "attestation.json")).unwrap();
    assert_eq!(att_doc["subject"]["targets"][0]["target"], target);
    let transport_status = att_doc["claims"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "transport-key-exchange")
        .unwrap()["status"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(transport_status, "pq");

    let (as_ed, as_pq) = keys(&d, "assessor");
    let assessed = d.join("policy-assessed.zip");
    let o = run(&[
        "countersign",
        att.to_str().unwrap(),
        "-o",
        assessed.to_str().unwrap(),
        "--sign-key",
        as_ed.to_str().unwrap(),
        "--sign-pq-key",
        as_pq.to_str().unwrap(),
        "--assessor",
        "Audit LLP",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let endorsement: Value =
        serde_json::from_slice(&read_bytes(&assessed, "ASSESSOR.json")).unwrap();
    let as_fp = endorsement["signing"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();

    let (log_ed, log_pq) = keys(&d, "log");
    let logged = d.join("policy-logged.json");
    let o = run(&[
        "transparency",
        assessed.to_str().unwrap(),
        "-o",
        logged.to_str().unwrap(),
        "--sign-key",
        log_ed.to_str().unwrap(),
        "--sign-pq-key",
        log_pq.to_str().unwrap(),
        "--log",
        "log.example.test",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let statement: Value = serde_json::from_slice(&fs::read(&logged).unwrap()).unwrap();
    let log_fp = statement["signing"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();

    let policy_path = d.join("policy.json");
    let policy = serde_json::json!({
        "format": "pq-doctor-policy/1",
        "require_attestation": true,
        "require_pq_signature": true,
        "require_operator_pin": true,
        "operator_keys": [op_fp],
        "require_assessor": true,
        "require_assessor_pin": true,
        "assessor_keys": [as_fp],
        "require_transparency": true,
        "require_transparency_pin": true,
        "transparency_keys": [log_fp],
        "max_age_days": 90,
        "max_transparency_age_days": 90,
        "allowed_profiles": ["pq"],
        "allowed_transport_status": [transport_status],
        "require_live": true
    });
    fs::write(&policy_path, serde_json::to_vec_pretty(&policy).unwrap()).unwrap();

    let o = run(&[
        "verify",
        assessed.to_str().unwrap(),
        "--key",
        &op_fp,
        "--assessor-key",
        &as_fp,
        "--transparency",
        logged.to_str().unwrap(),
        "--transparency-key",
        &log_fp,
        "--policy",
        policy_path.to_str().unwrap(),
        "--live",
        "--online",
        "--json",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["verified"], true);
    assert_eq!(v["policy"]["format"], "pq-doctor-policy/1");
    assert_eq!(v["policy"]["passed"], true);
    assert_eq!(v["live"]["passed"], true);
    assert_eq!(v["live"]["checked"], 1);
    assert_eq!(v["live"]["matched"], 1);
    assert_eq!(v["live"]["targets"][0]["target"], target);

    // A policy that requires live verification fails without --live.
    let o = run(&[
        "verify",
        assessed.to_str().unwrap(),
        "--key",
        &op_fp,
        "--assessor-key",
        &as_fp,
        "--transparency",
        logged.to_str().unwrap(),
        "--transparency-key",
        &log_fp,
        "--policy",
        policy_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(o.status.code(), Some(2));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(v["problems"]
        .to_string()
        .contains("live re-verification is required"));

    // Missing operator pin fails.
    let o = run(&[
        "verify",
        assessed.to_str().unwrap(),
        "--assessor-key",
        &as_fp,
        "--transparency",
        logged.to_str().unwrap(),
        "--transparency-key",
        &log_fp,
        "--policy",
        policy_path.to_str().unwrap(),
        "--live",
        "--online",
        "--json",
    ]);
    assert_eq!(o.status.code(), Some(2));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(v["problems"].to_string().contains("must be pinned (--key)"));

    // --live requires --online.
    let o = run(&[
        "verify",
        assessed.to_str().unwrap(),
        "--key",
        &op_fp,
        "--live",
        "--json",
    ]);
    assert_eq!(o.status.code(), Some(1));

    // Missing transparency statement fails the policy.
    let o = run(&[
        "verify",
        assessed.to_str().unwrap(),
        "--key",
        &op_fp,
        "--assessor-key",
        &as_fp,
        "--policy",
        policy_path.to_str().unwrap(),
        "--live",
        "--online",
        "--json",
    ]);
    assert_eq!(o.status.code(), Some(2));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(v["problems"]
        .to_string()
        .contains("a transparency statement is required"));

    // Missing assessor endorsement fails the policy.
    let o = run(&[
        "verify",
        att.to_str().unwrap(),
        "--key",
        &op_fp,
        "--transparency",
        logged.to_str().unwrap(),
        "--transparency-key",
        &log_fp,
        "--policy",
        policy_path.to_str().unwrap(),
        "--live",
        "--online",
        "--json",
    ]);
    assert_eq!(o.status.code(), Some(2));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(v["problems"]
        .to_string()
        .contains("ASSESSOR.json) is required"));

    // Disallowed transport status fails the policy.
    let mut bad_profile = policy.clone();
    bad_profile["allowed_transport_status"] = serde_json::json!(["pq"]);
    let bad_policy = d.join("bad-policy.json");
    fs::write(
        &bad_policy,
        serde_json::to_vec_pretty(&bad_profile).unwrap(),
    )
    .unwrap();
    let o = run(&[
        "verify",
        assessed.to_str().unwrap(),
        "--key",
        &op_fp,
        "--assessor-key",
        &as_fp,
        "--transparency",
        logged.to_str().unwrap(),
        "--transparency-key",
        &log_fp,
        "--policy",
        bad_policy.to_str().unwrap(),
        "--live",
        "--online",
        "--json",
    ]);
    assert_eq!(o.status.code(), Some(2));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(v["problems"]
        .to_string()
        .contains("not in allowed_transport_status"));

    // A malformed policy is a usage error (exit 1).
    let bad_format = d.join("bad-format.json");
    fs::write(&bad_format, r#"{"format":"nope"}"#).unwrap();
    let o = run(&[
        "verify",
        att.to_str().unwrap(),
        "--policy",
        bad_format.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("unsupported policy format"));
}

#[test]
fn verify_json_contract_is_stable_for_control_planes() {
    let d = dir();
    let (att, _, _, op_fp) = make_attestation(&d);
    let o = run(&["verify", att.to_str().unwrap(), "--key", &op_fp, "--json"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();

    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "attestation",
            "created_at",
            "created_at_unix",
            "files",
            "format",
            "pack",
            "pq_cosignature",
            "problems",
            "signer",
            "tool",
            "verified",
            "version",
            "window",
        ]
    );
    assert_eq!(v["tool"], "pq-doctor");
    assert_eq!(v["verified"], true);
    assert!(v["version"].as_str().is_some());
    assert!(v["pack"].as_str().is_some());
    assert_eq!(v["format"], "jackline-control-evidence-pack/1");
    let signer = v["signer"].as_object().unwrap();
    for key in [
        "algorithm",
        "fingerprint",
        "public_key",
        "signature_verified",
        "pinned",
    ] {
        assert!(signer.contains_key(key), "signer.{key} missing");
    }
    assert_eq!(signer["pinned"], true);
    let pq = v["pq_cosignature"].as_object().unwrap();
    assert!(pq.contains_key("algorithm") && pq.contains_key("verified"));
    assert_eq!(pq["verified"], true);
    assert_eq!(v["window"]["until_unix"], v["window"]["since_unix"]);
    assert!(v["files"][0]["status"].is_string());
    assert_eq!(v["problems"], serde_json::json!([]));

    let a = v["attestation"].as_object().unwrap();
    for key in [
        "format",
        "asset",
        "scope",
        "hostname",
        "profile",
        "created_at",
        "created_at_unix",
        "valid_until",
        "valid_until_unix",
        "ruleset",
        "ruleset_sha256",
        "claims",
        "limitations",
        "evidence",
        "labels",
    ] {
        assert!(a.contains_key(key), "attestation.{key} missing");
    }
    assert_eq!(a["format"], "pq-doctor-attestation/4");
    assert_eq!(a["asset"], "Acme Payments API");
    let claim = &a["claims"].as_array().unwrap()[0];
    for key in ["id", "title", "status", "summary", "counts", "coverage"] {
        assert!(claim.get(key).is_some(), "claim.{key} missing");
    }
}

fn push_u16_t(out: &mut Vec<u8>, n: u16) {
    out.extend_from_slice(&n.to_be_bytes());
}
fn push_u32_t(out: &mut Vec<u8>, n: u32) {
    out.extend_from_slice(&n.to_be_bytes());
}
fn push_u64_t(out: &mut Vec<u8>, n: u64) {
    out.extend_from_slice(&n.to_be_bytes());
}
fn push_utf_t(out: &mut Vec<u8>, s: &str) {
    push_u16_t(out, s.len() as u16);
    out.extend_from_slice(s.as_bytes());
}
fn make_jks_t(leaf: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_u32_t(&mut out, 0xFEED_FEED);
    push_u32_t(&mut out, 2);
    push_u32_t(&mut out, 1);
    push_u32_t(&mut out, 1);
    push_utf_t(&mut out, "signing");
    push_u64_t(&mut out, 0);
    let key = b"SECRETKEYBYTES";
    push_u32_t(&mut out, key.len() as u32);
    out.extend_from_slice(key);
    push_u32_t(&mut out, 1);
    push_utf_t(&mut out, "X.509");
    push_u32_t(&mut out, leaf.len() as u32);
    out.extend_from_slice(leaf);
    out
}

#[test]
fn attestation_accepts_jks_private_key_rows() {
    let d = dir();
    let project = project();
    let leaf = rcgen::generate_simple_self_signed(vec!["signer.internal".into()]).unwrap();
    fs::write(
        project.join("app.jks"),
        make_jks_t(leaf.cert.der().as_ref()),
    )
    .unwrap();
    let (ed, pq) = keys(&d, "jks");
    let out = d.join("jks-attestation.zip");
    let o = run(&[
        "attest",
        project.to_str().unwrap(),
        "--no-host",
        "-o",
        out.to_str().unwrap(),
        "--sign-key",
        ed.to_str().unwrap(),
        "--sign-pq-key",
        pq.to_str().unwrap(),
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let auth_ev: Value = serde_json::from_slice(&read_bytes(&out, "auth-evidence.json")).unwrap();
    let rows = auth_ev["key_inventory"].as_array().unwrap();
    assert!(
        rows.iter().any(|r| r["check"] == "keystore-private-key"),
        "{rows:?}"
    );
    assert!(rows.iter().any(|r| r["check"] == "x509-cert"), "{rows:?}");
    let verify = run(&["verify", out.to_str().unwrap(), "--json"]);
    assert!(
        verify.status.success(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let v: Value = serde_json::from_slice(&verify.stdout).unwrap();
    assert_eq!(v["verified"], true, "{v}");
    assert_eq!(v["pq_cosignature"]["verified"], true);
}

#[test]
fn attestation_and_verify_redact_targets_and_pack_paths() {
    let d = dir();
    let project = project();
    let (ed, pq) = keys(&d, "operator");
    let out = d.join("redacted-attestation.zip");
    let o = run(&[
        "attest",
        project.to_str().unwrap(),
        "--no-host",
        "--target",
        "https://api.internal.example",
        "--timeout",
        "1",
        "--redact",
        "--redact-key",
        "test-key",
        "-o",
        out.to_str().unwrap(),
        "--sign-key",
        ed.to_str().unwrap(),
        "--sign-pq-key",
        pq.to_str().unwrap(),
        "--asset",
        "Secret Asset",
    ]);
    assert!(
        matches!(o.status.code(), Some(0 | 2)),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    for name in ["attestation.json", "report.json", "auth-evidence.json"] {
        let text = String::from_utf8_lossy(&read_bytes(&out, name)).into_owned();
        assert!(!text.contains("api.internal.example"), "{name}: {text}");
        assert!(!text.contains("Secret Asset"), "{name}: {text}");
    }
    let att: Value = serde_json::from_slice(&read_bytes(&out, "attestation.json")).unwrap();
    if let Some(targets) = att["subject"].get("targets").and_then(Value::as_array) {
        for t in targets {
            assert!(!t.to_string().contains("api.internal.example"), "{t}");
        }
    }
    let report: Value = serde_json::from_slice(&read_bytes(&out, "report.json")).unwrap();
    let fp = report["signature"]["fingerprint"].as_str().unwrap();
    let o = run(&[
        "verify",
        out.to_str().unwrap(),
        "--key",
        fp,
        "--redact",
        "--redact-key",
        "test-key",
        "--json",
    ]);
    assert!(
        matches!(o.status.code(), Some(0 | 2)),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(!text.contains("api.internal.example"), "{text}");
    assert!(!text.contains("redacted-attestation.zip"), "{text}");
    assert!(!text.contains("Secret Asset"), "{text}");
}
