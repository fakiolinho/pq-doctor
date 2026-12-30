//! `pq-doctor bundle`: a signed vendor evidence bundle.
//!
//! A bundle is a zip in the same `jackline-control-evidence-pack/1` format
//! that `pq-doctor verify` checks. It combines a signed JSON report, a
//! self-contained HTML report, a Markdown summary, a CycloneDX 1.6 CBOM
//! and a human-readable README/methodology into one handoff artifact.
//! Source/config, host and target evidence stay in the report; this module
//! only packages, hashes and signs it. Read-only: nothing is extracted and
//! no network is used.

use std::collections::BTreeMap;
use std::io::{Cursor, Write};
use std::path::Path;

use anyhow::{Context, Result};
use serde_json::{json, Value};

use crate::attestation;
use crate::cert::rfc3339;
use crate::report::Report;
use crate::sign::PackSigner;
use crate::verify;

/// Optional attestation settings for `pq-doctor attest`.
#[derive(Debug, Clone, Copy)]
pub struct AttestationSpec<'a> {
    pub valid_days: u16,
    pub nonce: Option<&'a str>,
}

pub struct Inputs<'a> {
    pub report: &'a Report,
    /// The signed JSON report value (same data as `report`, plus `signature`).
    pub report_json: &'a Value,
    pub html: &'a str,
    pub markdown: &'a str,
    pub cbom: &'a Value,
    pub footer: &'a str,
    pub created_at_unix: u64,
    pub sign_key: &'a Path,
    pub pq_key: Option<&'a Path>,
    /// When set, add `attestation.json` and require a PQ co-signature.
    pub attestation: Option<AttestationSpec<'a>>,
    /// The v2 signature/key evidence written as `auth-evidence.json` when
    /// building an attestation. `None` writes an empty inventory.
    pub attestation_auth: Option<&'a attestation::AuthEvidence>,
    /// The v3 data-at-rest/key-custody evidence written as
    /// `data-evidence.json` when building an attestation. `None` writes an
    /// empty inventory.
    pub attestation_data: Option<&'a attestation::DataEvidence>,
    /// The v4 cloud/KMS data-at-rest evidence written as
    /// `cloud-evidence.json` when building an attestation. `None` writes an
    /// empty inventory.
    pub attestation_cloud: Option<&'a attestation::CloudEvidence>,
    /// The `--target` endpoints passed to the audit, recorded in the attestation.
    pub targets: &'a [String],
}

pub struct Built {
    pub bytes: Vec<u8>,
    pub fingerprint: String,
    pub pq: bool,
}

/// Add the report's labels (supplier, owner, environment, ...) to a CBOM's
/// metadata properties, so the CBOM carries the same ownership context as
/// report.json.
pub fn add_labels(bom: &mut Value, labels: &BTreeMap<String, String>) {
    if labels.is_empty() {
        return;
    }
    if let Some(props) = bom
        .pointer_mut("/metadata/properties")
        .and_then(Value::as_array_mut)
    {
        for (key, value) in labels {
            props.push(json!({
                "name": format!("pq-doctor:label:{key}"),
                "value": value,
            }));
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn readme(inp: &Inputs, signer: &PackSigner) -> String {
    let r = inp.report;
    let c = &r.counts;
    let cov = &r.coverage;
    let mut out = String::new();
    out.push_str("pq-doctor vendor evidence bundle\n");
    out.push_str("=================================\n\n");
    out.push_str(&format!("Tool: pq-doctor {}\n", r.version));
    out.push_str(&format!("Pack format: {}\n", verify::FORMAT));
    out.push_str(&format!(
        "Created: {}\n",
        rfc3339(inp.created_at_unix as i64)
    ));
    out.push_str(&format!("Asset: {}\n", r.identity.asset));
    out.push_str(&format!("Scope: {}\n", r.scope));
    out.push_str(&format!("Profile: {}\n", r.profile));
    out.push_str(&format!("OS: {}\n", r.identity.os));
    if let Some(spec) = inp.attestation {
        let until = attestation::valid_until_unix(inp.created_at_unix, spec.valid_days);
        out.push_str(&format!(
            "Attestation: attestation.json (valid until {})\n",
            rfc3339(until as i64)
        ));
        if let Some(nonce) = spec.nonce {
            out.push_str(&format!("Attestation nonce: {nonce}\n"));
        }
    }
    if !r.identity.labels.is_empty() {
        out.push_str("\nLabels\n------\n");
        for (k, v) in &r.identity.labels {
            out.push_str(&format!("  {k}: {v}\n"));
        }
    }
    out.push_str("\nSummary\n-------\n");
    if let Some(pct) = cov.percent {
        out.push_str(&format!(
            "Coverage: {} of {} judged rows PQ ready ({pct}%)\n",
            cov.pq, cov.total
        ));
    } else {
        out.push_str("Coverage: no layer had a verdict\n");
    }
    out.push_str(&format!(
        "Rows: {} not PQ ready, {} partly ready, {} unknown, {} PQ ready, {} info\n",
        c.not_pq, c.partial, c.unknown, c.pq, c.info
    ));
    out.push_str("\nEvidence files\n--------------\n");
    out.push_str("  report.json  signed machine-readable report (schema pq-doctor report)\n");
    out.push_str("  report.html  self-contained HTML report for a browser\n");
    out.push_str("  report.md    Markdown summary and table\n");
    out.push_str("  cbom.json    CycloneDX 1.6 cryptography bill of materials (CBOM)\n");
    if inp.attestation.is_some() {
        out.push_str("  auth-evidence.json  live signature probes and certificate/SSH public-key inventory behind the authentication-signatures claim\n");
        out.push_str("  data-evidence.json  symmetric/at-rest encryption and key-custody source references behind the symmetric-and-data-at-rest claim\n");
        out.push_str("  cloud-evidence.json  cloud/KMS data-at-rest rows included from saved cloud CLI JSON\n");
        out.push_str("  attestation.json  signed post-quantum readiness attestation (claims, subject, validity, limitations)\n");
    }
    out.push_str("  README.txt   this file and methodology\n");
    out.push_str("\nMethod and scope\n----------------\n");
    out.push_str("- Read-only, offline audit; the scanned source, host and target endpoints are never changed.\n");
    out.push_str("- Source/config evidence: TLS protocol/group pins, deployment/server config pins and PQ crypto use in source and Infrastructure-as-Code.\n");
    out.push_str("- Runtime evidence: local host audit (unless --no-host was used) and probes of the explicitly named targets; handshake evidence records the negotiated key exchange.\n");
    out.push_str("- Key exchange is the verdict: X25519MLKEM768/ML-KEM in TLS and mlkem768x25519-sha256 in SSH. Certificates/signatures and data-at-rest/key custody are graded in the attestation from the included source/live evidence.\n");
    out.push_str("- Source findings are evidence of pins and dependencies, not proof of what a deployed runtime negotiates; pair them with runtime scans/probes.\n");
    if inp.attestation.is_some() {
        out.push_str("\nAttestation\n-----------\n");
        out.push_str("- Format: pq-doctor-attestation/4.\n");
        out.push_str("- This is a self-declared, evidence-backed readiness statement for the asset above, signed by the bundle signer with Ed25519 and ML-DSA-65 (required for an attestation). It is not an independent certification.\n");
        out.push_str("- authentication-signatures is graded from auth-evidence.json (live probes of --target endpoints and certificate/SSH public-key files); symmetric-and-data-at-rest is graded from data-evidence.json (source/config symmetric encryption and key-custody references) plus cloud-evidence.json (cloud/KMS data-at-rest rows from --cloud/--cloud-json).\n");
        out.push_str("- See attestation.json for the claims, evidence hashes, ruleset digest, validity window, optional nonce and limitations.\n");
    }
    if !inp.footer.trim().is_empty() {
        out.push_str("\nScan notes\n----------\n");
        for line in inp.footer.lines() {
            out.push_str(line);
            out.push('\n');
        }
    }
    let pq = if signer.pq_public_key().is_some() {
        "Ed25519 + ML-DSA-65"
    } else {
        "Ed25519"
    };
    out.push_str("\nSigning and verification\n------------------------\n");
    out.push_str(&format!("Signer: {pq}\n"));
    out.push_str(&format!("Fingerprint: {}\n", signer.fingerprint()));
    out.push_str("Verify the whole bundle offline:\n");
    out.push_str(&format!(
        "  pq-doctor verify <bundle.zip> --key {}\n",
        signer.fingerprint()
    ));
    out.push_str("Verify the report after extracting report.json:\n");
    out.push_str(&format!(
        "  pq-doctor verify-report report.json --key {}\n",
        signer.fingerprint()
    ));
    out
}

/// Build the deterministic zip bytes and sign its manifest.
pub fn build(inp: &Inputs) -> Result<Built> {
    let signer = PackSigner::load(inp.sign_key, inp.pq_key)?;
    let report_json = format!("{}\n", serde_json::to_string_pretty(inp.report_json)?).into_bytes();
    let markdown = inp.markdown.as_bytes().to_vec();
    let html = inp.html.as_bytes().to_vec();
    let cbom = format!("{}\n", serde_json::to_string_pretty(inp.cbom)?).into_bytes();
    let readme = readme(inp, &signer).into_bytes();
    let mut files: Vec<(String, Vec<u8>)> = vec![
        ("README.txt".into(), readme),
        ("cbom.json".into(), cbom),
        ("report.html".into(), html),
        ("report.json".into(), report_json),
        ("report.md".into(), markdown),
    ];
    files.sort_by(|a, b| a.0.cmp(&b.0));
    if let Some(spec) = inp.attestation {
        if signer.pq_public_key().is_none() {
            anyhow::bail!("an attestation needs a post-quantum signature: pass --sign-pq-key FILE");
        }
        let auth = inp
            .attestation_auth
            .cloned()
            .unwrap_or_else(attestation::AuthEvidence::empty);
        files.push((
            attestation::AUTH_EVIDENCE_FILE.to_string(),
            auth.to_bytes()?,
        ));
        let data = inp
            .attestation_data
            .cloned()
            .unwrap_or_else(attestation::DataEvidence::empty);
        files.push((
            attestation::DATA_EVIDENCE_FILE.to_string(),
            data.to_bytes()?,
        ));
        let cloud = inp
            .attestation_cloud
            .cloned()
            .unwrap_or_else(attestation::CloudEvidence::empty);
        files.push((
            attestation::CLOUD_EVIDENCE_FILE.to_string(),
            cloud.to_bytes()?,
        ));
        let att = attestation::build(
            inp.report,
            inp.created_at_unix,
            spec.valid_days,
            spec.nonce,
            &files,
            inp.targets,
        )?;
        files.push((attestation::FILE.to_string(), att));
        files.sort_by(|a, b| a.0.cmp(&b.0));
    }

    let manifest = json!({
        "format": verify::FORMAT,
        "created_at": rfc3339(inp.created_at_unix as i64),
        "created_at_unix": inp.created_at_unix as i64,
        "window": {
            "since_unix": inp.created_at_unix as i64,
            "until_unix": inp.created_at_unix as i64,
        },
        "signing": signer.manifest_signing(),
        "files": files.iter().map(|(path, bytes)| json!({
            "path": path,
            "sha256": sha256_hex(bytes),
            "bytes": bytes.len(),
        })).collect::<Vec<_>>(),
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    let (ed_sig, pq_sig) = signer.sign_bytes(&manifest_bytes)?;

    let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .unix_permissions(0o600);
    z.start_file(verify::MANIFEST, opts)
        .context("writing bundle manifest")?;
    z.write_all(&manifest_bytes)?;
    z.start_file(verify::SIGNATURE, opts)
        .context("writing bundle signature")?;
    z.write_all(format!("{ed_sig}\n").as_bytes())?;
    if let Some(sig) = pq_sig {
        z.start_file(verify::PQ_SIGNATURE, opts)
            .context("writing bundle PQ signature")?;
        z.write_all(format!("{sig}\n").as_bytes())?;
    }
    for (path, bytes) in &files {
        z.start_file(path.as_str(), opts)
            .with_context(|| format!("writing {path} to bundle"))?;
        z.write_all(bytes)?;
    }
    let bytes = z.finish()?.into_inner();
    Ok(Built {
        bytes,
        fingerprint: signer.fingerprint(),
        pq: signer.pq_public_key().is_some(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::path::PathBuf;

    use aws_lc_rs::signature::{Ed25519KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};

    fn tmp(name: &str) -> PathBuf {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("pq-doctor-bundle-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join(name)
    }

    fn sample_report() -> Report {
        let findings = vec![crate::report::Finding::new(
            "System OpenSSL",
            crate::report::Status::NotPq,
            "classical",
        )];
        let coverage = crate::report::Coverage::of(&findings);
        let labels = vec![
            ("supplier".to_string(), "Acme Payments".to_string()),
            ("owner".to_string(), "Platform Security".to_string()),
            ("environment".to_string(), "production".to_string()),
        ];
        Report::new(
            "audit",
            findings,
            coverage,
            None,
            crate::identity::Identity::collect(Some("Acme Payments API"), &labels),
            1_796_551_200,
        )
    }

    #[test]
    fn bundle_verifies_and_carries_labels() {
        let d = std::env::temp_dir().join(format!("pq-doctor-bundle-key-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let key = d.join("ed.der");
        let k = Ed25519KeyPair::generate().unwrap();
        std::fs::write(&key, k.to_pkcs8().unwrap().as_ref()).unwrap();
        let report = sample_report();
        let json = serde_json::to_value(&report).unwrap();
        let bom = crate::cbom::build(
            &report.findings,
            &report.scope,
            1_796_551_200,
            "urn:uuid:test",
        );
        let built = build(&Inputs {
            report: &report,
            report_json: &json,
            html: "<html>report</html>",
            markdown: "# report",
            cbom: &bom,
            footer: "Scanned 1 file.",
            created_at_unix: 1_796_551_200,
            sign_key: &key,
            pq_key: None,
            attestation: None,
            attestation_auth: None,
            attestation_data: None,
            attestation_cloud: None,
            targets: &[],
        })
        .unwrap();
        assert!(!built.pq);
        let v = verify::verify(
            Cursor::new(&built.bytes),
            Some(&built.fingerprint),
            &verify::LIMITS,
        )
        .unwrap();
        assert!(v.verified, "{:?}", v.problems);
        assert_eq!(v.intact(), 5);
        let mut zip = zip::ZipArchive::new(Cursor::new(&built.bytes)).unwrap();
        let mut readme = String::new();
        use std::io::Read as _;
        zip.by_name("README.txt")
            .unwrap()
            .read_to_string(&mut readme)
            .unwrap();
        assert!(readme.contains("Acme Payments"));
        assert!(readme.contains("supplier: Acme Payments"));
        assert!(readme.contains("Platform Security"));
        assert!(readme.contains("production"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn bundle_with_pq_cosignature_verifies_and_adds_cbom_labels() {
        let d = tmp("bundle");
        std::fs::create_dir_all(&d).unwrap();
        let key = d.join("ed.der");
        let pq_key = d.join("pq.der");
        let k = Ed25519KeyPair::generate().unwrap();
        std::fs::write(&key, k.to_pkcs8().unwrap().as_ref()).unwrap();
        let pq = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
        std::fs::write(&pq_key, pq.to_pkcs8v1().unwrap().as_ref()).unwrap();
        let report = sample_report();
        let json = serde_json::to_value(&report).unwrap();
        let mut bom = crate::cbom::build(
            &report.findings,
            &report.scope,
            1_796_551_200,
            "urn:uuid:test",
        );
        add_labels(&mut bom, &report.identity.labels);
        assert!(bom.to_string().contains("pq-doctor:label:supplier"));
        let built = build(&Inputs {
            report: &report,
            report_json: &json,
            html: "<html>report</html>",
            markdown: "# report",
            cbom: &bom,
            footer: "",
            created_at_unix: 1_796_551_200,
            sign_key: &key,
            pq_key: Some(&pq_key),
            attestation: None,
            attestation_auth: None,
            attestation_data: None,
            attestation_cloud: None,
            targets: &[],
        })
        .unwrap();
        assert!(built.pq);
        let v = verify::verify(
            Cursor::new(&built.bytes),
            Some(&built.fingerprint),
            &verify::LIMITS,
        )
        .unwrap();
        assert!(v.verified, "{:?}", v.problems);
        assert!(v.pq_cosignature.as_ref().is_some_and(|p| p.verified));
    }
}
