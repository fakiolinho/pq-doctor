//! `--profile nist`: catalog tiers, `--as-of`, `--nist-catalog`, strict gate,
//! existing signatures, chain/P-256 CA detail, code JOSE/COSE components,
//! CBOM properties, catalog warnings and the hidden batch entry point.

use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::Duration;

use rcgen::{
    date_time_ymd, BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer,
    KeyPair, KeyUsagePurpose,
};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};

const SCHEMA: &str = include_str!("../docs/reference/report.schema.json");
const WARNING: &str =
    "Catalog supplied by the user. It does not match the NIST dataset 0.1.0 shipped with pq-doctor.";

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pq-doctor"));
    c.env("NO_COLOR", "1").env_remove("PQ_DOCTOR_NETWORK");
    c
}

fn tmp(name: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("pq-doctor-nist-{}-{n}", std::process::id()));
    fs::create_dir_all(&d).unwrap();
    d.join(name)
}

fn run(args: &[&str]) -> Output {
    bin().args(args).output().unwrap()
}

fn validate(v: &Value, context: &str) {
    let schema: Value = serde_json::from_str(SCHEMA).unwrap();
    let validator = jsonschema::draft202012::new(&schema).expect("schema compiles");
    let errors: Vec<String> = validator
        .iter_errors(v)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{context}:\n{}", errors.join("\n"));
}

fn json_ok(args: &[&str]) -> Value {
    let o = run(args);
    assert!(
        matches!(o.status.code(), Some(0 | 2)),
        "{args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    validate(&v, &format!("{args:?}"));
    v
}

fn flat(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn serve(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    groups: Vec<&'static dyn SupportedKxGroup>,
) -> String {
    let mut provider = default_provider();
    provider.kx_groups = groups;
    let cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in listener.incoming() {
            let Ok(mut sock) = s else { return };
            let cfg = cfg.clone();
            std::thread::spawn(move || {
                let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
                let mut conn = rustls::ServerConnection::new(cfg).unwrap();
                while conn.is_handshaking() {
                    if conn.complete_io(&mut sock).is_err() {
                        return;
                    }
                }
                conn.send_close_notify();
                let _ = conn.complete_io(&mut sock);
            });
        }
    });
    format!("127.0.0.1:{port}")
}

fn dn(cn: &str) -> DistinguishedName {
    let mut d = DistinguishedName::new();
    d.push(DnType::CommonName, cn);
    d
}

fn ca_params(cn: &str, nb: (i32, u8, u8)) -> CertificateParams {
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    params.distinguished_name = dn(cn);
    params.not_before = date_time_ymd(nb.0, nb.1, nb.2);
    params.not_after = date_time_ymd(2035, 1, 1);
    params
}

fn leaf_params(cn: &str, nb: (i32, u8, u8)) -> CertificateParams {
    let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
    params.distinguished_name = dn(cn);
    params.not_before = date_time_ymd(nb.0, nb.1, nb.2);
    params.not_after = date_time_ymd(2035, 1, 1);
    params
}

fn tls_server() -> String {
    let made = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    serve(
        vec![CertificateDer::from(made.cert.der().to_vec())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der())),
        vec![kx_group::X25519MLKEM768, kx_group::X25519],
    )
}

/// Three presented certificates: P-384 leaf -> P-256 intermediate -> P-256 root.
fn p256_chain_server_with_leaf_not_before(nb: (i32, u8, u8)) -> String {
    let root_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let root_params = ca_params("Test P-256 Root CA", (2026, 1, 1));
    let root = root_params.self_signed(&root_key).unwrap();

    let inter_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let inter_params = ca_params("Test P-256 Intermediate CA", (2026, 1, 1));
    let inter = inter_params
        .signed_by(&inter_key, &Issuer::from_params(&root_params, &root_key))
        .unwrap();

    let leaf_key = KeyPair::generate().unwrap();
    let leaf_params = leaf_params("Test P-384 Leaf", nb);
    let leaf = leaf_params
        .signed_by(&leaf_key, &Issuer::from_params(&inter_params, &inter_key))
        .unwrap();
    serve(
        vec![
            CertificateDer::from(leaf.der().to_vec()),
            CertificateDer::from(inter.der().to_vec()),
            CertificateDer::from(root.der().to_vec()),
        ],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        vec![kx_group::X25519MLKEM768, kx_group::X25519],
    )
}

fn p384_server() -> String {
    let key = KeyPair::generate().unwrap();
    let params = leaf_params("Test P-384 Leaf", (2027, 6, 1));
    let cert = params.self_signed(&key).unwrap();
    serve(
        vec![CertificateDer::from(cert.der().to_vec())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        vec![
            kx_group::X25519MLKEM768,
            kx_group::SECP256R1MLKEM768,
            kx_group::X25519,
        ],
    )
}

fn p256_leaf_server() -> String {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let params = leaf_params("Test P-256 Leaf", (2027, 6, 1));
    let cert = params.self_signed(&key).unwrap();
    serve(
        vec![CertificateDer::from(cert.der().to_vec())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        vec![kx_group::X25519MLKEM768],
    )
}

fn write_cert(path: &Path, cn: &str, alg: &str, nb: (i32, u8, u8)) {
    let key = match alg {
        "P-256" => KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap(),
        _ => KeyPair::generate().unwrap(),
    };
    let params = leaf_params(cn, nb);
    let cert = params.self_signed(&key).unwrap();
    fs::write(path, cert.pem()).unwrap();
}

#[test]
fn nist_profile_adds_tiers_as_of_closing_line_and_strict_gate() {
    let tls = tls_server();
    let v = json_ok(&[
        "probe",
        "--json",
        "--timeout",
        "5",
        "--profile",
        "nist",
        "--as-of",
        "2026-12-31",
        tls.as_str(),
    ]);
    assert_eq!(v["schema_version"], "1.16");
    assert_eq!(v["profile"], "nist");
    assert_eq!(v["nist"]["as_of"], "2026-12-31");
    let catalog = &v["nist_catalog"];
    assert_eq!(catalog["dataset_version"], "0.1.0");
    assert_eq!(catalog["schema_version"], "0.3.0");
    assert_eq!(catalog["sha256"].as_str().unwrap().len(), 64);
    assert!(catalog["retrieved_at"].as_str().unwrap().ends_with('Z'));
    assert_eq!(catalog["source"], "vendored");
    assert_eq!(catalog["matches_vendored"], true);
    assert!(catalog["path"]
        .as_str()
        .unwrap()
        .contains("crypto-status.json"));

    let row = &v["findings"][0];
    assert_eq!(row["status"], "pq");
    let nist = &row["nist"];
    assert_eq!(nist["catalog_version"], "0.1.0");
    assert_eq!(nist["as_of"], "2026-12-31");
    let components = nist["components"].as_array().unwrap();
    let find = |role: &str| {
        components
            .iter()
            .find(|c| c["role"] == role)
            .unwrap_or_else(|| panic!("missing role {role}: {components:?}"))
    };
    assert_eq!(find("key_exchange")["tier"]["status"], "acceptable");
    assert!(
        !components.iter().any(|c| c["role"] == "tls12_key_exchange"),
        "TLS 1.3-only probe must not report the TLS 1.2 fallback: {components:?}"
    );
    let cert_key = find("certificate_key");
    assert_eq!(cert_key["identifier"], "EC P-384");
    assert_eq!(cert_key["tier"]["status"], "acceptable");
    assert_eq!(cert_key["tier"]["changes_on"], "2029-01-01");
    let cert_sig = find("certificate_signature");
    assert_eq!(cert_sig["tier"]["status"], "acceptable");
    assert_eq!(cert_sig["tier"]["changes_on"], "2029-01-01");
    assert_eq!(nist["status"], "acceptable");

    // Terminal table column, as-of subtitle, closing line and NIST exposure context.
    let boxed = run(&[
        "probe",
        "--timeout",
        "5",
        "--profile",
        "nist",
        "--as-of",
        "2026-12-31",
        "--style",
        "boxed",
        tls.as_str(),
    ]);
    assert_eq!(boxed.status.code(), Some(0));
    let table = String::from_utf8_lossy(&boxed.stdout);
    let table_flat = flat(&table.replace(['┆', '│'], " "));
    assert!(table.contains("NIST status (changes)"), "{table}");
    assert!(
        table_flat.contains("acceptable (changes 2029-01-01)"),
        "{table}"
    );
    assert!(table.contains("NIST profile · as of 2026-12-31"), "{table}");
    assert!(
        table_flat.contains("Post-quantum axis: 1 of 1 judged row is PQ ready."),
        "{table}"
    );
    assert!(table_flat.contains("Classical tier:"), "{table}");
    assert!(
        table_flat.contains("across 1 judged row as of 2026-12-31."),
        "{table}"
    );
    assert!(table_flat.contains("NIST timelines"), "{table}");
    assert!(
        table_flat.contains("https://fakiolinho.github.io/pq-doctor/guides/nist-timelines/"),
        "{table}"
    );
    assert!(table_flat.contains("NIST catalog 0.1.0"), "{table}");

    // Plain layout stays stable when --as-of changes the NIST cell length.
    let plain2026 = run(&[
        "probe",
        "--timeout",
        "5",
        "--profile",
        "nist",
        "--as-of",
        "2026-12-31",
        tls.as_str(),
    ]);
    let later = run(&[
        "probe",
        "--timeout",
        "5",
        "--profile",
        "nist",
        "--as-of",
        "2033-01-01",
        tls.as_str(),
    ]);
    assert_eq!(plain2026.status.code(), Some(0));
    assert_eq!(later.status.code(), Some(0));
    let plain_text = String::from_utf8_lossy(&plain2026.stdout);
    let later_text = String::from_utf8_lossy(&later.stdout);
    let detail_indent = |text: &str| -> usize {
        text.lines()
            .find(|l| l.contains("TLS 1.3, negotiates"))
            .map(|l| l.len() - l.trim_start().len())
            .unwrap_or(999)
    };
    assert_eq!(
        detail_indent(&plain_text),
        detail_indent(&later_text),
        "detail column changed between as-of dates:\n{plain_text}\n{later_text}"
    );
    assert!(
        plain_text.contains("acceptable (changes 2029-01-01)"),
        "{plain_text}"
    );

    let md = run(&[
        "probe",
        "--timeout",
        "5",
        "--profile",
        "nist",
        "--as-of",
        "2026-12-31",
        "--format",
        "markdown",
        tls.as_str(),
    ]);
    assert_eq!(md.status.code(), Some(0));
    let text = String::from_utf8_lossy(&md.stdout);
    assert!(text.contains("| nist |"), "{text}");
    assert!(text.contains("acceptable (changes 2029-01-01)"), "{text}");
    assert!(text.contains("Profile: NIST · as of 2026-12-31"), "{text}");
    assert!(
        text.contains("Post-quantum axis: 1 of 1 judged row is PQ ready."),
        "{text}"
    );
    assert!(text.contains("as of 2026-12-31"), "{text}");
    assert!(text.contains("[NIST timelines]"), "{text}");
    assert!(text.contains("NIST catalog `0.1.0`"), "{text}");

    let html = run(&[
        "probe",
        "--timeout",
        "5",
        "--profile",
        "nist",
        "--as-of",
        "2026-12-31",
        "--format",
        "html",
        tls.as_str(),
    ]);
    assert_eq!(html.status.code(), Some(0));
    let html_text = String::from_utf8_lossy(&html.stdout);
    assert!(html_text.contains("as of 2026-12-31"), "{html_text}");
    assert!(html_text.contains("NIST profile"), "{html_text}");
    assert!(
        html_text.contains("https://fakiolinho.github.io/pq-doctor/guides/nist-timelines/"),
        "{html_text}"
    );
    assert!(
        html_text.contains("NIST catalog <code>0.1.0</code>"),
        "{html_text}"
    );

    let sarif = run(&[
        "signatures",
        "--timeout",
        "5",
        "--profile",
        "nist",
        "--as-of",
        "2026-12-31",
        "--format",
        "sarif",
        tls.as_str(),
    ]);
    assert_eq!(sarif.status.code(), Some(0));
    let s: Value = serde_json::from_slice(&sarif.stdout).unwrap();
    let props = &s["runs"][0]["properties"];
    assert_eq!(props["nist"]["as_of"], "2026-12-31");
    assert_eq!(props["nist"]["label"], "as of 2026-12-31");
    assert_eq!(
        s["runs"][0]["results"][0]["properties"]["nist"]["catalog_version"],
        "0.1.0"
    );

    // Strict nist passes in 2026 (PQ-ready row, nothing disallowed) and fails
    // with exit 2 in 2033, when the classical P-384 certificate key is disallowed,
    // even though the key-exchange verdict is still pq.
    let pass = run(&[
        "probe",
        "--timeout",
        "5",
        "--profile",
        "nist",
        "--as-of",
        "2026-12-31",
        "--strict",
        tls.as_str(),
    ]);
    assert_eq!(
        pass.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&pass.stderr)
    );
    let blocked = json_ok(&[
        "probe",
        "--json",
        "--timeout",
        "5",
        "--profile",
        "nist",
        "--as-of",
        "2033-01-01",
        "--strict",
        tls.as_str(),
    ]);
    assert_eq!(blocked["findings"][0]["status"], "pq");
    assert_eq!(blocked["gate"]["exit_code"], 2);
    assert_eq!(blocked["gate"]["reasons"], json!(["nist_disallowed"]));
    assert_eq!(blocked["gate"]["failed_rows"].as_array().unwrap().len(), 0);
    assert_eq!(
        blocked["gate"]["nist_disallowed_rows"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        blocked["findings"][0]["nist"]["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["role"] == "certificate_key")
            .unwrap()["tier"]["status"],
        "disallowed"
    );
}

#[test]
fn nist_signatures_lists_chain_and_p256_ca_note() {
    let tls = p256_chain_server_with_leaf_not_before((2027, 6, 1));
    let v = json_ok(&[
        "signatures",
        "--json",
        "--timeout",
        "5",
        "--profile",
        "nist",
        "--as-of",
        "2026-12-31",
        tls.as_str(),
    ]);
    let row = &v["findings"][0];
    assert_eq!(row["check"], "tls-signature");
    let detail = row["detail"].as_str().unwrap();
    assert!(
        detail.contains("certificates presented, leaf first:"),
        "{detail}"
    );
    assert!(detail.contains("certificate 0 Test P-384 Leaf"), "{detail}");
    assert!(
        detail.contains("certificate 1 Test P-256 Intermediate CA"),
        "{detail}"
    );
    assert!(
        detail.contains("certificate 2 Test P-256 Root CA"),
        "{detail}"
    );
    assert!(
        detail.contains("the server does not send the root; the last presented certificate is issued by Test P-256 Root CA"),
        "{detail}"
    );
    assert!(
        detail.contains("P-256 CA key. Chrome intends to stop trusting such chains to Chrome Root Store roots on 15 March 2027. Private PKI is exempt."),
        "{detail}"
    );
    let nist = &row["nist"];
    assert_eq!(nist["p256_ca_in_chain"], true);
    let components = nist["components"].as_array().unwrap();
    assert!(components.iter().any(|c| c["role"] == "chain_key"
        && c["identifier"] == "EC P-256"
        && c["tier"]["status"] == "deprecated"
        && c["tier"]["changes_on"] == "2028-01-01"));
    assert!(components.iter().any(|c| c["role"] == "chain_signature"));

    let md = run(&[
        "signatures",
        "--timeout",
        "5",
        "--profile",
        "nist",
        "--as-of",
        "2026-12-31",
        "--format",
        "markdown",
        tls.as_str(),
    ]);
    let md_text = String::from_utf8_lossy(&md.stdout);
    assert!(
        md_text.contains("P-256 CA key. Chrome intends to stop trusting such chains"),
        "{md_text}"
    );
    assert!(
        md_text.contains("certificate 2 Test P-256 Root CA"),
        "{md_text}"
    );
}

#[test]
fn probe_shows_chain_root_note_and_p256_ca_note_in_table_json_and_markdown() {
    let tls = p256_chain_server_with_leaf_not_before((2027, 6, 1));
    let v = json_ok(&[
        "probe",
        "--json",
        "--timeout",
        "5",
        "--profile",
        "nist",
        "--as-of",
        "2026-12-31",
        tls.as_str(),
    ]);
    let row = &v["findings"][0];
    assert_eq!(row["check"], "tls");
    let detail = row["detail"].as_str().unwrap();
    assert!(
        detail.contains("certificates presented, leaf first:"),
        "{detail}"
    );
    assert!(detail.contains("certificate 0 Test P-384 Leaf"), "{detail}");
    assert!(
        detail.contains("certificate 1 Test P-256 Intermediate CA"),
        "{detail}"
    );
    assert!(
        detail.contains("certificate 2 Test P-256 Root CA"),
        "{detail}"
    );
    assert!(
        detail.contains("the server does not send the root; the last presented certificate is issued by Test P-256 Root CA"),
        "{detail}"
    );
    assert!(
        detail.contains("P-256 CA key. Chrome intends to stop trusting such chains to Chrome Root Store roots on 15 March 2027. Private PKI is exempt."),
        "{detail}"
    );
    assert_eq!(row["nist"]["p256_ca_in_chain"], true);

    let table = run(&[
        "probe",
        "--timeout",
        "5",
        "--profile",
        "nist",
        "--as-of",
        "2026-12-31",
        tls.as_str(),
    ]);
    assert_eq!(table.status.code(), Some(0));
    let table_flat = flat(&String::from_utf8_lossy(&table.stdout));
    assert!(
        table_flat.contains("certificate 2 Test P-256 Root CA"),
        "{table_flat}"
    );
    assert!(
        table_flat.contains("the server does not send the root; the last presented certificate is issued by Test P-256 Root CA"),
        "{table_flat}"
    );
    assert!(
        table_flat.contains("P-256 CA key. Chrome intends to stop trusting such chains to Chrome Root Store roots on 15 March 2027. Private PKI is exempt."),
        "{table_flat}"
    );

    let md = run(&[
        "probe",
        "--timeout",
        "5",
        "--profile",
        "nist",
        "--as-of",
        "2026-12-31",
        "--format",
        "markdown",
        tls.as_str(),
    ]);
    let md_text = String::from_utf8_lossy(&md.stdout);
    assert!(
        md_text.contains("P-256 CA key. Chrome intends to stop trusting such chains"),
        "{md_text}"
    );
    assert!(
        md_text.contains("the server does not send the root; the last presented certificate is issued by Test P-256 Root CA"),
        "{md_text}"
    );
}

#[test]
fn nist_existing_certificate_signatures_are_legacy_use_or_disallowed_when_late() {
    for (nb, expected, note) in [
        ((2027, 6, 1), "legacy_use", None),
        (
            (2028, 2, 1),
            "disallowed",
            Some("issued after signing with this algorithm was disallowed"),
        ),
    ] {
        let tls = p256_chain_server_with_leaf_not_before(nb);
        let v = json_ok(&[
            "signatures",
            "--json",
            "--timeout",
            "5",
            "--profile",
            "nist",
            "--as-of",
            "2028-06-01",
            tls.as_str(),
        ]);
        let row = &v["findings"][0];
        let components = row["nist"]["components"].as_array().unwrap();
        let cert_sig = components
            .iter()
            .find(|c| c["role"] == "certificate_signature")
            .unwrap_or_else(|| panic!("no certificate_signature: {components:?}"));
        assert_eq!(
            cert_sig["tier"]["status"], expected,
            "notBefore {nb:?}: {cert_sig}"
        );
        match note {
            Some(note) => assert_eq!(cert_sig["tier"]["note"], note, "{cert_sig}"),
            None => assert!(cert_sig["tier"].get("note").is_none(), "{cert_sig}"),
        }
        // The leaf certificate in the presented chain is an existing signature too.
        assert!(components
            .iter()
            .any(|c| c["role"] == "chain_signature" && c["tier"]["status"] == expected));
    }

    // The same pair through the hidden batch entry point, including SHA-1's dated
    // hash transition and a SHA-224 certificate signature.
    let payload = json!({
        "queries": [
            {"namespace": "certificate_signature_algorithms", "identifier": "ecdsa-with-SHA256", "use": "sign", "parameters": {"curve": "P-256"}, "as_of": "2028-06-01", "not_before": "2027-06-01"},
            {"namespace": "certificate_signature_algorithms", "identifier": "ecdsa-with-SHA256", "use": "sign", "parameters": {"curve": "P-256"}, "as_of": "2028-06-01", "not_before": "2028-02-01"},
            {"namespace": "certificate_signature_algorithms", "identifier": "sha1WithRSAEncryption", "use": "sign", "parameters": {"modulus_bits": 2048}, "as_of": "2031-06-01", "not_before": "2030-06-01"},
            {"namespace": "certificate_signature_algorithms", "identifier": "sha1WithRSAEncryption", "use": "sign", "parameters": {"modulus_bits": 2048}, "as_of": "2031-06-01", "not_before": "2031-02-01"},
            {"namespace": "certificate_signature_algorithms", "identifier": "ecdsa-with-SHA224", "use": "sign", "parameters": {"curve": "P-384"}, "as_of": "2031-06-01", "not_before": "2030-06-01"},
            {"namespace": "certificate_signature_algorithms", "identifier": "ecdsa-with-SHA224", "use": "sign", "parameters": {"curve": "P-384"}, "as_of": "2031-06-01", "not_before": "2031-02-01"}
        ]
    });
    let mut child = bin()
        .arg("__nist_tier")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let response: Value = serde_json::from_slice(&out.stdout).unwrap();
    let results = response["results"].as_array().unwrap();
    for result in results.iter().step_by(2) {
        assert_eq!(result["status"], "legacy_use", "{results:?}");
    }
    for result in results.iter().skip(1).step_by(2) {
        assert_eq!(result["status"], "disallowed", "{results:?}");
        assert_eq!(
            result["note"],
            "issued after signing with this algorithm was disallowed"
        );
    }
}

#[test]
fn nist_gate_splits_rows_and_lists_only_disallowed() {
    let dir = tmp("certs");
    fs::create_dir_all(&dir).unwrap();
    for (name, alg) in [
        ("a.pem", "P-256"),
        ("b.pem", "P-256"),
        ("c.pem", "P-384"),
        ("d.pem", "P-384"),
        ("e.pem", "P-384"),
    ] {
        write_cert(&dir.join(name), "localhost", alg, (2027, 6, 1));
    }
    let v = json_ok(&[
        "keys",
        dir.to_str().unwrap(),
        "--json",
        "--profile",
        "nist",
        "--as-of",
        "2028-06-01",
        "--strict",
    ]);
    let findings = v["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 5, "{findings:?}");
    assert!(findings.iter().all(|f| f["status"] == "not_pq"));
    let gate = &v["gate"];
    assert_eq!(gate["exit_code"], 2);
    assert_eq!(gate["reasons"], json!(["post_quantum", "nist_disallowed"]));
    assert_eq!(gate["failed_rows"].as_array().unwrap().len(), 5);
    let disallowed_ids: Vec<String> = findings
        .iter()
        .filter(|f| f["nist"]["status"] == "disallowed")
        .map(|f| f["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(disallowed_ids.len(), 2, "{findings:?}");
    let listed: Vec<String> = gate["nist_disallowed_rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(listed, disallowed_ids);
    assert!(listed.iter().all(|id| id.starts_with("x509-cert:")));

    let table = run(&[
        "keys",
        dir.to_str().unwrap(),
        "--profile",
        "nist",
        "--as-of",
        "2028-06-01",
        "--strict",
    ]);
    assert_eq!(table.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&table.stdout);
    assert!(
        stdout.contains("NIST tier disallowed (exit 2): 2 rows:"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("NIST tier disallowed (exit 2): 5 rows"),
        "{stdout}"
    );
}

#[test]
fn nist_code_jose_cose_cbom_flags_and_catalog_metadata() {
    let root = tmp("app");
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("auth.ts"),
        "import jwt from 'jsonwebtoken';\nconst token = jwt.sign(payload, key, { algorithm: 'ES256' });\nconst cose = { protected: { alg: -7 } };\n",
    )
    .unwrap();
    let v = json_ok(&[
        "code",
        root.to_str().unwrap(),
        "--json",
        "--profile",
        "nist",
    ]);
    assert!(v["nist"]["as_of"].as_str().is_some());
    let row = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "code-crypto-inventory")
        .unwrap();
    assert_eq!(row["nist"]["status"], "deprecated", "{row}");
    assert_eq!(row["nist"]["changes_on"], "2028-01-01");
    let components = row["nist"]["components"].as_array().unwrap();
    assert!(components
        .iter()
        .any(|c| c["namespace"] == "jose_algorithms"
            && c["identifier"] == "ES256"
            && c["tier"]["status"] == "deprecated"));
    assert!(components
        .iter()
        .any(|c| c["namespace"] == "cose_algorithms"
            && c["identifier"] == "-7"
            && c["tier"]["status"] == "not_determined"
            && c["tier"]["missing"] == json!(["curve"])));
    assert!(row["items"].as_array().unwrap().iter().any(|i| i["detail"]
        .as_str()
        .unwrap()
        .starts_with("ES256 (ECDSA) JWT signing algorithm")));
    assert!(row["items"].as_array().unwrap().iter().any(|i| i["detail"]
        .as_str()
        .unwrap()
        .starts_with("-7 (ECDSA) COSE signing algorithm")));

    let future = json_ok(&[
        "code",
        root.to_str().unwrap(),
        "--json",
        "--profile",
        "nist",
        "--as-of",
        "2028-01-01",
    ]);
    let row = future["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "code-crypto-inventory")
        .unwrap();
    assert_eq!(row["nist"]["status"], "disallowed");

    let bad_profile = run(&[
        "code",
        root.to_str().unwrap(),
        "--json",
        "--profile",
        "cnsa2",
    ]);
    assert_eq!(bad_profile.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_profile.stderr).contains("not applicable"));

    // --as-of and --nist-catalog need --profile nist.
    let as_of_only = run(&[
        "code",
        root.to_str().unwrap(),
        "--json",
        "--as-of",
        "2028-01-01",
    ]);
    assert_eq!(as_of_only.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&as_of_only.stderr).contains("--as-of needs --profile nist"));
    let catalog_only = run(&[
        "code",
        root.to_str().unwrap(),
        "--json",
        "--nist-catalog",
        "catalog.json",
    ]);
    assert_eq!(catalog_only.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&catalog_only.stderr)
        .contains("--nist-catalog needs --profile nist"));

    let bad_date = run(&[
        "code",
        root.to_str().unwrap(),
        "--json",
        "--profile",
        "nist",
        "--as-of",
        "2026-02-31",
    ]);
    assert_eq!(bad_date.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_date.stderr).contains("YYYY-MM-DD"));

    let bad_catalog = tmp("bad.json");
    fs::write(&bad_catalog, "{\"bad\":1}").unwrap();
    let bad = run(&[
        "code",
        root.to_str().unwrap(),
        "--json",
        "--profile",
        "nist",
        "--nist-catalog",
        bad_catalog.to_str().unwrap(),
    ]);
    assert_eq!(bad.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("does not validate"));

    // A schema-valid replacement catalog is used, reported and warned about.
    let catalog_path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("data/nist/0.1.0/crypto-status.json");
    let mut catalog: Value = serde_json::from_slice(&fs::read(&catalog_path).unwrap()).unwrap();
    catalog["dataset"]["version"] = json!("0.1.99");
    let good_catalog = tmp("catalog.json");
    fs::write(&good_catalog, serde_json::to_vec(&catalog).unwrap()).unwrap();
    let good_out = run(&[
        "code",
        root.to_str().unwrap(),
        "--json",
        "--profile",
        "nist",
        "--nist-catalog",
        good_catalog.to_str().unwrap(),
    ]);
    assert_eq!(good_out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&good_out.stderr);
    assert_eq!(stderr.matches(WARNING).count(), 1, "{stderr}");
    let good: Value = serde_json::from_slice(&good_out.stdout).unwrap();
    validate(&good, "user supplied catalog");
    let meta = &good["nist_catalog"];
    assert_eq!(meta["dataset_version"], "0.1.99");
    assert_eq!(meta["source"], "user_supplied");
    assert_eq!(meta["path"], good_catalog.to_str().unwrap());
    assert_eq!(meta["matches_vendored"], false);
    assert_eq!(meta["retrieved_at"], Value::Null);
    assert_eq!(meta["warning"], WARNING);

    for format in ["markdown", "html", "sarif"] {
        let o = run(&[
            "code",
            root.to_str().unwrap(),
            "--profile",
            "nist",
            "--nist-catalog",
            good_catalog.to_str().unwrap(),
            "--format",
            format,
        ]);
        assert_eq!(
            o.status.code(),
            Some(0),
            "{format}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(
            String::from_utf8_lossy(&o.stdout).contains(WARNING),
            "{format} output missing warning"
        );
    }
    let table = run(&[
        "code",
        root.to_str().unwrap(),
        "--profile",
        "nist",
        "--nist-catalog",
        good_catalog.to_str().unwrap(),
    ]);
    assert_eq!(table.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&table.stdout).contains(WARNING));

    // retrieved_at comes from a SOURCE.json next to the file, never load time.
    let source = good_catalog.with_file_name("SOURCE.json");
    fs::write(&source, r#"{"retrieved_at":"2027-01-02T03:04:05Z"}"#).unwrap();
    let good = json_ok(&[
        "code",
        root.to_str().unwrap(),
        "--json",
        "--profile",
        "nist",
        "--nist-catalog",
        good_catalog.to_str().unwrap(),
    ]);
    assert_eq!(good["nist_catalog"]["retrieved_at"], "2027-01-02T03:04:05Z");

    // An exact copy of the vendored JSON matches the vendored hash, has no warning,
    // and is still labelled user_supplied.
    let exact = tmp("vendored-copy.json");
    fs::copy(&catalog_path, &exact).unwrap();
    let exact_out = run(&[
        "code",
        root.to_str().unwrap(),
        "--json",
        "--profile",
        "nist",
        "--nist-catalog",
        exact.to_str().unwrap(),
    ]);
    assert_eq!(exact_out.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&exact_out.stderr).contains(WARNING));
    let exact_v: Value = serde_json::from_slice(&exact_out.stdout).unwrap();
    assert_eq!(exact_v["nist_catalog"]["source"], "user_supplied");
    assert_eq!(exact_v["nist_catalog"]["matches_vendored"], true);
    assert!(exact_v["nist_catalog"].get("warning").is_none());

    // CBOM carries NIST status and change dates on algorithm and protocol components.
    let cert = rcgen::generate_simple_self_signed(vec!["db.internal".into()]).unwrap();
    let keys_dir = tmp("keys");
    fs::create_dir_all(&keys_dir).unwrap();
    fs::write(keys_dir.join("db.pem"), cert.cert.pem()).unwrap();
    fs::write(
        keys_dir.join("id_ed25519.pub"),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICsn8n3zteys660p8xbHnXnY5CVlYlzPodKWU4+jEXOF test@example\n",
    )
    .unwrap();
    let bom_out = run(&["keys", keys_dir.to_str().unwrap(), "--cbom"]);
    assert_eq!(bom_out.status.code(), Some(0));
    let bom: Value = serde_json::from_slice(&bom_out.stdout).unwrap();
    let comps = bom["components"].as_array().unwrap();
    let alg = comps
        .iter()
        .find(|c| c["cryptoProperties"]["assetType"] == "algorithm" && c["name"] == "ssh-ed25519")
        .unwrap();
    let props = |c: &Value| -> Vec<(String, String)> {
        c["properties"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                (
                    p["name"].as_str().unwrap().to_string(),
                    p["value"].as_str().unwrap_or("").to_string(),
                )
            })
            .collect()
    };
    let alg_props = props(alg);
    assert!(alg_props.contains(&("pq-doctor:nist-status".into(), "deprecated".into())));
    assert!(alg_props.contains(&("pq-doctor:nist-changes-on".into(), "2028-01-01".into())));
    assert!(alg_props.contains(&("pq-doctor:nist-catalog-version".into(), "0.1.0".into())));
    let protocol = comps
        .iter()
        .find(|c| c["cryptoProperties"]["assetType"] == "protocol")
        .unwrap();
    assert!(props(protocol)
        .iter()
        .any(|(n, v)| n == "pq-doctor:nist-status" && v == "deprecated"));
}

#[test]
fn nist_two_gates_are_independent_for_mlkem_and_p256_leaf() {
    // C5: hybrids remain acceptable in 2028 and do not fail the NIST gate.
    let hybrid = p384_server();
    let v = json_ok(&[
        "probe",
        "--json",
        "--timeout",
        "5",
        "--profile",
        "nist",
        "--as-of",
        "2028-01-01",
        "--strict",
        hybrid.as_str(),
    ]);
    assert_eq!(v["gate"]["exit_code"], 0);
    assert_eq!(v["gate"]["reasons"], json!([]));
    assert_eq!(
        v["gate"]["nist_disallowed_rows"].as_array().unwrap().len(),
        0
    );
    let row = &v["findings"][0];
    assert_eq!(row["status"], "pq");
    assert_eq!(
        row["nist"]["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["role"] == "key_exchange")
            .unwrap()["tier"]["status"],
        "acceptable"
    );

    // C6: a real ML-KEM handshake with a P-256 leaf. The post-quantum gate
    // passes, the NIST gate fails at 2028-01-01 with exit 2 and reasons
    // ["nist_disallowed"].
    let leaf = p256_leaf_server();
    let blocked = json_ok(&[
        "probe",
        "--json",
        "--timeout",
        "5",
        "--profile",
        "nist",
        "--as-of",
        "2028-01-01",
        "--strict",
        leaf.as_str(),
    ]);
    let row = &blocked["findings"][0];
    assert_eq!(row["status"], "pq");
    assert_eq!(blocked["gate"]["exit_code"], 2);
    assert_eq!(blocked["gate"]["reasons"], json!(["nist_disallowed"]));
    assert_eq!(blocked["gate"]["failed_rows"].as_array().unwrap().len(), 0);
    assert_eq!(
        blocked["gate"]["nist_disallowed_rows"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let components = row["nist"]["components"].as_array().unwrap();
    assert_eq!(
        components
            .iter()
            .find(|c| c["role"] == "certificate_key")
            .unwrap()["tier"]["status"],
        "disallowed"
    );
    assert_eq!(
        components
            .iter()
            .find(|c| c["role"] == "certificate_signature")
            .unwrap()["tier"]["status"],
        "legacy_use"
    );

    // Before 2028 neither gate fails this row.
    let early = json_ok(&[
        "probe",
        "--json",
        "--timeout",
        "5",
        "--profile",
        "nist",
        "--as-of",
        "2027-12-31",
        "--strict",
        leaf.as_str(),
    ]);
    assert_eq!(early["gate"]["exit_code"], 0);
    assert_eq!(early["gate"]["reasons"], json!([]));
}

#[test]
fn hidden_nist_tier_reports_unknown_not_catalog_and_missing_parameters() {
    let payload = json!({
        "as_of": "2028-01-01",
        "queries": [
            {"namespace": "tls_named_groups", "identifier": "X25519", "use": "ke-initiate"},
            {"namespace": "tls_named_groups", "identifier": "SecP256r1Kyber768Draft00", "use": "ke-initiate"},
            {"namespace": "tls_named_groups", "identifier": "no-such-group", "use": "ke-initiate"},
            {"namespace": "certificate_key_types", "identifier": "EC P-256", "use": "sign"},
            {"namespace": "certificate_key_types", "identifier": "EC", "use": "sign"},
            {"namespace": "certificate_key_types", "identifier": "RSA", "use": "sign"},
            {"namespace": "catalog_oids", "identifier": "1.2.840.10045.2.1"},
            {"namespace": "ssh_host_key_types", "identifier": "ssh-mldsa44-ed25519", "use": "sign"}
        ]
    });
    let mut child = bin()
        .arg("__nist_tier")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unknown_identifier namespace=tls_named_groups identifier=no-such-group"),
        "{stderr}"
    );
    let response: Value = serde_json::from_slice(&out.stdout).unwrap();
    let results = response["results"].as_array().unwrap();
    assert_eq!(results.len(), 8);
    assert_eq!(results[0]["status"], "not_in_nist_catalog");
    assert_eq!(results[1]["status"], "not_in_nist_catalog");
    assert_eq!(results[2]["status"], "unknown_identifier");
    assert_eq!(results[2]["namespace"], "tls_named_groups");
    assert_eq!(results[2]["identifier"], "no-such-group");
    assert_eq!(results[3]["status"], "disallowed");
    assert_eq!(results[3]["changes_on"], Value::Null);
    assert_eq!(results[4]["status"], "not_determined");
    assert_eq!(results[4]["missing"], json!(["curve"]));
    assert_eq!(results[5]["status"], "not_determined");
    assert_eq!(results[5]["missing"], json!(["modulus_bits"]));
    assert_eq!(results[6]["status"], "not_determined");
    assert_eq!(results[6]["missing"], json!(["use"]));
    assert_eq!(results[6]["candidates"], json!(["ecdh", "ecdsa", "ecmqv"]));
    assert_eq!(results[7]["status"], "acceptable");
    assert_eq!(results[7]["classical_component"]["status"], "disallowed");
}
