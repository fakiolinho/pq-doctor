//! `--profile nist`: catalog tiers, `--as-of`, `--nist-catalog`, strict gate,
//! chain/P-256 CA detail, code JOSE/COSE components, CBOM properties and the
//! hidden batch entry point.

use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};

const SCHEMA: &str = include_str!("../docs/reference/report.schema.json");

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

fn tls_server() -> String {
    let made = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    serve(
        vec![CertificateDer::from(made.cert.der().to_vec())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der())),
        vec![kx_group::X25519MLKEM768, kx_group::X25519],
    )
}

fn p256_ca_server() -> String {
    fn dn(cn: &str) -> DistinguishedName {
        let mut d = DistinguishedName::new();
        d.push(DnType::CommonName, cn);
        d
    }
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    ca_params.distinguished_name = dn("Test P-256 Root CA");
    let ca = ca_params.self_signed(&ca_key).unwrap();

    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf_params = CertificateParams::new(vec!["localhost".into()]).unwrap();
    leaf_params.distinguished_name = dn("Test P-384 Leaf");
    let leaf = leaf_params
        .signed_by(&leaf_key, &Issuer::from_params(&ca_params, &ca_key))
        .unwrap();
    serve(
        vec![
            CertificateDer::from(leaf.der().to_vec()),
            CertificateDer::from(ca.der().to_vec()),
        ],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        vec![kx_group::X25519MLKEM768, kx_group::X25519],
    )
}

#[test]
fn nist_profile_adds_tiers_closing_line_and_strict_gate() {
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
    let catalog = &v["nist_catalog"];
    assert_eq!(catalog["dataset_version"], "0.1.0");
    assert_eq!(catalog["schema_version"], "0.3.0");
    assert_eq!(catalog["sha256"].as_str().unwrap().len(), 64);
    assert!(catalog["retrieved_at"].as_str().unwrap().ends_with('Z'));

    let row = &v["findings"][0];
    assert_eq!(row["status"], "pq");
    let nist = &row["nist"];
    assert_eq!(nist["catalog_version"], "0.1.0");
    let components = nist["components"].as_array().unwrap();
    let find = |role: &str| {
        components
            .iter()
            .find(|c| c["role"] == role)
            .unwrap_or_else(|| panic!("missing role {role}: {components:?}"))
    };
    assert_eq!(find("key_exchange")["tier"]["status"], "acceptable");
    let cert_key = find("certificate_key");
    assert_eq!(cert_key["identifier"], "EC P-384");
    assert_eq!(cert_key["tier"]["status"], "acceptable");
    assert_eq!(cert_key["tier"]["changes_on"], "2029-01-01");
    let cert_sig = find("certificate_signature");
    assert_eq!(cert_sig["tier"]["status"], "acceptable");
    assert_eq!(cert_sig["tier"]["changes_on"], "2029-01-01");

    // Terminal table column and closing line with both axes.
    let boxed = run(&[
        "probe",
        "--timeout",
        "5",
        "--profile",
        "nist",
        "--style",
        "boxed",
        tls.as_str(),
    ]);
    assert_eq!(boxed.status.code(), Some(0));
    let table = String::from_utf8_lossy(&boxed.stdout);
    let flat = table.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(table.contains("NIST status (changes)"), "{table}");
    assert!(table.contains("not_in_nist_catalog"), "{table}");
    assert!(
        flat.contains("Post-quantum axis: 1 of 1 judged row is PQ ready."),
        "{table}"
    );
    assert!(flat.contains("Classical tier:"), "{table}");
    assert!(flat.contains("1 not in the NIST catalog"), "{table}");
    assert!(flat.contains("across 1 judged row."), "{table}");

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
    assert!(text.contains("not_in_nist_catalog"), "{text}");
    assert!(
        text.contains("Post-quantum axis: 1 of 1 judged row is PQ ready."),
        "{text}"
    );
    assert!(text.contains("Classical tier:"), "{text}");

    let sarif = run(&[
        "signatures",
        "--timeout",
        "5",
        "--profile",
        "nist",
        "--format",
        "sarif",
        tls.as_str(),
    ]);
    assert_eq!(sarif.status.code(), Some(0));
    let s: Value = serde_json::from_slice(&sarif.stdout).unwrap();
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
    assert_eq!(blocked["gate"]["failed_rows"].as_array().unwrap().len(), 1);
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
    let tls = p256_ca_server();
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
        detail.contains("certificate 1 Test P-256 Root CA"),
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
}

#[test]
fn nist_code_jose_cose_cbom_and_catalog_flags() {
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

    // 2028 turns ES256 disallowed; old date returns deprecated.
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

    // cnsa2/fips are not applicable to code.
    let bad_profile = run(&[
        "code",
        root.to_str().unwrap(),
        "--json",
        "--profile",
        "cnsa2",
    ]);
    assert_eq!(bad_profile.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_profile.stderr).contains("not applicable"));

    // Invalid --as-of and invalid --nist-catalog are refused (exit 1).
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

    // A schema-valid replacement catalog is used and reported.
    let catalog_path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("data/nist/0.1.0/crypto-status.json");
    let mut catalog: Value = serde_json::from_slice(&fs::read(&catalog_path).unwrap()).unwrap();
    catalog["dataset"]["version"] = json!("0.1.99");
    let good_catalog = tmp("catalog.json");
    fs::write(&good_catalog, serde_json::to_vec(&catalog).unwrap()).unwrap();
    let good = json_ok(&[
        "code",
        root.to_str().unwrap(),
        "--json",
        "--profile",
        "nist",
        "--nist-catalog",
        good_catalog.to_str().unwrap(),
    ]);
    assert_eq!(good["nist_catalog"]["dataset_version"], "0.1.99");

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
    assert_eq!(
        bom_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&bom_out.stderr)
    );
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
