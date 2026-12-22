//! `pq-doctor signatures`: live TLS/SSH signature grading at the CLI, schema
//! validation, strict exit codes, CBOM and `--plan`.

use std::io::Write;
use std::net::TcpListener;
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::Value;

const SCHEMA: &str = include_str!("../docs/reference/report.schema.json");

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pq-doctor"));
    c.env("NO_COLOR", "1").env_remove("PQ_DOCTOR_NETWORK");
    c
}

fn run(args: &[&str]) -> Output {
    bin().args(args).output().unwrap()
}

fn json(args: &[&str]) -> Value {
    let o = run(args);
    assert!(
        matches!(o.status.code(), Some(0 | 2)),
        "{args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    let schema: Value = serde_json::from_str(SCHEMA).unwrap();
    let validator = jsonschema::draft202012::new(&schema).expect("schema compiles");
    let errors: Vec<String> = validator
        .iter_errors(&v)
        .map(|e| format!("{e} at {}", e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{args:?}:\n{}", errors.join("\n"));
    v
}

fn tls_server() -> String {
    let made = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(made.cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der())),
            )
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

fn ssh_kexinit_packet(kex: &str, host_keys: &str) -> Vec<u8> {
    let pad = 8usize;
    let mut p = vec![pad as u8, 20u8];
    p.extend([7u8; 16]);
    for s in [
        kex,
        host_keys,
        "aes128-ctr",
        "aes128-ctr",
        "hmac-sha2-256",
        "hmac-sha2-256",
        "none",
        "none",
        "",
        "",
    ] {
        p.extend((s.len() as u32).to_be_bytes());
        p.extend(s.as_bytes());
    }
    p.push(0);
    p.extend([0u8; 4]);
    p.extend(vec![0u8; pad]);
    p
}

fn ssh_server(kex: &str, host_keys: &str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let packet = ssh_kexinit_packet(kex, host_keys);
    std::thread::spawn(move || {
        if let Ok((mut sock, _)) = listener.accept() {
            let _ = sock.set_write_timeout(Some(Duration::from_secs(5)));
            let _ = sock.write_all(b"SSH-2.0-TestSSH_1.0\r\n");
            let _ = sock.write_all(&(packet.len() as u32).to_be_bytes());
            let _ = sock.write_all(&packet);
            let _ = sock.flush();
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    format!("127.0.0.1:{port}")
}

#[test]
fn grades_live_tls_and_ssh_signatures() {
    let tls = tls_server();
    let mixed_ssh = ssh_server(
        "mlkem768x25519-sha256,curve25519-sha256",
        "ssh-mldsa65,ssh-ed25519",
    );
    let classical_ssh = ssh_server(
        "mlkem768x25519-sha256,curve25519-sha256",
        "rsa-sha2-512,ssh-ed25519",
    );
    let v = json(&[
        "signatures",
        "--json",
        "--timeout",
        "5",
        tls.as_str(),
        &format!("ssh://{mixed_ssh}"),
        &format!("ssh://{classical_ssh}"),
    ]);
    assert_eq!(v["scope"], "signatures");
    let findings = v["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 3, "{findings:?}");

    let tls_row = &findings[0];
    assert_eq!(tls_row["check"], "tls-signature");
    assert_eq!(tls_row["status"], "not_pq");
    let detail = tls_row["detail"].as_str().unwrap();
    assert!(detail.contains("certificate key EC P-384"), "{detail}");
    assert!(detail.contains("handshake signature"), "{detail}");
    assert_eq!(tls_row["evidence"]["protocol"], "tls");
    assert_eq!(tls_row["evidence"]["cert"]["key_algorithm"], "EC");
    assert_eq!(tls_row["evidence"]["client_auth_requested"], false);
    assert!(tls_row["evidence"].get("client_auth_signatures").is_none());

    let mixed = &findings[1];
    assert_eq!(mixed["check"], "ssh-host-key");
    assert_eq!(mixed["status"], "partial");
    assert!(mixed["detail"]
        .as_str()
        .unwrap()
        .contains("offers post-quantum host-key algorithms alongside classical ones"));
    assert_eq!(
        mixed["evidence"]["ssh_host_keys"],
        serde_json::json!(["ssh-mldsa65", "ssh-ed25519"])
    );

    let classical = &findings[2];
    assert_eq!(classical["status"], "not_pq");
    assert!(classical["detail"]
        .as_str()
        .unwrap()
        .contains("classical host-key algorithms only"));

    let strict = run(&["signatures", "--strict", "--timeout", "5", &tls]);
    assert_eq!(strict.status.code(), Some(2));
}

#[test]
fn signatures_cbom_and_plan() {
    let tls = tls_server();
    let out = run(&["signatures", "--timeout", "5", &tls, "--cbom"]);
    assert!(
        out.status.success(),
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
    assert!(bom["components"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["cryptoProperties"]["assetType"] == "protocol"));

    let out = run(&["signatures", "127.0.0.1:9", "--plan", "--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(plan["command"], "signatures");
    assert!(!plan["outbound"]
        .as_array()
        .unwrap()
        .iter()
        .any(|l| l.as_str().unwrap().contains("HEAD /")));
    assert!(plan["outbound"]
        .as_array()
        .unwrap()
        .iter()
        .any(|l| l.as_str().unwrap().contains("127.0.0.1:9/tcp")));
}

/// A TLS server presenting leaf + intermediate (signed by a root that is not
/// sent). The leaf is for `leaf_san`.
fn chained_tls_server(leaf_san: &str) -> String {
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
        KeyUsagePurpose,
    };
    let root_key = KeyPair::generate().unwrap();
    let mut root_params = CertificateParams::new(Vec::new()).unwrap();
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Test Root CA");
    root_params.distinguished_name = dn;
    let _root = root_params.self_signed(&root_key).unwrap();

    let inter_key = KeyPair::generate().unwrap();
    let mut inter_params = CertificateParams::new(Vec::new()).unwrap();
    inter_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    inter_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Test Intermediate CA");
    inter_params.distinguished_name = dn;
    let inter = inter_params
        .signed_by(&inter_key, &Issuer::from_params(&root_params, &root_key))
        .unwrap();

    let leaf_key = KeyPair::generate().unwrap();
    let leaf_params = CertificateParams::new(vec![leaf_san.to_string()]).unwrap();
    let leaf = leaf_params
        .signed_by(&leaf_key, &Issuer::from_params(&inter_params, &inter_key))
        .unwrap();
    let certificates = vec![
        CertificateDer::from(leaf.der().to_vec()),
        CertificateDer::from(inter.der().to_vec()),
    ];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    let cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certificates, key)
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

#[test]
fn grades_presented_certificate_chains_and_hostnames() {
    let tls = chained_tls_server("localhost");
    let v = json(&[
        "signatures",
        "--json",
        "--timeout",
        "5",
        "--sni",
        "localhost",
        tls.as_str(),
    ]);
    let row = &v["findings"][0];
    assert_eq!(row["status"], "not_pq");
    let ev = &row["evidence"];
    assert_eq!(ev["cert"]["key_algorithm"], "EC");
    let chain = ev["chain"].as_array().unwrap();
    assert_eq!(chain.len(), 2, "{chain:?}");
    assert_eq!(chain[0]["issuer"], "Test Intermediate CA");
    assert_eq!(chain[0]["issuer_name_matches"], true);
    assert_eq!(chain[0]["signature_verified"], true);
    assert_eq!(chain[0]["ca"], false);
    assert_eq!(chain[0]["self_signed"], false);
    assert_eq!(chain[1]["subject"], "Test Intermediate CA");
    assert_eq!(chain[1]["ca"], true);
    assert!(chain[1].get("issuer_name_matches").is_none());
    assert_eq!(ev["chain_valid"], true);
    assert_eq!(ev["hostname_matches"], true);
    let detail = row["detail"].as_str().unwrap();
    assert!(
        detail.contains("chain: 2 certificates, links verified"),
        "{detail}"
    );

    // Without SNI the target is 127.0.0.1 and does not match a DNS-only leaf.
    let v = json(&["signatures", "--json", "--timeout", "5", tls.as_str()]);
    let row = &v["findings"][0];
    assert_eq!(row["evidence"]["chain_valid"], true);
    assert_eq!(row["evidence"]["hostname_matches"], false);
    assert!(row["detail"]
        .as_str()
        .unwrap()
        .contains("hostname does not match certificate"));
    // The same chain evidence comes from `probe`.
    let v = json(&[
        "probe",
        "--json",
        "--timeout",
        "5",
        "--sni",
        "localhost",
        tls.as_str(),
    ]);
    assert_eq!(
        v["findings"][0]["evidence"]["chain"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(v["findings"][0]["evidence"]["hostname_matches"], true);
}

/// A TLS server that sends a TLS CertificateRequest (optional client
/// authentication, no client certificate required).
fn mtls_tls_server() -> String {
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
        KeyUsagePurpose,
    };
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Client CA");
    ca_params.distinguished_name = dn;
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca.der().to_vec())).unwrap();
    let provider = Arc::new(default_provider());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .allow_unauthenticated()
    .build()
    .unwrap();
    let made = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![CertificateDer::from(made.cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der())),
            )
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

#[test]
fn reports_client_certificate_requests() {
    let tls = mtls_tls_server();
    let v = json(&[
        "signatures",
        "--json",
        "--timeout",
        "5",
        "--sni",
        "localhost",
        tls.as_str(),
    ]);
    let row = &v["findings"][0];
    assert_eq!(row["evidence"]["client_auth_requested"], true);
    let schemes = row["evidence"]["client_auth_signatures"]
        .as_array()
        .unwrap();
    assert!(!schemes.is_empty(), "{row}");
    let detail = row["detail"].as_str().unwrap();
    assert!(
        detail.contains("server requested a client certificate"),
        "{detail}"
    );
    assert!(detail.contains("acceptable signatures:"), "{detail}");
    assert!(
        detail.contains("(classical)") || detail.contains("(PQ)"),
        "{detail}"
    );
    // probe carries the same mTLS evidence.
    let v = json(&[
        "probe",
        "--json",
        "--timeout",
        "5",
        "--sni",
        "localhost",
        tls.as_str(),
    ]);
    assert_eq!(v["findings"][0]["evidence"]["client_auth_requested"], true);
    assert!(!v["findings"][0]["evidence"]["client_auth_signatures"]
        .as_array()
        .unwrap()
        .is_empty());
}
