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

fn push_u16(out: &mut Vec<u8>, n: u16) {
    out.extend_from_slice(&n.to_be_bytes());
}
fn push_u32(out: &mut Vec<u8>, n: u32) {
    out.extend_from_slice(&n.to_be_bytes());
}
fn push_u64(out: &mut Vec<u8>, n: u64) {
    out.extend_from_slice(&n.to_be_bytes());
}
fn push_utf(out: &mut Vec<u8>, s: &str) {
    push_u16(out, s.len() as u16);
    out.extend_from_slice(s.as_bytes());
}
fn make_jks(leaf: &[u8], trusted: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_u32(&mut out, 0xFEED_FEED);
    push_u32(&mut out, 2);
    push_u32(&mut out, 2);
    push_u32(&mut out, 1);
    push_utf(&mut out, "signing");
    push_u64(&mut out, 0);
    let key = b"SECRETKEYBYTES";
    push_u32(&mut out, key.len() as u32);
    out.extend_from_slice(key);
    push_u32(&mut out, 1);
    push_utf(&mut out, "X.509");
    push_u32(&mut out, leaf.len() as u32);
    out.extend_from_slice(leaf);
    push_u32(&mut out, 2);
    push_utf(&mut out, "trusted");
    push_u64(&mut out, 0);
    push_utf(&mut out, "X.509");
    push_u32(&mut out, trusted.len() as u32);
    out.extend_from_slice(trusted);
    out
}

#[test]
fn keys_inventories_jks_and_other_keystores() {
    let dir = std::env::temp_dir().join(format!("pq-doctor-keys-ks-it-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let leaf = rcgen::generate_simple_self_signed(vec!["leaf.internal".into()]).unwrap();
    let trusted = rcgen::generate_simple_self_signed(vec!["root.internal".into()]).unwrap();
    fs::write(
        dir.join("app.jks"),
        make_jks(leaf.cert.der().as_ref(), trusted.cert.der().as_ref()),
    )
    .unwrap();
    fs::write(dir.join("legacy.p12"), b"not-a-real-p12").unwrap();
    fs::write(dir.join("store.bcfks"), b"not-a-real-bcfks").unwrap();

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
    assert!(!String::from_utf8_lossy(&out.stdout).contains("SECRETKEYBYTES"));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = v["findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|f| f["check"] == "x509-cert"),
        "{findings:?}"
    );
    let priv_row = findings
        .iter()
        .find(|f| f["check"] == "keystore-private-key")
        .unwrap();
    assert_eq!(priv_row["layer"], "keystore private key signing");
    assert_eq!(priv_row["status"], "not_pq");
    assert!(priv_row["detail"]
        .as_str()
        .unwrap()
        .contains("not decrypted"));
    let keystores: Vec<&Value> = findings
        .iter()
        .filter(|f| f["check"] == "keystore")
        .collect();
    assert!(keystores
        .iter()
        .any(|f| f["layer"].as_str().unwrap().contains("PKCS#12")));
    assert!(keystores
        .iter()
        .any(|f| f["layer"].as_str().unwrap().contains("BCFKS")));
    assert!(keystores
        .iter()
        .any(|f| f["layer"].as_str().unwrap().contains("JKS keystore") && f["status"] == "info"));

    let out = bin()
        .args(["keys", dir.to_str().unwrap(), "--strict"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    let out = bin()
        .args(["keys", dir.to_str().unwrap(), "--cbom"])
        .output()
        .unwrap();
    let bom: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(bom["components"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["cryptoProperties"]["assetType"] == "certificate"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn keys_reports_code_signing_eku() {
    use rcgen::{CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair};
    let dir = std::env::temp_dir().join(format!("pq-doctor-keys-eku-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["signer.internal".into()]).unwrap();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Release Signer");
    params.distinguished_name = dn;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
    let cert = params.self_signed(&key).unwrap();
    fs::write(dir.join("signer.pem"), cert.pem()).unwrap();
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
    let row = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "x509-cert")
        .unwrap();
    assert!(row["detail"]
        .as_str()
        .unwrap()
        .contains("code-signing EKU codeSigning"));
    assert_eq!(row["evidence"]["cert"]["eku"][0], "codeSigning");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn keys_validates_pem_bundle_and_jks_chain() {
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
        KeyUsagePurpose,
    };
    fn dn(cn: &str) -> DistinguishedName {
        let mut d = DistinguishedName::new();
        d.push(DnType::CommonName, cn);
        d
    }
    let root_key = KeyPair::generate().unwrap();
    let mut root_params = CertificateParams::new(Vec::new()).unwrap();
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    root_params.distinguished_name = dn("Test Root CA");
    let root = root_params.self_signed(&root_key).unwrap();

    let inter_key = KeyPair::generate().unwrap();
    let mut inter_params = CertificateParams::new(Vec::new()).unwrap();
    inter_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    inter_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    inter_params.distinguished_name = dn("Test Intermediate CA");
    let inter = inter_params
        .signed_by(&inter_key, &Issuer::from_params(&root_params, &root_key))
        .unwrap();

    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf_params = CertificateParams::new(vec!["leaf.internal".into()]).unwrap();
    leaf_params.distinguished_name = dn("Test Leaf");
    let leaf = leaf_params
        .signed_by(&leaf_key, &Issuer::from_params(&inter_params, &inter_key))
        .unwrap();

    let dir = std::env::temp_dir().join(format!("pq-doctor-keys-chain-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    // A bundle whose certificates are given root-first still resolves leaf-first.
    fs::write(
        dir.join("fullchain.pem"),
        format!("{}{}{}", root.pem(), inter.pem(), leaf.pem()),
    )
    .unwrap();

    // JKS private-key entry whose chain is leaf + intermediate.
    let mut jks = Vec::new();
    push_u32(&mut jks, 0xFEED_FEED);
    push_u32(&mut jks, 2);
    push_u32(&mut jks, 1);
    push_u32(&mut jks, 1);
    push_utf(&mut jks, "signing");
    push_u64(&mut jks, 0);
    let key = b"SECRETKEYBYTES";
    push_u32(&mut jks, key.len() as u32);
    jks.extend_from_slice(key);
    push_u32(&mut jks, 2);
    push_utf(&mut jks, "X.509");
    push_u32(&mut jks, leaf.der().len() as u32);
    jks.extend_from_slice(leaf.der());
    push_utf(&mut jks, "X.509");
    push_u32(&mut jks, inter.der().len() as u32);
    jks.extend_from_slice(inter.der());
    fs::write(dir.join("chain.jks"), jks).unwrap();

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
    assert!(!String::from_utf8_lossy(&out.stdout).contains("SECRETKEYBYTES"));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = v["findings"].as_array().unwrap();
    let leaf_row = findings
        .iter()
        .find(|f| {
            f["check"] == "x509-cert"
                && f["evidence"]["cert"]["subject"] == "Test Leaf"
                && f["detail"]
                    .as_str()
                    .is_some_and(|d| d.contains("fullchain.pem"))
        })
        .unwrap();
    assert_eq!(leaf_row["evidence"]["chain"].as_array().unwrap().len(), 3);
    assert_eq!(leaf_row["evidence"]["chain_valid"], true);
    assert!(leaf_row["evidence"].get("hostname_matches").is_none());
    assert!(leaf_row["detail"]
        .as_str()
        .unwrap()
        .contains("chain: 3 certificates, links verified"));
    assert!(
        findings
            .iter()
            .filter(|f| f["check"] == "x509-cert"
                && f["detail"]
                    .as_str()
                    .is_some_and(|d| d.contains("fullchain.pem")))
            .filter(|f| f["evidence"].get("chain").is_none())
            .count()
            == 2
    );

    let priv_row = findings
        .iter()
        .find(|f| f["check"] == "keystore-private-key")
        .unwrap();
    assert_eq!(priv_row["evidence"]["chain"].as_array().unwrap().len(), 2);
    assert_eq!(priv_row["evidence"]["chain_valid"], true);
    assert!(priv_row["detail"]
        .as_str()
        .unwrap()
        .contains("chain: 2 certificates, links verified"));

    let _ = fs::remove_dir_all(&dir);
}

fn ssh_string(out: &mut Vec<u8>, b: &[u8]) {
    push_u32(out, b.len() as u32);
    out.extend_from_slice(b);
}

fn ssh_cert_blob(kind: &str, base: &str, cert_type: u32, key_id: &str, ca_type: &str) -> String {
    use base64::Engine as _;
    let mut b = Vec::new();
    ssh_string(&mut b, kind.as_bytes());
    ssh_string(&mut b, b"nonce");
    match base {
        "ssh-ed25519" => ssh_string(&mut b, &[7u8; 32]),
        "ssh-mldsa65" => ssh_string(&mut b, &[9u8; 32]),
        _ => ssh_string(&mut b, &[1u8; 32]),
    }
    push_u64(&mut b, 1);
    push_u32(&mut b, cert_type);
    ssh_string(&mut b, key_id.as_bytes());
    let mut principals = Vec::new();
    ssh_string(&mut principals, b"host.internal");
    ssh_string(&mut b, &principals);
    push_u64(&mut b, 0);
    push_u64(&mut b, u64::MAX);
    ssh_string(&mut b, b"");
    ssh_string(&mut b, b"");
    ssh_string(&mut b, b"");
    let mut ca = Vec::new();
    ssh_string(&mut ca, ca_type.as_bytes());
    if ca_type == "ssh-rsa" {
        ssh_string(&mut ca, &[1, 0, 1]);
        ssh_string(&mut ca, &[3u8; 256]);
    } else {
        ssh_string(&mut ca, &[3u8; 32]);
    }
    ssh_string(&mut b, &ca);
    let mut sig = Vec::new();
    ssh_string(&mut sig, ca_type.as_bytes());
    ssh_string(&mut sig, &[4u8; 32]);
    ssh_string(&mut b, &sig);
    base64::engine::general_purpose::STANDARD.encode(b)
}

#[test]
fn keys_reports_ssh_certificates_and_issuer_algorithms() {
    let dir = std::env::temp_dir().join(format!("pq-doctor-keys-sshc-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let classical = ssh_cert_blob(
        "ssh-ed25519-cert-v01@openssh.com",
        "ssh-ed25519",
        2,
        "host.internal",
        "ssh-rsa",
    );
    let pq = ssh_cert_blob(
        "ssh-mldsa65-cert-v01@openssh.com",
        "ssh-mldsa65",
        1,
        "ops@example",
        "ssh-mldsa65",
    );
    fs::write(
        dir.join("id_ed25519-cert.pub"),
        format!(
            "ssh-ed25519-cert-v01@openssh.com {classical} host certificate\nssh-mldsa65-cert-v01@openssh.com {pq} user certificate\n"
        ),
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
    let findings = v["findings"].as_array().unwrap();
    let host = findings
        .iter()
        .find(|f| f["check"] == "ssh-cert" && f["layer"] == "ssh host certificate host.internal")
        .unwrap();
    assert_eq!(host["status"], "not_pq");
    let detail = host["detail"].as_str().unwrap();
    assert!(
        detail.contains("leaf key ssh-ed25519 (classical)"),
        "{detail}"
    );
    assert!(detail.contains("CA key ssh-rsa (classical)"), "{detail}");
    assert!(detail.contains("CA signature does not verify"), "{detail}");
    assert!(detail.contains("no expiry"), "{detail}");
    assert_eq!(host["evidence"]["ssh_host_keys"][0], "ssh-ed25519");
    assert_eq!(host["evidence"]["ssh_host_keys"][1], "ssh-rsa");
    let user = findings
        .iter()
        .find(|f| f["check"] == "ssh-cert" && f["layer"] == "ssh user certificate ops@example")
        .unwrap();
    assert_eq!(user["status"], "pq");
    assert!(user["detail"]
        .as_str()
        .unwrap()
        .contains("CA key ssh-mldsa65 (PQ)"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn keys_verifies_ssh_certificate_ca_signature() {
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
    use base64::Engine as _;
    let ca = Ed25519KeyPair::generate().unwrap();
    let ca_pub = ca.public_key().as_ref().to_vec();
    let mut ca_blob = Vec::new();
    ssh_string(&mut ca_blob, b"ssh-ed25519");
    ssh_string(&mut ca_blob, &ca_pub);

    let mut signed = Vec::new();
    ssh_string(&mut signed, b"ssh-ed25519-cert-v01@openssh.com");
    ssh_string(&mut signed, b"nonce");
    ssh_string(&mut signed, &[7u8; 32]);
    push_u64(&mut signed, 1);
    push_u32(&mut signed, 2);
    ssh_string(&mut signed, b"host.internal");
    let mut principals = Vec::new();
    ssh_string(&mut principals, b"host.internal");
    ssh_string(&mut signed, &principals);
    push_u64(&mut signed, 0);
    push_u64(&mut signed, u64::MAX);
    ssh_string(&mut signed, b"");
    ssh_string(&mut signed, b"");
    ssh_string(&mut signed, b"");
    ssh_string(&mut signed, &ca_blob);

    let sig = ca.sign(&signed);
    let mut sig_blob = Vec::new();
    ssh_string(&mut sig_blob, b"ssh-ed25519");
    ssh_string(&mut sig_blob, sig.as_ref());
    let mut blob = signed;
    ssh_string(&mut blob, &sig_blob);
    let b64 = base64::engine::general_purpose::STANDARD.encode(&blob);

    let dir = std::env::temp_dir().join(format!("pq-doctor-keys-sshc-ok-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("host-cert.pub"),
        format!("ssh-ed25519-cert-v01@openssh.com {b64} host certificate\n"),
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
    let row = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "ssh-cert")
        .unwrap();
    assert_eq!(row["status"], "not_pq");
    let detail = row["detail"].as_str().unwrap();
    assert!(detail.contains("CA signature verified"), "{detail}");
    assert!(
        detail.contains("leaf key ssh-ed25519 (classical)"),
        "{detail}"
    );
    assert!(
        detail.contains("CA key ssh-ed25519 (classical)"),
        "{detail}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn keys_reports_jwks_public_metadata_without_key_material() {
    let dir = std::env::temp_dir().join(format!("pq-doctor-keys-jwk-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let jwks = r#"{
      "keys": [
        {"kty":"RSA","kid":"rsa-1","alg":"RS256","use":"sig","n":"PRIVATE_MODULUS_SECRET","e":"AQAB"},
        {"kty":"EC","kid":"ec-1","crv":"P-256","use":"sig","x":"PUBLIC_X_SECRET","y":"PUBLIC_Y_SECRET"},
        {"kty":"AKP","kid":"ml-dsa-1","alg":"ML-DSA-65","use":"sig","pub":"PRIVATE_PQ_SECRET"},
        {"kty":"OKP","kid":"ed-1","crv":"Ed25519","use":"sig","x":"PUBLIC_X_SECRET"},
        {"kty":"oct","kid":"hmac-1","alg":"HS256","k":"SUPERSECRETHMAC"},
        {"kty":"EC","kid":"p384","crv":"P-384","use":"sig"}
      ]
    }"#;
    fs::write(dir.join("jwks.json"), jwks).unwrap();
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
    let stdout = String::from_utf8_lossy(&out.stdout);
    for leak in [
        "PRIVATE_MODULUS_SECRET",
        "PUBLIC_X_SECRET",
        "PUBLIC_Y_SECRET",
        "PRIVATE_PQ_SECRET",
        "SUPERSECRETHMAC",
    ] {
        assert!(!stdout.contains(leak), "{leak} leaked in {stdout}");
    }
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let rows: Vec<&Value> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["check"] == "jwk-key")
        .collect();
    assert_eq!(rows.len(), 6, "{rows:?}");
    let find = |kid: &str| {
        rows.iter()
            .find(|f| f["layer"] == format!("jwk key {kid}"))
            .unwrap_or_else(|| panic!("jwk key {kid} not in {rows:?}"))
    };
    assert_eq!(find("rsa-1")["status"], "not_pq");
    assert_eq!(find("ec-1")["status"], "not_pq");
    assert_eq!(find("ml-dsa-1")["status"], "pq");
    assert_eq!(find("ed-1")["status"], "not_pq");
    assert_eq!(find("hmac-1")["status"], "info");
    assert_eq!(find("p384")["status"], "not_pq");
    let row = find("ec-1");
    assert_eq!(row["evidence"]["protocol"], "jwk");
    assert_eq!(row["evidence"]["jwk"]["kty"], "EC");
    assert_eq!(row["evidence"]["jwk"]["crv"], "P-256");
    assert_eq!(row["evidence"]["jwk"]["use"], "sig");
    assert!(row["evidence"]["jwk"].get("x").is_none());
    assert!(row["detail"]
        .as_str()
        .unwrap()
        .contains("no key material printed"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn keys_reports_pem_public_keys() {
    use rcgen::KeyPair;
    let dir = std::env::temp_dir().join(format!("pq-doctor-keys-pub-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let key = KeyPair::generate().unwrap();
    fs::write(dir.join("public.pem"), key.public_key_pem()).unwrap();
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
    let row = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "pem-key")
        .unwrap();
    assert_eq!(row["status"], "not_pq");
    assert_eq!(row["evidence"]["protocol"], "pem");
    assert_eq!(row["evidence"]["public_key"]["key_algorithm"], "EC");
    assert_eq!(row["evidence"]["public_key"]["curve"], "P-384");
    assert_eq!(row["evidence"]["public_key"]["pq"], false);
    assert!(row["detail"]
        .as_str()
        .unwrap()
        .contains("PEM public key at"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn keys_reports_der_public_key_and_certificate_validity() {
    use base64::Engine as _;
    use rcgen::{date_time_ymd, CertificateParams, KeyPair};
    let dir = std::env::temp_dir().join(format!("pq-doctor-keys-detail-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let key = KeyPair::generate().unwrap();
    let pem = key.public_key_pem();
    let b64: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>()
        .join("");
    fs::write(
        dir.join("public.der"),
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap(),
    )
    .unwrap();

    let old_key = KeyPair::generate().unwrap();
    let mut old_params = CertificateParams::new(vec!["old.internal".into()]).unwrap();
    old_params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyEncipherment,
    ];
    old_params.not_before = date_time_ymd(2020, 1, 1);
    old_params.not_after = date_time_ymd(2021, 1, 1);
    let old = old_params.self_signed(&old_key).unwrap();
    fs::write(dir.join("old.pem"), old.pem()).unwrap();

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
    let findings = v["findings"].as_array().unwrap();
    let pubkey = findings.iter().find(|f| f["check"] == "pem-key").unwrap();
    assert!(pubkey["detail"]
        .as_str()
        .unwrap()
        .contains("DER public key at"));
    assert_eq!(pubkey["evidence"]["public_key"]["curve"], "P-384");
    let cert = findings.iter().find(|f| f["check"] == "x509-cert").unwrap();
    assert!(cert["detail"]
        .as_str()
        .unwrap()
        .contains("EXPIRED 2021-01-01"));
    assert_eq!(
        cert["evidence"]["cert"]["sans"],
        serde_json::json!(["old.internal"])
    );
    assert_eq!(
        cert["evidence"]["cert"]["key_usage"],
        serde_json::json!(["digitalSignature", "keyEncipherment"])
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn keys_reports_private_key_headers_without_material() {
    let dir = std::env::temp_dir().join(format!("pq-doctor-keys-priv-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let secret = "SECRETPRIVATEKEYBYTES";
    fs::write(
        dir.join("encrypted.pem"),
        format!("-----BEGIN ENCRYPTED PRIVATE KEY-----\n{secret}\n-----END ENCRYPTED PRIVATE KEY-----\n"),
    )
    .unwrap();
    fs::write(
        dir.join("plain.pem"),
        format!("-----BEGIN RSA PRIVATE KEY-----\n{secret}\n-----END RSA PRIVATE KEY-----\n"),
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
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains(secret), "{stdout}");
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let rows: Vec<&Value> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["check"] == "private-key")
        .collect();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows.iter().all(|r| r["status"] == "info"));
    assert!(rows.iter().any(|r| r["detail"]
        .as_str()
        .unwrap()
        .contains("ENCRYPTED PRIVATE KEY")
        || r["detail"].as_str().unwrap().contains("password-protected")));
    assert!(rows.iter().any(|r| r["detail"]
        .as_str()
        .unwrap()
        .contains("unencrypted private-key block")));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn keys_reports_certificate_basic_constraints_and_key_ids() {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
    let dir = std::env::temp_dir().join(format!("pq-doctor-keys-ca-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["ca.internal".into()]).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = params.self_signed(&key).unwrap();
    fs::write(dir.join("ca.pem"), ca.pem()).unwrap();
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
    let cert = &v["findings"][0]["evidence"]["cert"];
    assert_eq!(cert["is_ca"], true);
    assert_eq!(cert["path_len"], 1);
    assert!(cert["ski"].as_str().is_some_and(|s| !s.is_empty()));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn keys_extracts_pkcs7_cms_certificate_bundles() {
    use base64::Engine as _;
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if content.len() < 128 {
            out.push(content.len() as u8);
        } else if content.len() < 256 {
            out.push(0x81);
            out.push(content.len() as u8);
        } else {
            out.push(0x82);
            out.push((content.len() >> 8) as u8);
            out.push(content.len() as u8);
        }
        out.extend_from_slice(content);
        out
    }
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["p7b.internal".into()]).unwrap();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "P7B Leaf");
    params.distinguished_name = dn;
    let cert = params.self_signed(&key).unwrap();
    let oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
    let signed_data = der(
        0x30,
        &[
            der(0x02, &[1]),
            der(0x31, &[]),
            der(0x30, &[]),
            der(0xa0, cert.der().as_ref()),
            der(0x31, &[]),
        ]
        .concat(),
    );
    let content_info = der(
        0x30,
        &[der(0x02, &[1]), der(0x06, &oid), der(0xa0, &signed_data)].concat(),
    );
    let dir = std::env::temp_dir().join(format!("pq-doctor-keys-p7-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("bundle.p7b"), &content_info).unwrap();
    let pem = format!(
        "-----BEGIN PKCS7-----\n{}\n-----END PKCS7-----\n",
        base64::engine::general_purpose::STANDARD.encode(&content_info)
    );
    fs::write(dir.join("bundle.pem"), pem).unwrap();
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
    let rows: Vec<&Value> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["check"] == "x509-cert")
        .collect();
    assert_eq!(rows.len(), 2, "{rows:?}");
    for row in rows {
        assert!(
            row["detail"].as_str().unwrap().contains("certificate at")
                && row["detail"].as_str().unwrap().contains("(PKCS#7)")
        );
        assert!(row["detail"].as_str().unwrap().contains("P7B Leaf"));
        assert_eq!(
            row["evidence"]["cert"]["sans"],
            serde_json::json!(["p7b.internal"])
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn keys_reports_certificate_policies_revocation_and_trusted_pem() {
    use base64::Engine as _;
    use rcgen::{
        CertificateParams, CrlDistributionPoint, CustomExtension, DistinguishedName, DnType,
        KeyPair,
    };
    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if content.len() < 128 {
            out.push(content.len() as u8);
        } else if content.len() < 256 {
            out.push(0x81);
            out.push(content.len() as u8);
        } else {
            out.push(0x82);
            out.push((content.len() >> 8) as u8);
            out.push(content.len() as u8);
        }
        out.extend_from_slice(content);
        out
    }
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["policies.internal".into()]).unwrap();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Policy Leaf");
    params.distinguished_name = dn;
    params.crl_distribution_points = vec![CrlDistributionPoint {
        uris: vec!["http://crl.example.test/ca.crl".into()],
    }];
    let policies = der(0x30, &der(0x30, &der(0x06, &[0x2a, 0x03, 0x04])));
    params
        .custom_extensions
        .push(CustomExtension::from_oid_content(&[2, 5, 29, 32], policies));
    let aia = der(
        0x30,
        &[
            der(
                0x30,
                &[
                    der(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01]),
                    der(0x86, b"http://ocsp.example.test/ocsp"),
                ]
                .concat(),
            ),
            der(
                0x30,
                &[
                    der(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02]),
                    der(0x86, b"http://ca.example.test/ca.crt"),
                ]
                .concat(),
            ),
        ]
        .concat(),
    );
    params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 5, 5, 7, 1, 1],
            aia,
        ));
    let cert = params.self_signed(&key).unwrap();
    let trusted = [cert.der().as_ref(), &[0x30, 0x00]].concat();
    let trusted_pem = format!(
        "-----BEGIN TRUSTED CERTIFICATE-----\n{}\n-----END TRUSTED CERTIFICATE-----\n",
        base64::engine::general_purpose::STANDARD.encode(trusted)
    );
    let dir = std::env::temp_dir().join(format!("pq-doctor-keys-policy-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("policy.pem"), cert.pem()).unwrap();
    fs::write(dir.join("trusted.pem"), trusted_pem).unwrap();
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
    let rows: Vec<&Value> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["check"] == "x509-cert")
        .collect();
    assert_eq!(rows.len(), 2, "{rows:?}");
    for row in rows {
        let cert = &row["evidence"]["cert"];
        assert_eq!(cert["subject"], "Policy Leaf");
        assert_eq!(cert["policies"], serde_json::json!(["1.2.3.4"]));
        assert_eq!(
            cert["crl_urls"],
            serde_json::json!(["http://crl.example.test/ca.crl"])
        );
        assert_eq!(
            cert["ocsp_urls"],
            serde_json::json!(["http://ocsp.example.test/ocsp"])
        );
        assert_eq!(
            cert["ca_issuer_urls"],
            serde_json::json!(["http://ca.example.test/ca.crt"])
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn keys_reports_x509_crls() {
    use rcgen::{
        date_time_ymd, BasicConstraints, CertificateParams, CertificateRevocationListParams,
        DistinguishedName, DnType, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose,
        RevocationReason, RevokedCertParams, SerialNumber,
    };
    let key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "CRL Test CA");
    ca_params.distinguished_name = dn;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::CrlSign,
    ];
    let issuer = Issuer::new(ca_params, key);
    let crl = CertificateRevocationListParams {
        this_update: date_time_ymd(2026, 1, 1),
        next_update: date_time_ymd(2027, 1, 1),
        crl_number: SerialNumber::from(42u64),
        issuing_distribution_point: None,
        revoked_certs: vec![RevokedCertParams {
            serial_number: SerialNumber::from(7u64),
            revocation_time: date_time_ymd(2026, 1, 2),
            reason_code: Some(RevocationReason::KeyCompromise),
            invalidity_date: None,
        }],
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&issuer)
    .unwrap();
    let dir = std::env::temp_dir().join(format!("pq-doctor-keys-crl-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("ca.crl"), crl.der().as_ref()).unwrap();
    fs::write(dir.join("ca.crl.pem"), crl.pem().unwrap()).unwrap();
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
    let rows: Vec<&Value> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["check"] == "x509-crl")
        .collect();
    assert_eq!(rows.len(), 2, "{rows:?}");
    for row in rows {
        assert!(row["layer"].as_str().unwrap().contains("CRL Test CA"));
        assert_eq!(row["status"], "not_pq");
        assert!(row["detail"]
            .as_str()
            .unwrap()
            .contains("1 revoked certificate(s)"));
        assert!(row["detail"].as_str().unwrap().contains("CRL number 42"));
        assert!(row["detail"].as_str().unwrap().contains("not verified"));
        let crl = &row["evidence"]["crl"];
        assert_eq!(crl["issuer"], "CRL Test CA");
        assert_eq!(crl["revoked_count"], 1);
        assert_eq!(crl["crl_number"], "42");
        assert_eq!(crl["pq"], false);
        assert!(crl["signature_algorithm"].as_str().is_some());
        assert!(crl["next_update_unix"].as_i64().is_some());
    }
    let _ = fs::remove_dir_all(&dir);
}
