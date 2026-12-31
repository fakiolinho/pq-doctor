//! Application-level crypto API inventory for `pq-doctor code`.
//!
//! The source scanner already finds TLS pins and post-quantum library calls.
//! This module adds the other side of the inventory: concrete places where
//! application code generates, loads, signs with or verifies classical public
//! keys (RSA, ECDSA/EC, EdDSA, DSA, ECDH), plus JWT/JOSE signing algorithms
//! pinned in code. It is source evidence only: it never runs the code, never
//! prints key material and cannot prove which keys a deployed service uses.

use crate::code::{strip_hash_comment, strip_line_comment};

const MAX_USES: usize = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CryptoUse {
    pub path: String,
    pub line: usize,
    pub algorithm: &'static str,
    pub role: &'static str,
    pub api: &'static str,
    pub jose_alg: Option<&'static str>,
    pub cose_alg: Option<&'static str>,
}

/// Scan one source file for classical public-key cryptographic API use.
pub(crate) fn scan_file(rel: &str, text: &str, lower_path: &str, out: &mut Vec<CryptoUse>) {
    if out.len() >= MAX_USES {
        return;
    }
    let hash_style = lower_path.ends_with(".py")
        || lower_path.ends_with(".rb")
        || lower_path.ends_with(".rake")
        || lower_path.ends_with(".sh")
        || lower_path.ends_with(".bash")
        || lower_path.ends_with(".tf")
        || lower_path.ends_with(".tf.json")
        || lower_path.ends_with(".yaml")
        || lower_path.ends_with(".yml");
    let php = lower_path.ends_with(".php")
        || lower_path.ends_with(".phtml")
        || lower_path.ends_with(".inc");
    let mut in_block = false;
    let lines: Vec<String> = text
        .lines()
        .map(|raw| {
            let unblocked = strip_block_comments(raw, &mut in_block);
            let a = if hash_style {
                strip_hash_comment(&unblocked)
            } else {
                strip_line_comment(&unblocked)
            };
            let b = if php { strip_hash_comment(a) } else { a };
            b.to_string()
        })
        .collect();
    let text_lower = text.to_ascii_lowercase();
    let has_tls_private_key = text_lower.contains("tls_private_key");
    for (i, line) in lines.iter().enumerate() {
        if out.len() >= MAX_USES {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with('*')
            || trimmed.starts_with("/*")
            || trimmed.starts_with("<!--")
        {
            continue;
        }
        let l = line.to_ascii_lowercase();
        let window: String = lines
            .iter()
            .skip(i)
            .take(5)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        if let Some((algorithm, role, api)) = detect(
            &l,
            &window,
            has_tls_private_key && has_word(&l, "algorithm"),
        ) {
            let jose_alg = (role == "JWT signing algorithm")
                .then(|| jwt_alg_name(&l).map(|(_, name)| name))
                .flatten();
            let cose_alg = (role == "COSE signing algorithm")
                .then(|| cose_alg_name(&l, &window).map(|(_, code)| code))
                .flatten();
            out.push(CryptoUse {
                path: rel.to_string(),
                line: i + 1,
                algorithm,
                role,
                api,
                jose_alg,
                cose_alg,
            });
        }
    }
}

pub(crate) fn strip_block_comments(line: &str, in_block: &mut bool) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    while let Some(c) = chars.next() {
        if *in_block {
            if c == '*' && chars.peek() == Some(&'/') {
                chars.next();
                *in_block = false;
            }
            continue;
        }
        if let Some(q) = quote {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
            continue;
        }
        if matches!(c, '\'' | '"' | '`') {
            quote = Some(c);
            out.push(c);
            continue;
        }
        if c == '/' && chars.peek() == Some(&'*') {
            chars.next();
            *in_block = true;
            continue;
        }
        out.push(c);
    }
    out
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn has_word(s: &str, w: &str) -> bool {
    let bytes = s.as_bytes();
    let wb = w.as_bytes();
    let mut from = 0;
    while let Some(pos) = s[from..].find(w) {
        let p = from + pos;
        let before = p == 0 || !is_word_byte(bytes[p - 1]);
        let after_i = p + wb.len();
        let after = after_i >= bytes.len() || !is_word_byte(bytes[after_i]);
        if before && after {
            return true;
        }
        from = p + 1;
    }
    false
}

fn has_token_end(s: &str, w: &str) -> bool {
    let bytes = s.as_bytes();
    let wb = w.as_bytes();
    let mut from = 0;
    while let Some(pos) = s[from..].find(w) {
        let p = from + pos;
        let after_i = p + wb.len();
        let after = after_i >= bytes.len() || !is_word_byte(bytes[after_i]);
        if after {
            return true;
        }
        from = p + 1;
    }
    false
}

fn quoted(s: &str, w: &str) -> bool {
    s.contains(&format!("\"{w}\""))
        || s.contains(&format!("'{w}'"))
        || s.contains(&format!("`{w}`"))
}

fn jwt_alg_name(l: &str) -> Option<(&'static str, &'static str)> {
    let curve_context = l.contains("p-256")
        || l.contains("p-384")
        || l.contains("p-521")
        || l.contains("ed25519")
        || l.contains("ed448")
        || l.contains("secp256r1")
        || l.contains("secp384r1")
        || l.contains("prime256v1")
        || has_word(l, "crv")
        || has_word(l, "jwk");
    let context = has_word(l, "alg")
        || has_word(l, "algorithm")
        || has_word(l, "algorithms")
        || l.contains("signingmethod")
        || l.contains("signaturealgorithm")
        || l.contains("jwts.sig")
        || l.contains("jsonwebtoken::algorithm")
        || l.contains("jwa.")
        || l.contains("cose")
        || curve_context;
    if !context {
        return None;
    }
    for (tok, family, name) in [
        ("rs256", "RSA", "RS256"),
        ("rs384", "RSA", "RS384"),
        ("rs512", "RSA", "RS512"),
        ("ps256", "RSA", "PS256"),
        ("ps384", "RSA", "PS384"),
        ("ps512", "RSA", "PS512"),
        ("es256k", "ECDSA", "ES256K"),
        ("es256", "ECDSA", "ES256"),
        ("es384", "ECDSA", "ES384"),
        ("es512", "ECDSA", "ES512"),
        ("eddsa", "EdDSA", "EdDSA"),
        ("ml-dsa-65", "ML-DSA", "ML-DSA-65"),
        ("ml-dsa-44", "ML-DSA", "ML-DSA-44"),
        ("ml-dsa-87", "ML-DSA", "ML-DSA-87"),
    ] {
        if has_token_end(l, tok) {
            return Some((family, name));
        }
    }
    None
}

fn jwt_algorithm(l: &str) -> Option<&'static str> {
    jwt_alg_name(l).map(|(family, _)| family)
}

fn cose_alg_name(l: &str, window: &str) -> Option<(&'static str, &'static str)> {
    let context = l.contains("cose")
        || window.contains("cose")
        || has_word(l, "alg")
        || has_word(l, "algorithm")
        || has_word(l, "algorithms")
        || l.contains("protected")
        || l.contains("unprotected");
    if !context {
        return None;
    }
    for (code, family) in [
        ("-257", "RSA"),
        ("-258", "RSA"),
        ("-259", "RSA"),
        ("-53", "EdDSA"),
        ("-50", "ML-DSA"),
        ("-49", "ML-DSA"),
        ("-48", "ML-DSA"),
        ("-39", "RSA"),
        ("-38", "RSA"),
        ("-37", "RSA"),
        ("-36", "ECDSA"),
        ("-35", "ECDSA"),
        ("-19", "EdDSA"),
        ("-9", "ECDSA"),
        ("-7", "ECDSA"),
    ] {
        if has_token_end(l, code) {
            return Some((family, code));
        }
    }
    None
}

/// (algorithm, role, API label) for one source line, if it is a classical
/// public-key crypto use.
fn detect(
    l: &str,
    win: &str,
    algorithm_property: bool,
) -> Option<(&'static str, &'static str, &'static str)> {
    if let Some(alg) = jwt_algorithm(l) {
        return Some((alg, "JWT signing algorithm", "JWT/JOSE"));
    }
    if let Some((family, _)) = cose_alg_name(l, win) {
        return Some((family, "COSE signing algorithm", "COSE"));
    }
    if algorithm_property {
        if quoted(l, "rsa") {
            return Some(("RSA", "key generation", "tls_private_key"));
        }
        if quoted(l, "ecdsa") {
            return Some(("ECDSA", "key generation", "tls_private_key"));
        }
        if quoted(l, "ed25519") {
            return Some(("EdDSA", "key generation", "tls_private_key"));
        }
    }

    // PHP
    if l.contains("openssl_pkey_new") {
        let alg = if win.contains("openssl_keytype_ec") {
            "EC"
        } else {
            "RSA"
        };
        return Some((alg, "key generation", "openssl_pkey_new"));
    }
    if l.contains("openssl_sign(") || l.contains("openssl_verify(") {
        return Some(("RSA/EC", "signature", "openssl_sign/verify"));
    }
    if l.contains("openssl_public_encrypt") || l.contains("openssl_private_decrypt") {
        return Some(("RSA", "encryption", "openssl_public_encrypt"));
    }
    if l.contains("sodium_crypto_sign") {
        return Some(("EdDSA", "signature", "sodium_crypto_sign"));
    }

    // Node.js / WebCrypto
    if l.contains("generatekeypairsync(") || l.contains("generatekeypair(") {
        if quoted(win, "ed25519") || quoted(win, "ed448") {
            return Some(("EdDSA", "key generation", "crypto.generateKeyPair"));
        }
        if quoted(win, "rsa") {
            return Some(("RSA", "key generation", "crypto.generateKeyPair"));
        }
        if quoted(win, "ec") || quoted(win, "ecdsa") {
            return Some(("EC", "key generation", "crypto.generateKeyPair"));
        }
        if quoted(win, "dsa") {
            return Some(("DSA", "key generation", "crypto.generateKeyPair"));
        }
        if quoted(win, "x25519") {
            return Some(("ECDH", "key agreement", "crypto.generateKeyPair"));
        }
    }
    if l.contains("createsign(") || l.contains("createverify(") {
        if win.contains("ed25519") || win.contains("ed448") {
            return Some(("EdDSA", "signature", "crypto.createSign/Verify"));
        }
        if win.contains("ecdsa") {
            return Some(("ECDSA", "signature", "crypto.createSign/Verify"));
        }
        if win.contains("rsa") {
            return Some(("RSA", "signature", "crypto.createSign/Verify"));
        }
        return Some(("RSA/EC", "signature", "crypto.createSign/Verify"));
    }
    if l.contains("subtle.generatekey") || l.contains(".generatekey(") {
        if win.contains("rsassa-pkcs1-v1_5") || win.contains("rsa-pss") || win.contains("rsa-oaep")
        {
            return Some(("RSA", "key generation", "WebCrypto generateKey"));
        }
        if win.contains("ecdsa") {
            return Some(("ECDSA", "key generation", "WebCrypto generateKey"));
        }
        if win.contains("ecdh") {
            return Some(("ECDH", "key agreement", "WebCrypto generateKey"));
        }
        if win.contains("ed25519") || win.contains("ed448") {
            return Some(("EdDSA", "key generation", "WebCrypto generateKey"));
        }
    }

    // Go
    if l.contains("rsa.generatekey(") {
        return Some(("RSA", "key generation", "crypto/rsa.GenerateKey"));
    }
    if l.contains("rsa.signpss(") || l.contains("rsa.signpkcs1v15(") {
        return Some(("RSA", "signature", "crypto/rsa.Sign*"));
    }
    if l.contains("rsa.encryptoaep(") || l.contains("rsa.encryptpkcs1v15(") {
        return Some(("RSA", "encryption", "crypto/rsa.Encrypt*"));
    }
    if l.contains("ecdsa.generatekey(") {
        return Some(("ECDSA", "key generation", "crypto/ecdsa.GenerateKey"));
    }
    if l.contains("ecdsa.signtasn1(") || l.contains("ecdsa.sign(") {
        return Some(("ECDSA", "signature", "crypto/ecdsa.Sign"));
    }
    if l.contains("ed25519.generatekey(") {
        return Some(("EdDSA", "key generation", "crypto/ed25519.GenerateKey"));
    }
    if l.contains("ed25519.sign(") {
        return Some(("EdDSA", "signature", "crypto/ed25519.Sign"));
    }
    if l.contains("dsa.generatekey(") {
        return Some(("DSA", "key generation", "crypto/dsa.GenerateKey"));
    }
    if l.contains("ecdh.generatekey(")
        || l.contains("ecdh.x25519(")
        || l.contains("curve25519.x25519(")
    {
        return Some(("ECDH", "key agreement", "crypto/ecdh"));
    }

    // Java/JVM (also Kotlin)
    if l.contains("keypairgenerator.getinstance") {
        if quoted(win, "rsa") {
            return Some(("RSA", "key generation", "KeyPairGenerator.getInstance"));
        }
        if quoted(win, "ec") || quoted(win, "ecdsa") {
            return Some(("EC", "key generation", "KeyPairGenerator.getInstance"));
        }
        if quoted(win, "dsa") {
            return Some(("DSA", "key generation", "KeyPairGenerator.getInstance"));
        }
        if quoted(win, "ed25519") || quoted(win, "ed448") {
            return Some(("EdDSA", "key generation", "KeyPairGenerator.getInstance"));
        }
        if quoted(win, "x25519") || quoted(win, "xdh") {
            return Some(("ECDH", "key agreement", "KeyPairGenerator.getInstance"));
        }
    }
    if l.contains("signature.getinstance") {
        if win.contains("withrsa") || quoted(win, "rsa") {
            return Some(("RSA", "signature", "Signature.getInstance"));
        }
        if win.contains("withecdsa") || quoted(win, "ecdsa") {
            return Some(("ECDSA", "signature", "Signature.getInstance"));
        }
        if win.contains("withdsa") {
            return Some(("DSA", "signature", "Signature.getInstance"));
        }
        if win.contains("ed25519") || win.contains("ed448") {
            return Some(("EdDSA", "signature", "Signature.getInstance"));
        }
    }
    if l.contains("cipher.getinstance") && win.contains("rsa") {
        return Some(("RSA", "encryption", "Cipher.getInstance"));
    }
    if l.contains("keyagreement.getinstance") && (win.contains("ecdh") || win.contains("x25519")) {
        return Some(("ECDH", "key agreement", "KeyAgreement.getInstance"));
    }

    // Python (cryptography, pycryptodome, python-ecdsa, pynacl)
    if l.contains("cryptography.hazmat.primitives.asymmetric.rsa")
        || l.contains("rsa.generate_private_key")
        || l.contains("rsa.newkeys(")
    {
        return Some(("RSA", "key generation", "cryptography rsa"));
    }
    if l.contains("cryptography.hazmat.primitives.asymmetric.ec")
        || l.contains("ec.generate_private_key(")
    {
        return Some(("EC", "key generation", "cryptography ec"));
    }
    if l.contains("cryptography.hazmat.primitives.asymmetric.ed25519")
        || l.contains("cryptography.hazmat.primitives.asymmetric.ed448")
        || l.contains("ed25519.ed25519privatekey")
    {
        return Some(("EdDSA", "signature", "cryptography ed25519"));
    }
    if l.contains("cryptography.hazmat.primitives.asymmetric.dsa")
        || l.contains("dsa.generate_private_key(")
    {
        return Some(("DSA", "key generation", "cryptography dsa"));
    }
    if l.contains("cryptography.hazmat.primitives.asymmetric.x25519")
        || l.contains("x25519.x25519privatekey")
    {
        return Some(("ECDH", "key agreement", "cryptography x25519"));
    }
    if l.contains("rsa.sign(") || l.contains("rsa.verify(") {
        return Some(("RSA", "signature", "python-rsa sign/verify"));
    }
    if l.contains("pkcs1_15.new") || l.contains("pss.new") {
        return Some(("RSA", "signature", "pycryptodome RSA signature"));
    }
    if l.contains("crypto.publickey.rsa") || l.contains("rsa.generate(") {
        return Some(("RSA", "key generation", "pycryptodome RSA"));
    }
    if l.contains("ecdsa.signingkey") {
        return Some(("ECDSA", "key generation", "python-ecdsa"));
    }
    if l.contains("nacl.signing") || l.contains("signingkey.generate") {
        return Some(("EdDSA", "signature", "PyNaCl SigningKey"));
    }

    // Ruby
    if l.contains("openssl::pkey::rsa") {
        return Some(("RSA", "key generation", "OpenSSL::PKey::RSA"));
    }
    if l.contains("openssl::pkey::ec") {
        return Some(("EC", "key generation", "OpenSSL::PKey::EC"));
    }
    if l.contains("openssl::pkey::dsa") {
        return Some(("DSA", "key generation", "OpenSSL::PKey::DSA"));
    }
    if l.contains("openssl::pkey.generate_key") {
        if win.contains("ed25519") || win.contains("ed448") {
            return Some(("EdDSA", "key generation", "OpenSSL::PKey.generate_key"));
        }
        if quoted(win, "rsa") {
            return Some(("RSA", "key generation", "OpenSSL::PKey.generate_key"));
        }
        if quoted(win, "ec") {
            return Some(("EC", "key generation", "OpenSSL::PKey.generate_key"));
        }
    }
    if l.contains("openssl::sign")
        || l.contains("openssl::pkey") && (l.contains(".sign(") || l.contains(".verify("))
    {
        return Some(("RSA/EC", "signature", "OpenSSL::Sign"));
    }

    // Rust
    if l.contains("rsaprivatekey")
        || l.contains("rsapublickey")
        || l.contains("rsa::rsa")
        || l.contains("use rsa::")
    {
        return Some(("RSA", "key generation", "rsa crate"));
    }
    if l.contains("rsa::pkcs1v15") || l.contains("rsa::pss") || l.contains("ring::signature::rsa") {
        return Some(("RSA", "signature", "RSA signature crate"));
    }
    if l.contains("rsa::oaep") {
        return Some(("RSA", "encryption", "rsa::oaep"));
    }
    if l.contains("p256::ecdsa")
        || l.contains("p384::ecdsa")
        || l.contains("k256::ecdsa")
        || l.contains("ring::signature::ecdsa")
    {
        return Some(("ECDSA", "signature", "ECDSA crate"));
    }
    if l.contains("p256::ecdh") || l.contains("p384::ecdh") || l.contains("x25519_dalek") {
        return Some(("ECDH", "key agreement", "ECDH crate"));
    }
    if l.contains("ed25519_dalek")
        || l.contains("ed25519::")
        || l.contains("ring::signature::ed25519")
    {
        return Some(("EdDSA", "signature", "Ed25519 crate"));
    }
    if l.contains("openssl::rsa") {
        return Some(("RSA", "key generation", "openssl crate RSA"));
    }
    if l.contains("openssl::ecdsa") {
        return Some(("ECDSA", "signature", "openssl crate ECDSA"));
    }

    // Bash / CLI key generation
    if l.contains("openssl genrsa") {
        return Some(("RSA", "key generation", "openssl genrsa"));
    }
    if l.contains("openssl genpkey") {
        if l.contains("ed25519") || l.contains("ed448") {
            return Some(("EdDSA", "key generation", "openssl genpkey"));
        }
        if has_word(l, "rsa") || l.contains("algorithm rsa") {
            return Some(("RSA", "key generation", "openssl genpkey"));
        }
        if has_word(l, "ec") || l.contains("id-ecpublickey") {
            return Some(("EC", "key generation", "openssl genpkey"));
        }
    }
    if l.contains("openssl ecparam") && l.contains("genkey") {
        return Some(("EC", "key generation", "openssl ecparam -genkey"));
    }
    if l.contains("openssl req") || l.contains("openssl x509") {
        if l.contains("newkey rsa:") || l.contains("newkey rsa") {
            return Some(("RSA", "key generation", "openssl req/x509 -newkey"));
        }
        if l.contains("newkey ec:") || l.contains("newkey ec") {
            return Some(("EC", "key generation", "openssl req/x509 -newkey"));
        }
        if l.contains("newkey ed25519") || l.contains("newkey ed448") {
            return Some(("EdDSA", "key generation", "openssl req/x509 -newkey"));
        }
    }
    if l.contains("openssl dgst") && (l.contains("-sign") || l.contains("-verify")) {
        return Some(("RSA/EC", "signature", "openssl dgst -sign/-verify"));
    }
    if l.contains("ssh-keygen") {
        if l.contains("-t rsa") || l.contains("-t dsa") {
            let alg = if l.contains("-t dsa") { "DSA" } else { "RSA" };
            return Some((alg, "key generation", "ssh-keygen"));
        }
        if l.contains("-t ecdsa") {
            return Some(("ECDSA", "key generation", "ssh-keygen"));
        }
        if l.contains("-t ed25519") || l.contains("-t ed448") {
            return Some(("EdDSA", "key generation", "ssh-keygen"));
        }
    }

    // C / OpenSSL and mbedTLS
    for (token, alg) in [
        ("evp_pkey_rsa", "RSA"),
        ("evp_pkey_ec", "EC"),
        ("evp_pkey_ed25519", "EdDSA"),
        ("evp_pkey_ed448", "EdDSA"),
        ("evp_pkey_dsa", "DSA"),
        ("evp_pkey_x25519", "ECDH"),
        ("evp_pkey_x448", "ECDH"),
    ] {
        if l.contains(token) {
            return Some((alg, "public-key API (EVP_PKEY)", "OpenSSL EVP"));
        }
    }
    if l.contains("rsa_generate_key") || l.contains("mbedtls_rsa_gen_key") {
        return Some(("RSA", "key generation", "RSA_generate_key"));
    }
    if l.contains("rsa_sign") || l.contains("rsa_verify") {
        return Some(("RSA", "signature", "RSA_sign/verify"));
    }
    if l.contains("ec_key_generate_key")
        || l.contains("ecdsa_sign")
        || l.contains("ecdsa_verify")
        || l.contains("mbedtls_ecdsa")
    {
        return Some(("ECDSA", "signature", "ECDSA API"));
    }
    if l.contains("ed25519_sign") || l.contains("ed25519_keypair") {
        return Some(("EdDSA", "signature", "Ed25519 API"));
    }
    if l.contains("dsa_generate_key") || l.contains("dsa_sign") {
        return Some(("DSA", "signature", "DSA API"));
    }

    // Swift / Objective-C (Security framework and CryptoKit)
    for (token, alg) in [
        ("ksecattrkeytypersa", "RSA"),
        ("ksecattrkeytypeecsecprimerandom", "EC"),
        ("ksecattrkeytypeec", "EC"),
        ("ksecattrkeytypeed25519", "EdDSA"),
    ] {
        if l.contains(token) {
            return Some((alg, "key type (Security framework)", "SecKey"));
        }
    }
    if l.contains("p256.signing") || l.contains("p384.signing") || l.contains("p521.signing") {
        return Some(("ECDSA", "signature", "CryptoKit"));
    }
    if l.contains("curve25519.signing") || l.contains("ed25519.signing") {
        return Some(("EdDSA", "signature", "CryptoKit"));
    }
    if l.contains("p256.keyagreement")
        || l.contains("p384.keyagreement")
        || l.contains("p521.keyagreement")
        || l.contains("curve25519.keyagreement")
    {
        return Some(("ECDH", "key agreement", "CryptoKit"));
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(rel: &str, body: &str) -> Vec<CryptoUse> {
        let mut out = Vec::new();
        scan_file(rel, body, &rel.to_ascii_lowercase(), &mut out);
        out
    }

    #[test]
    fn finds_classical_public_key_apis_across_stacks() {
        let cases = [
            ("sign.php", "<?php $k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC]);", "EC"),
            ("sign.ts", "const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });", "RSA"),
            ("sign.go", "key, err := rsa.GenerateKey(rand.Reader, 2048)", "RSA"),
            ("Sign.java", "KeyPairGenerator kpg = KeyPairGenerator.getInstance(\"RSA\");", "RSA"),
            ("sign.py", "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)", "RSA"),
            ("sign.rb", "key = OpenSSL::PKey::RSA.new(2048)", "RSA"),
            ("sign.rs", "let key = RsaPrivateKey::new(&mut rng, 2048)?;", "RSA"),
            ("gen.sh", "openssl genrsa -out key.pem 2048", "RSA"),
            ("sign.c", "EVP_PKEY_CTX_new_from_name(NULL, \"RSA\", NULL); EVP_PKEY_RSA;", "RSA"),
            ("Sign.swift", "let key = SecKeyCreateRandomKey([kSecAttrKeyType: kSecAttrKeyTypeRSA] as CFDictionary)", "RSA"),
        ];
        for (path, body, alg) in cases {
            let uses = scan(path, body);
            assert!(uses.iter().any(|u| u.algorithm == alg), "{path}: {uses:?}");
        }
    }

    #[test]
    fn finds_jwt_algorithms_and_ignores_symmetric_ones() {
        let out = scan(
            "auth.ts",
            "const token = jwt.sign(payload, key, { algorithm: 'RS256' });\nconst ok = jwt.verify(token, key, { algorithms: ['HS256'] });\n",
        );
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(out[0].algorithm, "RSA");
        assert_eq!(out[0].role, "JWT signing algorithm");
        assert_eq!(out[0].jose_alg, Some("RS256"));
    }

    #[test]
    fn skips_block_comments_descriptions_and_detects_curve_maps() {
        let out = scan(
            "config/oauth.php",
            "<?php\n/*\n| Access tokens are RS256 JWTs.\n*/\nreturn ['note' => 'RS256'];\n",
        );
        assert!(out.is_empty(), "{out:?}");
        let out = scan(
            "GenerateOAuthKeys.php",
            "<?php\nprotected $description = 'Generate the RS256 key pair for MCP OAuth access tokens';\n",
        );
        assert!(out.is_empty(), "{out:?}");
        let out = scan(
            "PlatformProfileValidator.php",
            "<?php\n$ec = ['P-256' => 'ES256'];\n$ed = ['Ed25519' => 'EdDSA'];\n",
        );
        assert_eq!(out.len(), 2, "{out:?}");
        assert_eq!(out[0].algorithm, "ECDSA");
        assert_eq!(out[1].algorithm, "EdDSA");
    }

    #[test]
    fn ignores_comments_and_other_languages() {
        let out = scan(
            "notes.md",
            "// crypto.generateKeyPairSync('rsa')\n# openssl genrsa\n",
        );
        assert!(out.is_empty(), "{out:?}");
        let out = scan(
            "sign.ts",
            "// crypto.generateKeyPairSync('rsa')\n// jwt.sign(x, y, { algorithm: 'RS256' })\n",
        );
        assert!(out.is_empty(), "{out:?}");
    }
    #[test]
    fn finds_jose_and_cose_algorithm_identifiers() {
        let out = scan(
            "jose.ts",
            "const token = jwt.sign(payload, key, { algorithm: 'ES256' });\nconst cose = { protected: { alg: -7 } };\n",
        );
        assert_eq!(out.len(), 2, "{out:?}");
        assert_eq!(out[0].jose_alg, Some("ES256"));
        assert_eq!(out[1].cose_alg, Some("-7"));
        assert_eq!(out[1].role, "COSE signing algorithm");
    }
}
