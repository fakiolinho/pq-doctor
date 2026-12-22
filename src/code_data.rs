//! Data-at-rest encryption and key-custody inventory for `pq-doctor code`.
//!
//! Source/config evidence only: symmetric cipher API calls and settings,
//! storage-encryption flags, and KMS/HSM/Vault/PKCS#11/keystore references.
//! It never opens keystores, private keys or KMS APIs and cannot prove what a
//! deployed database, disk or bucket actually uses.

use std::collections::BTreeMap;

use crate::code::{strip_hash_comment, strip_line_comment};
use crate::heal::{Remedy, Step};
use crate::report::{Finding, Item, Status};

const MAX_ITEMS: usize = 100;
const MAX_USES: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Grade {
    Pq,
    Partial,
    NotPq,
    Info,
}

impl Grade {
    pub(crate) fn status(self) -> Status {
        match self {
            Grade::Pq => Status::Pq,
            Grade::Partial => Status::Partial,
            Grade::NotPq => Status::NotPq,
            Grade::Info => Status::Info,
        }
    }

    pub(crate) fn id(self) -> &'static str {
        match self {
            Grade::Pq => "pq",
            Grade::Partial => "partial",
            Grade::NotPq => "not_pq",
            Grade::Info => "info",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Use {
    pub path: String,
    pub line: usize,
    pub label: String,
    pub grade: Grade,
    pub detail: String,
}

impl Use {
    fn name(&self) -> String {
        if self.line == 0 {
            self.path.clone()
        } else {
            format!("{}:{}", self.path, self.line)
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct Inventory {
    pub symmetric: Vec<Use>,
    pub custody: Vec<Use>,
    pub files_scanned: usize,
    pub keystore_files: usize,
}

impl Inventory {
    pub fn keystore_file(&mut self, path: &str) {
        self.keystore_files += 1;
        if self.custody.len() >= MAX_USES {
            return;
        }
        self.custody.push(Use {
            path: path.to_string(),
            line: 0,
            label: "keystore/truststore file".into(),
            grade: Grade::Info,
            detail: "keystore/truststore file detected by extension; not opened or parsed; inspect its keys with keytool/openssl pkcs12 or the HSM/PKCS#11 tooling and verify algorithms and custody".into(),
        });
    }
}

/// Keystore/truststore files are inventoried by path only; their contents are
/// never read or parsed by `code`.
pub(crate) fn is_keystore_file(lower: &str) -> bool {
    [
        ".p12",
        ".pfx",
        ".jks",
        ".jceks",
        ".bcfks",
        ".keystore",
        ".truststore",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

/// Scan one source/config file for data-at-rest and key-custody references.
pub(crate) fn scan_file(rel: &str, text: &str, lower: &str, inv: &mut Inventory) {
    if inv.files_scanned >= 20_000 {
        return;
    }
    inv.files_scanned += 1;
    let hash_style = lower.ends_with(".py")
        || lower.ends_with(".rb")
        || lower.ends_with(".rake")
        || lower.ends_with(".sh")
        || lower.ends_with(".bash")
        || lower.ends_with(".tf")
        || lower.ends_with(".tf.json")
        || lower.ends_with(".yaml")
        || lower.ends_with(".yml")
        || lower.ends_with(".properties")
        || lower.ends_with(".toml");
    let php = lower.ends_with(".php") || lower.ends_with(".phtml") || lower.ends_with(".inc");
    let mut in_block = false;
    let lines: Vec<String> = text
        .lines()
        .map(|raw| {
            let unblocked = crate::code_crypto::strip_block_comments(raw, &mut in_block);
            let a = if hash_style {
                strip_hash_comment(&unblocked)
            } else {
                strip_line_comment(&unblocked)
            };
            let b = if php { strip_hash_comment(a) } else { a };
            b.to_string()
        })
        .collect();
    let encryption_config = text.contains("EncryptionConfiguration")
        || lower.contains("encryption-config")
        || lower.contains("encryption_config");
    let mut current_resource = String::new();
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let l = trimmed.to_ascii_lowercase();
        if let Some(r) = iac_resource(&l) {
            current_resource = r;
        }
        let window: String = lines
            .iter()
            .skip(i.saturating_sub(2))
            .take(6)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        if inv.symmetric.len() < MAX_USES {
            if let Some(u) = detect_data(
                rel,
                i + 1,
                &l,
                &window,
                &current_resource,
                encryption_config,
            ) {
                inv.symmetric.push(u);
                continue;
            }
        }
        if inv.custody.len() < MAX_USES {
            if let Some(u) = detect_custody(rel, i + 1, &l, &window) {
                inv.custody.push(u);
            }
        }
    }
}

fn iac_resource(l: &str) -> Option<String> {
    if let Some(pos) = l.find("resource \"") {
        let rest = &l[pos + 10..];
        if let Some(end) = rest.find('"') {
            return Some(rest[..end].trim().to_string());
        }
    }
    if let Some(pos) = l.find("type:") {
        let rest = l[pos + 5..].trim_start_matches([' ', '"', '\'']);
        let token: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == ':' || *c == '-' || *c == '_')
            .collect();
        if token.contains("::") {
            return Some(token.to_ascii_lowercase());
        }
    }
    if let Some(pos) = l.find("kind:") {
        let rest = l[pos + 5..].trim_start_matches([' ', '"', '\'']);
        let token: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if ["secret", "encrypted", "storage"]
            .iter()
            .any(|w| token.to_ascii_lowercase().contains(w))
        {
            return Some(token.to_ascii_lowercase());
        }
    }
    None
}

fn is_storage_resource(resource: &str) -> bool {
    [
        "aws_ebs_volume",
        "aws_instance",
        "aws_db_instance",
        "aws_rds_cluster",
        "aws_dynamodb_table",
        "aws_efs_file_system",
        "aws_elasticache",
        "aws_redshift_cluster",
        "aws_s3_bucket",
        "aws_ebs_snapshot",
        "aws_fsx",
        "aws_docdb",
        "aws_neptune",
        "aws_backup",
        "aws::ec2::volume",
        "aws::rds::dbinstance",
        "aws::rds::dbcluster",
        "aws::dynamodb::table",
        "aws::efs::filesystem",
        "aws::elasticache",
        "aws::redshift::cluster",
        "aws::s3::bucket",
        "aws::fsx::",
        "azurerm_managed_disk",
        "azurerm_storage_account",
        "azurerm_mssql_database",
        "azurerm_postgresql",
        "azurerm_mysql",
        "google_compute_disk",
        "google_storage_bucket",
        "google_sql_database_instance",
        "google_filestore",
        "persistentvolume",
        "storageclass",
        "volume",
        "disk",
    ]
    .iter()
    .any(|needle| resource.contains(needle))
}

fn has_key(l: &str, key: &str) -> bool {
    let bytes = l.as_bytes();
    let mut from = 0;
    while let Some(pos) = l[from..].find(key) {
        let p = from + pos;
        let before = p == 0 || !(bytes[p - 1].is_ascii_alphanumeric() || bytes[p - 1] == b'_');
        let after_i = p + key.len();
        let after = after_i >= bytes.len()
            || !(bytes[after_i].is_ascii_alphanumeric() || bytes[after_i] == b'_');
        if before && after {
            return true;
        }
        from = p + 1;
    }
    false
}

fn bool_after(l: &str, key: &str) -> Option<bool> {
    let pos = l.find(key)?;
    let tail = &l[pos + key.len()..];
    let head: String = tail.chars().take(24).collect();
    if head.contains("false") {
        Some(false)
    } else if head.contains("true") {
        Some(true)
    } else {
        None
    }
}

fn has_any(l: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| l.contains(n))
}

fn has_word(l: &str, word: &str) -> bool {
    let bytes = l.as_bytes();
    let wb = word.as_bytes();
    let mut from = 0;
    while let Some(pos) = l[from..].find(word) {
        let p = from + pos;
        let before = p == 0 || !bytes[p - 1].is_ascii_alphanumeric();
        let after_i = p + wb.len();
        let after = after_i >= bytes.len() || !bytes[after_i].is_ascii_alphanumeric();
        if before && after {
            return true;
        }
        from = p + 1;
    }
    false
}

fn use_of(rel: &str, line: usize, label: &str, grade: Grade, detail: &str) -> Use {
    Use {
        path: rel.to_string(),
        line,
        label: label.to_string(),
        grade,
        detail: detail.to_string(),
    }
}

fn detect_data(
    rel: &str,
    line: usize,
    l: &str,
    window: &str,
    resource: &str,
    encryption_config: bool,
) -> Option<Use> {
    if encryption_config {
        if l.contains("aesgcm") {
            return Some(use_of(
                rel,
                line,
                "Kubernetes AES-GCM (AES-256)",
                Grade::Pq,
                "Kubernetes EncryptionConfiguration aesgcm provider uses 32-byte AES-256 keys; source/config only; verify the key file and key rotation/custody",
            ));
        }
        if l.contains("secretbox") {
            return Some(use_of(
                rel,
                line,
                "Kubernetes secretbox (XSalsa20-Poly1305, 256-bit)",
                Grade::Pq,
                "Kubernetes EncryptionConfiguration secretbox provider uses 32-byte keys; source/config only; verify key rotation/custody",
            ));
        }
        if l.trim_start_matches("- ").starts_with("aescbc") {
            return Some(use_of(
                rel,
                line,
                "Kubernetes AES-CBC",
                Grade::Info,
                "Kubernetes EncryptionConfiguration aescbc accepts 16/24/32-byte keys; prefer aesgcm/secretbox with 32-byte keys and verify the configured key size",
            ));
        }
        if l.trim_start_matches("- ").starts_with("identity") {
            return Some(use_of(
                rel,
                line,
                "Kubernetes encryption identity (plaintext)",
                Grade::NotPq,
                "identity provider stores secrets unencrypted; use aesgcm/secretbox with a 32-byte key",
            ));
        }
    }

    if l.contains("sse_algorithm") || l.contains("ssealgorithm") {
        if l.contains("aws:kms") || l.contains("awskms") || l.contains("kms") {
            return Some(use_of(
                rel,
                line,
                "S3 server-side encryption with KMS",
                Grade::Info,
                "SSE-KMS is configured; verify the KMS key spec (symmetric AES-256 vs classical asymmetric) and key custody",
            ));
        }
        if l.contains("aes256") {
            return Some(use_of(
                rel,
                line,
                "S3 SSE AES-256",
                Grade::Pq,
                "AES-256 server-side encryption is configured in IaC; source/config only; verify the deployed bucket and key custody",
            ));
        }
    }

    for key in [
        "storage_encrypted",
        "storageencrypted",
        "at_rest_encryption_enabled",
        "atrestencryptionenabled",
        "encrypt_at_rest",
        "encryptatrest",
    ] {
        if has_key(l, key) || l.contains(key) {
            if let Some(v) = bool_after(l, key) {
                return Some(if v {
                    use_of(
                        rel,
                        line,
                        "at-rest encryption enabled",
                        Grade::Info,
                        "at-rest encryption is enabled in config/IaC; provider/default algorithm and key custody are not verified; prefer AES-256 or a PQ-capable KMS",
                    )
                } else {
                    use_of(
                        rel,
                        line,
                        "at-rest encryption disabled",
                        Grade::NotPq,
                        "at-rest encryption is explicitly disabled in config/IaC; enable AES-256 encryption (or a PQ-capable KMS) for this storage resource",
                    )
                });
            }
        }
    }
    if (has_key(l, "encrypted") || l.contains("\"encrypted\"") || l.contains("'encrypted'"))
        && !l.contains("storage_encrypted")
        && is_storage_resource(resource)
    {
        if let Some(v) = bool_after(l, "encrypted") {
            return Some(if v {
                use_of(
                    rel,
                    line,
                    "at-rest encryption enabled",
                    Grade::Info,
                    "storage encryption is enabled in IaC/config; provider/default algorithm and key custody are not verified; prefer AES-256 or a PQ-capable KMS",
                )
            } else {
                use_of(
                    rel,
                    line,
                    "at-rest encryption disabled",
                    Grade::NotPq,
                    "storage encryption is explicitly disabled in IaC/config; enable AES-256 encryption (or a PQ-capable KMS) for this storage resource",
                )
            });
        }
    }
    if has_any(l, &["kms_key_id", "kmsmasterkeyid", "kms_key_arn"]) {
        return Some(use_of(
            rel,
            line,
            "KMS key for at-rest encryption",
            Grade::Info,
            "at-rest encryption references a KMS key; verify the key spec (symmetric AES-256 or ML-KEM/ML-DSA where supported) and key custody/rotation",
        ));
    }
    if has_any(l, &["innodb_encrypt_tables", "innodb_encrypt_log"]) {
        let off = l.contains("=off")
            || l.contains("= off")
            || l.contains("=false")
            || l.contains("= false")
            || l.contains("=0");
        return Some(if off {
            use_of(
                rel,
                line,
                "InnoDB encryption disabled",
                Grade::NotPq,
                "MySQL InnoDB encryption is disabled; enable table encryption with a keyring/KMS key and verify key custody",
            )
        } else {
            use_of(
                rel,
                line,
                "InnoDB table encryption",
                Grade::Info,
                "MySQL InnoDB table encryption is configured; keyring/KMS custody and key algorithm are not verified",
            )
        });
    }
    if has_any(l, &["field_encryption_key", "active_record.encryption"])
        || l.trim_start().starts_with("encrypts ")
    {
        return Some(use_of(
            rel,
            line,
            "application field encryption",
            Grade::Info,
            "application-level field encryption is configured; key size, provider, rotation and custody are not verified",
        ));
    }

    if let Some((label, grade, detail)) = detect_symmetric(l, window) {
        return Some(use_of(rel, line, &label, grade, &detail));
    }
    None
}

fn next_alnum(s: &str) -> (String, usize) {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && !(bytes[i].is_ascii_alphanumeric()) {
        i += 1;
    }
    let start = i;
    while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
        i += 1;
    }
    (s[start..i].to_string(), i)
}

fn aes_match(l: &str, window: &str) -> Option<(String, Grade, String)> {
    let bytes = l.as_bytes();
    let mut from = 0;
    while let Some(pos) = l[from..].find("aes") {
        let p = from + pos;
        if p > 0 && (bytes[p - 1].is_ascii_alphanumeric() || bytes[p - 1] == b'_') {
            from = p + 3;
            continue;
        }
        let rest = &l[p + 3..];
        let (tok1, idx1) = next_alnum(rest);
        if tok1.is_empty() {
            from = p + 3;
            continue;
        }
        let mut bits: Option<u16> = None;
        let mut mode: Option<String> = None;
        let rest_tok = tok1.as_str();
        if let Some(rem) = rest_tok.strip_prefix("128") {
            bits = Some(128);
            mode = (!rem.is_empty()).then(|| rem.to_string());
        } else if let Some(rem) = rest_tok.strip_prefix("192") {
            bits = Some(192);
            mode = (!rem.is_empty()).then(|| rem.to_string());
        } else if let Some(rem) = rest_tok.strip_prefix("256") {
            bits = Some(256);
            mode = (!rem.is_empty()).then(|| rem.to_string());
        } else if is_aes_mode(rest_tok) {
            mode = Some(rest_tok.to_string());
        } else if rest_tok == "new"
            || rest_tok == "newcipher"
            || rest_tok == "generatekey"
            || rest_tok == "gcm"
            || rest_tok == "newgcm"
        {
            // aes.NewCipher / AES.new / AES.GCM without a key size.
        } else {
            from = p + 3 + idx1.max(1);
            continue;
        }
        if mode.is_none() {
            // Java-style "AES/GCM/NoPadding" has the mode as the next token.
            let after = &rest[idx1..];
            let (tok2, _) = next_alnum(after);
            if is_aes_mode(&tok2) {
                mode = Some(tok2);
            }
        }
        if bits.is_none() {
            if window.contains("init(256")
                || window.contains("keysize(256")
                || window.contains("key_size = 256")
                || window.contains("key-size: 256")
            {
                bits = Some(256);
            } else if window.contains("init(128")
                || window.contains("keysize(128")
                || window.contains("key_size = 128")
                || window.contains("key-size: 128")
            {
                bits = Some(128);
            } else if window.contains("init(192")
                || window.contains("keysize(192")
                || window.contains("key_size = 192")
                || window.contains("key-size: 192")
            {
                bits = Some(192);
            }
        }
        if bits.is_none() && mode.is_none() {
            // Only accept a context-free AES reference when it is an API call.
            if has_any(l, &["aes.new", "aes.newcipher", "aesgcm", "aes_gcm"]) {
                return Some((
                    "AES (runtime key length)".into(),
                    Grade::Info,
                    "AES is used with a runtime key length; verify it is AES-256 and use an authenticated mode (GCM/CCM/SIV) with a managed key".into(),
                ));
            }
            from = p + 3 + idx1.max(1);
            continue;
        }
        let mode_s = mode.unwrap_or_default();
        let mode_l = mode_s.as_str();
        let label = match (bits, mode_l) {
            (Some(b), m) if !m.is_empty() => format!("AES-{b}-{}", m.to_ascii_uppercase()),
            (Some(b), _) => format!("AES-{b}"),
            (None, m) => format!("AES/{}", m.to_ascii_uppercase()),
        };
        let grade = if matches!(mode_l, "ecb") {
            Grade::NotPq
        } else {
            match bits {
                Some(256) => Grade::Pq,
                Some(128) | Some(192) => Grade::Partial,
                _ => Grade::Info,
            }
        };
        let detail = if matches!(mode_l, "ecb") {
            "ECB mode leaks plaintext patterns even with a 256-bit key; migrate to an authenticated mode (AES-256-GCM or ChaCha20-Poly1305)".to_string()
        } else if grade == Grade::Pq {
            "256-bit symmetric key is PQ-ready against Grover (128-bit quantum security); source/config only; verify key custody, rotation and AEAD mode".to_string()
        } else if grade == Grade::Partial {
            "128/192-bit symmetric key gives ~64/96-bit quantum security under Grover; prefer AES-256 or ChaCha20 (256-bit); source/config only".to_string()
        } else {
            "AES mode is visible but key length is not; verify the runtime uses a 256-bit key and an authenticated mode".to_string()
        };
        return Some((label, grade, detail));
    }
    None
}

fn is_aes_mode(s: &str) -> bool {
    matches!(
        s,
        "gcm"
            | "cbc"
            | "ctr"
            | "ecb"
            | "ccm"
            | "siv"
            | "ocb"
            | "xts"
            | "cfb"
            | "cfb1"
            | "cfb8"
            | "ofb"
            | "wrap"
    )
}

fn detect_symmetric(l: &str, window: &str) -> Option<(String, Grade, String)> {
    if let Some(hit) = aes_match(l, window) {
        return Some(hit);
    }
    if l.contains("fernetaes") || l.contains("fernet") {
        return Some((
            "Fernet (AES-128-CBC + HMAC)".into(),
            Grade::Partial,
            "Fernet uses AES-128-CBC with a 128-bit key: ~64-bit quantum security under Grover; migrate to AES-256-GCM or ChaCha20-Poly1305 with key rotation".into(),
        ));
    }
    if l.contains("xchacha20poly1305") || l.contains("xchacha20_poly1305") {
        return Some((
            "XChaCha20-Poly1305 (256-bit)".into(),
            Grade::Pq,
            "256-bit symmetric key is PQ-ready against Grover; source/config only; verify key custody and rotation".into(),
        ));
    }
    if l.contains("chacha20poly1305")
        || l.contains("chacha20_poly1305")
        || l.contains("chacha20-poly1305")
    {
        return Some((
            "ChaCha20-Poly1305 (256-bit)".into(),
            Grade::Pq,
            "256-bit symmetric key is PQ-ready against Grover; source/config only; verify key custody and rotation".into(),
        ));
    }
    if has_word(l, "chacha20") {
        return Some((
            "ChaCha20 (256-bit)".into(),
            Grade::Pq,
            "256-bit symmetric key is PQ-ready against Grover; prefer an authenticated mode (Poly1305) and verify key custody and rotation".into(),
        ));
    }
    if l.contains("secretbox") {
        return Some((
            "secretbox (XSalsa20-Poly1305, 256-bit)".into(),
            Grade::Pq,
            "256-bit symmetric key is PQ-ready against Grover; source/config only; verify key custody and rotation".into(),
        ));
    }
    if has_any(
        l,
        &[
            "des_ede3",
            "des-ede3",
            "tripledes",
            "3des",
            "des3",
            "blowfish",
            "bf_cbc",
        ],
    ) || has_word(l, "rc4")
        || has_word(l, "arc4")
    {
        return Some((
            "DES/3DES/RC4/Blowfish".into(),
            Grade::NotPq,
            "legacy symmetric cipher; migrate to AES-256-GCM/ChaCha20-Poly1305".into(),
        ));
    }
    if l.contains("createcipher(")
        || l.contains("createcipheriv(")
        || l.contains("openssl_encrypt(")
        || l.contains("cipher.getinstance(")
        || l.contains("openssl::cipher.new(")
        || l.contains("aes.new(")
        || l.contains("cipher(algorithms.aes(")
        || l.contains("cipher(algorithms.chacha20")
    {
        return Some((
            "symmetric cipher call (algorithm not explicit)".into(),
            Grade::Info,
            "symmetric cipher API call without a visible algorithm/key size on this line; verify AES-256/ChaCha20-Poly1305 and key custody".into(),
        ));
    }
    None
}

fn spec_value(l: &str, key: &str) -> Option<String> {
    let bytes = l.as_bytes();
    let mut from = 0;
    let mut pos = None;
    while let Some(found) = l[from..].find(key) {
        let p = from + found;
        let before = p == 0 || !(bytes[p - 1].is_ascii_alphanumeric() || bytes[p - 1] == b'_');
        let after_i = p + key.len();
        let after = after_i >= bytes.len()
            || !(bytes[after_i].is_ascii_alphanumeric() || bytes[after_i] == b'_');
        if before && after {
            pos = Some(p);
            break;
        }
        from = p + 1;
    }
    let pos = pos?;
    let tail = &l[pos + key.len()..];
    let trimmed = tail.trim_start_matches(|c: char| {
        c == ':' || c == '=' || c == ' ' || c == '\t' || c == '"' || c == '\''
    });
    let token: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.')
        .collect();
    (!token.is_empty()).then(|| token.to_ascii_lowercase())
}

fn detect_custody(rel: &str, line: usize, l: &str, _window: &str) -> Option<Use> {
    // Explicit key specs in IaC/API config: AWS KMS, Azure Key Vault, Vault.
    for key in [
        "customer_master_key_spec",
        "key_spec",
        "keyspec",
        "key_type",
        "keytype",
    ] {
        if let Some(val) = spec_value(l, key) {
            let v = val.as_str();
            let hit: Option<(&str, Grade, &str)> = if v.contains("ml_dsa")
                || v.contains("mldsa")
                || v.contains("ml-dsa")
                || v.contains("ml_kem")
                || v.contains("mlkem")
                || v.contains("ml-kem")
                || v.contains("slh_dsa")
                || v.contains("slh-dsa")
            {
                Some((
                    "ML-DSA/ML-KEM/SLH-DSA key spec",
                    Grade::Pq,
                    "post-quantum key spec; source/config only; verify provider support, usage and key custody/rotation",
                ))
            } else if v.contains("symmetric_default")
                || v == "aes_256"
                || v == "aes256"
                || v.contains("aes256")
            {
                Some((
                    "AES-256 symmetric key spec",
                    Grade::Pq,
                    "256-bit symmetric key at rest is PQ-ready against Grover; source/config only; verify usage, rotation and key custody",
                ))
            } else if v == "aes_128" || v == "aes128" || v.contains("aes128") {
                Some((
                    "AES-128 symmetric key spec",
                    Grade::Partial,
                    "128-bit symmetric key gives ~64-bit quantum security under Grover; prefer AES-256 or ChaCha20",
                ))
            } else if v.contains("rsa")
                || v.contains("ecc")
                || v.contains("ecdsa")
                || v == "ec"
                || v.contains("ed25519")
                || v == "ec-hsm"
                || v == "sm2"
            {
                Some((
                    "classical asymmetric key spec",
                    Grade::NotPq,
                    "classical RSA/EC key spec; migrate signatures to ML-DSA and key establishment to ML-KEM where supported, or use symmetric AES-256 for encryption at rest",
                ))
            } else if v == "aes256-gcm96" {
                Some((
                    "Vault transit aes256-gcm96",
                    Grade::Pq,
                    "AES-256-GCM symmetric key; source/config only; verify key custody and rotation",
                ))
            } else if v == "aes128-gcm96" {
                Some((
                    "Vault transit aes128-gcm96",
                    Grade::Partial,
                    "128-bit symmetric key gives ~64-bit quantum security under Grover; prefer aes256-gcm96",
                ))
            } else {
                None
            };
            if let Some((label, grade, detail)) = hit {
                return Some(use_of(rel, line, label, grade, detail));
            }
            if !v.is_empty() && (key == "key_type" || key == "keytype") && v == "oct" {
                return Some(use_of(
                    rel,
                    line,
                    "symmetric oct key",
                    Grade::Info,
                    "symmetric key type; verify the key size is 256-bit and the key custody/rotation",
                ));
            }
        }
    }
    if has_any(
        l,
        &[
            "enable_key_rotation",
            "enablekeyrotation",
            "rotationenabled",
            "key_rotation_enabled",
        ],
    ) && (bool_after(l, "rotation") == Some(false)
        || bool_after(l, "enable_key_rotation") == Some(false)
        || bool_after(l, "enablekeyrotation") == Some(false)
        || bool_after(l, "rotationenabled") == Some(false))
    {
        return Some(use_of(
            rel,
            line,
            "KMS key rotation disabled",
            Grade::Info,
            "key rotation is disabled in config; consider enabling rotation for crypto agility and limiting key lifetime",
        ));
    }

    let references: [(&str, &str, &str); 22] = [
        ("aws-sdk/client-kms", "AWS KMS reference", "key custody reference; key spec and custody are not visible in source"),
        ("kmsclient", "AWS KMS reference", "key custody reference; key spec and custody are not visible in source"),
        ("kms.client", "AWS KMS reference", "key custody reference; key spec and custody are not visible in source"),
        ("kms_client", "AWS KMS reference", "key custody reference; key spec and custody are not visible in source"),
        ("boto3.client('kms", "AWS KMS reference", "key custody reference; key spec and custody are not visible in source"),
        ("boto3.client(\"kms", "AWS KMS reference", "key custody reference; key spec and custody are not visible in source"),
        ("google-cloud-kms", "Google Cloud KMS reference", "key custody reference; key spec and custody are not visible in source"),
        ("cloudkms", "Google Cloud KMS reference", "key custody reference; key spec and custody are not visible in source"),
        ("keyvault", "Azure Key Vault reference", "key custody reference; key type/size and custody are not visible in source"),
        ("key_vault", "Azure Key Vault reference", "key custody reference; key type/size and custody are not visible in source"),
        ("azure.security.keyvault", "Azure Key Vault reference", "key custody reference; key type/size and custody are not visible in source"),
        ("transit/encrypt", "HashiCorp Vault transit reference", "key custody reference; key type and custody are not visible in source"),
        ("transit/decrypt", "HashiCorp Vault transit reference", "key custody reference; key type and custody are not visible in source"),
        ("transit/keys", "HashiCorp Vault transit reference", "key custody reference; key type and custody are not visible in source"),
        ("vaulttransit", "HashiCorp Vault transit reference", "key custody reference; key type and custody are not visible in source"),
        ("pkcs11", "PKCS#11/HSM reference", "HSM/PKCS#11 custody reference; key types and custody controls are not verified"),
        ("sunpkcs11", "PKCS#11/HSM reference", "HSM/PKCS#11 custody reference; key types and custody controls are not verified"),
        ("cloudhsm", "Cloud HSM reference", "HSM custody reference; key types and custody controls are not verified"),
        ("yubihsm", "YubiHSM reference", "HSM custody reference; key types and custody controls are not verified"),
        ("softhsm", "SoftHSM reference", "HSM custody reference; key types and custody controls are not verified"),
        ("secretsmanager", "secret store reference", "secret store reference; secret/key custody and rotation are not verified"),
        ("keytool", "Java keystore tooling reference", "keystore reference; algorithms and custody are not verified; inspect with keytool without exposing passwords"),
    ];
    for (needle, label, detail) in references {
        if l.contains(needle) {
            return Some(use_of(rel, line, label, Grade::Info, detail));
        }
    }
    if has_word(l, "hsm") {
        return Some(use_of(
            rel,
            line,
            "HSM reference",
            Grade::Info,
            "HSM custody reference; key types and custody controls are not verified",
        ));
    }
    if l.contains("keystore.getinstance")
        || l.contains("pkcs12")
        || l.contains("x509keystore")
        || l.contains("jceks")
        || l.contains("bcfks")
    {
        return Some(use_of(
            rel,
            line,
            "Java keystore/PKCS#12 reference",
            Grade::Info,
            "keystore reference; key algorithms and custody are not verified; inspect with keytool/openssl pkcs12 without exposing passwords",
        ));
    }
    if l.contains("sealedsecret") || l.contains("vault kv") || l.contains("secretmanager") {
        return Some(use_of(
            rel,
            line,
            "secret store reference",
            Grade::Info,
            "secret store reference; secret/key custody and rotation are not verified",
        ));
    }
    None
}

fn aggregate(uses: &[Use]) -> Status {
    let count = |g: Grade| uses.iter().filter(|u| u.grade == g).count();
    let pq = count(Grade::Pq);
    let partial = count(Grade::Partial);
    let not_pq = count(Grade::NotPq);
    if pq == 0 && partial == 0 && not_pq == 0 {
        Status::Info
    } else if pq > 0 && partial == 0 && not_pq == 0 {
        Status::Pq
    } else if pq == 0 && partial == 0 && not_pq > 0 {
        Status::NotPq
    } else {
        Status::Partial
    }
}

fn summary(uses: &[Use]) -> String {
    let mut groups: BTreeMap<String, usize> = BTreeMap::new();
    for u in uses {
        *groups
            .entry(format!("{} ({})", u.label, u.grade.id()))
            .or_default() += 1;
    }
    groups
        .into_iter()
        .map(|(label, n)| {
            if n == 1 {
                label
            } else {
                format!("{n} {label}")
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn sorted(mut uses: Vec<Use>) -> Vec<Use> {
    uses.sort_by(|a, b| a.path.cmp(&b.path).then(a.line.cmp(&b.line)));
    uses
}

pub(crate) fn data_at_rest_row(inv: &Inventory) -> Option<Finding> {
    if inv.symmetric.is_empty() {
        return None;
    }
    let uses = sorted(inv.symmetric.clone());
    let status = aggregate(&uses);
    let caveat = "Static source/config inventory only: key length and mode come from code/config; key generation, rotation, custody and deployed storage encryption are not verified.";
    let lead = match status {
        Status::Pq => format!(
            "{} data-at-rest encryption reference(s): {}. 256-bit symmetric keys are PQ-ready against Grover; source evidence only.",
            uses.len(),
            summary(&uses)
        ),
        Status::Partial => format!(
            "{} data-at-rest encryption reference(s): {}. Mixed or 128/192-bit symmetric encryption; prefer AES-256/ChaCha20-Poly1305 and verify key custody.",
            uses.len(),
            summary(&uses)
        ),
        Status::NotPq => format!(
            "{} data-at-rest encryption reference(s): {}. Weak mode/cipher or disabled storage encryption; not PQ ready.",
            uses.len(),
            summary(&uses)
        ),
        _ => format!(
            "{} data-at-rest reference(s): {}. Encryption is referenced but the algorithm/key strength is not visible.",
            uses.len(),
            summary(&uses)
        ),
    };
    let detail = format!("{lead} {caveat}");
    let items: Vec<Item> = uses
        .iter()
        .take(MAX_ITEMS)
        .map(|u| Item {
            name: u.name(),
            status: Some(u.grade.status()),
            detail: format!("{} — {}", u.label, u.detail),
        })
        .collect();
    let fix = remedy(
        "Data at rest is protected by symmetric encryption; 256-bit AES/ChaCha20 keys are PQ-ready against Grover, while weak modes/ciphers, 128-bit keys or disabled storage encryption are not.",
        vec![
            step("Review each at-rest encryption reference; use AES-256-GCM/ChaCha20-Poly1305 (or AES-256-CBC with a MAC) with 32-byte keys. Replace AES-128/192 with 256-bit keys and retire DES/3DES/RC4/Blowfish and ECB mode."),
            step("For cloud/IaC storage (S3, EBS, RDS, DynamoDB, disks, Kubernetes secrets), enable encryption with AES-256 or a KMS key whose spec is symmetric AES-256 or PQ-capable. Explicitly disabled encryption must be turned on."),
            step("Plan key rotation and data re-encryption before changing a cipher; this command cannot generate or manage keys."),
            step("Verify the deployed database/disk/object storage and KMS/HSM key specs with provider tooling and your cloud console; source/config does not prove what is enabled at runtime."),
            code(
                "Re-scan the source after changes:",
                "pq-doctor code . --fix",
            ),
        ],
        "pq-doctor code . --strict",
    );
    let mut f = Finding::new("Data at rest encryption", status, detail)
        .with_check("code-data-at-rest")
        .with_items(items);
    if status != Status::Pq {
        f.fix = Some(fix);
    }
    Some(f)
}

pub(crate) fn key_custody_row(inv: &Inventory) -> Option<Finding> {
    if inv.custody.is_empty() {
        return None;
    }
    let uses = sorted(inv.custody.clone());
    let status = aggregate(&uses);
    let keystores = if inv.keystore_files > 0 {
        format!(
            " {} keystore/truststore file(s) inventoried by path only and never opened.",
            inv.keystore_files
        )
    } else {
        String::new()
    };
    let caveat = "Static source/config inventory only: provider key specs, key custody, rotation and keystore contents are not verified; code-signing/notarization references are inventoried separately by code-signing.";
    let lead = format!(
        "{} key-custody reference(s): {}.{keystores}",
        uses.len(),
        summary(&uses)
    );
    let detail = format!("{lead} {caveat}");
    let items: Vec<Item> = uses
        .iter()
        .take(MAX_ITEMS)
        .map(|u| Item {
            name: u.name(),
            status: Some(u.grade.status()),
            detail: format!("{} — {}", u.label, u.detail),
        })
        .collect();
    let fix = remedy(
        "Key custody (KMS, HSM, Vault, PKCS#11 and keystores) determines which algorithms and key lifetimes protect data and identity; classical asymmetric KMS/HSM keys are not PQ ready, and keystores are not inspected by this command.",
        vec![
            step("Inventory each KMS/HSM/Vault key spec and keystore; replace classical RSA/ECDSA/Ed25519 keys with ML-DSA/ML-KEM where the provider supports them, or use symmetric AES-256 keys for encryption at rest."),
            step("Open keystores with their provider tooling (for example keytool -list -v or openssl pkcs12 -info) and verify the algorithms, key sizes and trust anchors without exposing passwords."),
            step("Enable key rotation and least-privilege custody/access policies; keep private keys and HSM/KMS credentials out of source."),
            step("Verify provider key specs and custody controls in the cloud/HSM console; source/config does not prove the deployed key material."),
            code("Re-scan the source after changes:", "pq-doctor code . --fix"),
        ],
        "pq-doctor code . --strict",
    );
    let mut f = Finding::new("Key custody (KMS/HSM/keystores)", status, detail)
        .with_check("code-key-custody")
        .with_items(items);
    if status != Status::Pq {
        f.fix = Some(fix);
    }
    Some(f)
}

fn remedy(summary: &str, steps: Vec<Step>, verify: &str) -> Remedy {
    Remedy {
        summary: summary.to_string(),
        steps,
        verify: Some(verify.to_string()),
    }
}

fn step(text: impl Into<String>) -> Step {
    Step {
        text: text.into(),
        code: None,
    }
}

fn code(text: impl Into<String>, code: impl Into<String>) -> Step {
    Step {
        text: text.into(),
        code: Some(code.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(rel: &str, body: &str) -> Inventory {
        let mut inv = Inventory::default();
        scan_file(rel, body, &rel.to_ascii_lowercase(), &mut inv);
        inv
    }

    #[test]
    fn grades_symmetric_ciphers_and_configs() {
        let inv = scan(
            "src/crypto.js",
            "const c = crypto.createCipheriv('aes-256-gcm', key, iv);\nconst d = crypto.createCipheriv('aes-128-cbc', key, iv);\nconst e = crypto.createCipheriv('aes-256-ecb', key, iv);\n",
        );
        assert_eq!(inv.symmetric.len(), 3, "{:?}", inv.symmetric);
        assert_eq!(inv.symmetric[0].grade, Grade::Pq);
        assert_eq!(inv.symmetric[0].label, "AES-256-GCM");
        assert_eq!(inv.symmetric[1].grade, Grade::Partial);
        assert_eq!(inv.symmetric[2].grade, Grade::NotPq);
        assert_eq!(data_at_rest_row(&inv).unwrap().status, Status::Partial);

        let inv = scan(
            "src/legacy.rb",
            "cipher = OpenSSL::Cipher.new('des-ede3-cbc')\ncipher.encrypt\n",
        );
        assert_eq!(data_at_rest_row(&inv).unwrap().status, Status::NotPq);

        let inv = scan(
            "config/app.php",
            "<?php return ['cipher' => env('APP_CIPHER', 'AES-128-CBC')];\n",
        );
        assert_eq!(inv.symmetric.len(), 1);
        assert_eq!(inv.symmetric[0].grade, Grade::Partial);

        let inv = scan(
            "app/crypto.py",
            "from cryptography.fernet import Fernet\ntoken = Fernet(key).encrypt(data)\n",
        );
        assert_eq!(inv.symmetric[0].grade, Grade::Partial);
        assert!(inv.symmetric[0].label.contains("Fernet"));
    }

    #[test]
    fn ignores_comments_and_detects_at_rest_config() {
        let inv = scan(
            "config.php",
            "<?php\n// cipher => 'AES-128-CBC'\n/* openssl_encrypt('aes-128-cbc', ...) */\n",
        );
        assert!(inv.symmetric.is_empty(), "{:?}", inv.symmetric);

        let inv = scan(
            "infra/main.tf",
            "resource \"aws_db_instance\" \"db\" {\n  storage_encrypted = false\n}\nresource \"aws_s3_bucket\" \"b\" {\n  server_side_encryption_configuration {\n    rule {\n      apply_server_side_encryption_by_default {\n        sse_algorithm = \"AES256\"\n      }\n    }\n  }\n}\n",
        );
        assert_eq!(inv.symmetric.len(), 2, "{:?}", inv.symmetric);
        assert_eq!(inv.symmetric[0].grade, Grade::NotPq);
        assert_eq!(inv.symmetric[1].grade, Grade::Pq);
        assert_eq!(data_at_rest_row(&inv).unwrap().status, Status::Partial);

        let inv = scan(
            "k8s/encryption-config.yaml",
            "kind: EncryptionConfiguration\nresources:\n  - providers:\n    - aescbc:\n        keys: []\n    - identity: {}\n",
        );
        assert!(inv.symmetric.iter().any(|u| u.label.contains("AES-CBC")));
        assert!(inv.symmetric.iter().any(|u| u.grade == Grade::NotPq));
    }

    #[test]
    fn detects_kms_specs_custody_and_keystore_files() {
        let inv = scan(
            "infra/kms.tf",
            "resource \"aws_kms_key\" \"pq\" {\n  key_spec = \"ML_DSA_65\"\n}\nresource \"aws_kms_key\" \"classic\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\nresource \"aws_kms_key\" \"sym\" {\n  key_spec = \"SYMMETRIC_DEFAULT\"\n}\n",
        );
        assert_eq!(inv.custody.len(), 3, "{:?}", inv.custody);
        assert_eq!(inv.custody[0].grade, Grade::Pq);
        assert_eq!(inv.custody[1].grade, Grade::NotPq);
        assert_eq!(inv.custody[2].grade, Grade::Pq);
        assert_eq!(key_custody_row(&inv).unwrap().status, Status::Partial);

        let inv = scan("src/app.py", "import boto3\nkms = boto3.client('kms')\n");
        assert_eq!(inv.custody.len(), 1);
        assert_eq!(inv.custody[0].grade, Grade::Info);
        assert_eq!(key_custody_row(&inv).unwrap().status, Status::Info);

        let mut inv = Inventory::default();
        assert!(is_keystore_file("certs/prod.p12"));
        inv.keystore_file("certs/Prod.P12");
        assert_eq!(inv.keystore_files, 1);
        assert_eq!(inv.custody.len(), 1);
        assert_eq!(inv.custody[0].line, 0);
    }

    #[test]
    fn does_not_treat_openssl_key_type_as_kms_spec() {
        let inv = scan(
            "app/GenerateKeys.php",
            "<?php\n$r = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);\n",
        );
        assert!(inv.custody.is_empty(), "{:?}", inv.custody);
    }

    #[test]
    fn no_unknown_statuses_from_source_rows() {
        let inv = scan("src/x.py", "x = 'AES/GCM/NoPadding'\n");
        if let Some(f) = data_at_rest_row(&inv) {
            assert_ne!(f.status, Status::Unknown);
        }
        let inv = scan("src/x.tf", "key_spec = \"UNKNOWN_SPEC\"\n");
        if let Some(f) = key_custody_row(&inv) {
            assert_ne!(f.status, Status::Unknown);
        }
    }
}
