//! Code-signing and notarization inventory for `pq-doctor code`.
//!
//! Source/config evidence only: signing commands, tooling and signing-key
//! configuration. It never runs a signing tool, opens a private key or
//! certificate, contacts a notarization/signing service or verifies a signed
//! artifact.

use crate::code::{strip_hash_comment, strip_line_comment};
use crate::code_data::Grade;
use crate::heal::{Remedy, Step};
use crate::report::{Finding, Item, Status};

const MAX_ITEMS: usize = 100;
const MAX_USES: usize = 300;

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
    pub uses: Vec<Use>,
    pub files_scanned: usize,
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

/// Grade an explicit signing-key or signature algorithm name found in config.
fn classify_algorithm(s: &str) -> Grade {
    let l = s.to_ascii_lowercase();
    if [
        "ml-dsa", "ml_dsa", "mldsa", "slh-dsa", "slh_dsa", "slhdsa", "fips204", "fips205",
    ]
    .iter()
    .any(|t| l.contains(t))
    {
        return Grade::Pq;
    }
    if [
        "rsa",
        "ecdsa",
        "eddsa",
        "ed25519",
        "ed448",
        "dsa",
        "p-256",
        "p-384",
        "p-521",
        "secp256",
        "secp384",
        "prime256v1",
    ]
    .iter()
    .any(|t| l.contains(t))
        || has_word(&l, "ec")
    {
        return Grade::NotPq;
    }
    Grade::Info
}

fn gradle_file(lower_path: &str) -> bool {
    let name = lower_path.rsplit('/').next().unwrap_or(lower_path);
    name.ends_with(".gradle")
        || name.ends_with(".gradle.kts")
        || name == "build.gradle"
        || name == "build.gradle.kts"
}

/// Explicit algorithm settings in signing configuration, when the line (or
/// nearby config) is a signing context.
fn explicit_config(
    l: &str,
    context: &str,
    lower_path: &str,
) -> Option<(&'static str, Grade, String)> {
    let signing_context = gradle_file(lower_path)
        || l.contains("signing")
        || context.contains("signingconfig")
        || context.contains("storefile")
        || context.contains("keyalias")
        || context.contains("jarsigner")
        || context.contains("apksigner")
        || context.contains("gpg")
        || lower_path.contains("gpg")
        || lower_path.contains("signing");
    let key_algo = l.contains("keyalgorithm")
        || l.contains("key_algorithm")
        || l.contains("key-algorithm")
        || l.contains("keyalgo");
    if key_algo && signing_context {
        let grade = classify_algorithm(l);
        let detail = match grade {
            Grade::Pq => "explicit post-quantum signing key algorithm in code-signing configuration; source/config evidence only — verify the actual key/certificate and signed artifact",
            Grade::NotPq => "explicit classical signing key algorithm (RSA/EC/DSA/EdDSA) in code-signing configuration; classical code-signing keys are not PQ ready",
            Grade::Info => "signing key algorithm setting; the algorithm value is not recognized in source",
            Grade::Partial => unreachable!(),
        };
        return Some(("signing key algorithm", grade, detail.to_string()));
    }
    let sig_algo = l.contains("sigalg")
        || l.contains("sig_alg")
        || l.contains("signingalgorithm")
        || l.contains("signing_algorithm")
        || l.contains("signing-algorithm");
    if sig_algo {
        let grade = classify_algorithm(l);
        let detail = match grade {
            Grade::Pq => "explicit post-quantum signing signature algorithm in code-signing configuration; source/config evidence only",
            Grade::NotPq => "explicit classical signing signature algorithm (RSA/ECDSA/EdDSA/DSA) in code-signing configuration; not PQ ready",
            Grade::Info => "signing signature algorithm setting; the key algorithm is not visible in source",
            Grade::Partial => unreachable!(),
        };
        return Some(("signing signature algorithm", grade, detail.to_string()));
    }
    let gpg_key_type = l.contains("default-new-key-algo")
        || l.contains("key-type")
        || l.contains("key_type")
        || l.contains("keytype");
    if gpg_key_type && (l.contains("gpg") || lower_path.contains("gpg")) {
        let grade = classify_algorithm(l);
        let detail = match grade {
            Grade::Pq => "explicit post-quantum GPG/OpenPGP key algorithm; source/config evidence only — verify the actual key",
            Grade::NotPq => "explicit classical GPG/OpenPGP key algorithm (RSA/ECDSA/EdDSA); not PQ ready",
            Grade::Info => "GPG/OpenPGP key algorithm setting; the algorithm value is not recognized in source",
            Grade::Partial => unreachable!(),
        };
        return Some(("GPG signing key algorithm", grade, detail.to_string()));
    }
    None
}

fn tool_hit(l: &str, lower_path: &str) -> Option<(&'static str, Grade, String)> {
    let info = |label, detail: &str| Some((label, Grade::Info, detail.to_string()));

    if has_word(l, "codesign")
        && (l.contains("--sign")
            || l.contains(" -s")
            || l.contains("--deep")
            || l.contains("--force"))
    {
        return info(
            "Apple codesign",
            "Apple code-signing command; the signing identity/certificate algorithm is not visible in source (Developer ID certificates are classical ECDSA/RSA — verify with `security find-identity -v -p codesigning` and `pq-doctor keys`)",
        );
    }
    if l.contains("notarytool")
        || (has_word(l, "altool") && l.contains("notar"))
        || (has_word(l, "stapler") && l.contains("staple"))
    {
        return info(
            "Apple notarization",
            "Apple notarization/stapling step; notarization uses Apple's service and does not replace the code-signing certificate's key algorithm",
        );
    }
    if (has_word(l, "signtool") || l.contains("signtool.exe")) && has_word(l, "sign") {
        return info(
            "Windows Authenticode signing (signtool)",
            "Windows Authenticode signing command; the signing certificate/key algorithm is not visible in source (inspect the .pfx/.cer with `pq-doctor keys`)",
        );
    }
    if (has_word(l, "osslsigncode") && has_word(l, "sign"))
        || (has_word(l, "pesign") && (has_word(l, "sign") || l.contains(" -s")))
    {
        return info(
            "Authenticode signing (osslsigncode/pesign)",
            "Windows Authenticode signing tool; the signing certificate/key algorithm is not visible in source (inspect the certificate with `pq-doctor keys`)",
        );
    }
    if has_word(l, "apksigner") && has_word(l, "sign") {
        return info(
            "Android apksigner",
            "Android APK signing command; the signing key algorithm is in the keystore, not in source (RSA/EC/DSA signing keys are classical; inspect the keystore with `pq-doctor keys`)",
        );
    }
    if has_word(l, "jarsigner") || l.contains("maven-jarsigner-plugin") || l.contains("signjar") {
        return info(
            "Java jarsigner",
            "Java jarsigner command/plugin; the signing key/certificate algorithm is not visible in source (RSA/ECDSA/EdDSA signature algorithms are classical; inspect the certificate with `pq-doctor keys`)",
        );
    }
    if (has_word(l, "gpg") || has_word(l, "gpg2"))
        && (l.contains("--detach-sign")
            || l.contains("--clearsign")
            || l.contains("--sign")
            || l.contains("--gen-key")
            || l.contains("--full-generate-key"))
    {
        return info(
            "GPG/OpenPGP signing",
            "GPG/OpenPGP signing or key generation; the key algorithm is not visible in source (RSA/ECDSA/Ed25519 keys are classical; inspect with `gpg --list-keys --with-colons`)",
        );
    }
    if has_word(l, "ssh-keygen") && (l.contains("-y sign") || l.contains(" -y ")) {
        return info(
            "SSH signature (ssh-keygen -Y sign)",
            "SSH signature command; the key type is in the key file (rsa-sha2/ecdsa/ssh-ed25519 keys are classical; inspect with `pq-doctor keys`)",
        );
    }
    if l.contains("cosign sign")
        || l.contains("cosign attest")
        || l.contains("cosign upload")
        || l.contains("notation sign")
    {
        return info(
            "Container/artifact signing (cosign/notation)",
            "Container/artifact signing command; keyless defaults use a classical ECDSA identity (inferred) unless a key/KMS with another algorithm is configured — verify the signing key",
        );
    }
    if has_word(l, "openssl")
        && (l.contains("dgst") || l.contains("pkeyutl"))
        && (l.contains("-sign") || has_word(l, "sign"))
    {
        return info(
            "OpenSSL detached signing",
            "OpenSSL detached-signing command; the key algorithm is not visible in source (inspect the key/certificate with `pq-doctor keys`)",
        );
    }
    if has_word(l, "minisign")
        || has_word(l, "signify")
        || has_word(l, "rpmsign")
        || (has_word(l, "rpm") && l.contains("--addsign"))
        || has_word(l, "debsign")
        || l.contains("dpkg-sig")
        || has_word(l, "debsigs")
    {
        return info(
            "Package signing",
            "Package/detached signing tool; the signing key algorithm is not visible in source (inspect the GPG/RPM/DEB signing key and policy)",
        );
    }
    if lower_path.contains("electron-builder")
        && (l.contains("identity")
            || l.contains("certificatefile")
            || l.contains("notarize")
            || l.contains("signinghashalgorithms"))
    {
        return info(
            "Electron Builder signing config",
            "Electron Builder code-signing/notarization config; the certificate/identity algorithm is not visible here (inspect with `pq-doctor keys`)",
        );
    }
    if lower_path.contains("tauri.conf")
        && (l.contains("signingidentity") || l.contains("certificatethumbprint"))
    {
        return info(
            "Tauri signing config",
            "Tauri code-signing config; the certificate/identity algorithm is not visible here (inspect with `pq-doctor keys`)",
        );
    }
    if l.contains("code_sign_identity")
        || l.contains("code_signing_identity")
        || l.contains("codesign_identity")
    {
        return info(
            "Apple Xcode code-signing setting",
            "Apple Xcode code-signing setting; the signing identity/certificate algorithm is not visible here (inspect with `security find-identity` and `pq-doctor keys`)",
        );
    }
    if gradle_file(lower_path) && l.contains("signingconfigs") {
        return info(
            "Android/Gradle signing configuration",
            "Android/Gradle signing configuration; the signing key algorithm is in the keystore/certificate (RSA/EC/DSA are classical; inspect with `pq-doctor keys`)",
        );
    }
    None
}

/// Scan one source/config file for code-signing and notarization references.
pub(crate) fn scan_file(rel: &str, text: &str, lower_path: &str, inv: &mut Inventory) {
    if inv.files_scanned >= 20_000 || inv.uses.len() >= MAX_USES {
        return;
    }
    inv.files_scanned += 1;
    let hash_style = lower_path.ends_with(".py")
        || lower_path.ends_with(".rb")
        || lower_path.ends_with(".rake")
        || lower_path.ends_with(".sh")
        || lower_path.ends_with(".bash")
        || lower_path.ends_with(".tf")
        || lower_path.ends_with(".tf.json")
        || lower_path.ends_with(".yaml")
        || lower_path.ends_with(".yml")
        || lower_path.ends_with(".properties")
        || lower_path.ends_with(".toml");
    let php = lower_path.ends_with(".php")
        || lower_path.ends_with(".phtml")
        || lower_path.ends_with(".inc");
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
    for (i, line) in lines.iter().enumerate() {
        if inv.uses.len() >= MAX_USES {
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
        let prev: String = lines
            .iter()
            .skip(i.saturating_sub(4))
            .take(4.min(i))
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        let next: String = lines
            .iter()
            .skip(i)
            .take(5)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        let context = format!("{prev} {l} {next}");
        if let Some((label, grade, detail)) =
            explicit_config(&l, &context, lower_path).or_else(|| tool_hit(&l, lower_path))
        {
            inv.uses.push(Use {
                path: rel.to_string(),
                line: i + 1,
                label: label.to_string(),
                grade,
                detail,
            });
        }
    }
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
    let mut groups: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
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

pub(crate) fn code_signing_row(inv: &Inventory) -> Option<Finding> {
    if inv.uses.is_empty() {
        return None;
    }
    let mut uses = inv.uses.clone();
    uses.sort_by(|a, b| a.path.cmp(&b.path).then(a.line.cmp(&b.line)));
    let status = aggregate(&uses);
    let lead = match status {
        Status::Pq => format!(
            "{} code-signing/notarization reference(s): {}. Explicit post-quantum signing algorithm(s) found; source/config evidence only.",
            uses.len(),
            summary(&uses)
        ),
        Status::Partial => format!(
            "{} code-signing/notarization reference(s): {}. Mixed post-quantum and classical signing configuration; finish migrating every signing key and path.",
            uses.len(),
            summary(&uses)
        ),
        Status::NotPq => format!(
            "{} code-signing/notarization reference(s): {}. Explicit classical signing key/signature configuration; not PQ ready.",
            uses.len(),
            summary(&uses)
        ),
        _ => format!(
            "{} code-signing/notarization reference(s): {}. Signing/notarization tooling is referenced but the signing key algorithm is not visible in source.",
            uses.len(),
            summary(&uses)
        ),
    };
    let caveat = "Static source/config inventory only: signing keys, certificates, HSM/KMS custody, notarization services and signed artifacts are not verified; inspect certificates and key files with `pq-doctor keys`.";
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
        "Code-signing and notarization authenticate software updates and artifacts with public-key signatures; classical RSA/ECDSA/EdDSA/Ed25519 signing keys are not PQ ready.",
        vec![
            step("Inventory every code-signing/notarization path (macOS codesign/notarization, Windows Authenticode, Android APK, Java JAR, container/artifact cosign/notation, GPG/package signing) and its signing key/certificate algorithm."),
            step("Migrate signing keys and certificates to ML-DSA/SLH-DSA where the platform and tooling support them; dual-sign during migration so old verifiers keep working."),
            step("Keep signing private keys in an HSM/KMS or protected key store with rotation and least-privilege access; never put signing keys or passwords in source."),
            step("Verify the actual certificate/key algorithms with `pq-doctor keys` and the signed artifact with the platform verifier (codesign -dvvv, signtool verify, apksigner verify --print-certs, jarsigner -verify -verbose -certs, cosign verify, gpg --verify)."),
            code("Re-scan the source after changes:", "pq-doctor code . --fix"),
        ],
        "pq-doctor code . --strict",
    );
    let mut f = Finding::new("Code signing and notarization", status, detail)
        .with_check("code-signing")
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

    fn inv(rel: &str, text: &str) -> Inventory {
        let mut i = Inventory::default();
        scan_file(rel, text, &rel.to_ascii_lowercase(), &mut i);
        i
    }

    #[test]
    fn classifies_signing_algorithms_and_tools() {
        assert_eq!(classify_algorithm("keyAlgorithm = \"RSA\""), Grade::NotPq);
        assert_eq!(classify_algorithm("keyAlgorithm = \"EC\""), Grade::NotPq);
        assert_eq!(
            classify_algorithm("keyAlgorithm = \"ML-DSA-65\""),
            Grade::Pq
        );
        assert_eq!(classify_algorithm("SHA256withECDSA"), Grade::NotPq);
        assert_eq!(classify_algorithm("Ed25519"), Grade::NotPq);
        assert_eq!(classify_algorithm("something-else"), Grade::Info);

        let i = inv(
            "scripts/release.sh",
            "#!/bin/sh\n# codesign --sign ignored comment\ncodesign --force --deep --sign \"$IDENTITY\" app.app\nxcrun notarytool submit app.zip\nsigntool sign /fd sha256 /f cert.pfx app.exe\n",
        );
        assert_eq!(i.uses.len(), 3, "{:?}", i.uses);
        assert!(i.uses.iter().all(|u| u.grade == Grade::Info));

        let i = inv(
            "build.gradle.kts",
            "android {\n  signingConfigs {\n    create(\"release\") {\n      storeFile = file(\"release.jks\")\n      keyAlias = \"release\"\n      keyAlgorithm = \"RSA\"\n    }\n  }\n}\n",
        );
        assert!(i
            .uses
            .iter()
            .any(|u| u.grade == Grade::NotPq && u.label == "signing key algorithm"));
        let row = code_signing_row(&i).unwrap();
        assert_eq!(row.status, Status::NotPq);
        assert!(
            row.detail.contains("classical signing key"),
            "{}",
            row.detail
        );

        let i = inv(
            "build.gradle",
            "signingConfigs { keyAlgorithm = \"ML-DSA-65\" }\n",
        );
        assert_eq!(code_signing_row(&i).unwrap().status, Status::Pq);

        let i = inv(
            "scripts/sign.sh",
            "jarsigner -sigalg SHA256withRSA app.jar key\n",
        );
        assert_eq!(code_signing_row(&i).unwrap().status, Status::NotPq);

        let i = inv(
            "scripts/sign.sh",
            "gpg --batch --yes --detach-sign app.tar.gz\n",
        );
        assert_eq!(code_signing_row(&i).unwrap().status, Status::Info);
        let i = inv("gpg.conf", "Key-Type: RSA\n");
        assert_eq!(code_signing_row(&i).unwrap().status, Status::NotPq);

        let i = inv(
            "scripts/sign.sh",
            "cosign sign --key awskms:///key ghcr.io/a/b:1\n",
        );
        assert_eq!(code_signing_row(&i).unwrap().status, Status::Info);

        // Comments are ignored.
        let i = inv("app.py", "# codesign --sign app\nvalid = True\n");
        assert!(i.uses.is_empty());
    }
}
