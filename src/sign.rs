//! Signed reports: `--sign-key`, `pq-doctor verify-report`, and `merge`
//! signature status.
//!
//! A report is signed over its canonical JSON: the top-level `signature`
//! field is removed, object keys are sorted, and the JSON is serialized
//! compactly (no whitespace) as UTF-8. Ed25519 signs it, and an optional
//! ML-DSA-65 co-signature signs the same bytes. The signature metadata is
//! stored in a top-level `signature` field, which older readers ignore.

use std::io::Read as _;
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use aws_lc_rs::signature::{
    Ed25519KeyPair, KeyPair as _, PqdsaKeyPair, UnparsedPublicKey, ED25519, ML_DSA_65,
    ML_DSA_65_SIGNING,
};
use base64::Engine as _;
use serde::Serialize;
use serde_json::Value;

use crate::{ui, verify};

pub const FORMAT: &str = "pq-doctor-report-signature/2";
const ED25519_NAME: &str = "Ed25519";
const ML_DSA_65_NAME: &str = "ML-DSA-65";
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// A compact signature status for a fleet asset (`merge`).
#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    /// `verified`, `unsigned` or `invalid`.
    pub status: &'static str,
    /// The signer's fingerprint when a signature metadata block names one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    /// Whether a verified ML-DSA-65 co-signature is present.
    pub pq: bool,
}

impl Summary {
    pub fn unsigned() -> Summary {
        Summary {
            status: "unsigned",
            signer: None,
            pq: false,
        }
    }

    pub fn label(&self) -> &'static str {
        match (self.status, self.pq) {
            ("verified", true) => "verified+pq",
            ("verified", false) => "verified",
            ("invalid", _) => "invalid",
            _ => "unsigned",
        }
    }

    fn from_verdict(v: &Verdict) -> Summary {
        let status = if !v.signed {
            "unsigned"
        } else if v.verified {
            "verified"
        } else {
            "invalid"
        };
        Summary {
            status,
            signer: v.signer.as_ref().map(|s| s.fingerprint.clone()),
            pq: v
                .pq_cosignature
                .as_ref()
                .is_some_and(|c| c.verified && v.verified),
        }
    }
}

#[derive(Debug, Default, Serialize)]
pub struct Verdict {
    pub verified: bool,
    pub signed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    pub signer: Option<Signer>,
    pub pq_cosignature: Option<PqCosignature>,
    pub problems: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Signer {
    pub algorithm: String,
    /// First 32 hex digits of the SHA-256 of the public key, in groups of 4.
    pub fingerprint: String,
    pub public_key: String,
    pub signature_verified: bool,
    /// `--key` was given (and the verdict says whether it matched).
    pub pinned: bool,
}

#[derive(Debug, Serialize)]
pub struct PqCosignature {
    pub algorithm: String,
    pub fingerprint: String,
    pub public_key: String,
    pub verified: bool,
}

/// Compact canonical JSON of a report, without its top-level `signature`.
/// Object keys are sorted and strings are JSON-escaped as UTF-8.
pub fn canonical(v: &Value) -> Result<Vec<u8>, String> {
    let Some(o) = v.as_object() else {
        return Err("not a JSON object".into());
    };
    let mut out = String::new();
    let mut keys: Vec<&String> = o.keys().filter(|k| k.as_str() != "signature").collect();
    keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    out.push('{');
    for (i, k) in keys.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&serde_json::to_string(k).map_err(|e| e.to_string())?);
        out.push(':');
        canonical_value(&o[*k], &mut out)?;
    }
    out.push('}');
    Ok(out.into_bytes())
}

fn canonical_value(v: &Value, out: &mut String) -> Result<(), String> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => {
            out.push_str(&serde_json::to_string(s).map_err(|e| e.to_string())?);
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical_value(x, out)?;
            }
            out.push(']');
        }
        Value::Object(o) => {
            out.push('{');
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).map_err(|e| e.to_string())?);
                out.push(':');
                canonical_value(&o[*k], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// The signature metadata that the Ed25519/ML-DSA-65 signatures authenticate
/// (everything in `signature` except the two signature values themselves).
fn signature_header(so: &serde_json::Map<String, Value>) -> Value {
    let mut header = serde_json::Map::new();
    for (k, v) in so {
        if k == "value" {
            continue;
        }
        if k == "pq" {
            if let Some(po) = v.as_object() {
                let mut pq = serde_json::Map::new();
                for (pk, pv) in po {
                    if pk != "value" {
                        pq.insert(pk.clone(), pv.clone());
                    }
                }
                header.insert(k.clone(), Value::Object(pq));
            } else {
                header.insert(k.clone(), v.clone());
            }
        } else {
            header.insert(k.clone(), v.clone());
        }
    }
    Value::Object(header)
}

/// What a signed report's signatures cover: canonical report JSON, then a
/// newline and the canonical signature metadata (format, keys, optional PQ
/// key metadata) without signature values. Binding the metadata prevents
/// swapping/stripping the PQ co-signature or its key.
fn signed_bytes(v: &Value, so: &serde_json::Map<String, Value>) -> Result<Vec<u8>, String> {
    let mut payload = canonical(v)?;
    let header = signature_header(so);
    let header_bytes = canonical(&header)?;
    payload.push(b'\n');
    payload.extend_from_slice(&header_bytes);
    Ok(payload)
}

fn norm_fp(s: &str) -> String {
    s.trim().replace(':', "").to_ascii_lowercase()
}

fn key_matches(expected: &str, public_key: &[u8], fp: &str) -> bool {
    let e = expected.trim();
    norm_fp(e) == norm_fp(fp) || B64.decode(e).is_ok_and(|k| k == public_key)
}

fn read_key(path: &Path) -> Result<Vec<u8>> {
    let file = std::fs::File::open(path).with_context(|| format!("reading {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("reading {}", path.display()))?;
    if !meta.is_file() {
        bail!("{}: private key must be a regular file", path.display());
    }
    let mut bytes = Vec::new();
    file.take((1 << 20) + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {}", path.display()))?;
    if bytes.len() > 1 << 20 {
        bail!("{}: private key file is over 1 MiB", path.display());
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Ok(bytes);
    };
    if !text.contains("-----BEGIN ") {
        return Ok(bytes);
    }
    let mut started = false;
    let mut ended = false;
    let mut b64 = String::new();
    for line in text.lines() {
        let l = line.trim();
        if l.starts_with("-----BEGIN ") {
            started = true;
            continue;
        }
        if l.starts_with("-----END ") {
            ended = true;
            break;
        }
        if started {
            b64.push_str(l);
        }
    }
    if !started || !ended {
        bail!("{}: incomplete PEM key block", path.display());
    }
    let b64: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
    B64.decode(b64)
        .map_err(|e| anyhow!("{}: bad PEM base64: {e}", path.display()))
}

fn load_ed25519(path: &Path) -> Result<Ed25519KeyPair> {
    let der = read_key(path)?;
    Ed25519KeyPair::from_pkcs8(&der).map_err(|_| {
        anyhow!(
            "{}: not an Ed25519 PKCS#8 private key (PEM or DER)",
            path.display()
        )
    })
}

fn load_pq(path: &Path) -> Result<PqdsaKeyPair> {
    let der = read_key(path)?;
    PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, &der).map_err(|_| {
        anyhow!(
            "{}: not an ML-DSA-65 PKCS#8 private key (PEM or DER)",
            path.display()
        )
    })
}

/// Keys for signing an evidence-pack manifest (`pq-doctor bundle`).
pub struct PackSigner {
    ed: Ed25519KeyPair,
    pq: Option<PqdsaKeyPair>,
}

impl PackSigner {
    pub fn load(key: &Path, pq_key: Option<&Path>) -> Result<Self> {
        let ed = load_ed25519(key)?;
        let pq = match pq_key {
            Some(p) => Some(load_pq(p)?),
            None => None,
        };
        Ok(PackSigner { ed, pq })
    }

    pub fn fingerprint(&self) -> String {
        verify::fingerprint(self.ed.public_key().as_ref())
    }

    pub fn pq_public_key(&self) -> Option<String> {
        self.pq
            .as_ref()
            .map(|pq| B64.encode(pq.public_key().as_ref()))
    }

    pub fn ed_public_key(&self) -> String {
        B64.encode(self.ed.public_key().as_ref())
    }

    pub fn pq_fingerprint(&self) -> Option<String> {
        self.pq
            .as_ref()
            .map(|pq| verify::fingerprint(pq.public_key().as_ref()))
    }

    /// A `signing` block for an endorsement/statement payload: Ed25519 and,
    /// when loaded, ML-DSA-65.
    pub fn signing_block(&self, payload: &[u8]) -> Result<Value> {
        let (ed_sig, pq_sig) = self.sign_bytes(payload)?;
        let mut signing = serde_json::json!({
            "algorithm": ED25519_NAME,
            "public_key": self.ed_public_key(),
            "fingerprint": self.fingerprint(),
            "value": ed_sig,
        });
        if let (Some(sig), Some(pk), Some(fp)) =
            (pq_sig, self.pq_public_key(), self.pq_fingerprint())
        {
            signing["pq"] = serde_json::json!({
                "algorithm": ML_DSA_65_NAME,
                "public_key": pk,
                "fingerprint": fp,
                "value": sig,
            });
        }
        Ok(signing)
    }

    /// The manifest's `signing` object: Ed25519 public key/fingerprint and,
    /// when given, the optional ML-DSA-65 public key.
    pub fn manifest_signing(&self) -> Value {
        let pk = self.ed.public_key();
        let mut signing = serde_json::json!({
            "algorithm": ED25519_NAME,
            "public_key": B64.encode(pk.as_ref()),
            "fingerprint": verify::fingerprint(pk.as_ref()),
        });
        if let Some(pq) = &self.pq {
            signing["pq"] = serde_json::json!({
                "algorithm": ML_DSA_65_NAME,
                "public_key": B64.encode(pq.public_key().as_ref()),
            });
        }
        signing
    }

    /// Sign bytes with Ed25519 and, when loaded, ML-DSA-65. Returns base64
    /// signatures.
    pub fn sign_bytes(&self, payload: &[u8]) -> Result<(String, Option<String>)> {
        let ed_sig = B64.encode(self.ed.sign(payload).as_ref());
        let pq_sig = match &self.pq {
            Some(pq) => {
                let mut buf = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
                let n = pq
                    .sign(payload, &mut buf)
                    .map_err(|_| anyhow!("signing with ML-DSA-65 failed"))?;
                buf.truncate(n);
                Some(B64.encode(&buf))
            }
            None => None,
        };
        Ok((ed_sig, pq_sig))
    }
}

/// What a generic `signing` block verified (assessor endorsements and
/// transparency statements). The Ed25519 signature is always required; an
/// ML-DSA-65 signature is required when `require_pq` is true.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SignatureCheck {
    pub algorithm: String,
    pub fingerprint: String,
    pub public_key: String,
    pub signature_verified: bool,
    pub pq_algorithm: Option<String>,
    pub pq_fingerprint: Option<String>,
    pub pq_public_key: Option<String>,
    pub pq_signature_verified: bool,
}

/// Check a `signing` block over `payload`, reporting every problem with
/// `label` as the prefix.
pub fn verify_signing_block(
    signing: &Value,
    payload: &[u8],
    label: &str,
    require_pq: bool,
    problems: &mut Vec<String>,
) -> SignatureCheck {
    let mut out = SignatureCheck::default();
    let Some(o) = signing.as_object() else {
        problems.push(format!("{label}: signing is not a JSON object"));
        return out;
    };
    let get = |key: &str| {
        o.get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    out.algorithm = get("algorithm").unwrap_or_default();
    if out.algorithm != ED25519_NAME {
        problems.push(if out.algorithm.is_empty() {
            format!("{label}: signing has no algorithm")
        } else {
            format!(
                "{label}: unsupported signing algorithm {:?} (expected {ED25519_NAME})",
                out.algorithm
            )
        });
    }
    out.public_key = get("public_key").unwrap_or_default();
    let pk = B64.decode(&out.public_key).ok();
    match pk.as_deref().filter(|k| k.len() == 32) {
        Some(pk) => {
            let fp = verify::fingerprint(pk);
            out.fingerprint = fp.clone();
            match get("fingerprint") {
                Some(declared) => {
                    if norm_fp(&declared) != norm_fp(&fp) {
                        problems.push(format!(
                            "{label}: signing.fingerprint {declared} is not the fingerprint of signing.public_key ({fp})"
                        ));
                    }
                }
                None => problems.push(format!("{label}: signing has no fingerprint")),
            }
            match get("value") {
                Some(value) => match B64.decode(&value) {
                    Ok(sig) => {
                        out.signature_verified = UnparsedPublicKey::new(&ED25519, pk)
                            .verify(payload, &sig)
                            .is_ok();
                        if !out.signature_verified {
                            problems.push(format!(
                                "{label}: the Ed25519 signature does not match: the document was changed after signing"
                            ));
                        }
                    }
                    Err(_) => problems.push(format!("{label}: signing.value is not base64")),
                },
                None => problems.push(format!("{label}: signing has no value")),
            }
        }
        None => problems.push(format!(
            "{label}: signing.public_key is not a 32-byte base64 Ed25519 key"
        )),
    }
    match o.get("pq").and_then(Value::as_object) {
        Some(pq) => {
            let get_pq = |key: &str| {
                pq.get(key)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            };
            out.pq_algorithm = get_pq("algorithm");
            out.pq_public_key = get_pq("public_key");
            if out.pq_algorithm.as_deref() != Some(ML_DSA_65_NAME) {
                problems.push(format!(
                    "{label}: unsupported post-quantum signing algorithm {:?} (expected {ML_DSA_65_NAME})",
                    out.pq_algorithm.as_deref().unwrap_or("<missing>")
                ));
            }
            match B64.decode(out.pq_public_key.as_deref().unwrap_or("")).ok() {
                Some(pk) => {
                    let fp = verify::fingerprint(&pk);
                    out.pq_fingerprint = Some(fp.clone());
                    match get_pq("fingerprint") {
                        Some(declared) => {
                            if norm_fp(&declared) != norm_fp(&fp) {
                                problems.push(format!(
                                    "{label}: signing.pq.fingerprint {declared} is not the fingerprint of signing.pq.public_key ({fp})"
                                ));
                            }
                        }
                        None => problems.push(format!("{label}: signing.pq has no fingerprint")),
                    }
                    match get_pq("value") {
                        Some(value) => match B64.decode(&value) {
                            Ok(sig) => {
                                out.pq_signature_verified = UnparsedPublicKey::new(&ML_DSA_65, &pk)
                                    .verify(payload, &sig)
                                    .is_ok();
                                if !out.pq_signature_verified {
                                    problems.push(format!(
                                        "{label}: the ML-DSA-65 signature does not match: the document was changed after signing, or the signature belongs to another key"
                                    ));
                                }
                            }
                            Err(_) => {
                                problems.push(format!("{label}: signing.pq.value is not base64"))
                            }
                        },
                        None => problems.push(format!("{label}: signing.pq has no value")),
                    }
                }
                None => problems.push(format!("{label}: signing.pq.public_key is not base64")),
            }
        }
        None if require_pq => problems.push(format!(
            "{label}: the ML-DSA-65 signature is missing (a post-quantum signature is required)"
        )),
        None => {}
    }
    out
}

/// Sign a report instance in place: add its top-level `signature` field.
pub fn sign_report(v: &mut Value, key: &Path, pq_key: Option<&Path>) -> Result<()> {
    let Some(o) = v.as_object() else {
        bail!("only a JSON object report can be signed");
    };
    if o.get("tool").and_then(Value::as_str) != Some("pq-doctor") {
        bail!("only pq-doctor JSON reports can be signed");
    }
    let ed = load_ed25519(key)?;
    let ed_pk = ed.public_key().as_ref().to_vec();
    let ed_fp = verify::fingerprint(&ed_pk);
    let mut sig = serde_json::Map::new();
    sig.insert("format".into(), Value::String(FORMAT.into()));
    sig.insert("algorithm".into(), Value::String(ED25519_NAME.into()));
    sig.insert("public_key".into(), Value::String(B64.encode(&ed_pk)));
    sig.insert("fingerprint".into(), Value::String(ed_fp));
    let pq = match pq_key {
        Some(path) => {
            let pq = load_pq(path)?;
            let pq_pk = pq.public_key().as_ref().to_vec();
            let mut pq_sig = serde_json::Map::new();
            pq_sig.insert("algorithm".into(), Value::String(ML_DSA_65_NAME.into()));
            pq_sig.insert("public_key".into(), Value::String(B64.encode(&pq_pk)));
            pq_sig.insert(
                "fingerprint".into(),
                Value::String(verify::fingerprint(&pq_pk)),
            );
            sig.insert("pq".into(), Value::Object(pq_sig));
            Some(pq)
        }
        None => None,
    };
    let payload = signed_bytes(v, &sig).map_err(anyhow::Error::msg)?;
    let ed_sig = ed.sign(&payload);
    sig.insert("value".into(), Value::String(B64.encode(ed_sig.as_ref())));
    if let Some(pq) = pq {
        let mut buf = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
        let n = pq
            .sign(&payload, &mut buf)
            .map_err(|_| anyhow!("signing with ML-DSA-65 failed"))?;
        buf.truncate(n);
        if let Some(po) = sig.get_mut("pq").and_then(Value::as_object_mut) {
            po.insert("value".into(), Value::String(B64.encode(&buf)));
        }
    }
    v.as_object_mut()
        .expect("checked above")
        .insert("signature".into(), Value::Object(sig));
    Ok(())
}

fn text(o: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    o.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Check a report's signature metadata. This returns a verdict even when
/// unsigned or malformed; only non-object input is an error.
pub fn verify_value(v: &Value, pin: Option<&str>, pq_pin: Option<&str>) -> Verdict {
    let mut out = Verdict::default();
    let Some(o) = v.as_object() else {
        out.problems.push("not a JSON object".into());
        return out;
    };
    out.asset = o.get("asset").and_then(Value::as_str).map(str::to_string);
    out.scope = o.get("scope").and_then(Value::as_str).map(str::to_string);
    let Some(sig) = o.get("signature") else {
        out.problems
            .push("the report is not signed (no \"signature\" field)".into());
        return out;
    };
    out.signed = true;
    let Some(so) = sig.as_object() else {
        out.problems.push("signature is not a JSON object".into());
        return out;
    };
    let mut current_format = false;
    match text(so, "format").as_deref() {
        Some(FORMAT) => current_format = true,
        Some(f) => out.problems.push(format!(
            "unknown or legacy signature format {f:?} (expected {FORMAT}; re-sign the report with this pq-doctor)"
        )),
        None => out.problems.push("signature has no format".into()),
    }
    let payload = match canonical(v) {
        Ok(p) => {
            if current_format {
                match signed_bytes(v, so) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        out.problems
                            .push(format!("could not canonicalize signature metadata: {e}"));
                        Some(p)
                    }
                }
            } else {
                Some(p)
            }
        }
        Err(e) => {
            out.problems
                .push(format!("could not canonicalize report: {e}"));
            None
        }
    };
    let ed_alg = text(so, "algorithm");
    if ed_alg.as_deref() != Some(ED25519_NAME) {
        out.problems.push(match &ed_alg {
            Some(a) => format!("unsupported signing algorithm {a:?} (expected {ED25519_NAME})"),
            None => "signature has no algorithm".into(),
        });
    }
    let ed_pk = text(so, "public_key").and_then(|s| B64.decode(s).ok());
    let ed_fp = ed_pk.as_deref().map(verify::fingerprint);
    let mut ed_ok = false;
    if let (Some(pk), Some(fp)) = (ed_pk.as_deref(), ed_fp.as_deref()) {
        if let Some(declared) = text(so, "fingerprint") {
            if norm_fp(&declared) != norm_fp(fp) {
                out.problems.push(format!(
                    "signature.fingerprint {declared} is not the fingerprint of signature.public_key ({fp})"
                ));
            }
        } else {
            out.problems.push("signature has no fingerprint".into());
        }
        if let (Some(payload), Some(value)) = (payload.as_deref(), text(so, "value")) {
            match B64.decode(value) {
                Ok(sig) => {
                    if UnparsedPublicKey::new(&ED25519, pk)
                        .verify(payload, &sig)
                        .is_ok()
                    {
                        ed_ok = true;
                    } else {
                        out.problems.push(
                            "the Ed25519 signature does not match: the report was changed after signing"
                                .into(),
                        );
                    }
                }
                Err(_) => out.problems.push("signature.value is not base64".into()),
            }
        } else if text(so, "value").is_none() {
            out.problems.push("signature has no value".into());
        }
        if let Some(expect) = pin {
            if !key_matches(expect, pk, fp) {
                out.problems.push(format!(
                    "signer: the report was signed by key {fp}, not the expected key {}",
                    expect.trim()
                ));
            }
        }
        out.signer = Some(Signer {
            algorithm: ed_alg.unwrap_or_else(|| ED25519_NAME.into()),
            fingerprint: fp.to_string(),
            public_key: B64.encode(pk),
            signature_verified: ed_ok,
            pinned: pin.is_some(),
        });
    } else if ed_pk.is_none() {
        out.problems
            .push("signature.public_key is missing or not base64".into());
    }

    if let Some(pq) = so.get("pq") {
        match pq.as_object() {
            None => out
                .problems
                .push("signature.pq is not a JSON object".into()),
            Some(po) => {
                let alg = text(po, "algorithm");
                if alg.as_deref() != Some(ML_DSA_65_NAME) {
                    out.problems.push(match &alg {
                        Some(a) => {
                            format!("unsupported PQ signing algorithm {a:?} (expected {ML_DSA_65_NAME})")
                        }
                        None => "signature.pq has no algorithm".into(),
                    });
                }
                let pk = text(po, "public_key").and_then(|s| B64.decode(s).ok());
                let fp = pk.as_deref().map(verify::fingerprint);
                let mut ok = false;
                if let (Some(pk), Some(fp)) = (pk.as_deref(), fp.as_deref()) {
                    if let Some(declared) = text(po, "fingerprint") {
                        if norm_fp(&declared) != norm_fp(fp) {
                            out.problems.push(format!(
                                "signature.pq.fingerprint {declared} is not the fingerprint of signature.pq.public_key ({fp})"
                            ));
                        }
                    } else {
                        out.problems.push("signature.pq has no fingerprint".into());
                    }
                    if let (Some(payload), Some(value)) = (payload.as_deref(), text(po, "value")) {
                        match B64.decode(value) {
                            Ok(sig) => {
                                if UnparsedPublicKey::new(&ML_DSA_65, pk)
                                    .verify(payload, &sig)
                                    .is_ok()
                                {
                                    ok = true;
                                } else {
                                    out.problems.push(
                                        "the ML-DSA-65 co-signature does not match: the report was changed after signing"
                                            .into(),
                                    );
                                }
                            }
                            Err(_) => out.problems.push("signature.pq.value is not base64".into()),
                        }
                    } else if text(po, "value").is_none() {
                        out.problems.push("signature.pq has no value".into());
                    }
                    if let Some(expect) = pq_pin {
                        if !key_matches(expect, pk, fp) {
                            out.problems.push(format!(
                                "signature.pq: the report was co-signed by PQ key {fp}, not the expected PQ key {}",
                                expect.trim()
                            ));
                        }
                    }
                    out.pq_cosignature = Some(PqCosignature {
                        algorithm: alg.unwrap_or_else(|| ML_DSA_65_NAME.into()),
                        fingerprint: fp.to_string(),
                        public_key: B64.encode(pk),
                        verified: ok,
                    });
                } else if pk.is_none() {
                    out.problems
                        .push("signature.pq.public_key is missing or not base64".into());
                }
            }
        }
    }
    if let Some(expect) = pq_pin {
        if out.pq_cosignature.is_none() {
            out.problems.push(format!(
                "signature.pq: --pq-key {} was given but the report has no ML-DSA-65 co-signature",
                expect.trim()
            ));
        }
    }
    out.verified = out.signed && ed_ok && out.problems.is_empty();
    out
}

/// The compact signature status for `merge`.
pub fn inspect(v: &Value) -> Summary {
    Summary::from_verdict(&verify_value(v, None, None))
}

/// Read a report file and verify it.
pub fn verify_file(path: &Path, key: Option<&str>, pq_key: Option<&str>) -> Result<Verdict> {
    let name = path.display().to_string();
    let mut bytes = Vec::new();
    if name == "-" {
        std::io::stdin()
            .take(crate::fleet::MAX_FILE + 1)
            .read_to_end(&mut bytes)
            .context("reading the report from stdin")?;
    } else {
        std::fs::File::open(path)
            .and_then(|f| {
                f.take(crate::fleet::MAX_FILE + 1)
                    .read_to_end(&mut bytes)
                    .map(|_| ())
            })
            .with_context(|| format!("reading {name}"))?;
    }
    if bytes.len() as u64 > crate::fleet::MAX_FILE {
        bail!(
            "{name}: over {} MiB; not a pq-doctor report",
            crate::fleet::MAX_FILE >> 20
        );
    }
    let from = if name == "-" { "stdin" } else { &name };
    let v: Value = crate::jsoncheck::parse(&bytes)
        .with_context(|| format!("{from} is not JSON; verify-report reads --json reports"))?;
    let Some(o) = v.as_object() else {
        bail!("{from} is not a pq-doctor report: not a JSON object");
    };
    if o.get("tool").and_then(Value::as_str) != Some("pq-doctor") {
        bail!("{from} is not a pq-doctor report (no \"tool\": \"pq-doctor\")");
    }
    Ok(verify_value(&v, key, pq_key))
}

/// The verify-report table.
pub fn render(v: &Verdict, file: &str, st: &ui::Style) -> String {
    let mut out = format!("{} · verify-report · {file}\n\n", st.bold("pq-doctor"));
    if v.verified {
        let fp = v
            .signer
            .as_ref()
            .map(|s| s.fingerprint.as_str())
            .unwrap_or("?");
        let pq = match &v.pq_cosignature {
            Some(c) if c.verified => ", ML-DSA-65 co-signature verified",
            _ => "",
        };
        out.push_str(&format!(
            "  {}\n",
            st.good(&format!("Verified: signed by Ed25519 {fp}{pq}"))
        ));
    } else {
        out.push_str(&format!(
            "  {}\n",
            st.bad(&format!(
                "NOT verified: {} {}",
                v.problems.len(),
                if v.problems.len() == 1 {
                    "problem"
                } else {
                    "problems"
                }
            ))
        ));
        out.push('\n');
        for p in &v.problems {
            for (i, w) in ui::wrap(p, st.width.saturating_sub(8)).iter().enumerate() {
                let lead = if i == 0 { "    - " } else { "      " };
                out.push_str(&format!("{lead}{w}\n"));
            }
        }
    }
    out.push('\n');
    if let Some(s) = &v.signer {
        out.push_str(&format!(
            "  Signer     {} {}{}\n",
            s.algorithm,
            s.fingerprint,
            if s.pinned {
                " (pinned with --key)"
            } else {
                " (not pinned: the key inside the report; pin it with --key)"
            }
        ));
    }
    if let Some(p) = &v.pq_cosignature {
        out.push_str(&format!(
            "  PQ co-signature {} {}, {}\n",
            p.algorithm,
            p.fingerprint,
            if p.verified {
                "verified"
            } else {
                "not verified"
            }
        ));
    }
    if let Some(a) = &v.asset {
        out.push_str(&format!("  Asset      {a}\n"));
    }
    if let Some(s) = &v.scope {
        out.push_str(&format!("  Scope      {s}\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn key_file(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("pq-doctor-sign-{n}-{name}"));
        let mut f = std::fs::File::create(&p).unwrap();
        f.write_all(bytes).unwrap();
        p
    }

    fn ed_key() -> (std::path::PathBuf, String) {
        let k = Ed25519KeyPair::generate().unwrap();
        let doc = k.to_pkcs8().unwrap();
        let p = key_file("ed.der", doc.as_ref());
        let pubkey = B64.encode(k.public_key().as_ref());
        (p, pubkey)
    }

    fn pq_key() -> std::path::PathBuf {
        let k = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
        let doc = k.to_pkcs8v1().unwrap();
        key_file("pq.der", doc.as_ref())
    }

    fn sample_report() -> Value {
        serde_json::json!({
            "schema_version": "1.2",
            "tool": "pq-doctor",
            "version": "0.20.1",
            "generated_at_unix": 1,
            "scope": "host",
            "asset": "web-01",
            "hostname": "web-01",
            "os": "Ubuntu 24.04",
            "counts": {"pq": 1, "partial": 0, "not_pq": 0, "unknown": 0, "info": 0, "total": 1},
            "coverage": {"pq": 1, "partial": 0, "not_pq": 0, "unknown": 0, "total": 1, "percent": 100},
            "findings": []
        })
    }

    #[test]
    fn canonical_ignores_key_order_and_whitespace() {
        let a: Value =
            serde_json::from_str(r#"{"b":1,"a":{"y":"x","z":[1,2]},"signature":{"value":"x"}}"#)
                .unwrap();
        let b: Value =
            serde_json::from_str(r#"{ "a": { "z": [1, 2], "y": "x" }, "b": 1 }"#).unwrap();
        assert_eq!(canonical(&a).unwrap(), canonical(&b).unwrap());
    }

    #[test]
    fn signs_and_verifies_a_report() {
        let (key, pubkey) = ed_key();
        let mut v = sample_report();
        sign_report(&mut v, &key, None).unwrap();
        let verdict = verify_value(&v, None, None);
        assert!(verdict.signed && verdict.verified, "{:?}", verdict.problems);
        let signer = verdict.signer.as_ref().unwrap();
        assert_eq!(signer.algorithm, "Ed25519");
        let pinned = verify_value(&v, Some(&pubkey), None);
        assert!(pinned.verified, "{:?}", pinned.problems);
        assert!(pinned.signer.as_ref().unwrap().pinned);
        let wrong = key_file(
            "other.der",
            Ed25519KeyPair::generate()
                .unwrap()
                .to_pkcs8()
                .unwrap()
                .as_ref(),
        );
        let wrong_pub = Ed25519KeyPair::from_pkcs8(&std::fs::read(&wrong).unwrap())
            .unwrap()
            .public_key()
            .as_ref()
            .to_vec();
        let v2 = verify_value(&v, Some(&B64.encode(wrong_pub)), None);
        assert!(!v2.verified);
        assert!(v2
            .problems
            .iter()
            .any(|p| p.contains("not the expected key")));
    }

    #[test]
    fn tampering_fails_verification() {
        let (key, _) = ed_key();
        let mut v = sample_report();
        sign_report(&mut v, &key, None).unwrap();
        v["asset"] = Value::String("web-02".into());
        let verdict = verify_value(&v, None, None);
        assert!(!verdict.verified);
        assert!(verdict
            .problems
            .iter()
            .any(|p| p.contains("does not match")));
    }

    #[test]
    fn ml_dsa_65_co_signature_is_verified() {
        let (key, _) = ed_key();
        let pq = pq_key();
        let mut v = sample_report();
        sign_report(&mut v, &key, Some(&pq)).unwrap();
        let verdict = verify_value(&v, None, None);
        assert!(verdict.verified, "{:?}", verdict.problems);
        assert!(verdict.pq_cosignature.as_ref().unwrap().verified);
        let summary = inspect(&v);
        assert_eq!(summary.status, "verified");
        assert!(summary.pq);
        assert_eq!(summary.label(), "verified+pq");

        v["findings"] = serde_json::json!([{ "layer": "x" }]);
        let bad = verify_value(&v, None, None);
        assert!(!bad.verified);
        assert!(bad.problems.iter().any(|p| p.contains("ML-DSA-65")));

        // A validly Ed25519-signed report cannot be re-signed with another PQ
        // key, nor downgraded by stripping signature.pq, because both change
        // the authenticated metadata header.
        let mut orig = sample_report();
        sign_report(&mut orig, &key, Some(&pq)).unwrap();
        let mut swapped = orig.clone();
        let other_pq = pq_key();
        let mut other_report = sample_report();
        sign_report(&mut other_report, &key, Some(&other_pq)).unwrap();
        swapped["signature"]["pq"] = other_report["signature"]["pq"].clone();
        let bad = verify_value(&swapped, None, None);
        assert!(!bad.verified, "swapped PQ block must fail");
        assert!(
            bad.problems
                .iter()
                .any(|p| p.contains("Ed25519 signature does not match")),
            "{:?}",
            bad.problems
        );
        let mut stripped = orig.clone();
        stripped["signature"].as_object_mut().unwrap().remove("pq");
        let bad = verify_value(&stripped, None, None);
        assert!(!bad.verified, "stripped PQ block must fail");
        assert!(
            bad.problems
                .iter()
                .any(|p| p.contains("Ed25519 signature does not match")),
            "{:?}",
            bad.problems
        );
    }

    #[test]
    fn unsigned_and_invalid_reports_are_reported() {
        let v = sample_report();
        let verdict = verify_value(&v, None, None);
        assert!(!verdict.verified && !verdict.signed);
        assert!(verdict.problems[0].contains("not signed"));
        let summary = inspect(&v);
        assert_eq!(summary.label(), "unsigned");

        let mut bad = v.clone();
        bad["signature"] = serde_json::json!({"format": "other"});
        let verdict = verify_value(&bad, None, None);
        assert!(verdict.signed && !verdict.verified);
        assert_eq!(inspect(&bad).label(), "invalid");
    }

    #[test]
    fn pem_keys_are_accepted() {
        let k = Ed25519KeyPair::generate().unwrap();
        let doc = k.to_pkcs8().unwrap();
        let b64 = B64.encode(doc.as_ref());
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            b64.as_bytes()
                .chunks(64)
                .map(|c| std::str::from_utf8(c).unwrap())
                .collect::<Vec<_>>()
                .join("\n")
        );
        let p = key_file("ed.pem", pem.as_bytes());
        let mut v = sample_report();
        sign_report(&mut v, &p, None).unwrap();
        assert!(verify_value(&v, None, None).verified);
    }
}
