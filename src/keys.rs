//! `pq-doctor keys`: audit certificate and SSH public-key files, and
//! keystore metadata, for post-quantum authentication/signature readiness.
//!
//! This is a file inventory: PEM certificates (`BEGIN CERTIFICATE`),
//! OpenSSL `TRUSTED CERTIFICATE` PEM blocks, DER certificates, X.509 CRLs
//! (`BEGIN X509 CRL` / DER), SSH public-key lines (known_hosts,
//! authorized_keys, `*.pub`),
//! and metadata from Java JKS keystores (trusted certificates and private-key
//! entry certificate chains), PKCS#7/CMS certificate bundles (PEM or DER),
//! PEM public keys, JWK/JWKS metadata and OpenSSH certificates. Private-key PEM headers are reported as metadata-only
//! `private-key` info rows (never parsed); PKCS#12/JCEKS/BCFKS files are
//! recognized by header/extension and reported as metadata-only. It never
//! decrypts private keys, never prints key material, and contacts nothing.

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use aws_lc_rs::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use base64::Engine as _;
use serde::Serialize;

use crate::cert::{self, CertInfo};
use crate::report::{Evidence, Finding, JwkInfo, Status};

const MAX_FILE: u64 = 1 << 20;
const MAX_FILES: usize = 5_000;
const MAX_TOTAL_BYTES: u64 = 64 << 20;
const BASE64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
const BEGIN_CERT: &str = "-----BEGIN CERTIFICATE-----";
const END_CERT: &str = "-----END CERTIFICATE-----";
const BEGIN_TRUSTED_CERT: &str = "-----BEGIN TRUSTED CERTIFICATE-----";
const END_TRUSTED_CERT: &str = "-----END TRUSTED CERTIFICATE-----";
const BEGIN_CRL: &str = "-----BEGIN X509 CRL-----";
const END_CRL: &str = "-----END X509 CRL-----";
const JKS_MAGIC: u32 = 0xFEED_FEED;
const JCEKS_MAGIC: u32 = 0xCECE_CECE;
const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    "vendor",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".terraform",
];

#[derive(Debug, Default, Serialize)]
pub struct Scan {
    pub findings: Vec<Finding>,
    pub files: usize,
    pub bytes_read: u64,
    pub skipped_large: usize,
}

pub fn scan(paths: &[PathBuf]) -> Result<Scan> {
    let mut scanner = Scanner::default();
    if paths.is_empty() {
        scanner.visit(Path::new("."))?;
    } else {
        for path in paths {
            scanner.visit(path)?;
        }
    }
    let mut out = scanner.out;
    out.findings
        .sort_by(|a, b| a.layer.cmp(&b.layer).then(a.detail.cmp(&b.detail)));
    Ok(out)
}

/// Open a regular file without following symlinks or blocking on FIFOs
/// (unix), re-check the open handle, and read at most `cap + 1` bytes.
fn read_regular_bounded(path: &Path, cap: u64) -> std::io::Result<Option<Vec<u8>>> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "linux")]
        const NOFOLLOW: i32 = 0o400000;
        #[cfg(target_os = "linux")]
        const NONBLOCK: i32 = 0o4000;
        #[cfg(all(unix, not(target_os = "linux")))]
        const NOFOLLOW: i32 = 0x0100;
        #[cfg(all(unix, not(target_os = "linux")))]
        const NONBLOCK: i32 = 0x0004;
        opts.custom_flags(NOFOLLOW | NONBLOCK);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) => {
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) || matches!(e.raw_os_error(), Some(40) | Some(62))
            {
                // ELOOP on Linux (40) and macOS/FreeBSD (62): symlink raced in.
                return Ok(None);
            }
            return Err(e);
        }
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > cap {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    file.take(cap + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > cap {
        return Ok(None);
    }
    Ok(Some(bytes))
}

#[derive(Default)]
struct Scanner {
    out: Scan,
    seen_files: usize,
}

impl Scanner {
    fn visit(&mut self, path: &Path) -> Result<()> {
        let meta =
            fs::symlink_metadata(path).with_context(|| format!("reading {}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Ok(());
        }
        if meta.is_dir() {
            let mut entries: Vec<PathBuf> = fs::read_dir(path)
                .with_context(|| format!("reading directory {}", path.display()))?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .collect();
            entries.sort();
            for entry in entries {
                let Some(name) = entry.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if SKIP_DIRS.contains(&name) {
                    continue;
                }
                self.visit(&entry)?;
                if self.seen_files >= MAX_FILES || self.out.bytes_read >= MAX_TOTAL_BYTES {
                    break;
                }
            }
        } else if meta.is_file() {
            self.scan_file(path, meta.len())?;
        }
        Ok(())
    }

    fn scan_file(&mut self, path: &Path, len: u64) -> Result<()> {
        if self.seen_files >= MAX_FILES || self.out.bytes_read >= MAX_TOTAL_BYTES {
            return Ok(());
        }
        if len == 0 || len > MAX_FILE {
            if len > MAX_FILE {
                self.out.skipped_large += 1;
            }
            return Ok(());
        }
        self.seen_files += 1;
        let Some(bytes) = read_regular_bounded(path, MAX_FILE)? else {
            return Ok(());
        };
        self.out.bytes_read += bytes.len() as u64;
        self.out.files += 1;
        let rel = path.display().to_string();
        let lower = rel.to_ascii_lowercase();
        if self.scan_keystore(&rel, &bytes) {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&bytes);
        let mut found = false;

        // PEM certificates. A bundle can contain several blocks; a linked
        // leaf->issuer bundle gets chain validation evidence on the leaf row.
        let mut pem_certs: Vec<(Vec<u8>, CertInfo)> = Vec::new();
        for (begin, end_marker) in [
            (BEGIN_CERT, END_CERT),
            (BEGIN_TRUSTED_CERT, END_TRUSTED_CERT),
        ] {
            let mut rest = text.as_ref();
            while let Some(start) = rest.find(begin) {
                let after = &rest[start + begin.len()..];
                let Some(end) = after.find(end_marker) else {
                    break;
                };
                let b64: String = after[..end]
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                if let Ok(der) = BASE64.decode(b64) {
                    if let Some(info) = cert::parse(&der) {
                        found = true;
                        pem_certs.push((der, info));
                    }
                }
                rest = &after[end + end_marker.len()..];
            }
        }
        if !pem_certs.is_empty() {
            found = true;
            self.out.findings.extend(bundle_findings(&rel, pem_certs));
        }

        // PEM X.509 CRLs.
        let mut rest = text.as_ref();
        while let Some(start) = rest.find(BEGIN_CRL) {
            let after = &rest[start + BEGIN_CRL.len()..];
            let Some(end) = after.find(END_CRL) else {
                break;
            };
            let b64: String = after[..end]
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if let Ok(der) = BASE64.decode(b64) {
                if let Some(info) = cert::parse_crl(&der) {
                    found = true;
                    self.out.findings.push(crl_finding(&rel, &info));
                }
            }
            rest = &after[end + END_CRL.len()..];
        }

        // PEM PKCS#7/CMS certificate bundles (e.g. .p7b exported as PEM).
        let mut pkcs7_certs: Vec<(Vec<u8>, CertInfo)> = Vec::new();
        for (begin, end) in [
            ("-----BEGIN PKCS7-----", "-----END PKCS7-----"),
            ("-----BEGIN CMS-----", "-----END CMS-----"),
        ] {
            let mut rest = text.as_ref();
            while let Some(start) = rest.find(begin) {
                let after = &rest[start + begin.len()..];
                let Some(end_pos) = after.find(end) else {
                    break;
                };
                let b64: String = after[..end_pos]
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                if let Ok(der) = BASE64.decode(b64) {
                    for cert_der in parse_pkcs7_der(&der) {
                        if let Some(info) = cert::parse(&cert_der) {
                            pkcs7_certs.push((cert_der, info));
                        }
                    }
                }
                rest = &after[end_pos + end.len()..];
            }
        }
        if !pkcs7_certs.is_empty() {
            found = true;
            self.out
                .findings
                .extend(bundle_findings(&format!("{rel} (PKCS#7)"), pkcs7_certs));
        }

        // A single DER certificate, PKCS#7 bundle or public key (SPKI / PKCS#1 RSA).
        if !found && bytes.first() == Some(&0x30) {
            if let Some(info) = cert::parse(&bytes) {
                self.out.findings.push(cert_finding(&rel, &info));
            } else if let Some(pk) = cert::parse_public_key_der(&bytes)
                .or_else(|| cert::parse_rsa_public_key_der(&bytes))
            {
                self.out.findings.push(public_key_finding(&rel, &pk, "DER"));
            } else {
                let certs: Vec<(Vec<u8>, CertInfo)> = parse_pkcs7_der(&bytes)
                    .into_iter()
                    .filter_map(|der| cert::parse(&der).map(|info| (der, info)))
                    .collect();
                if !certs.is_empty() {
                    self.out
                        .findings
                        .extend(bundle_findings(&format!("{rel} (PKCS#7)"), certs));
                } else if let Some(info) = cert::parse_crl(&bytes) {
                    self.out.findings.push(crl_finding(&rel, &info));
                }
            }
        }

        // PEM public keys (SubjectPublicKeyInfo or PKCS#1 RSA).
        for (begin, end, pkcs1) in [
            (
                "-----BEGIN PUBLIC KEY-----",
                "-----END PUBLIC KEY-----",
                false,
            ),
            (
                "-----BEGIN RSA PUBLIC KEY-----",
                "-----END RSA PUBLIC KEY-----",
                true,
            ),
        ] {
            let mut rest = text.as_ref();
            while let Some(start) = rest.find(begin) {
                let after = &rest[start + begin.len()..];
                let Some(end_pos) = after.find(end) else {
                    break;
                };
                let b64: String = after[..end_pos]
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                if let Ok(der) = BASE64.decode(b64) {
                    let info = if pkcs1 {
                        cert::parse_rsa_public_key_der(&der)
                    } else {
                        cert::parse_public_key_der(&der)
                    };
                    if let Some(info) = info {
                        self.out
                            .findings
                            .push(public_key_finding(&rel, &info, "PEM"));
                    }
                }
                rest = &after[end_pos + end.len()..];
            }
        }

        // Private-key PEM headers: metadata only, never decode or print the body.
        const PRIVATE_HEADERS: [(&str, &str, bool); 6] = [
            (
                "-----BEGIN ENCRYPTED PRIVATE KEY-----",
                "PKCS#8 encrypted private key",
                true,
            ),
            (
                "-----BEGIN PRIVATE KEY-----",
                "PKCS#8 unencrypted private key",
                false,
            ),
            (
                "-----BEGIN RSA PRIVATE KEY-----",
                "PKCS#1 RSA private key",
                false,
            ),
            (
                "-----BEGIN EC PRIVATE KEY-----",
                "SEC1 EC private key",
                false,
            ),
            ("-----BEGIN DSA PRIVATE KEY-----", "DSA private key", false),
            (
                "-----BEGIN OPENSSH PRIVATE KEY-----",
                "OpenSSH private key",
                false,
            ),
        ];
        for (header, kind, encrypted) in PRIVATE_HEADERS {
            if text.matches(header).count() > 0 {
                self.out
                    .findings
                    .push(private_key_finding(&rel, kind, encrypted));
            }
        }

        // JWK/JWKS JSON files: public metadata only, never key material.
        if lower.ends_with(".json") || lower.ends_with(".jwks") || lower.ends_with(".jwk") {
            for jwk in parse_jwks(&text) {
                self.out.findings.push(jwk_finding(&rel, &jwk));
            }
        }

        // SSH public-key lines. Skip files with NUL bytes; they are binary.
        if !bytes.contains(&0) {
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Some((kind, b64)) = ssh_key_entry(line) {
                    if let Some(cert) = parse_ssh_certificate(kind, b64) {
                        self.out.findings.push(ssh_cert_finding(&rel, &cert));
                    } else {
                        self.out.findings.push(ssh_finding(&rel, kind));
                    }
                }
            }
        }

        Ok(())
    }
}

impl Scanner {
    /// Detect keystore/truststore files by magic or extension. Returns true
    /// when the file was consumed as keystore metadata (never parsed as PEM /
    /// SSH text). Private key bytes are skipped, never decrypted or printed.
    fn scan_keystore(&mut self, rel: &str, bytes: &[u8]) -> bool {
        let lower = rel.to_ascii_lowercase();
        if bytes.len() >= 4 {
            let magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            if magic == JKS_MAGIC {
                self.scan_jks(rel, bytes);
                return true;
            }
            if magic == JCEKS_MAGIC {
                self.out.findings.push(keystore_info(
                    rel,
                    "JCEKS",
                    "JCEKS entries are password-protected/encoded and are not parsed; inspect with keytool -list -v without exposing passwords or private keys",
                ));
                return true;
            }
        }
        let kind = if lower.ends_with(".p12") || lower.ends_with(".pfx") {
            Some((
                "PKCS#12",
                "PKCS#12 containers are encrypted and are not decrypted; inspect key and certificate metadata with openssl pkcs12 -info -nokeys or keytool -list -v (no passwords are printed here)",
            ))
        } else if lower.ends_with(".jks") {
            Some((
                "JKS",
                "the file has a .jks extension but no JKS magic header; it was not parsed",
            ))
        } else if lower.ends_with(".jceks") {
            Some((
                "JCEKS",
                "JCEKS entries are not parsed; inspect with keytool -list -v without exposing passwords or private keys",
            ))
        } else if lower.ends_with(".bcfks") {
            Some((
                "BCFKS",
                "BCFKS (Bouncy Castle) keystores are encrypted and are not decrypted; inspect with the Bouncy Castle keytool -list -v",
            ))
        } else if lower.ends_with(".keystore") || lower.ends_with(".truststore") {
            Some((
                "Java keystore",
                "the file has a Java keystore/truststore extension but no recognized JKS/JCEKS header; it was not parsed",
            ))
        } else {
            None
        };
        if let Some((kind, what)) = kind {
            self.out.findings.push(keystore_info(rel, kind, what));
            return true;
        }
        false
    }

    fn scan_jks(&mut self, rel: &str, bytes: &[u8]) {
        let parsed = match parse_jks(bytes) {
            Ok(p) => p,
            Err(e) => {
                self.out.findings.push(Finding::new(
                    format!("JKS keystore at {rel}"),
                    Status::Info,
                    format!("JKS keystore at {rel}: could not parse the JKS structure ({e}); contents were not decrypted; inspect with keytool -list -v without exposing passwords or private keys"),
                ).with_check("keystore"));
                return;
            }
        };
        let priv_count = parsed
            .entries
            .iter()
            .filter(|e| matches!(e.kind, JksKind::Private(_)))
            .count();
        let trust_count = parsed
            .entries
            .iter()
            .filter(|e| matches!(e.kind, JksKind::Trusted(_)))
            .count();
        let cert_count: usize = parsed
            .entries
            .iter()
            .map(|e| match &e.kind {
                JksKind::Private(certs) => certs.len(),
                JksKind::Trusted(Some(_)) => 1,
                JksKind::Trusted(None) => 0,
            })
            .sum();
        let mut summary = format!(
            "JKS keystore at {rel}: {priv_count} private key entr{} (encrypted key material not decrypted), {trust_count} trusted certificate entr{}, {cert_count} certificate(s) parsed",
            if priv_count == 1 { "y" } else { "ies" },
            if trust_count == 1 { "y" } else { "ies" },
        );
        if parsed.invalid_certs > 0 {
            summary.push_str(&format!(
                ", {} unparsable certificate(s) in entries",
                parsed.invalid_certs
            ));
        }
        self.out.findings.push(
            Finding::new(format!("JKS keystore at {rel}"), Status::Info, summary)
                .with_check("keystore"),
        );
        for entry in parsed.entries {
            let alias_path = format!("{rel} (JKS alias {})", entry.alias);
            match entry.kind {
                JksKind::Private(certs) => {
                    let ders: Vec<Vec<u8>> = certs.iter().map(|(_, d)| d.clone()).collect();
                    let chain = chain_for_bundle(&ders);
                    if let Some((leaf, _)) = certs.first() {
                        let mut status = private_key_status(&leaf.key_algorithm);
                        let mut verdict = match status {
                            Status::Pq => "post-quantum key; PQ ready",
                            Status::NotPq => "classical key; not PQ ready",
                            _ => "algorithm unknown; cannot judge PQ readiness",
                        };
                        if status == Status::Pq
                            && chain.as_ref().is_some_and(|c| c.has_non_pq_cert())
                        {
                            status = Status::Partial;
                            verdict = "post-quantum leaf certificate key, but the certificate chain is not fully PQ ready; not fully PQ ready";
                        }
                        let mut f = Finding::new(
                            format!("keystore private key {}", entry.alias),
                            status,
                            format!(
                                "private key entry {} in JKS keystore at {rel}: certificate chain public key is {} ({}); {verdict}; private key material was not decrypted or printed",
                                entry.alias,
                                leaf.key_label(),
                                leaf.key_label(),
                            ),
                        )
                        .with_check("keystore-private-key");
                        if let Some(c) = &chain {
                            f = attach_chain(f, c);
                        }
                        self.out.findings.push(f);
                    } else {
                        self.out.findings.push(
                            Finding::new(
                                format!("keystore private key {}", entry.alias),
                                Status::Info,
                                format!(
                                    "private key entry {} in JKS keystore at {rel}: no parsable certificate chain to infer the key algorithm; private key material was not decrypted or printed",
                                    entry.alias
                                ),
                            )
                            .with_check("keystore-private-key"),
                        );
                    }
                    for (cert, _) in certs {
                        self.out.findings.push(cert_finding(&alias_path, &cert));
                    }
                }
                JksKind::Trusted(Some(cert)) => {
                    self.out.findings.push(cert_finding(&alias_path, &cert));
                }
                JksKind::Trusted(None) => {}
            }
        }
    }
}

fn keystore_info(rel: &str, kind: &str, what: &str) -> Finding {
    Finding::new(
        format!("{kind} keystore at {rel}"),
        Status::Info,
        format!("{kind} keystore at {rel}: {what}. Metadata only: contents are not decrypted; private key material is never printed."),
    )
    .with_check("keystore")
}

fn private_key_status(algorithm: &str) -> Status {
    if algorithm == "unknown" || algorithm.is_empty() {
        Status::Unknown
    } else if cert::is_pq_signature(algorithm) {
        Status::Pq
    } else {
        Status::NotPq
    }
}

struct ParsedJks {
    entries: Vec<JksEntry>,
    invalid_certs: usize,
}

struct JksEntry {
    alias: String,
    kind: JksKind,
}

enum JksKind {
    Private(Vec<(CertInfo, Vec<u8>)>),
    Trusted(Option<Box<CertInfo>>),
}

struct JksReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JksReader<'a> {
    fn take(&mut self, n: usize) -> std::result::Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).ok_or("JKS size overflow")?;
        if end > self.bytes.len() {
            return Err("truncated JKS data".into());
        }
        let out = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(out)
    }
    fn u16(&mut self) -> std::result::Result<u16, String> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> std::result::Result<u32, String> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> std::result::Result<u64, String> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
    fn skip(&mut self, n: usize) -> std::result::Result<(), String> {
        self.take(n).map(|_| ())
    }
    fn utf(&mut self) -> std::result::Result<String, String> {
        let n = self.u16()? as usize;
        if n > 1_000_000 {
            return Err("JKS string too long".into());
        }
        let b = self.take(n)?;
        Ok(String::from_utf8_lossy(b).into_owned())
    }
}

struct DerTlv<'a> {
    tag: u8,
    content: &'a [u8],
    full: &'a [u8],
}

fn der_tlv(input: &[u8]) -> Option<DerTlv<'_>> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, hdr) = if first & 0x80 == 0 {
        (first as usize, 2usize)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let mut len = 0usize;
        for b in &rest[..n] {
            len = (len << 8) | *b as usize;
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some(DerTlv {
        tag,
        content: &input[hdr..end],
        full: &input[..end],
    })
}

fn der_children(input: &[u8]) -> Vec<DerTlv<'_>> {
    let mut out = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        let Some(tlv) = der_tlv(rest) else { break };
        let full_len = tlv.full.len();
        out.push(tlv);
        rest = &rest[full_len..];
    }
    out
}

/// Extract certificate DER blobs from a PKCS#7/CMS SignedData (`ContentInfo`
/// with OID 1.2.840.113549.1.7.2). Minimal DER reader: definite lengths only,
/// no signature/content verification, no private material. Returns empty when
/// the input is not a SignedData content info.
fn parse_pkcs7_der(bytes: &[u8]) -> Vec<Vec<u8>> {
    const SIGNED_DATA_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
    let Some(top) = der_tlv(bytes) else {
        return Vec::new();
    };
    if top.tag != 0x30 {
        return Vec::new();
    }
    let content_info = der_children(top.content);
    if content_info.len() < 3 {
        return Vec::new();
    }
    if content_info[1].tag != 0x06 || content_info[1].content != SIGNED_DATA_OID {
        return Vec::new();
    }
    let wrapper = &content_info[2];
    if wrapper.tag != 0xa0 {
        return Vec::new();
    }
    let Some(signed_data) = der_tlv(wrapper.content) else {
        return Vec::new();
    };
    if signed_data.tag != 0x30 {
        return Vec::new();
    }
    let fields = der_children(signed_data.content);
    let Some(certs_field) = fields.iter().skip(3).find(|f| f.tag == 0xa0) else {
        return Vec::new();
    };
    der_children(certs_field.content)
        .into_iter()
        .filter(|c| c.tag == 0x30)
        .map(|c| c.full.to_vec())
        .collect()
}

fn parse_jks(bytes: &[u8]) -> std::result::Result<ParsedJks, String> {
    let mut r = JksReader { bytes, pos: 0 };
    let magic = r.u32()?;
    if magic != JKS_MAGIC {
        return Err("not a JKS file".into());
    }
    let version = r.u32()?;
    if version != 1 && version != 2 {
        return Err(format!("unsupported JKS version {version}"));
    }
    let count = r.u32()?;
    if count > 10_000 {
        return Err(format!("too many JKS entries ({count})"));
    }
    let mut entries = Vec::new();
    let mut invalid_certs = 0usize;
    for _ in 0..count {
        let tag = r.u32()?;
        let alias = r.utf()?;
        let _timestamp = r.u64()?;
        match tag {
            1 => {
                let key_len = r.u32()? as usize;
                if key_len > 16 << 20 {
                    return Err("JKS private key entry too large".into());
                }
                // Skip the encrypted private key bytes without reading them as text.
                r.skip(key_len)?;
                let chain_len = r.u32()?;
                if chain_len > 1_000 {
                    return Err(format!("too many certificates in JKS chain ({chain_len})"));
                }
                let mut certs = Vec::new();
                for _ in 0..chain_len {
                    let _cert_type = r.utf()?;
                    let cert_len = r.u32()? as usize;
                    let der = r.take(cert_len)?;
                    match cert::parse(der) {
                        Some(c) => certs.push((c, der.to_vec())),
                        None => invalid_certs += 1,
                    }
                }
                entries.push(JksEntry {
                    alias,
                    kind: JksKind::Private(certs),
                });
            }
            2 => {
                let _cert_type = r.utf()?;
                let cert_len = r.u32()? as usize;
                let der = r.take(cert_len)?;
                let cert = cert::parse(der);
                if cert.is_none() {
                    invalid_certs += 1;
                }
                entries.push(JksEntry {
                    alias,
                    kind: JksKind::Trusted(cert.map(Box::new)),
                });
            }
            other => return Err(format!("unsupported JKS entry tag {other}")),
        }
    }
    Ok(ParsedJks {
        entries,
        invalid_certs,
    })
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Certificate rows for a multi-certificate bundle, attaching chain validation
/// evidence to the leaf when the certificates link into a chain.
fn bundle_findings(path: &str, certs: Vec<(Vec<u8>, CertInfo)>) -> Vec<Finding> {
    let ders: Vec<Vec<u8>> = certs.iter().map(|(d, _)| d.clone()).collect();
    let chain = chain_for_bundle(&ders);
    let leaf_sha = chain
        .as_ref()
        .and_then(|c| c.chain.first().map(|x| x.info.sha256.clone()));
    certs
        .into_iter()
        .map(|(_, info)| {
            let mut f = cert_finding(path, &info);
            if let Some(c) = &chain {
                if leaf_sha.as_deref() == Some(info.sha256.as_str()) {
                    f = attach_chain(f, c);
                }
            }
            f
        })
        .collect()
}

/// Validate a local bundle/chain (expiry, links, signatures, CA constraints;
/// no trust-anchor lookup) when it has at least two linked certificates.
fn chain_for_bundle(ders: &[Vec<u8>]) -> Option<cert::ChainReport> {
    let ordered = cert::order_chain(ders)?;
    Some(cert::chain_report(&ordered, None, now_unix()))
}

fn attach_chain(mut f: Finding, chain: &cert::ChainReport) -> Finding {
    let e = f.evidence.take().unwrap_or_else(|| Evidence {
        protocol: "x509".into(),
        ..Default::default()
    });
    f.evidence = Some(e.with_chain(chain.clone()));
    if let Some(note) = chain.note() {
        f.detail = format!("{}; {note}", f.detail);
    }
    f
}

fn cert_finding(path: &str, info: &CertInfo) -> Finding {
    let key_pq = cert::is_pq_signature(&info.key_algorithm);
    let sig_pq = cert::is_pq_signature(&info.signature_algorithm);
    let sig_known = !info
        .signature_algorithm
        .starts_with(|c: char| c.is_ascii_digit());
    let status = if info.key_algorithm == "unknown" || !sig_known {
        Status::Unknown
    } else if key_pq && sig_pq {
        Status::Pq
    } else if key_pq || sig_pq {
        Status::Partial
    } else {
        Status::NotPq
    };
    let verdict = match status {
        Status::Pq => "post-quantum key and signature",
        Status::Partial => "one of key or signature is post-quantum; not fully PQ ready",
        Status::NotPq => "classical key and signature; not PQ ready",
        _ => "algorithm unknown; cannot judge PQ readiness",
    };
    let code_signing = info.eku.iter().any(|e| e == "codeSigning");
    let eku_note = if code_signing {
        " (code-signing EKU codeSigning)".to_string()
    } else if !info.eku.is_empty() {
        format!(" (EKU {})", info.eku.join(", "))
    } else {
        String::new()
    };
    let now = now_unix();
    let days = info.days_left(now);
    let validity = if info.not_before_unix > now {
        format!(", not yet valid until {}", cert::date(info.not_before_unix))
    } else if days < 0 {
        format!(", EXPIRED {}", cert::date(info.not_after_unix))
    } else if days < 30 {
        format!(", expires in {days} days")
    } else {
        String::new()
    };
    let detail = format!(
        "{} certificate at {path}{eku_note}: key {}, certificate signed with {}{validity}; {verdict}",
        info.subject,
        info.key_label(),
        info.signature_algorithm,
    );
    Finding::new(format!("certificate {}", info.subject), status, detail)
        .with_check("x509-cert")
        .with_evidence(Evidence {
            protocol: "x509".into(),
            cert: Some(info.clone()),
            ..Default::default()
        })
}

fn private_key_finding(path: &str, kind: &str, encrypted: bool) -> Finding {
    let detail = if encrypted {
        format!(
            "{kind} at {path}: password-protected/encrypted private-key block detected; metadata only (contents are never decrypted, parsed or printed)"
        )
    } else {
        format!(
            "{kind} at {path}: unencrypted private-key block detected; metadata only (contents are not parsed or printed); prefer an encrypted store/HSM/KMS and rotate if exposed"
        )
    };
    Finding::new(format!("private key {kind}"), Status::Info, detail).with_check("private-key")
}

fn crl_finding(path: &str, info: &cert::CrlInfo) -> Finding {
    let sig_known = !info
        .signature_algorithm
        .starts_with(|c: char| c.is_ascii_digit());
    let status = if !sig_known {
        Status::Unknown
    } else if cert::is_pq_signature(&info.signature_algorithm) {
        Status::Pq
    } else {
        Status::NotPq
    };
    let verdict = match status {
        Status::Pq => "post-quantum CRL signature",
        Status::NotPq => "classical CRL signature; not PQ ready",
        _ => "CRL signature algorithm unknown; cannot judge PQ readiness",
    };
    let number = info
        .crl_number
        .as_ref()
        .map(|n| format!(", CRL number {n}"))
        .unwrap_or_default();
    let now = now_unix();
    let validity = match info.next_update_unix {
        Some(next) if next < now => {
            format!(", next update passed {}", cert::date(next))
        }
        Some(next) => {
            let days = (next - now) / 86_400;
            if days < 30 {
                format!(", next update in {days} days")
            } else {
                String::new()
            }
        }
        None => String::new(),
    };
    let detail = format!(
        "CRL for {} at {path}: signed with {}; {} revoked certificate(s){number}{validity}; {verdict}; CRL signature and revocation status are not verified",
        info.issuer,
        info.signature_algorithm,
        info.revoked_count,
    );
    Finding::new(format!("CRL {}", info.issuer), status, detail)
        .with_check("x509-crl")
        .with_evidence(Evidence {
            protocol: "x509-crl".into(),
            crl: Some(info.clone()),
            ..Default::default()
        })
}

fn public_key_finding(path: &str, info: &cert::PublicKeyInfo, format: &str) -> Finding {
    let status = if info.key_algorithm == "unknown" {
        Status::Unknown
    } else if info.pq {
        Status::Pq
    } else {
        Status::NotPq
    };
    let verdict = match status {
        Status::Pq => "post-quantum public key",
        Status::NotPq => "classical public key; not PQ ready",
        _ => "public-key algorithm unknown; cannot judge PQ readiness",
    };
    Finding::new(
        format!("pem public key {}", info.key_label()),
        status,
        format!(
            "{format} public key at {path}: key {}; {verdict}; public key only (no private material or usage/trust verification)",
            info.key_label(),
        ),
    )
    .with_check("pem-key")
    .with_evidence(Evidence {
        protocol: "pem".into(),
        public_key: Some(info.clone()),
        ..Default::default()
    })
}

fn jwk_from_value(v: &serde_json::Value) -> Option<JwkInfo> {
    let kty = v.get("kty").and_then(serde_json::Value::as_str)?.trim();
    if kty.is_empty() {
        return None;
    }
    let opt = |key: &str| {
        v.get(key)
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from)
    };
    let key_ops = v
        .get("key_ops")
        .and_then(serde_json::Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(serde_json::Value::as_str)
                .take(20)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    Some(JwkInfo {
        kty: kty.to_string(),
        kid: opt("kid"),
        alg: opt("alg"),
        crv: opt("crv"),
        key_use: opt("use"),
        key_ops,
    })
}

fn parse_jwks(text: &str) -> Vec<JwkInfo> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(keys) = v.get("keys").and_then(serde_json::Value::as_array) {
        for k in keys {
            if let Some(j) = jwk_from_value(k) {
                out.push(j);
            }
        }
    } else if let Some(j) = jwk_from_value(&v) {
        out.push(j);
    }
    out
}

fn jwk_status(j: &JwkInfo) -> Status {
    let alg = j.alg.as_deref().unwrap_or("").to_ascii_lowercase();
    let kty = j.kty.to_ascii_lowercase();
    if alg.contains("ml-dsa")
        || alg.contains("ml_dsa")
        || alg.contains("mldsa")
        || alg.contains("ml-kem")
        || alg.contains("ml_kem")
        || alg.contains("slh")
    {
        Status::Pq
    } else if kty == "oct" {
        Status::Info
    } else if matches!(kty.as_str(), "rsa" | "ec" | "okp" | "dsa") {
        Status::NotPq
    } else {
        Status::Unknown
    }
}

fn jwk_finding(path: &str, j: &JwkInfo) -> Finding {
    let status = jwk_status(j);
    let id = j.kid.as_deref().unwrap_or(&j.kty);
    let mut parts = vec![format!("kty {}", j.kty)];
    if let Some(a) = &j.alg {
        parts.push(format!("alg {a}"));
    }
    if let Some(c) = &j.crv {
        parts.push(format!("crv {c}"));
    }
    if let Some(u) = &j.key_use {
        parts.push(format!("use {u}"));
    }
    if !j.key_ops.is_empty() {
        parts.push(format!("key_ops {}", j.key_ops.join(",")));
    }
    let verdict = match status {
        Status::Pq => "post-quantum public key",
        Status::NotPq => "classical public key; not PQ ready",
        Status::Info => {
            "symmetric JWK; HMAC/encryption key readiness depends on key length and use (not graded as an asymmetric signature key)"
        }
        _ => "key type/algorithm not classified; cannot judge PQ readiness",
    };
    Finding::new(
        format!("jwk key {id}"),
        status,
        format!(
            "JWK key {id} at {path}: {}; {verdict}; public metadata only (no key material printed)",
            parts.join(", ")
        ),
    )
    .with_check("jwk-key")
    .with_evidence(Evidence {
        protocol: "jwk".into(),
        jwk: Some(j.clone()),
        ..Default::default()
    })
}

fn ssh_key_entry(line: &str) -> Option<(&str, &str)> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    for i in 0..tokens.len().saturating_sub(1) {
        let kind = tokens[i].trim_matches(|c| c == '"' || c == '\'');
        if is_ssh_key_type(kind) && looks_like_base64(tokens[i + 1]) {
            return Some((kind, tokens[i + 1]));
        }
    }
    None
}

struct SshCertReader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> SshCertReader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        if end > self.b.len() {
            return None;
        }
        let out = &self.b[self.pos..end];
        self.pos = end;
        Some(out)
    }
    fn u32(&mut self) -> Option<u32> {
        let b = self.take(4)?;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Option<u64> {
        let b = self.take(8)?;
        Some(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
    fn string(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
}

struct SshCert {
    key_type: String,
    cert_type: &'static str,
    key_id: String,
    principals: Vec<String>,
    valid_after: u64,
    valid_before: u64,
    ca_key_type: String,
    signature_algorithm: String,
    signature_verified: Option<bool>,
}

fn mpint_bytes(b: &[u8]) -> &[u8] {
    let mut b = b;
    while b.len() > 1 && b[0] == 0 {
        b = &b[1..];
    }
    b
}

fn der_len(n: usize) -> Vec<u8> {
    if n < 128 {
        vec![n as u8]
    } else if n < 256 {
        vec![0x81, n as u8]
    } else {
        vec![0x82, (n >> 8) as u8, (n & 0xff) as u8]
    }
}

fn der_integer(bytes: &[u8]) -> Vec<u8> {
    let b = mpint_bytes(bytes);
    let needs_zero = b.first().is_some_and(|x| x & 0x80 != 0);
    let mut content = Vec::with_capacity(b.len() + 1);
    if needs_zero {
        content.push(0);
    }
    content.extend_from_slice(b);
    let mut out = vec![0x02];
    out.extend(der_len(content.len()));
    out.extend(content);
    out
}

/// Convert an OpenSSH ECDSA signature (two mpints r, s) to DER for aws-lc-rs.
fn ecdsa_signature_der(sig: &[u8]) -> Option<Vec<u8>> {
    let mut r = SshCertReader { b: sig, pos: 0 };
    let r_bytes = mpint_bytes(r.string()?);
    let s_bytes = mpint_bytes(r.string()?);
    let mut content = der_integer(r_bytes);
    content.extend(der_integer(s_bytes));
    let mut out = vec![0x30];
    out.extend(der_len(content.len()));
    out.extend(content);
    Some(out)
}

/// Verify an OpenSSH certificate's CA signature for the supported algorithms.
/// `None` when the CA key or signature algorithm is not supported.
fn verify_ssh_cert_signature(
    ca_blob: &[u8],
    sig_alg: &str,
    sig: &[u8],
    signed: &[u8],
) -> Option<bool> {
    let mut ca = SshCertReader { b: ca_blob, pos: 0 };
    let key_type = std::str::from_utf8(ca.string()?).ok()?.to_ascii_lowercase();
    match key_type.as_str() {
        "ssh-ed25519" => {
            if !sig_alg.eq_ignore_ascii_case("ssh-ed25519") {
                return None;
            }
            let pk = ca.string()?;
            Some(
                UnparsedPublicKey::new(&signature::ED25519, pk)
                    .verify(signed, sig)
                    .is_ok(),
            )
        }
        "ssh-rsa" => {
            let e = mpint_bytes(ca.string()?);
            let n = mpint_bytes(ca.string()?);
            let params = match sig_alg {
                "rsa-sha2-256" => &signature::RSA_PKCS1_2048_8192_SHA256,
                "rsa-sha2-512" => &signature::RSA_PKCS1_2048_8192_SHA512,
                "ssh-rsa" => &signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
                _ => return None,
            };
            let components = RsaPublicKeyComponents { n, e };
            let parsed = components.to_parsed_public_key(params).ok()?;
            Some(parsed.verify_sig(signed, sig).is_ok())
        }
        k if k.starts_with("ecdsa-sha2-") => {
            if !sig_alg.eq_ignore_ascii_case(k) {
                return None;
            }
            let curve = std::str::from_utf8(ca.string()?).ok()?.to_ascii_lowercase();
            let q = ca.string()?;
            let alg: &'static dyn signature::VerificationAlgorithm = match curve.as_str() {
                "nistp256" => &signature::ECDSA_P256_SHA256_ASN1,
                "nistp384" => &signature::ECDSA_P384_SHA384_ASN1,
                "nistp521" => &signature::ECDSA_P521_SHA512_ASN1,
                _ => return None,
            };
            let der = ecdsa_signature_der(sig)?;
            Some(UnparsedPublicKey::new(alg, q).verify(signed, &der).is_ok())
        }
        _ => None,
    }
}

/// Parse an OpenSSH certificate public-key blob (`*-cert-v01@openssh.com`):
/// leaf key type, certificate type/key id/validity/principals and the signing
/// CA public-key algorithm. The CA signature itself is not verified.
fn parse_ssh_certificate(kind: &str, b64: &str) -> Option<SshCert> {
    const SUFFIX: &str = "-cert-v01@openssh.com";
    let lower = kind.to_ascii_lowercase();
    if !lower.ends_with(SUFFIX) {
        return None;
    }
    let base = &kind[..kind.len() - SUFFIX.len()];
    let base_lower = base.to_ascii_lowercase();
    let blob = BASE64.decode(b64).ok()?;
    let mut r = SshCertReader { b: &blob, pos: 0 };
    if r.string()? != kind.as_bytes() {
        return None;
    }
    let _nonce = r.string()?;
    match base_lower.as_str() {
        "ssh-rsa" => {
            r.string()?;
            r.string()?;
        }
        "ssh-dss" => {
            for _ in 0..4 {
                r.string()?;
            }
        }
        b if b.starts_with("sk-ecdsa-sha2-") => {
            for _ in 0..3 {
                r.string()?;
            }
        }
        b if b.starts_with("ecdsa-sha2-") => {
            for _ in 0..2 {
                r.string()?;
            }
        }
        "sk-ssh-ed25519@openssh.com" => {
            r.string()?;
            r.string()?;
        }
        b if b == "ssh-ed25519"
            || b.starts_with("ssh-mldsa")
            || b.starts_with("ssh-slh")
            || b.starts_with("ssh-xmss") =>
        {
            r.string()?;
        }
        _ => return None,
    }
    let _serial = r.u64()?;
    let cert_type = match r.u32()? {
        1 => "user",
        2 => "host",
        _ => return None,
    };
    let key_id = String::from_utf8_lossy(r.string()?).into_owned();
    let principals_blob = r.string()?;
    let mut principals = Vec::new();
    let mut pr = SshCertReader {
        b: principals_blob,
        pos: 0,
    };
    while pr.pos < pr.b.len() {
        principals.push(String::from_utf8_lossy(pr.string()?).into_owned());
    }
    let valid_after = r.u64()?;
    let valid_before = r.u64()?;
    let _critical = r.string()?;
    let _extensions = r.string()?;
    let _reserved = r.string()?;
    let ca_blob = r.string()?;
    let mut ca = SshCertReader { b: ca_blob, pos: 0 };
    let ca_key_type = String::from_utf8_lossy(ca.string()?).into_owned();
    if ca_key_type.is_empty() {
        return None;
    }
    let sig_start = r.pos;
    let signature_blob = r.string()?;
    let mut sr = SshCertReader {
        b: signature_blob,
        pos: 0,
    };
    let signature_algorithm = String::from_utf8_lossy(sr.string()?).into_owned();
    let signature_bytes = sr.string()?;
    let signature_verified = verify_ssh_cert_signature(
        ca_blob,
        &signature_algorithm,
        signature_bytes,
        &blob[..sig_start],
    );
    Some(SshCert {
        key_type: base.to_string(),
        cert_type,
        key_id,
        principals,
        valid_after,
        valid_before,
        ca_key_type,
        signature_algorithm,
        signature_verified,
    })
}

fn looks_like_base64(s: &str) -> bool {
    s.len() >= 20
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

fn is_ssh_key_type(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.starts_with("ssh-")
        || lower.starts_with("ecdsa-")
        || lower.starts_with("sk-ssh-")
        || lower.starts_with("sk-ecdsa-")
        || lower.contains("ml-dsa")
        || lower.contains("mldsa")
        || lower.contains("slh-dsa")
        || lower.contains("slhdsa")
}

fn ssh_status(kind: &str) -> Status {
    let lower = kind.to_ascii_lowercase();
    if lower.contains("ml-dsa")
        || lower.contains("mldsa")
        || lower.contains("slh-dsa")
        || lower.contains("slhdsa")
    {
        Status::Pq
    } else if lower.starts_with("ssh-")
        || lower.starts_with("ecdsa-")
        || lower.starts_with("sk-ssh-")
        || lower.starts_with("sk-ecdsa-")
    {
        Status::NotPq
    } else {
        Status::Unknown
    }
}

fn ssh_cert_finding(path: &str, cert: &SshCert) -> Finding {
    let leaf = ssh_status(&cert.key_type);
    let ca = ssh_status(&cert.ca_key_type);
    let status = match (leaf, ca) {
        (Status::Pq, Status::Pq) => Status::Pq,
        (Status::NotPq, Status::NotPq) => Status::NotPq,
        (Status::Unknown, _) | (_, Status::Unknown) => Status::Unknown,
        _ => Status::Partial,
    };
    let word = |s: Status| match s {
        Status::Pq => "PQ",
        Status::NotPq => "classical",
        Status::Partial => "mixed",
        _ => "unknown",
    };
    let validity = if cert.valid_before == u64::MAX {
        format!(
            "valid from {} (no expiry)",
            cert::date(cert.valid_after as i64)
        )
    } else {
        format!(
            "valid {} to {}",
            cert::date(cert.valid_after as i64),
            cert::date(cert.valid_before as i64)
        )
    };
    let principals = if cert.principals.is_empty() {
        "any principal".to_string()
    } else {
        format!("{} principal(s)", cert.principals.len())
    };
    let now = now_unix() as u64;
    let validity_note = if cert.valid_before != u64::MAX && now > cert.valid_before {
        format!(", EXPIRED {}", cert::date(cert.valid_before as i64))
    } else if now < cert.valid_after {
        format!(
            ", not yet valid until {}",
            cert::date(cert.valid_after as i64)
        )
    } else {
        String::new()
    };
    let sig_note = match cert.signature_verified {
        Some(true) => "CA signature verified".to_string(),
        Some(false) => "CA signature does not verify".to_string(),
        None => format!(
            "CA signature not verified ({} unsupported)",
            cert.signature_algorithm
        ),
    };
    let detail = format!(
        "SSH {} certificate {} at {path}: leaf key {} ({}) signed by CA key {} ({}); {validity}{validity_note}, {principals}; {sig_note}; CA trust and certificate use are not verified",
        cert.cert_type,
        cert.key_id,
        cert.key_type,
        word(leaf),
        cert.ca_key_type,
        word(ca),
    );
    Finding::new(
        format!("ssh {} certificate {}", cert.cert_type, cert.key_id),
        status,
        detail,
    )
    .with_check("ssh-cert")
    .with_evidence(Evidence {
        protocol: "ssh".into(),
        ssh_host_keys: vec![cert.key_type.clone(), cert.ca_key_type.clone()],
        ..Default::default()
    })
}

fn ssh_finding(path: &str, kind: &str) -> Finding {
    let status = ssh_status(kind);
    let verdict = match status {
        Status::Pq => "post-quantum signature key",
        Status::NotPq => "classical signature key; not PQ ready",
        _ => "unknown signature algorithm",
    };
    Finding::new(
        format!("ssh key {kind}"),
        status,
        format!("{kind} public key at {path}: {verdict}"),
    )
    .with_check("ssh-key")
    .with_evidence(Evidence {
        protocol: "ssh".into(),
        ssh_host_keys: vec![kind.to_string()],
        ..Default::default()
    })
}

pub fn footer(scan: &Scan) -> String {
    let mut s = format!(
        "Scanned {} file(s) ({} bytes) for certificates (including PKCS#7/CMS bundles), X.509 CRLs, PEM public keys, SSH public keys/certificates, JWK/JWKS metadata, private-key headers and keystore/truststore metadata. Certificates, PEM public keys, SSH keys/certificate leaf+CA keys, JWK metadata and JKS private-key entries are graded by their key/certificate algorithms; private-key blocks are reported as metadata-only and never decrypted/parsed; linked PEM bundles and JKS private-key chains are checked for issuer links, signatures, expiry and CA constraints (no trust-anchor lookup); JKS trusted certificates are parsed without passwords, while PKCS#12/JCEKS/BCFKS contents are not decrypted. Private key material is never printed; code-signing keys, key custody and data at rest are outside this command.",
        scan.files, scan.bytes_read
    );
    if scan.skipped_large > 0 {
        s.push_str(&format!(
            " {} file(s) over {} MiB were skipped.",
            scan.skipped_large,
            MAX_FILE >> 20
        ));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pq-doctor-keys-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn grades_der_and_pem_certificates() {
        let c = rcgen::generate_simple_self_signed(vec!["db.internal".into()]).unwrap();
        let der = c.cert.der();
        let info = cert::parse(der.as_ref()).unwrap();
        assert_eq!(cert_finding("db.der", &info).status, Status::NotPq);
        let pem = c.cert.pem();
        let d = tmp("pem");
        fs::write(d.join("db.pem"), pem).unwrap();
        let out = scan(&[d]).unwrap();
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].check, "x509-cert");
        assert_eq!(out.findings[0].status, Status::NotPq);
        assert_eq!(out.findings[0].evidence.as_ref().unwrap().protocol, "x509");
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
    fn make_jks(certs: &[&[u8]], key_bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        push_u32(&mut out, JKS_MAGIC);
        push_u32(&mut out, 2); // version
        push_u32(&mut out, 2); // entries
                               // private key entry with a one-cert chain
        push_u32(&mut out, 1);
        push_utf(&mut out, "signing");
        push_u64(&mut out, 0);
        push_u32(&mut out, key_bytes.len() as u32);
        out.extend_from_slice(key_bytes);
        push_u32(&mut out, 1);
        push_utf(&mut out, "X.509");
        push_u32(&mut out, certs[0].len() as u32);
        out.extend_from_slice(certs[0]);
        // trusted certificate entry
        push_u32(&mut out, 2);
        push_utf(&mut out, "trusted");
        push_u64(&mut out, 0);
        push_utf(&mut out, "X.509");
        push_u32(&mut out, certs[1].len() as u32);
        out.extend_from_slice(certs[1]);
        out
    }

    #[test]
    fn parses_jks_metadata_without_key_material() {
        let c1 = rcgen::generate_simple_self_signed(vec!["leaf.internal".into()]).unwrap();
        let c2 = rcgen::generate_simple_self_signed(vec!["root.internal".into()]).unwrap();
        let der1 = c1.cert.der();
        let der2 = c2.cert.der();
        let jks = make_jks(&[der1.as_ref(), der2.as_ref()], b"SECRETKEYBYTES");
        let d = tmp("jks");
        fs::write(d.join("app.jks"), &jks).unwrap();
        fs::write(d.join("legacy.p12"), b"not-a-real-p12").unwrap();
        fs::write(d.join("store.bcfks"), b"not-a-real-bcfks").unwrap();
        let out = scan(&[d]).unwrap();
        let checks: Vec<&str> = out.findings.iter().map(|f| f.check.as_str()).collect();
        assert!(checks.contains(&"x509-cert"), "{checks:?}");
        assert!(checks.contains(&"keystore-private-key"), "{checks:?}");
        assert!(checks.contains(&"keystore"), "{checks:?}");
        let priv_row = out
            .findings
            .iter()
            .find(|f| f.check == "keystore-private-key")
            .unwrap();
        assert_eq!(priv_row.layer, "keystore private key signing");
        assert_eq!(priv_row.status, Status::NotPq);
        assert!(priv_row.detail.contains("not decrypted"));
        assert!(!priv_row.detail.contains("SECRETKEYBYTES"));
        let keystores: Vec<&Finding> = out
            .findings
            .iter()
            .filter(|f| f.check == "keystore")
            .collect();
        assert!(keystores.iter().any(|f| f.layer.contains("PKCS#12")));
        assert!(keystores.iter().any(|f| f.layer.contains("BCFKS")));
        assert!(keystores
            .iter()
            .any(|f| f.detail.contains("1 private key entry")
                && f.detail.contains("1 trusted certificate entry")
                && f.detail.contains("2 certificate(s) parsed")));
    }

    #[test]
    fn malformed_jks_is_info_not_a_verdict() {
        let d = tmp("bad-jks");
        let mut bad = Vec::new();
        push_u32(&mut bad, JKS_MAGIC);
        push_u32(&mut bad, 2);
        push_u32(&mut bad, 1);
        fs::write(d.join("bad.jks"), &bad).unwrap();
        let out = scan(&[d]).unwrap();
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].check, "keystore");
        assert_eq!(out.findings[0].status, Status::Info);
    }

    #[test]
    fn finds_ssh_public_keys_and_ignores_prose() {
        let d = tmp("ssh");
        fs::write(
            d.join("known_hosts"),
            "git.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeFakeFakeFakeFakeFakeFakeFake\n# ssh-rsa is a key type\n",
        )
        .unwrap();
        fs::write(
            d.join("pq.pub"),
            "ssh-mldsa65 AAAAthisIsAFakePostQuantumPublicKey1234567890 test@example\n",
        )
        .unwrap();
        let out = scan(&[d]).unwrap();
        assert_eq!(out.findings.len(), 2);
        let ed = out
            .findings
            .iter()
            .find(|f| f.layer == "ssh key ssh-ed25519")
            .unwrap();
        assert_eq!(ed.status, Status::NotPq);
        let pq = out
            .findings
            .iter()
            .find(|f| f.layer == "ssh key ssh-mldsa65")
            .unwrap();
        assert_eq!(pq.status, Status::Pq);
        assert!(pq
            .evidence
            .as_ref()
            .unwrap()
            .ssh_host_keys
            .contains(&"ssh-mldsa65".to_string()));
    }
}
