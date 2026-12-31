//! `pq-doctor cloud aws|gcp|azure`: every TLS-terminating resource in a
//! cloud account, judged from its TLS policy, and the account's managed
//! certificates for the CBOM.
//!
//! No SDKs: the input is the cloud's own CLI's JSON (`aws`, `gcloud`, `az`),
//! from saved files (`--from-json`, files or directories) or by running the
//! CLI with read-only list/describe calls. The CLI makes the API calls
//! itself with the user's credentials; pq-doctor's network gate can't route
//! those, so running it needs `--online` and is refused air-gapped (as
//! `ecs`). The API hosts are recorded as contacted. Verdicts need no
//! connection to the resources; `--probe` adds a TLS handshake with the
//! public endpoints, gated as named targets.

pub mod aws;
pub mod azure;
pub mod gcp;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::heal::Remedy;
use crate::report::{Evidence, Finding, Status};
use crate::target::Target;

/// The cloud a run is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Provider {
    Aws,
    Gcp,
    Azure,
}

impl Provider {
    /// The CLI pq-doctor runs.
    pub fn cli(self) -> &'static str {
        match self {
            Provider::Aws => "aws",
            Provider::Gcp => "gcloud",
            Provider::Azure => "az",
        }
    }

    /// The report's `scope`.
    pub fn scope(self) -> &'static str {
        match self {
            Provider::Aws => "cloud-aws",
            Provider::Gcp => "cloud-gcp",
            Provider::Azure => "cloud-azure",
        }
    }

    pub fn word(self) -> &'static str {
        match self {
            Provider::Aws => "aws",
            Provider::Gcp => "gcp",
            Provider::Azure => "azure",
        }
    }

    /// Whose APIs the CLI calls, for messages.
    pub fn apis(self) -> &'static str {
        match self {
            Provider::Aws => "the AWS APIs",
            Provider::Gcp => "the Google Cloud APIs",
            Provider::Azure => "the Azure APIs",
        }
    }
}

/// Running a cloud's CLI contacts its APIs: only with `--online`, never
/// air-gapped. `doing` starts the message ("listing ECS services").
pub fn preflight(gate: &crate::net::Gate, cli: &str, apis: &str, doing: &str) -> Result<()> {
    if let Some(src) = &gate.airgap {
        bail!(
            "air-gapped by {src}: refusing to run the {cli} CLI, which contacts {apis}. Run the {cli} commands elsewhere and give their output with --from-json"
        );
    }
    if !gate.online {
        bail!(
            "{doing} runs the {cli} CLI, which contacts {apis} with your credentials: add --online, or give saved {cli} CLI output with --from-json"
        );
    }
    Ok(())
}

/// Run a cloud CLI and parse its JSON output. The caller adds the output
/// flag (`--output json`, `--format=json`, `-o json`).
pub fn run(cli: &str, args: &[&str]) -> Result<Value> {
    let out = std::process::Command::new(cli)
        .args(args)
        .output()
        .with_context(|| format!("running `{cli}` (is its CLI installed and on PATH?)"))?;
    if !out.status.success() {
        bail!(
            "{cli} {}: {}",
            args.iter()
                .take_while(|a| !a.starts_with('-'))
                .copied()
                .collect::<Vec<_>>()
                .join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    if out.stdout.iter().all(u8::is_ascii_whitespace) {
        // `gcloud ... list` prints nothing at all for an empty list.
        return Ok(Value::Array(vec![]));
    }
    serde_json::from_slice(&out.stdout)
        .with_context(|| format!("unexpected output from {cli} {}", args.join(" ")))
}

/// Record the API hosts a CLI is about to contact.
pub fn record(hosts: impl IntoIterator<Item = String>, why: &str) {
    for host in hosts {
        crate::net::gate().record(crate::net::Contact {
            host,
            port: 443,
            why: why.to_string(),
        });
    }
}

/// The JSON files given with `--from-json`: files as they are, directories'
/// `*.json` files (not recursive), in name order.
pub fn read_inputs(paths: &[PathBuf]) -> Result<Vec<(PathBuf, Value)>> {
    let mut files = vec![];
    for p in paths {
        if p.is_dir() {
            let mut in_dir: Vec<PathBuf> = std::fs::read_dir(p)
                .with_context(|| format!("reading {}", p.display()))?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|f| f.is_file() && f.extension().is_some_and(|x| x == "json"))
                .collect();
            in_dir.sort();
            if in_dir.is_empty() {
                bail!("{} has no .json files", p.display());
            }
            files.extend(in_dir);
        } else {
            files.push(p.clone());
        }
    }
    files
        .into_iter()
        .map(|f| {
            use std::io::Read as _;
            let file =
                std::fs::File::open(&f).with_context(|| format!("reading {}", f.display()))?;
            let meta = file.metadata()?;
            if !meta.is_file() {
                bail!("{} is not a regular file", f.display());
            }
            if meta.len() > 64 << 20 {
                bail!("{} is over the 64 MiB JSON file limit", f.display());
            }
            let mut raw = Vec::new();
            file.take((64 << 20) + 1)
                .read_to_end(&mut raw)
                .with_context(|| format!("reading {}", f.display()))?;
            if raw.len() as u64 > 64 << 20 {
                bail!("{} is over the 64 MiB JSON file limit", f.display());
            }
            let v = serde_json::from_slice(&raw)
                .with_context(|| format!("{} is not JSON", f.display()))?;
            Ok((f, v))
        })
        .collect()
}

/// A managed certificate, as the cloud describes it: metadata only (never
/// a private key or secret). Goes into the CBOM.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CloudCert {
    /// Which service holds it: `aws-acm`, `gcp-compute`,
    /// `gcp-certificate-manager`, `azure-key-vault`.
    pub provider: String,
    /// Its id there: an ARN, a resource name or URL.
    pub id: String,
    /// The main domain (or the certificate's name when it has none).
    pub domain: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sans: Vec<String>,
    /// `RSA`, `EC`, or empty when the cloud doesn't say.
    pub key_algorithm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_size: Option<u32>,
    /// `P-256`, `P-384`, `P-521` for EC keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub curve: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// SHA-256 of the certificate, when its public PEM was in the output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// `ISSUED`, `ACTIVE`, `enabled`, ... as the cloud says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_use: Option<bool>,
}

impl CloudCert {
    /// "RSA-2048", "EC P-256", or "unknown key".
    pub fn key_label(&self) -> String {
        match (self.key_algorithm.as_str(), &self.curve, self.key_size) {
            ("", _, _) => "unknown key".into(),
            ("EC", Some(c), _) => format!("EC {c}"),
            ("RSA", _, Some(n)) => format!("RSA-{n}"),
            (a, _, _) => a.to_string(),
        }
    }

    /// Fill the key, issuer and fingerprint from the certificate's public PEM.
    pub fn fill_from_pem(&mut self, pem: &str) {
        let Some(der) = first_pem_der(pem) else {
            return;
        };
        let Some(c) = crate::cert::parse(&der) else {
            return;
        };
        self.key_algorithm = c.key_algorithm.clone();
        self.key_size = c.key_size;
        self.curve = c.curve.clone();
        self.issuer = Some(c.issuer.clone());
        self.sha256 = Some(c.sha256.clone());
        self.not_before_unix = Some(c.not_before_unix);
        self.not_after_unix = Some(c.not_after_unix);
    }

    /// The certificate's row: info (not a key-exchange verdict).
    pub fn finding(self, what: &str, now: i64) -> Finding {
        let mut parts = vec![self.key_label()];
        if let Some(t) = self.not_after_unix {
            let days = (t - now).div_euclid(86_400);
            parts.push(if days < 0 {
                format!(
                    "expired {}",
                    crate::cert::rfc3339(t).get(..10).unwrap_or("")
                )
            } else {
                format!(
                    "expires {} ({days} days)",
                    crate::cert::rfc3339(t).get(..10).unwrap_or("")
                )
            });
        }
        if let Some(s) = &self.state {
            parts.push(s.to_lowercase());
        }
        match self.in_use {
            Some(true) => parts.push("in use".into()),
            Some(false) => parts.push("not in use".into()),
            None => {}
        }
        let detail = format!(
            "{}; a classical certificate key: key exchange, not the certificate, is what protects recorded traffic; --profile nist reports its NIST classical tier",
            parts.join(", ")
        );
        let layer = format!("{what} certificate {}", self.domain);
        Finding::new(layer, Status::Info, detail)
            .with_check("cloud-cert")
            .with_evidence(Evidence {
                protocol: "x509".into(),
                cloud_cert: Some(self),
                ..Default::default()
            })
    }
}

fn first_pem_der(pem: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let start = pem.find("-----BEGIN CERTIFICATE-----")? + "-----BEGIN CERTIFICATE-----".len();
    let end = start + pem[start..].find("-----END CERTIFICATE-----")?;
    let b64: String = pem[start..end]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD.decode(b64).ok()
}

/// What a cloud run found.
#[derive(Debug, Default)]
pub struct Analysis {
    /// Policy rows, then certificate rows.
    pub rows: Vec<Finding>,
    /// Public endpoints `--probe` would contact.
    pub targets: Vec<Target>,
    /// Notes for under the table.
    pub notes: Vec<String>,
    /// AWS account id, GCP project id, Azure subscription id.
    pub account: Option<String>,
    /// AWS regions (scanned or seen in the input).
    pub regions: BTreeSet<String>,
    /// Account, project, resource group and resource names: `--redact`
    /// replaces them wherever they appear.
    pub names: BTreeSet<String>,
}

impl Analysis {
    /// The report's labels: `cloud`, and for AWS the regions.
    pub fn labels(&self, p: Provider) -> Vec<(String, String)> {
        let mut l = vec![("cloud".to_string(), p.word().to_string())];
        if !self.regions.is_empty() {
            let all = self.regions.iter().cloned().collect::<Vec<_>>().join(",");
            l.push((
                "regions".into(),
                if all.len() <= 256 {
                    all
                } else {
                    format!("{} regions", self.regions.len())
                },
            ));
        }
        l
    }
}

/// Unix seconds from the clouds' timestamps: RFC 3339 (`2027-01-15T23:59:59Z`,
/// `+00:00`, fractions), a bare date, or a number of seconds.
pub fn parse_time(v: &Value) -> Option<i64> {
    if let Some(n) = v.as_f64() {
        return Some(n as i64);
    }
    let s = v.as_str()?.trim();
    let num = |a: usize, b: usize| s.get(a..b)?.parse::<i64>().ok();
    let (y, mo, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    if s.get(4..5)? != "-"
        || s.get(7..8)? != "-"
        || !(1..=12).contains(&mo)
        || !(1..=31).contains(&d)
    {
        return None;
    }
    let days = days_from_civil(y, mo, d);
    if s.len() == 10 {
        return Some(days * 86_400);
    }
    let (h, mi, sec) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    let mut t = days * 86_400 + h * 3600 + mi * 60 + sec;
    let rest = s.get(19..)?;
    let rest = rest.trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
    if let Some(off) = rest.strip_prefix(['+', '-']) {
        let sign = if rest.starts_with('-') { -1 } else { 1 };
        let oh: i64 = off.get(0..2)?.parse().ok()?;
        let om: i64 = off.get(3..5).or(off.get(2..4))?.parse().ok()?;
        t -= sign * (oh * 3600 + om * 60);
    }
    Some(t)
}

/// Days since 1970-01-01 (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// A string field, or "".
pub(crate) fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

/// The last `/`-separated part of a resource URL or id.
pub(crate) fn last(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// A file given to `--from-json`, for errors.
pub(crate) fn named(p: &Path) -> String {
    p.display().to_string()
}

/// The fix for a cloud row, if it has one.
pub fn remedy(f: &Finding) -> Option<Remedy> {
    aws::remedy(f)
        .or_else(|| gcp::remedy(f))
        .or_else(|| azure::remedy(f))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn times() {
        assert_eq!(parse_time(&json!("1970-01-01T00:00:00Z")), Some(0));
        assert_eq!(
            parse_time(&json!("2027-01-15T23:59:59+00:00")),
            Some(1_800_057_599)
        );
        assert_eq!(
            parse_time(&json!("2027-01-15T23:59:59.123456+00:00")),
            Some(1_800_057_599)
        );
        assert_eq!(
            parse_time(&json!("2027-01-16T01:59:59+02:00")),
            Some(1_800_057_599)
        );
        assert_eq!(
            parse_time(&json!("2027-01-15")),
            Some(1_800_057_599 - 86_399)
        );
        assert_eq!(parse_time(&json!(1_800_057_599.0)), Some(1_800_057_599));
        assert_eq!(parse_time(&json!("soon")), None);
        assert_eq!(parse_time(&json!(null)), None);
    }

    #[test]
    fn certificate_rows_are_info_with_evidence() {
        let c = CloudCert {
            provider: "aws-acm".into(),
            id: "arn:aws:acm:eu-west-1:123456789012:certificate/1".into(),
            domain: "shop.example.com".into(),
            key_algorithm: "EC".into(),
            curve: Some("P-256".into()),
            not_after_unix: Some(1_800_057_599),
            in_use: Some(true),
            ..Default::default()
        };
        let f = c.finding("ACM", 1_800_057_599 - 10 * 86_400);
        assert_eq!(f.status, Status::Info);
        assert_eq!(f.check, "cloud-cert");
        assert_eq!(f.layer, "ACM certificate shop.example.com");
        assert!(
            f.detail
                .starts_with("EC P-256, expires 2027-01-15 (10 days), in use"),
            "{}",
            f.detail
        );
        assert!(f.evidence.unwrap().cloud_cert.is_some());
    }

    #[test]
    fn pem_fills_the_key() {
        let cert = rcgen::generate_simple_self_signed(vec!["shop.example.com".into()]).unwrap();
        let mut c = CloudCert::default();
        c.fill_from_pem(&cert.cert.pem());
        assert!(c.key_label().starts_with("EC P-"), "{}", c.key_label());
        assert_eq!(c.sha256.as_deref().map(str::len), Some(64));
        assert!(c.not_after_unix.is_some());
        let mut none = CloudCert::default();
        none.fill_from_pem("not a certificate");
        assert_eq!(none.key_label(), "unknown key");
    }

    #[test]
    fn preflight_needs_online_and_no_air_gap() {
        use crate::net::{AirGap, Gate, Trace};
        let off = Gate::new(None, false, Trace::default()).unwrap();
        let e = preflight(&off, "gcloud", "the Google Cloud APIs", "cloud gcp")
            .unwrap_err()
            .to_string();
        assert!(e.contains("--online") && e.contains("gcloud"), "{e}");
        let gapped = Gate::new(Some(AirGap::Flag), true, Trace::default());
        // --online under air-gap is refused when the gate is built.
        assert!(gapped.is_err() || preflight(&gapped.unwrap(), "az", "x", "y").is_err());
        let gapped = Gate::new(Some(AirGap::Flag), false, Trace::default()).unwrap();
        assert!(preflight(&gapped, "az", "the Azure APIs", "cloud azure")
            .unwrap_err()
            .to_string()
            .contains("refusing to run the az CLI"));
    }

    #[test]
    fn labels_carry_the_regions() {
        let mut a = Analysis::default();
        assert_eq!(a.labels(Provider::Gcp), [("cloud".into(), "gcp".into())]);
        a.regions.insert("eu-west-1".into());
        a.regions.insert("us-east-1".into());
        assert_eq!(a.labels(Provider::Aws)[1].1, "eu-west-1,us-east-1");
        for i in 0..40 {
            a.regions.insert(format!("xx-region-{i}"));
        }
        assert_eq!(a.labels(Provider::Aws)[1].1, "42 regions");
    }
}
