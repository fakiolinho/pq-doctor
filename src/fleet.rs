//! `pq-doctor merge`: many saved `--json` reports, one fleet view.
//!
//! Reads local files only (a file, a directory of `*.json` / `*.ndjson`
//! files, or stdin), never the network. Each document must be a pq-doctor
//! report with `schema_version` 1.x; anything else is skipped with a
//! warning that says why. The newest report per asset and scope is kept
//! (`--all` keeps every one), each row is tagged with its asset and its id
//! prefixed with `<asset>/`, and the assets are grouped by asset, OS, scope
//! or a label for the table, HTML and Markdown.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::redact::Redactor;
use crate::report::{assign_ids, check_for_layer, Counts, Coverage, Finding, Status};
use crate::ui;

/// The largest file (or stdin) merge reads, like `push --file`.
pub const MAX_FILE: u64 = 64 * 1024 * 1024;

/// What `--group-by` selects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupBy {
    Asset,
    Os,
    Scope,
    /// `label:<key>`: the value of that `--asset-label`.
    Label(String),
}

impl GroupBy {
    /// As given on the command line (`asset`, `label:env`).
    pub fn name(&self) -> String {
        match self {
            GroupBy::Asset => "asset".into(),
            GroupBy::Os => "os".into(),
            GroupBy::Scope => "scope".into(),
            GroupBy::Label(k) => format!("label:{k}"),
        }
    }

    fn group(&self, a: &Asset) -> String {
        match self {
            GroupBy::Asset => a.asset.clone(),
            // `os` is the machine that made the report: the asset's own
            // only for a host audit.
            GroupBy::Os if a.scope != "host" => "not a host audit".into(),
            GroupBy::Os if a.os.is_empty() => "unknown OS".into(),
            GroupBy::Os => a.os.clone(),
            GroupBy::Scope => a.scope.clone(),
            GroupBy::Label(k) => match a.labels.get(k) {
                Some(v) => format!("{k}={v}"),
                None => format!("{k} not set"),
            },
        }
    }
}

/// `--group-by`: `asset`, `os`, `scope` or `label:<key>`.
pub fn parse_group_by(s: &str) -> Result<GroupBy, String> {
    match s {
        "asset" => Ok(GroupBy::Asset),
        "os" => Ok(GroupBy::Os),
        "scope" => Ok(GroupBy::Scope),
        _ => match s.strip_prefix("label:") {
            Some(k) => crate::identity::parse_label(&format!("{k}=x"))
                .map(|(k, _)| GroupBy::Label(k))
                .map_err(|e| format!("--group-by {s}: {e}")),
            None => Err(format!(
                "expected asset, os, scope or label:<key>, got {s:?}"
            )),
        },
    }
}

/// A report as merge reads it: the envelope's identity and the rows.
#[derive(Debug, Clone, Deserialize)]
pub struct Input {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub generated_at_unix: u64,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub asset: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// `pq` or `cnsa2`; reports from before 0.17 have none (`pq`).
    #[serde(default)]
    pub profile: String,
    /// Signature verification status, computed when the report is read.
    #[serde(skip)]
    pub signature: Option<crate::sign::Summary>,
    pub findings: Vec<Finding>,
}

/// What was read: the reports, and a line per document skipped.
#[derive(Debug, Default)]
pub struct Loaded {
    pub reports: Vec<Input>,
    pub skipped: Vec<String>,
}

/// The files behind the arguments: files as given, directories walked for
/// `*.json` and `*.ndjson` (sorted; symbolic links to directories are not
/// followed), `-` for stdin. A path that doesn't exist is an error.
pub fn expand(sources: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for s in sources {
        if s.as_os_str() == "-" {
            out.push(s.clone());
            continue;
        }
        let meta = std::fs::metadata(s).with_context(|| format!("reading {}", s.display()))?;
        if meta.is_dir() {
            walk(s, &mut out).with_context(|| format!("reading {}", s.display()))?;
        } else {
            out.push(s.clone());
        }
    }
    Ok(out)
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    entries.sort();
    for p in entries {
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.is_dir() {
            walk(&p, out)?;
        } else if p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json") || e.eq_ignore_ascii_case("ndjson"))
            && std::fs::metadata(&p).is_ok_and(|m| m.is_file())
        {
            out.push(p);
        }
    }
    Ok(())
}

/// Read every report behind the arguments.
pub fn load(sources: &[PathBuf]) -> Result<Loaded> {
    let mut l = Loaded::default();
    for p in expand(sources)? {
        let stdin = p.as_os_str() == "-";
        let name = if stdin {
            "stdin".to_string()
        } else {
            p.display().to_string()
        };
        let mut bytes = Vec::new();
        let read = if stdin {
            std::io::stdin()
                .take(MAX_FILE + 1)
                .read_to_end(&mut bytes)
                .map(|_| ())
        } else {
            std::fs::File::open(&p)
                .and_then(|f| f.take(MAX_FILE + 1).read_to_end(&mut bytes).map(|_| ()))
        };
        if let Err(e) = read {
            l.skipped.push(format!("{name}: can't read it: {e}"));
            continue;
        }
        if bytes.len() as u64 > MAX_FILE {
            l.skipped
                .push(format!("{name}: over {} MiB", MAX_FILE >> 20));
            continue;
        }
        parse(&bytes, &name, &mut l);
    }
    Ok(l)
}

/// One JSON document, or several one after another (NDJSON, or
/// `cat *.json`). pq-doctor's own closing `Contacted: ...` line, which
/// `kubectl logs` mixes into a pod's output, is passed over. After text
/// that isn't JSON, reading resumes at the next line that starts with `{`.
pub fn parse(bytes: &[u8], name: &str, l: &mut Loaded) {
    let next_line = |at: usize| {
        bytes[at..]
            .iter()
            .position(|b| *b == b'\n')
            .map_or(bytes.len(), |i| at + i + 1)
    };
    let mut found: Vec<(usize, Result<Value, String>)> = Vec::new();
    let mut pos = 0;
    let mut resync = false;
    let mut scanned = 0usize;
    let mut line_no = 1usize;
    while pos < bytes.len() {
        let ws = bytes[pos..]
            .iter()
            .take_while(|b| b.is_ascii_whitespace())
            .count();
        let start = pos + ws;
        if start >= bytes.len() {
            break;
        }
        let at_line_start = start == 0 || bytes[start - 1] == b'\n';
        if bytes[start..].starts_with(b"Contacted: ")
            || (resync && !(at_line_start && bytes[start] == b'{'))
        {
            pos = next_line(start);
            continue;
        }
        resync = false;
        if found.len() >= 10_000 {
            l.skipped.push(format!(
                "{name}: over 10000 JSON documents; remaining skipped"
            ));
            break;
        }
        line_no += bytes[scanned..start]
            .iter()
            .filter(|b| **b == b'\n')
            .count();
        scanned = start;
        let mut it = serde_json::Deserializer::from_slice(&bytes[start..]).into_iter::<Value>();
        match it.next() {
            Some(Ok(v)) => {
                found.push((line_no, Ok(v)));
                pos = start + it.byte_offset();
            }
            Some(Err(e)) => {
                found.push((line_no, Err(e.to_string())));
                pos = next_line(start);
                resync = true;
            }
            None => break,
        }
    }
    if found.is_empty() {
        l.skipped.push(format!("{name}: empty"));
        return;
    }
    let one = found.len() == 1;
    for (line, r) in found {
        let at = if one {
            name.to_string()
        } else {
            format!("{name} line {line}")
        };
        match r.map_err(|e| format!("not JSON ({e})")).and_then(check) {
            Ok(r) => l.reports.push(r),
            Err(why) => l.skipped.push(format!("{at}: {why}")),
        }
    }
}

/// Is this a pq-doctor report merge can read? The reason when not.
fn check(v: Value) -> Result<Input, String> {
    let Some(o) = v.as_object() else {
        return Err("not a JSON object, so not a pq-doctor report".into());
    };
    if o.get("tool").and_then(Value::as_str) != Some("pq-doctor") {
        return Err(
            "not a pq-doctor report (no \"tool\": \"pq-doctor\"; save reports with --json)".into(),
        );
    }
    match o.get("schema_version").and_then(Value::as_str) {
        Some(s) if s.starts_with("1.") => {}
        Some(s) => {
            return Err(format!(
                "schema_version {s}: this pq-doctor reads 1.x reports"
            ))
        }
        None => return Err("no schema_version (made by pq-doctor before 0.9?)".into()),
    }
    if o.get("scope").and_then(Value::as_str) == Some("fleet") {
        return Err("already a fleet report: merge the reports it was made from".into());
    }
    if !o.get("findings").is_some_and(Value::is_array) {
        return Err("no \"findings\" list".into());
    }
    let signature = crate::sign::inspect(&v);
    let mut r: Input =
        serde_json::from_value(v).map_err(|e| format!("malformed pq-doctor report: {e}"))?;
    if r.asset.trim().is_empty() {
        r.asset = if r.hostname.is_empty() {
            "unknown".into()
        } else {
            r.hostname.clone()
        };
    }
    r.signature = Some(signature);
    Ok(r)
}

/// One asset (one report) in the fleet.
#[derive(Debug, Clone, Serialize)]
pub struct Asset {
    pub asset: String,
    pub scope: String,
    pub hostname: String,
    pub os: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    pub generated_at_unix: u64,
    /// The pq-doctor that made the report.
    pub version: String,
    /// The `--profile` its verdicts follow: `pq` or `cnsa2`.
    pub profile: String,
    /// Signature status: verified, verified+pq, unsigned or invalid.
    pub signature: crate::sign::Summary,
    pub counts: Counts,
    pub coverage: Coverage,
    /// Its worst row: not_pq, partial, unknown, pq, or info (nothing judged).
    pub worst: Status,
    /// The `--group-by` group it is in.
    pub group: String,
}

impl Asset {
    /// The asset's OS: the report's `os` for a host audit; for other
    /// scopes that is the scanner's, so none.
    pub fn asset_os(&self) -> &str {
        if self.scope == "host" {
            &self.os
        } else {
            "n/a"
        }
    }
}

/// A check that is not PQ ready on the most assets.
#[derive(Debug, Clone, Serialize)]
pub struct FixFirst {
    pub check: String,
    /// Assets with at least one row of this check not PQ ready.
    pub assets: u64,
    /// Rows of this check not PQ ready, on every asset.
    pub rows: u64,
}

/// One row a cause covers.
#[derive(Debug, Clone, Serialize)]
pub struct CauseRow {
    pub asset: String,
    pub id: String,
    pub layer: String,
    pub status: Status,
}

/// Rows not PQ ready (or partly ready) for one reason, across the fleet:
/// what to fix first, in plain words.
#[derive(Debug, Clone, Serialize)]
pub struct Cause {
    /// Stable key: `lib:LibreSSL 3.3.6`, `plaintext`, `classical-groups`,
    /// `versions`, or `check:<check>`.
    pub key: String,
    /// What is wrong ("LibreSSL 3.3.6 has no ML-KEM").
    pub title: String,
    /// What to do ("Upgrade: needs LibreSSL 4.3+ or OpenSSL 3.5+").
    pub action: String,
    /// Assets with at least one of its rows.
    pub assets: Vec<String>,
    pub rows: Vec<CauseRow>,
}

/// TLS libraries a row's detail names with a version: "LibreSSL 3.3.6".
const LIBS: &[&str] = &[
    "OpenSSL",
    "LibreSSL",
    "BoringSSL",
    "GnuTLS",
    "wolfSSL",
    "mbedTLS",
    "NSS",
];

/// The first "<Library> <version>" in `text`.
fn named_library(text: &str) -> Option<String> {
    let words: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ',' | ';' | ':'))
        .filter(|w| !w.is_empty())
        .collect();
    for w in words.windows(2) {
        let v = w[1];
        if LIBS.contains(&w[0])
            && v.starts_with(|c: char| c.is_ascii_digit())
            && v.contains('.')
            && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')
        {
            return Some(format!("{} {}", w[0], v.trim_end_matches('.')));
        }
    }
    None
}

/// "needs LibreSSL 4.3+ or OpenSSL 3.5+" from a detail, without the rest
/// of the sentence.
fn needs(text: &str) -> Option<String> {
    let i = text.find("needs ")?;
    let rest = &text[i + "needs ".len()..];
    let end = rest.find([';', '(', '\n']).unwrap_or(rest.len());
    let n = rest[..end].trim().trim_end_matches('.');
    (!n.is_empty()).then(|| n.to_string())
}

/// Why a row isn't PQ ready, as a cause shared across rows and assets.
pub fn cause_of(f: &Finding) -> (String, String, String) {
    let d = f.detail.as_str();
    let fix = f
        .fix
        .as_ref()
        .map(|r| r.summary.clone())
        .unwrap_or_default();
    if d.contains("no TLS") || d.contains("plaintext") || d.contains("TLS turned off") {
        return (
            "plaintext".into(),
            "No encryption at all: the service accepts plaintext".into(),
            "Turn TLS on, then make it post-quantum".into(),
        );
    }
    if let Some(note) = crate::vpn::appliance_note(d) {
        return (
            "appliance-tls".into(),
            "TLS ends on an appliance in front (network team / vendor)".into(),
            format!("Appliance firmware or configuration: the network team or the vendor owns the upgrade ({note})"),
        );
    }
    if f.check == "versions-java" || (f.check == "services" && d.starts_with("JVM:")) {
        let unclear = d.contains("provider")
            || d.contains("can't tell")
            || d.contains("could not be read")
            || d.contains("unresolved");
        let title = if unclear {
            "Java runtimes whose ML-KEM support is unclear"
        } else {
            "Java runtimes without ML-KEM"
        };
        let action = if unclear {
            "Check the third-party TLS provider's ML-KEM support, or remove the override pq-doctor could not read"
        } else if d.contains("jdk.tls.namedGroups") {
            "Include X25519MLKEM768 in jdk.tls.namedGroups, or upgrade the runtime to JDK 27"
        } else if d.contains("jdk.tls.disabledAlgorithms")
            || d.contains("jdk.tls.server.protocols")
            || d.contains("jdk.tls.client.protocols")
        {
            "Remove the setting that disables ML-KEM or TLS 1.3, or upgrade the runtime"
        } else {
            "Upgrade the runtime to JDK 27, or set jdk.tls.namedGroups to include X25519MLKEM768"
        };
        return ("java-runtime".into(), title.into(), action.into());
    }
    if d.contains("no OpenSSL config found") || d.contains("statically linked, so its config") {
        return (
            "openssl-config-unknown".into(),
            "OpenSSL library whose config pq-doctor could not find".into(),
            "Set OPENSSL_CONF for the service, or point pq-doctor at the library's OPENSSLDIR, then scan again".into(),
        );
    }
    if d.contains("can't tell its OpenSSL groups")
        || d.contains("OPENSSL_CONF is unknown")
        || (d.contains("could not be read")
            && (d.contains("openssl.cnf") || d.contains("OPENSSL_CONF")))
    {
        return (
            "openssl-config-unreadable".into(),
            "OpenSSL config pq-doctor could not read".into(),
            "Run the scan with the permissions it needs (sudo), or fix the file's permissions, then look again".into(),
        );
    }
    if d.contains("Groups =") || d.contains("MaxProtocol =") {
        return (
            "openssl-config".into(),
            "OpenSSL config that removes ML-KEM".into(),
            "Remove the Groups/MaxProtocol override, or include X25519MLKEM768 and TLS 1.3".into(),
        );
    }
    if f.check.starts_with("versions-") {
        return (
            "versions".into(),
            "Old runtime versions installed alongside new ones".into(),
            "Remove the old versions, or move what runs on them to a version with ML-KEM".into(),
        );
    }
    if let Some(lib) = named_library(d) {
        let action = match needs(d) {
            Some(n) => format!("Upgrade: needs {n}"),
            None if lib.starts_with("LibreSSL") => {
                "Upgrade: needs LibreSSL 4.3+ or OpenSSL 3.5+".into()
            }
            None => "Upgrade: needs OpenSSL 3.5+".into(),
        };
        return (format!("lib:{lib}"), format!("{lib} has no ML-KEM"), action);
    }
    if d.contains("classical only") {
        return (
            "classical-groups".into(),
            "Servers that negotiate only classical key exchange".into(),
            if fix.is_empty() {
                "Offer X25519MLKEM768 in the server's TLS groups".into()
            } else {
                fix
            },
        );
    }
    let title = if fix.is_empty() {
        f.layer.clone()
    } else {
        fix.trim_end_matches('.').to_string()
    };
    let action = f
        .fix
        .as_ref()
        .and_then(|r| r.steps.first())
        .map(|st| st.text.trim_end_matches(':').to_string())
        .filter(|t| !t.is_empty() && t.len() <= 160)
        .unwrap_or_else(|| "See the row's fix".into());
    (format!("check:{}", f.check), title, action)
}

/// The fleet: assets, every row (tagged and with unique ids) and what to
/// fix first.
#[derive(Debug, Default)]
pub struct Fleet {
    pub assets: Vec<Asset>,
    pub findings: Vec<Finding>,
    /// The group of each row, in `findings` order.
    pub groups: Vec<String>,
    pub fix_first: Vec<FixFirst>,
    /// What to fix, grouped by cause: most assets first.
    pub causes: Vec<Cause>,
    /// Reports read, and older ones dropped as duplicates.
    pub read: usize,
    pub dropped: usize,
}

/// The worst status among rows: not PQ ready first; info when nothing was
/// judged.
pub fn worst(findings: &[Finding]) -> Status {
    [Status::NotPq, Status::Partial, Status::Unknown, Status::Pq]
        .into_iter()
        .find(|s| findings.iter().any(|f| f.status == *s))
        .unwrap_or(Status::Info)
}

/// Build the fleet. `all` keeps every report; otherwise the newest per
/// asset and scope (the later one read on a tie). With a redactor, names
/// are pseudonymised before ids and groups are made.
pub fn build(reports: Vec<Input>, all: bool, by: &GroupBy, redact: Option<&Redactor>) -> Fleet {
    let read = reports.len();
    let mut kept: Vec<Input> = Vec::new();
    if all {
        kept = reports;
    } else {
        let mut at: BTreeMap<(String, String), usize> = BTreeMap::new();
        for r in reports {
            let k = (r.asset.clone(), r.scope.clone());
            match at.get(&k) {
                Some(&i) if kept[i].generated_at_unix > r.generated_at_unix => {}
                Some(&i) => kept[i] = r,
                None => {
                    at.insert(k, kept.len());
                    kept.push(r);
                }
            }
        }
    }
    let dropped = read - kept.len();

    let mut assets: Vec<(Asset, Vec<Finding>)> = Vec::new();
    for mut r in kept {
        for f in &mut r.findings {
            if f.check.is_empty() {
                f.check = check_for_layer(&f.layer).to_string();
            }
        }
        if let Some(x) = redact {
            x.learn_host(&r.hostname);
            x.findings(&mut r.findings);
            (r.asset, r.hostname) = x.asset(&r.asset, &r.hostname);
            assign_ids(&mut r.findings);
        } else if r.findings.iter().any(|f| f.id.is_empty()) {
            assign_ids(&mut r.findings);
        }
        let mut a = Asset {
            asset: r.asset,
            scope: r.scope,
            hostname: r.hostname,
            os: r.os,
            labels: r.labels,
            generated_at_unix: r.generated_at_unix,
            version: r.version,
            profile: if r.profile.is_empty() {
                "pq".into()
            } else {
                r.profile
            },
            signature: r.signature.unwrap_or_else(crate::sign::Summary::unsigned),
            counts: Counts::of(&r.findings),
            coverage: Coverage::of(&r.findings),
            worst: worst(&r.findings),
            group: String::new(),
        };
        a.group = by.group(&a);
        assets.push((a, r.findings));
    }
    assets.sort_by(|(a, _), (b, _)| {
        (&a.group, &a.asset, &a.scope, a.generated_at_unix).cmp(&(
            &b.group,
            &b.asset,
            &b.scope,
            b.generated_at_unix,
        ))
    });

    let mut fleet = Fleet {
        read,
        dropped,
        ..Fleet::default()
    };
    let mut seen = HashSet::new();
    let mut next_suffix: HashMap<String, u32> = HashMap::new();
    let mut bad: BTreeMap<String, (BTreeSet<String>, u64)> = BTreeMap::new();
    let mut causes: BTreeMap<String, Cause> = BTreeMap::new();
    for (a, findings) in assets {
        for mut f in findings {
            let base = format!("{}/{}", a.asset, f.id);
            let id = if seen.insert(base.clone()) {
                base
            } else {
                let n = next_suffix.entry(base.clone()).or_insert(2);
                loop {
                    let candidate = format!("{base}-{n}");
                    *n += 1;
                    if seen.insert(candidate.clone()) {
                        break candidate;
                    }
                }
            };
            f.id = id;
            f.asset = a.asset.clone();
            if f.status == Status::NotPq {
                let e = bad.entry(f.check.clone()).or_default();
                e.0.insert(a.asset.clone());
                e.1 += 1;
            }
            // Unknown Java rows (a provider, an override we couldn't read)
            // still deserve a cause; other unknowns are not a fix.
            let java_unknown = f.status == Status::Unknown
                && (f.check == "versions-java"
                    || (f.check == "services" && f.detail.starts_with("JVM:")));
            if matches!(f.status, Status::NotPq | Status::Partial) || java_unknown {
                let (key, title, action) = cause_of(&f);
                let c = causes.entry(key.clone()).or_insert_with(|| Cause {
                    key,
                    title,
                    action,
                    assets: Vec::new(),
                    rows: Vec::new(),
                });
                if !c.assets.contains(&a.asset) {
                    c.assets.push(a.asset.clone());
                }
                c.rows.push(CauseRow {
                    asset: a.asset.clone(),
                    id: f.id.clone(),
                    layer: f.layer.clone(),
                    status: f.status,
                });
            }
            fleet.groups.push(a.group.clone());
            fleet.findings.push(f);
        }
        fleet.assets.push(a);
    }
    let mut first: Vec<FixFirst> = bad
        .into_iter()
        .map(|(check, (assets, rows))| FixFirst {
            check,
            assets: assets.len() as u64,
            rows,
        })
        .collect();
    first.sort_by(|a, b| {
        (b.assets, b.rows)
            .cmp(&(a.assets, a.rows))
            .then_with(|| a.check.cmp(&b.check))
    });
    fleet.fix_first = first;
    let mut causes: Vec<Cause> = causes.into_values().collect();
    // Most assets, then most rows not PQ ready, then most rows.
    causes.sort_by(|a, b| {
        let bad = |c: &Cause| c.rows.iter().filter(|r| r.status == Status::NotPq).count();
        (b.assets.len(), bad(b), b.rows.len())
            .cmp(&(a.assets.len(), bad(a), a.rows.len()))
            .then_with(|| a.key.cmp(&b.key))
    });
    fleet.causes = causes;
    fleet
}

/// How many causes the table shows (HTML: 5, then the rest folded).
pub const CAUSES_SHOWN: usize = 5;

/// Where a cause is: its assets by name, up to three.
pub fn where_(c: &Cause) -> String {
    if c.assets.len() <= 3 {
        c.assets.join(", ")
    } else {
        plural(c.assets.len(), "asset", "assets")
    }
}

/// How many of the "fix first" checks the outputs show.
pub const FIX_FIRST_SHOWN: usize = 10;

impl Fleet {
    /// The fleet's profile: its reports' when they all share one, else
    /// `mixed` (verdicts judged under different rules).
    pub fn profile(&self) -> String {
        let mut it = self.assets.iter().map(|a| a.profile.as_str());
        match it.next() {
            None => "pq".into(),
            Some(first) if it.all(|p| p == first) => first.into(),
            Some(_) => "mixed".into(),
        }
    }

    /// The report's `summary`: how it was merged and what to fix first.
    pub fn summary(&self, by: &GroupBy, skipped: usize) -> Value {
        json!({
            "group_by": by.name(),
            "reports_read": self.read,
            "reports_skipped": skipped,
            "duplicates_dropped": self.dropped,
            "fix_first": self.fix_first.iter().take(FIX_FIRST_SHOWN).collect::<Vec<_>>(),
            "causes": self.causes,
        })
    }

    /// The CBOM: every report's components, each named under its asset.
    pub fn cbom(&self, generated_at: i64) -> Value {
        let rows: Vec<Finding> = self
            .findings
            .iter()
            .map(|f| {
                let mut f = f.clone();
                f.layer = format!("{}/{}", f.asset, f.layer);
                f
            })
            .collect();
        crate::cbom::build(&rows, "fleet", generated_at, &crate::cbom::serial())
    }
}

fn pct(c: &Coverage) -> String {
    c.percent
        .map(|p| format!("{p}%"))
        .unwrap_or_else(|| "n/a".into())
}

/// At most `n` characters, with `…` when cut.
fn fit(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(n.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

fn pad(s: &str, n: usize) -> String {
    format!("{s}{}", " ".repeat(n.saturating_sub(s.chars().count())))
}

fn lpad(s: &str, n: usize) -> String {
    format!("{}{s}", " ".repeat(n.saturating_sub(s.chars().count())))
}

/// The terminal view: a line per asset (under group headings unless
/// grouped by asset), what to fix first across the fleet, the totals.
pub fn table(f: &Fleet, by: &GroupBy, skipped: usize, st: &ui::Style) -> String {
    let mut out = String::new();
    let sub = format!(
        "fleet · {} from {}",
        plural(f.assets.len(), "asset", "assets"),
        plural(f.read, "report", "reports")
    );
    if st.color {
        out.push_str(&st.banner(&sub));
        out.push('\n');
    } else {
        out.push_str(&format!(
            "{} {}\n\n",
            st.bold("pq-doctor"),
            st.dim(&format!("· {sub}"))
        ));
    }
    if f.assets.is_empty() {
        out.push_str("  Nothing to merge.\n");
        return out;
    }
    let indent = if *by == GroupBy::Asset { "  " } else { "    " };
    let names: Vec<String> = f.assets.iter().map(|a| fit(&a.asset, 40)).collect();
    let wa = names
        .iter()
        .map(|n| n.chars().count())
        .max()
        .unwrap_or(0)
        .max(5);
    let ws = f
        .assets
        .iter()
        .map(|a| a.scope.chars().count())
        .max()
        .unwrap_or(0)
        .max(5);
    let wsig = f
        .assets
        .iter()
        .map(|a| a.signature.label().chars().count())
        .max()
        .unwrap_or(0)
        .max(9);
    let head = format!(
        "{indent}{}  {}  {}  {}  {}  {}  {}  {}",
        pad("ASSET", wa),
        pad("SCOPE", ws),
        pad("SIGNATURE", wsig),
        lpad("COVERAGE", 8),
        lpad("NOT PQ", 6),
        lpad("PARTLY", 6),
        lpad("UNKNOWN", 7),
        "WORST"
    );
    out.push_str(&st.dim(&head));
    out.push('\n');
    let mut group: Option<&str> = None;
    for (a, name) in f.assets.iter().zip(&names) {
        if *by != GroupBy::Asset && group != Some(a.group.as_str()) {
            let n = f.assets.iter().filter(|x| x.group == a.group).count();
            out.push_str(&format!(
                "  {} {}\n",
                st.bold(&a.group),
                st.dim(&format!("({})", plural(n, "asset", "assets")))
            ));
            group = Some(&a.group);
        }
        out.push_str(&format!(
            "{indent}{}  {}  {}  {}  {}  {}  {}  {}\n",
            pad(name, wa),
            pad(&a.scope, ws),
            pad(a.signature.label(), wsig),
            lpad(&pct(&a.coverage), 8),
            lpad(&a.counts.not_pq.to_string(), 6),
            lpad(&a.counts.partial.to_string(), 6),
            lpad(&a.counts.unknown.to_string(), 7),
            st.status(a.worst)
        ));
    }
    if !f.causes.is_empty() {
        out.push_str(&format!("\n  {}\n", st.bold("Fix first")));
        for (i, c) in f.causes.iter().take(CAUSES_SHOWN).enumerate() {
            out.push_str(&format!(
                "  {}. {}\n      {}\n",
                lpad(&(i + 1).to_string(), 2),
                st.bold(&c.title),
                st.dim(&format!(
                    "{} · {} · {}",
                    c.action,
                    where_(c),
                    plural(c.rows.len(), "row", "rows")
                ))
            ));
        }
        if f.causes.len() > CAUSES_SHOWN {
            out.push_str(&format!(
                "  {}\n",
                st.dim(&format!(
                    "and {} more {}; every cause and row is in --format html and --json",
                    f.causes.len() - CAUSES_SHOWN,
                    if f.causes.len() - CAUSES_SHOWN == 1 {
                        "cause"
                    } else {
                        "causes"
                    }
                ))
            ));
        }
    }
    let cov = Coverage::of(&f.findings);
    let mut total = format!(
        "{} {}",
        st.bold("Fleet:"),
        plural(f.assets.len(), "asset", "assets")
    );
    if let Some(c) = ui::coverage_text(&cov, st) {
        total.push_str(&format!("{}{c}", st.dim(" · ")));
    }
    match f.profile().as_str() {
        "pq" => {}
        p => total.push_str(&format!("{}profile {p}", st.dim(" · "))),
    }
    out.push_str(&format!(
        "\n  {total}\n  {}\n",
        ui::summary(&f.findings, st)
    ));
    if let Some(x) = crate::exposure::build(&f.findings) {
        let now = f
            .assets
            .iter()
            .map(|a| a.generated_at_unix)
            .max()
            .unwrap_or(0) as i64;
        out.push_str(&ui::exposure(&x, now, st));
    }
    let mut notes = Vec::new();
    if f.dropped > 0 {
        notes.push(format!(
            "Kept the newest report per asset and scope: {} dropped (--all keeps every one).",
            plural(f.dropped, "older report", "older reports")
        ));
    }
    if skipped > 0 {
        notes.push(format!(
            "Skipped {} that {} not pq-doctor reports (see the warnings above).",
            plural(skipped, "input", "inputs"),
            if skipped == 1 { "is" } else { "are" }
        ));
    }
    notes.push("Every row, with its fix: --format html or --json.".into());
    for n in notes {
        out.push_str(&ui::note(&n, st));
    }
    out
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// A Markdown table cell.
fn cell(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace(['\r', '\n'], " ")
}

/// The fleet as Markdown: the totals, the assets (by group) and what to
/// fix first.
pub fn markdown(f: &Fleet, by: &GroupBy) -> String {
    let mut o = vec!["# pq-doctor fleet report".to_string(), String::new()];
    let c = Coverage::of(&f.findings);
    o.push(format!(
        "Assets: {} (from {})  ",
        f.assets.len(),
        plural(f.read, "report", "reports")
    ));
    if let Some(p) = c.percent {
        o.push(format!(
            "Coverage: {} of {} {} ({p}%)  ",
            c.pq,
            c.total,
            Status::Pq.word()
        ));
    }
    if f.profile() != "pq" {
        o.push(format!("Profile: {}  ", f.profile()));
    }
    let n = Counts::of(&f.findings);
    o.push(format!(
        "Rows: {} {}, {} {}, {} {}, {} {}, {} {}",
        n.not_pq,
        Status::NotPq.word(),
        n.partial,
        Status::Partial.word(),
        n.unknown,
        Status::Unknown.word(),
        n.pq,
        Status::Pq.word(),
        n.info,
        Status::Info.word()
    ));
    o.push(String::new());
    let grouped = *by != GroupBy::Asset;
    let mut head = String::from("|");
    if grouped {
        head.push_str(&format!(" {} |", cell(&by.name())));
    }
    head.push_str(
        " asset | scope | signature | os | coverage | not PQ ready | partly ready | unknown | worst |",
    );
    o.push(head);
    o.push(format!(
        "|{}",
        " --- |".repeat(if grouped { 10 } else { 9 })
    ));
    for a in &f.assets {
        let mut line = String::from("|");
        if grouped {
            line.push_str(&format!(" {} |", cell(&a.group)));
        }
        line.push_str(&format!(
            " {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            cell(&a.asset),
            cell(&a.scope),
            a.signature.label(),
            cell(a.asset_os()),
            pct(&a.coverage),
            a.counts.not_pq,
            a.counts.partial,
            a.counts.unknown,
            a.worst.word()
        ));
        o.push(line);
    }
    if !f.causes.is_empty() {
        o.push(String::new());
        o.push("## Fix first".into());
        o.push(String::new());
        for (i, c) in f.causes.iter().enumerate() {
            o.push(format!(
                "{}. **{}**: {}. {}, {}.",
                i + 1,
                cell(&c.title),
                cell(&c.action),
                cell(&where_(c)),
                plural(c.rows.len(), "row", "rows")
            ));
        }
    }
    if let Some(x) = crate::exposure::build(&f.findings) {
        let now = f
            .assets
            .iter()
            .map(|a| a.generated_at_unix)
            .max()
            .unwrap_or(0) as i64;
        o.extend(crate::exposure::markdown(&x, now, &|s| cell(s)));
    }
    o.join("\n") + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(asset: &str, scope: &str, at: u64, rows: &[(&str, Status)]) -> Value {
        let findings: Vec<Value> = rows
            .iter()
            .map(|(l, s)| json!({"id": format!("tls:{}", l.replace(' ', "-")), "layer": l, "status": s, "detail": "", "check": "tls"}))
            .collect();
        json!({
            "schema_version": "1.0", "tool": "pq-doctor", "version": "0.14.0",
            "generated_at_unix": at, "scope": scope, "asset": asset, "hostname": asset,
            "os": "Ubuntu 24.04", "labels": {"env": if asset.starts_with('p') { "prod" } else { "dev" }},
            "counts": {}, "coverage": {}, "findings": findings
        })
    }

    #[test]
    fn java_runtime_rows_have_their_own_cause() {
        let f = Finding::new(
            "Java runtimes installed",
            Status::NotPq,
            "JDK 21: no ML-KEM",
        )
        .with_check("versions-java");
        let (key, title, _) = cause_of(&f);
        assert_eq!(key, "java-runtime");
        assert!(title.contains("Java runtimes"), "{title}");

        let provider = Finding::new(
            "app :8500 (JVM)",
            Status::NotPq,
            "JVM: JDK 21: Bouncy Castle ahead of SunJSSE; pq-doctor can't tell what it offers",
        )
        .with_check("services");
        let (key, title, action) = cause_of(&provider);
        assert_eq!(key, "java-runtime");
        assert!(title.contains("unclear"), "{title}");
        assert!(action.contains("provider"), "{action}");

        let groups = Finding::new(
            "Java runtimes installed",
            Status::NotPq,
            "JDK 27: jdk.tls.namedGroups = X25519 leaves out ML-KEM",
        )
        .with_check("versions-java");
        let (_, _, action) = cause_of(&groups);
        assert!(action.contains("jdk.tls.namedGroups"), "{action}");

        let limits = Finding::new(
            "kafka :9092 (JVM)",
            Status::NotPq,
            "JVM: JDK 27: jdk.tls.disabledAlgorithms = X25519MLKEM768 disables ML-KEM",
        )
        .with_check("services");
        let (key, _, action) = cause_of(&limits);
        assert_eq!(key, "java-runtime");
        assert!(action.contains("disables ML-KEM"), "{action}");

        let openssl = Finding::new(
            "app :443 (OpenSSL)",
            Status::NotPq,
            "OpenSSL 3.5.4; openssl.cnf Groups = X25519 leaves out ML-KEM",
        )
        .with_check("services");
        let (key, title, _) = cause_of(&openssl);
        assert_eq!(key, "openssl-config");
        assert!(title.contains("OpenSSL config"), "{title}");

        let unreadable = Finding::new(
            "app :443 (OpenSSL)",
            Status::Unknown,
            "OpenSSL 3.5.4; /etc/ssl/openssl.cnf could not be read; pq-doctor can't tell its OpenSSL groups",
        )
        .with_check("services");
        let (key, title, action) = cause_of(&unreadable);
        assert_eq!(key, "openssl-config-unreadable");
        assert!(title.contains("could not read"), "{title}");
        assert!(action.contains("permissions"), "{action}");

        let env_unknown = Finding::new(
            "app :443 (OpenSSL)",
            Status::Unknown,
            "OpenSSL 3.5.4; the process environment could not be read, so OPENSSL_CONF is unknown; pq-doctor can't tell its OpenSSL groups",
        )
        .with_check("services");
        assert_eq!(cause_of(&env_unknown).0, "openssl-config-unreadable");

        let missing = Finding::new(
            "app :443 (OpenSSL)",
            Status::Unknown,
            "OpenSSL 3.5.4; no OpenSSL config found for /opt/openssl/lib/libssl.so.3; pq-doctor can't tell its OpenSSL groups",
        )
        .with_check("services");
        let (key, title, action) = cause_of(&missing);
        assert_eq!(key, "openssl-config-unknown");
        assert!(title.contains("could not find"), "{title}");
        assert!(action.contains("OPENSSL_CONF"), "{action}");
    }

    #[test]
    fn appliance_rows_have_their_own_cause() {
        let mut f = Finding::new("tls shop.example.com:443", Status::NotPq, "X25519 only")
            .with_check("tls");
        f.detail
            .push_str("; likely F5 BIG-IP (BIGipServer cookie): check the vendor's firmware");
        let (key, title, action) = cause_of(&f);
        assert_eq!(key, "appliance-tls");
        assert!(title.contains("appliance in front"), "{title}");
        assert!(action.contains("network team or the vendor"), "{action}");
    }

    fn load(docs: &[Value]) -> Loaded {
        let mut l = Loaded::default();
        for (i, d) in docs.iter().enumerate() {
            parse(d.to_string().as_bytes(), &format!("r{i}.json"), &mut l);
        }
        l
    }

    #[test]
    fn keeps_the_newest_per_asset_and_scope() {
        let l = load(&[
            report("prod-1", "host", 10, &[("a", Status::NotPq)]),
            report("prod-1", "host", 20, &[("a", Status::Pq)]),
            report("prod-1", "probe", 5, &[("a", Status::Partial)]),
        ]);
        let f = build(l.reports.clone(), false, &GroupBy::Asset, None);
        assert_eq!((f.read, f.dropped, f.assets.len()), (3, 1, 2));
        let host = f.assets.iter().find(|a| a.scope == "host").unwrap();
        assert_eq!((host.generated_at_unix, host.worst), (20, Status::Pq));
        let all = build(l.reports, true, &GroupBy::Asset, None);
        assert_eq!((all.dropped, all.assets.len()), (0, 3));
        // Same asset and id twice: still unique.
        let ids: HashSet<&str> = all.findings.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids.len(), all.findings.len());
        assert!(ids.contains("prod-1/tls:a") && ids.contains("prod-1/tls:a-2"));
    }

    #[test]
    fn groups_fix_first_and_totals() {
        let l = load(&[
            report(
                "prod-1",
                "host",
                1,
                &[("a", Status::NotPq), ("b", Status::Pq)],
            ),
            report(
                "dev-1",
                "host",
                1,
                &[("a", Status::NotPq), ("c", Status::Unknown)],
            ),
            report("prod-2", "host", 1, &[("b", Status::Pq)]),
        ]);
        let by = parse_group_by("label:env").unwrap();
        let f = build(l.reports, false, &by, None);
        let order: Vec<(&str, &str)> = f
            .assets
            .iter()
            .map(|a| (a.group.as_str(), a.asset.as_str()))
            .collect();
        assert_eq!(
            order,
            [
                ("env=dev", "dev-1"),
                ("env=prod", "prod-1"),
                ("env=prod", "prod-2")
            ]
        );
        assert_eq!(f.fix_first.len(), 1);
        assert_eq!((f.fix_first[0].assets, f.fix_first[0].rows), (2, 2));
        let c = Coverage::of(&f.findings);
        assert_eq!((c.pq, c.total, c.percent), (2, 5, Some(40)));
        assert!(f.findings.iter().all(|x| !x.asset.is_empty()));
        assert_eq!(f.groups.len(), f.findings.len());
        let st = ui::Style::plain(100);
        let t = table(&f, &by, 0, &st);
        assert!(t.contains("env=prod (2 assets)"), "{t}");
        assert!(t.contains("Fix first"), "{t}");
        assert!(t.contains("2 of 5 layers PQ ready (40%)"), "{t}");
        let md = markdown(&f, &by);
        assert!(md.contains("| label:env | asset |"), "{md}");
    }

    #[test]
    fn skips_what_is_not_a_report() {
        let mut l = Loaded::default();
        parse(b"{\"tool\":\"other\"}", "a.json", &mut l);
        parse(b"{not json", "b.json", &mut l);
        parse(b"[1,2]", "c.json", &mut l);
        parse(
            br#"{"tool":"pq-doctor","schema_version":"2.0","findings":[]}"#,
            "d.json",
            &mut l,
        );
        parse(
            br#"{"tool":"pq-doctor","schema_version":"1.0","scope":"fleet","findings":[]}"#,
            "e.json",
            &mut l,
        );
        parse(
            br#"{"tool":"pq-doctor","schema_version":"1.0","findings":[{"layer":1}]}"#,
            "f.json",
            &mut l,
        );
        assert!(l.reports.is_empty());
        assert_eq!(l.skipped.len(), 6, "{:?}", l.skipped);
        assert!(l.skipped[0].contains("not a pq-doctor report"));
        assert!(l.skipped[1].starts_with("b.json: not JSON"));
        assert!(l.skipped[3].contains("schema_version 2.0"));
        assert!(l.skipped[4].contains("already a fleet report"));
        assert!(l.skipped[5].contains("malformed"));
    }

    #[test]
    fn reads_ndjson() {
        let a = report("prod-1", "host", 1, &[("a", Status::Pq)]).to_string();
        let b = report("prod-2", "probe", 1, &[("a", Status::Pq)]).to_string();
        let mut l = Loaded::default();
        parse(format!("{a}\n\n{b}\nnope\n").as_bytes(), "stdin", &mut l);
        assert_eq!(l.reports.len(), 2);
        assert_eq!(l.skipped.len(), 1);
        assert!(l.skipped[0].starts_with("stdin line 4: not JSON"));
        // Pretty-printed reports one after another, as `kubectl logs` gives
        // them (with the contact line from stderr), and a truncated one.
        let pretty = |v: &str| {
            serde_json::to_string_pretty(&serde_json::from_str::<Value>(v).unwrap()).unwrap()
        };
        let (pa, pb) = (pretty(&a), pretty(&b));
        let cut = &pa[..pa.len() / 2];
        let mut l = Loaded::default();
        let text = format!("{pa}\nContacted: nothing outside this machine\n{cut}\n{pb}\n");
        parse(text.as_bytes(), "logs.json", &mut l);
        assert_eq!(l.reports.len(), 2, "{:?}", l.skipped);
        assert_eq!(l.skipped.len(), 1, "{:?}", l.skipped);
        assert!(l.skipped[0].contains("not JSON"));
    }

    #[test]
    fn orchestrator_scopes_merge_as_non_host_assets() {
        let mut docs = vec![report("prod-1", "host", 1, &[("a", Status::Pq)])];
        for scope in ["swarm", "nomad", "ecs", "mesh", "k8s", "probe"] {
            docs.push(report(
                &format!("p-{scope}"),
                scope,
                1,
                &[("a", Status::NotPq)],
            ));
        }
        let l = load(&docs);
        assert!(l.skipped.is_empty(), "{:?}", l.skipped);
        let f = build(l.reports, false, &GroupBy::Os, None);
        assert_eq!(f.assets.len(), 7);
        for a in &f.assets {
            if a.scope == "host" {
                assert_eq!(
                    (a.asset_os(), a.group.as_str()),
                    ("Ubuntu 24.04", "Ubuntu 24.04")
                );
            } else {
                assert_eq!(
                    (a.asset_os(), a.group.as_str()),
                    ("n/a", "not a host audit"),
                    "{}",
                    a.scope
                );
            }
        }
        let md = markdown(&f, &GroupBy::Asset);
        assert!(md.contains("| p-ecs | ecs | unsigned | n/a |"), "{md}");
    }

    #[test]
    fn group_by_parses() {
        assert_eq!(parse_group_by("os").unwrap(), GroupBy::Os);
        assert_eq!(
            parse_group_by("label:env").unwrap(),
            GroupBy::Label("env".into())
        );
        assert!(parse_group_by("label:").is_err());
        assert!(parse_group_by("label:a b").is_err());
        assert!(parse_group_by("host").is_err());
    }

    #[test]
    fn redaction_renames_assets_and_ids() {
        let l = load(&[report(
            "prod-db.example.com",
            "host",
            1,
            &[("tls prod-db.example.com:443", Status::NotPq)],
        )]);
        let r = Redactor::new(Some("k"));
        let f = build(l.reports, false, &GroupBy::Asset, Some(&r));
        let json = serde_json::to_string(&f.findings).unwrap()
            + &serde_json::to_string(&f.assets).unwrap();
        assert!(!json.contains("prod-db"), "{json}");
        assert!(f.findings[0]
            .id
            .starts_with(&format!("{}/", f.assets[0].asset)));
    }

    #[test]
    fn causes_group_rows_by_what_is_wrong() {
        let row = |check: &str, status: Status, detail: &str| {
            let mut f = Finding::new("x", status, detail);
            f.check = check.into();
            f
        };
        let (k, t, a) = cause_of(&row(
            "outbound-curl",
            Status::NotPq,
            "LibreSSL 3.3.6 has no ML-KEM in TLS; needs LibreSSL 4.3+ or OpenSSL 3.5+",
        ));
        assert_eq!(k, "lib:LibreSSL 3.3.6");
        assert_eq!(t, "LibreSSL 3.3.6 has no ML-KEM");
        assert_eq!(a, "Upgrade: needs LibreSSL 4.3+ or OpenSSL 3.5+");
        // The same library through another tool: the same cause.
        let (k2, ..) = cause_of(&row(
            "outbound-curl",
            Status::NotPq,
            "git version 2.54.0, through /usr/lib/libcurl.4.dylib: LibreSSL 3.3.6 has no ML-KEM in TLS",
        ));
        assert_eq!(k2, k);
        assert_eq!(
            cause_of(&row(
                "system-openssl",
                Status::NotPq,
                "OpenSSL 3.0.13 has no ML-KEM; needs OpenSSL 3.5+; /usr/lib/x (inferred)"
            ))
            .2,
            "Upgrade: needs OpenSSL 3.5+"
        );
        assert_eq!(
            cause_of(&row(
                "redis",
                Status::NotPq,
                "no TLS on this port: plaintext Redis"
            ))
            .0,
            "plaintext"
        );
        assert_eq!(
            cause_of(&row(
                "versions-node",
                Status::Partial,
                "3 of 12 installed versions PQ; classical: 16.14.2 (OpenSSL 1.1.1)"
            ))
            .0,
            "versions"
        );
        assert_eq!(
            cause_of(&row(
                "tls",
                Status::NotPq,
                "TLS 1.3, classical only: secp256r1"
            ))
            .0,
            "classical-groups"
        );
        assert_eq!(named_library("OpenSSL 3.5+ needed"), None);
        assert_eq!(
            named_library("(LibreSSL 2.8.3)").as_deref(),
            Some("LibreSSL 2.8.3")
        );
    }
}
