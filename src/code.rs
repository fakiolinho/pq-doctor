//! `code`: read a Laravel/PHP repository and report post-quantum gaps visible
//! in source code.
//!
//! This is deliberately source-level evidence: it finds hard-coded TLS
//! protocol/group pins, database TLS policy defaults, outbound HTTP clients
//! and post-quantum crypto library use. It never runs PHP, changes a file or
//! contacts the network; a code row cannot prove what a runtime negotiates.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde_json::Value;

use crate::heal::{Remedy, Step};
use crate::report::{Finding, Item, Status};

/// Most source files accepted from one repository walk.
const MAX_FILES: usize = 20_000;
/// Largest source file read.
const MAX_FILE_BYTES: u64 = 2 << 20;
/// Most locations kept as `--verbose` items for one row.
const MAX_ITEMS: usize = 100;
/// Directories that are dependencies, generated output or tests, not app code.
const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".next",
    ".svn",
    "build",
    "dist",
    "node_modules",
    "storage",
    "target",
    "test",
    "tests",
    "vendor",
];

pub struct Scan {
    pub findings: Vec<Finding>,
    pub footer: String,
    pub fixes: Vec<SafeFix>,
    pub root: PathBuf,
    pub php_files: usize,
}

/// A mechanical, safe edit: one source line changed to another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeFix {
    pub path: String,
    pub line: usize,
    pub description: String,
    pub old: String,
    pub new: String,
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

fn remedy(summary: &str, steps: Vec<Step>, verify: &str) -> Remedy {
    Remedy {
        summary: summary.to_string(),
        steps,
        verify: Some(verify.to_string()),
    }
}

#[derive(Debug, Clone)]
struct Loc {
    path: String,
    line: usize,
    what: String,
}

impl Loc {
    fn label(&self) -> String {
        format!("{}:{}", self.path, self.line)
    }
}

#[derive(Debug, Default)]
struct Composer {
    php: Option<String>,
    laravel: Option<String>,
    pq_compat: Option<String>,
    laravel_lock: Option<String>,
    pq_compat_lock: Option<String>,
}

#[derive(Debug, Default)]
struct Source {
    php_files: usize,
    http_calls: Vec<Loc>,
    pq_calls: Vec<Loc>,
    tls_pins: Vec<Loc>,
    openssl_pins: Vec<Loc>,
    sslmode: Option<(String, Option<String>, String, usize)>,
    fixes: Vec<SafeFix>,
}

fn read_text(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    if bytes.contains(&0) {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn walk(root: &Path, dir: &Path, files: &mut Vec<PathBuf>) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .filter_map(|e| e.ok())
        .collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        if files.len() >= MAX_FILES {
            break;
        }
        let file_type = match entry.file_type() {
            Ok(t) => t,
            Err(_) => continue,
        };
        if file_type.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        if file_type.is_dir() {
            if name.starts_with('.') || SKIP_DIRS.contains(&name.as_str()) {
                continue;
            }
            if dir.file_name().is_some_and(|d| d == "bootstrap") && name == "cache" {
                continue;
            }
            walk(root, &path, files)?;
        } else if file_type.is_file() {
            let lower = name.to_ascii_lowercase();
            let is_php =
                lower.ends_with(".php") || lower.ends_with(".phtml") || lower.ends_with(".inc");
            let is_cnf =
                (lower.starts_with("openssl") && lower.ends_with(".cnf")) || lower == "openssl.cnf";
            let is_composer =
                path == root.join("composer.json") || path == root.join("composer.lock");
            if is_php || is_cnf || is_composer {
                files.push(path);
            }
        }
    }
    Ok(())
}

fn rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn composer_info(root: &Path) -> Composer {
    let mut c = Composer::default();
    if let Some(text) = read_text(&root.join("composer.json")) {
        if let Ok(v) = serde_json::from_str::<Value>(&text) {
            let req = v.get("require").and_then(Value::as_object);
            let dev = v.get("require-dev").and_then(Value::as_object);
            let get = |name: &str| {
                req.and_then(|r| r.get(name))
                    .or_else(|| dev.and_then(|d| d.get(name)))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            };
            c.php = get("php");
            c.laravel = get("laravel/framework");
            c.pq_compat = get("paragonie/pqcrypto_compat");
        }
    }
    if let Some(text) = read_text(&root.join("composer.lock")) {
        if let Ok(v) = serde_json::from_str::<Value>(&text) {
            let version = |name: &str| {
                for key in ["packages", "packages-dev"] {
                    if let Some(pkgs) = v.get(key).and_then(Value::as_array) {
                        for p in pkgs {
                            if p.get("name").and_then(Value::as_str) == Some(name) {
                                if let Some(ver) = p.get("version").and_then(Value::as_str) {
                                    return Some(ver.to_string());
                                }
                            }
                        }
                    }
                }
                None
            };
            c.laravel_lock = version("laravel/framework");
            c.pq_compat_lock = version("paragonie/pqcrypto_compat");
        }
    }
    c
}

/// Extract the value and optional env variable/default around a PHP
/// `env('NAME', 'default')` or literal string.
fn quoted_values(rhs: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = rhs.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\'' && c != '"' {
            continue;
        }
        let quote = c;
        let mut value = String::new();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(next) = chars.next() {
                    value.push(next);
                }
            } else if ch == quote {
                out.push(value);
                break;
            } else {
                value.push(ch);
            }
        }
    }
    out
}

fn parse_sslmode(text: &str) -> Option<(String, Option<String>, String, usize)> {
    for (i, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with('*')
            || trimmed.starts_with("/*")
        {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if !lower.contains("sslmode") || !trimmed.contains("=>") {
            continue;
        }
        let Some((_, rhs)) = trimmed.split_once("=>") else {
            continue;
        };
        let values = quoted_values(rhs);
        if values.is_empty() {
            continue;
        }
        let (env_name, value) = if lower.contains("env(") && values.len() >= 2 {
            (Some(values[0].clone()), values[1].to_ascii_lowercase())
        } else {
            (None, values[0].to_ascii_lowercase())
        };
        return Some((value, env_name, trimmed.to_string(), i + 1));
    }
    None
}

/// Byte spans (content start, content end) of single/double-quoted PHP strings.
fn quoted_spans(s: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut it = s.char_indices();
    while let Some((i, c)) = it.next() {
        if c != '\'' && c != '"' {
            continue;
        }
        let q = c;
        let start = i + c.len_utf8();
        let mut end = None;
        while let Some((j, ch)) = it.next() {
            if ch == '\\' {
                it.next();
            } else if ch == q {
                end = Some(j);
                break;
            }
        }
        if let Some(end) = end {
            out.push((start, end));
        }
    }
    out
}

/// Replace the `sslmode` default value in a `config/database.php` line.
fn replace_sslmode(line: &str, value: &str) -> Option<String> {
    let (_, rhs) = line.split_once("=>")?;
    let spans = quoted_spans(rhs);
    let target = spans
        .iter()
        .rev()
        .find(|(a, b)| rhs[*a..*b].eq_ignore_ascii_case(value))?;
    let new_rhs = format!("{}{}{}", &rhs[..target.0], "verify-full", &rhs[target.1..]);
    let at = line.find("=>")? + 2;
    Some(format!("{}{}", &line[..at], new_rhs))
}

/// Add X25519MLKEM768 first to an OpenSSL `Groups`/`Curves` line.
fn add_pq_group(line: &str) -> Option<String> {
    let eq = line.find('=')?;
    let after = &line[eq + 1..];
    let lead = after.len() - after.trim_start().len();
    let value = after.trim();
    if value.is_empty() || value.to_ascii_lowercase().contains("mlkem") {
        return None;
    }
    Some(format!(
        "{}X25519MLKEM768:{}",
        &line[..eq + 1 + lead],
        value
    ))
}

/// Unified diff of the safe fixes, sorted by path and line.
pub fn render_diff(fixes: &[SafeFix]) -> String {
    let mut sorted = fixes.to_vec();
    sorted.sort_by(|a, b| a.path.cmp(&b.path).then(a.line.cmp(&b.line)));
    let mut out = String::new();
    let mut last = String::new();
    for f in sorted {
        if f.path != last {
            out.push_str(&format!("--- a/{}\n+++ b/{}\n", f.path, f.path));
            last = f.path.clone();
        }
        out.push_str(&format!(
            "@@ -{},1 +{},1 @@\n-{}\n+{}\n",
            f.line, f.line, f.old, f.new
        ));
    }
    out
}

fn split_ending(line: &str) -> (&str, &str) {
    if let Some(b) = line.strip_suffix("\r\n") {
        (b, "\r\n")
    } else if let Some(b) = line.strip_suffix('\n') {
        (b, "\n")
    } else {
        (line, "")
    }
}

/// Apply safe fixes under `root`, checking that each line still matches the
/// scan, and return the files changed.
pub fn apply_fixes(root: &Path, fixes: &[SafeFix]) -> Result<Vec<String>> {
    let mut by_path: std::collections::BTreeMap<&str, Vec<&SafeFix>> =
        std::collections::BTreeMap::new();
    for f in fixes {
        if Path::new(&f.path).is_absolute()
            || Path::new(&f.path)
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            bail!("refusing to write outside the repository: {}", f.path);
        }
        by_path.entry(&f.path).or_default().push(f);
    }
    let mut changed = Vec::new();
    for (rel, mut list) in by_path {
        let path = root.join(rel);
        let text =
            fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
        let mut lines: Vec<String> = text.split_inclusive('\n').map(str::to_string).collect();
        list.sort_by_key(|f| f.line);
        for f in list {
            let idx = f
                .line
                .checked_sub(1)
                .with_context(|| format!("invalid line {} in {}", f.line, rel))?;
            let line = lines
                .get(idx)
                .with_context(|| format!("{rel}:{} no longer exists", f.line))?;
            let (body, ending) = split_ending(line);
            if body != f.old {
                bail!(
                    "{rel}:{} changed since the scan; run pq-doctor code again",
                    f.line
                );
            }
            lines[idx] = format!("{}{}", f.new, ending);
        }
        fs::write(&path, lines.concat()).with_context(|| format!("writing {}", path.display()))?;
        changed.push(rel.to_string());
    }
    Ok(changed)
}

fn scan_sources(root: &Path, files: &[PathBuf], composer: &Composer) -> Result<Source> {
    let mut src = Source::default();
    for path in files {
        let r = rel(root, path);
        let lower = r.to_ascii_lowercase();
        let Some(text) = read_text(path) else {
            continue;
        };
        if lower.ends_with(".php") || lower.ends_with(".phtml") || lower.ends_with(".inc") {
            src.php_files += 1;
            if r == "config/database.php" {
                src.sslmode = parse_sslmode(&text);
                if let Some((value, _, _, line)) = &src.sslmode {
                    if matches!(value.as_str(), "disable" | "allow" | "prefer") {
                        if let Some(old_line) = text.lines().nth(line.saturating_sub(1)) {
                            if let Some(new_line) = replace_sslmode(old_line, value) {
                                src.fixes.push(SafeFix {
                                    path: r.clone(),
                                    line: *line,
                                    description: format!(
                                        "set PostgreSQL sslmode default from {value} to verify-full"
                                    ),
                                    old: old_line.to_string(),
                                    new: new_line,
                                });
                            }
                        }
                    }
                }
            }
            for (i, line) in text.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.starts_with("//")
                    || trimmed.starts_with('#')
                    || trimmed.starts_with('*')
                    || trimmed.starts_with("/*")
                {
                    continue;
                }
                let l = line.to_ascii_lowercase();
                // TLS protocol pins in PHP streams/curl options.
                let protocol_pin = [
                    (
                        "stream_crypto_method_tlsv1_2",
                        "STREAM_CRYPTO_METHOD_TLSv1_2",
                    ),
                    (
                        "stream_crypto_method_tlsv1_1",
                        "STREAM_CRYPTO_METHOD_TLSv1_1",
                    ),
                    (
                        "stream_crypto_method_tlsv1_0",
                        "STREAM_CRYPTO_METHOD_TLSv1_0",
                    ),
                    ("stream_crypto_method_sslv", "STREAM_CRYPTO_METHOD_SSLv*"),
                ]
                .iter()
                .find(|(p, _)| l.contains(*p))
                .map(|(_, name)| format!("{name} pins TLS below 1.3"));
                let curl_pin = if l.contains("curlopt_sslversion")
                    && [
                        "tlsv1_2",
                        "tlsv1_1",
                        "tlsv1_0",
                        "sslv3",
                        "curlopt_sslversion_tlsv1_2",
                    ]
                    .iter()
                    .any(|p| l.contains(*p))
                    && !l.contains("tlsv1_3")
                {
                    Some("CURLOPT_SSLVERSION pins TLS below 1.3".to_string())
                } else {
                    None
                };
                let curve_pin = if l.contains("curlopt_ssl_ec_curves")
                    && !l.contains("x25519mlkem768")
                    && !l.contains("mlkem")
                {
                    Some("CURLOPT_SSL_EC_CURVES pins groups without ML-KEM".to_string())
                } else {
                    None
                };
                if let Some(what) = protocol_pin.or(curl_pin).or(curve_pin) {
                    if src.tls_pins.len() < 50 {
                        src.tls_pins.push(Loc {
                            path: r.clone(),
                            line: i + 1,
                            what,
                        });
                    }
                }

                // Outbound HTTP clients: Laravel's Http facade, Guzzle, raw curl.
                for token in ["http::", "guzzlehttp\\client", "curl_init("] {
                    if l.contains(token) && src.http_calls.len() < 50 {
                        src.http_calls.push(Loc {
                            path: r.clone(),
                            line: i + 1,
                            what: match token {
                                "http::" => "Laravel Http::".into(),
                                "guzzlehttp\\client" => "GuzzleHttp\\Client".into(),
                                _ => "curl_init()".into(),
                            },
                        });
                        break;
                    }
                }

                // Post-quantum crypto library usage.
                let mut pq_token = None;
                for token in [
                    "mldsa65_sign",
                    "mldsa65_verify",
                    "mldsa65_seed_keypair",
                    "mlkem_encapsulate",
                    "mlkem_decapsulate",
                    "mlkem_keypair",
                    "mlkem768_keypair",
                    "mlkem1024_keypair",
                ] {
                    if l.contains(token) {
                        pq_token = Some(token.to_string());
                        break;
                    }
                }
                if let Some(what) = pq_token {
                    if src.pq_calls.len() < 50 {
                        src.pq_calls.push(Loc {
                            path: r.clone(),
                            line: i + 1,
                            what,
                        });
                    }
                }
            }
        }

        if lower.ends_with("openssl.cnf") || lower.ends_with("openssl.cnf.in") {
            for (i, line) in text.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.starts_with('#') || trimmed.starts_with(';') {
                    continue;
                }
                let lower_line = trimmed.to_ascii_lowercase();
                let is_groups =
                    lower_line.starts_with("groups") || lower_line.starts_with("curves");
                if is_groups && lower_line.contains('=') {
                    let val = trimmed.split_once('=').map(|(_, v)| v).unwrap_or("");
                    let val_l = val.to_ascii_lowercase();
                    if (lower_line.starts_with("groups") || lower_line.starts_with("curves"))
                        && !val_l.contains("mlkem")
                        && !val_l.is_empty()
                        && src.openssl_pins.len() < 50
                    {
                        src.openssl_pins.push(Loc {
                            path: r.clone(),
                            line: i + 1,
                            what: format!("{val} leaves out X25519MLKEM768"),
                        });
                        if let Some(old_line) = text.lines().nth(i) {
                            if let Some(new_line) = add_pq_group(old_line) {
                                src.fixes.push(SafeFix {
                                    path: r.clone(),
                                    line: i + 1,
                                    description: "add X25519MLKEM768 first in OpenSSL groups"
                                        .into(),
                                    old: old_line.to_string(),
                                    new: new_line,
                                });
                            }
                        }
                    }
                }
            }
        }
    }
    let _ = composer;
    Ok(src)
}

fn items(locs: &[Loc]) -> Vec<Item> {
    locs.iter()
        .take(MAX_ITEMS)
        .map(|l| Item {
            name: l.label(),
            status: None,
            detail: l.what.clone(),
        })
        .collect()
}

fn pq_row(composer: &Composer, src: &Source) -> Option<Finding> {
    let pkg = composer
        .pq_compat_lock
        .as_deref()
        .or(composer.pq_compat.as_deref());
    if pkg.is_none() && src.pq_calls.is_empty() {
        return None;
    }
    let mut algos = BTreeSet::new();
    for loc in &src.pq_calls {
        if loc.what.contains("mldsa") {
            algos.insert("ML-DSA-65");
        } else if loc.what.contains("mlkem") || loc.what.contains("x25519mlkem") {
            algos.insert("ML-KEM");
        }
    }
    let pkg_text = pkg
        .map(|p| format!(" via paragonie/pqcrypto_compat {p}"))
        .unwrap_or_default();
    let detail = if !src.pq_calls.is_empty() {
        format!(
            "Uses {} in {} PHP location(s){pkg_text}. Post-quantum signatures/KEM use in application code; this is not a key-exchange verdict.",
            algos.into_iter().collect::<Vec<_>>().join(" and "),
            src.pq_calls.len()
        )
    } else {
        format!(
            "paragonie/pqcrypto_compat {pkg} is installed; no direct ML-DSA/ML-KEM calls found in application code.",
            pkg = pkg.unwrap_or("unknown")
        )
    };
    Some(
        Finding::new("Post-quantum crypto use", Status::Info, detail)
            .with_check("code-pq-crypto")
            .with_items(items(&src.pq_calls)),
    )
}

fn runtime_row(composer: &Composer, src: &Source) -> Option<Finding> {
    if src.php_files == 0 && composer.php.is_none() && composer.laravel.is_none() {
        return None;
    }
    let laravel = composer
        .laravel_lock
        .as_deref()
        .or(composer.laravel.as_deref());
    let php = composer.php.as_deref().unwrap_or("unknown");
    let stack = match laravel {
        Some(v) => format!("Laravel {v} (PHP {php})"),
        None => format!("PHP {php}"),
    };
    let http = if src.http_calls.is_empty() {
        "no outbound HTTP call sites found".to_string()
    } else {
        format!(
            "{} outbound HTTP call site(s) use Laravel Http::/Guzzle/curl",
            src.http_calls.len()
        )
    };
    let pins = if src.tls_pins.is_empty() && src.openssl_pins.is_empty() {
        "No TLS protocol or group pin was found in code; "
    } else {
        "TLS protocol/group pins were also found in code (see PHP TLS configuration). "
    };
    let detail = format!(
        "{stack}; {http}. Outbound HTTP, mail and other PHP clients use PHP's OpenSSL. {pins}run pq-doctor scan in the deployed runtime (OpenSSL 3.5+) and probe the upstream endpoint."
    );
    let fix = remedy(
        "PHP's OpenSSL decides outbound TLS; source code cannot prove ML-KEM until the runtime is upgraded.",
        vec![
            code(
                "Check the PHP runtime's OpenSSL and upgrade it to 3.5+ (or rebuild the image on a distro that ships it):",
                "php -r 'echo OPENSSL_VERSION_TEXT, PHP_EOL;'",
            ),
            step("Run `pq-doctor scan` on the host or `pq-doctor docker` / `pq-doctor k8s` on the deployed runtime."),
            step("No code change is needed if the runtime negotiates X25519MLKEM768; use `pq-doctor probe` or `--online` to confirm."),
        ],
        "pq-doctor scan   # PHP outbound; pq-doctor probe <upstream>",
    );
    Some(
        Finding::new("PHP runtime TLS", Status::Unknown, detail)
            .with_check("code-php-runtime")
            .with_items(items(&src.http_calls)),
    )
    .map(|f| Finding {
        fix: Some(fix),
        ..f
    })
}

fn db_row(src: &Source) -> Option<Finding> {
    let (value, env_name, raw, line) = src.sslmode.as_ref()?;
    let env_text = env_name
        .as_deref()
        .map(|e| format!(" from env {e}"))
        .unwrap_or_default();
    let where_ = format!("config/database.php:{line}");
    let (status, detail, summary, steps) = match value.as_str() {
        "disable" => (
            Status::NotPq,
            format!(
                "PostgreSQL sslmode is disabled ({raw} at {where_}); database traffic is plaintext."
            ),
            "The app disables PostgreSQL TLS (sslmode=disable), so database traffic is not encrypted.",
            vec![
                code(
                    "Set DB_SSLMODE to verify-full in production:",
                    "DB_SSLMODE=verify-full",
                ),
                step("Require TLS 1.3 on the PostgreSQL server and clients (PostgreSQL 18+ with ssl_groups including X25519MLKEM768 on OpenSSL 3.5+)."),
            ],
        ),
        "allow" | "prefer" => (
            Status::Unknown,
            format!(
                "PostgreSQL sslmode defaults to {value}{env_text} ({raw} at {where_}). That allows a plaintext fallback and does not prove PQ; require verify-full, then probe the database."
            ),
            "PostgreSQL sslmode allows a plaintext fallback; require verify-full and check the negotiated TLS group.",
            vec![
                code(
                    "Set DB_SSLMODE to verify-full in production and remove plaintext fallback:",
                    "DB_SSLMODE=verify-full",
                ),
                step("PostgreSQL 18+ on OpenSSL 3.5+ with ssl_groups = X25519MLKEM768:X25519:prime256v1; clients need OpenSSL 3.5+ too."),
                step("Probe the real endpoint with `pq-doctor probe postgres://...`."),
            ],
        ),
        _ => (
            Status::Unknown,
            format!(
                "PostgreSQL sslmode is {value}{env_text} ({raw} at {where_}); TLS is required, but the negotiated group depends on libpq/OpenSSL and the server config. Probe the real endpoint."
            ),
            "PostgreSQL TLS is required, but source code cannot prove the negotiated group.",
            vec![
                step("Ensure the PostgreSQL server and libpq client use OpenSSL 3.5+ and TLS 1.3, with X25519MLKEM768 enabled in the server's ssl_groups."),
                step("Probe the real endpoint with `pq-doctor probe postgres://...`."),
            ],
        ),
    };
    let fix = remedy(summary, steps, "pq-doctor probe postgres://<host>:5432");
    Some(
        Finding::new("Database TLS config (PostgreSQL)", status, detail)
            .with_check("code-laravel-db")
            .with_items(vec![Item {
                name: where_,
                status: None,
                detail: raw.clone(),
            }])
            .with_fix(fix),
    )
}

trait WithFix {
    fn with_fix(self, fix: Remedy) -> Self;
}

impl WithFix for Finding {
    fn with_fix(mut self, fix: Remedy) -> Self {
        self.fix = Some(fix);
        self
    }
}

fn php_pins_row(src: &Source) -> Option<Finding> {
    if src.tls_pins.is_empty() {
        return None;
    }
    let first = &src.tls_pins[0];
    let detail = format!(
        "{} TLS pin(s) in PHP code prevent TLS 1.3 or hybrid ML-KEM (first: {} at {}); remove the pin and let PHP/curl use the runtime defaults.",
        src.tls_pins.len(),
        first.what,
        first.label()
    );
    let fix = remedy(
        "PHP code pins TLS below 1.3 or groups without ML-KEM, so those connections cannot negotiate hybrid ML-KEM.",
        vec![
            step("Remove the CURLOPT_SSLVERSION / STREAM_CRYPTO_METHOD_TLSv1_2_* / CURLOPT_SSL_EC_CURVES pin listed under the row, or include TLS 1.3 and X25519MLKEM768 explicitly."),
            step("Upgrade the PHP runtime and libcurl's OpenSSL to 3.5+."),
            step("Re-run `pq-doctor code` and `pq-doctor scan` on the runtime."),
        ],
        "pq-doctor code . --fix",
    );
    Some(
        Finding::new("PHP TLS configuration", Status::NotPq, detail)
            .with_check("code-php-tls")
            .with_items(items(&src.tls_pins))
            .with_fix(fix),
    )
}

fn openssl_conf_row(src: &Source) -> Option<Finding> {
    if src.openssl_pins.is_empty() {
        return None;
    }
    let first = &src.openssl_pins[0];
    let detail = format!(
        "{} OpenSSL config pin(s) leave ML-KEM out (first: {} at {}); remove Groups/Curves overrides or include X25519MLKEM768 first.",
        src.openssl_pins.len(),
        first.what,
        first.label()
    );
    let fix = remedy(
        "An OpenSSL config in the source tree pins classical groups, so runtimes using it cannot negotiate hybrid ML-KEM.",
        vec![
            step("Remove the Groups/Curves override, or put X25519MLKEM768 first."),
            step("Make sure the config file is actually loaded via OPENSSL_CONF; upgrade the OpenSSL runtime to 3.5+."),
        ],
        "pq-doctor code . --fix",
    );
    Some(
        Finding::new("OpenSSL config in source", Status::NotPq, detail)
            .with_check("code-openssl-conf")
            .with_items(items(&src.openssl_pins))
            .with_fix(fix),
    )
}

/// Walk up from `path` to the nearest repository root (`composer.json` or
/// `.git`), so `pq-doctor code` works from any subdirectory.
pub fn find_root(path: &Path) -> Result<PathBuf> {
    if !path.exists() {
        bail!("{} does not exist", path.display());
    }
    let start = if path.is_dir() {
        path.to_path_buf()
    } else {
        path.parent().unwrap_or(path).to_path_buf()
    };
    let start = start.canonicalize().unwrap_or(start);
    for dir in start.ancestors() {
        if dir.join("composer.json").is_file() || dir.join(".git").exists() {
            return Ok(dir.to_path_buf());
        }
    }
    Ok(start)
}

/// Scan `root` (a Laravel/PHP repository) read-only. No network, no shell.
pub fn scan(root: &Path) -> Result<Scan> {
    let root = find_root(root)?;
    if !root.is_dir() {
        bail!("{} is not a directory", root.display());
    }
    let mut files = Vec::new();
    walk(&root, &root, &mut files)?;
    let composer = composer_info(&root);
    let src = scan_sources(&root, &files, &composer)?;

    let mut findings = Vec::new();
    if let Some(f) = pq_row(&composer, &src) {
        findings.push(f);
    }
    if let Some(f) = php_pins_row(&src) {
        findings.push(f);
    }
    if let Some(f) = openssl_conf_row(&src) {
        findings.push(f);
    }
    if let Some(f) = db_row(&src) {
        findings.push(f);
    }
    if let Some(f) = runtime_row(&composer, &src) {
        findings.push(f);
    }

    let laravel = composer
        .laravel_lock
        .as_deref()
        .or(composer.laravel.as_deref())
        .unwrap_or("not detected");
    let footer = format!(
        "Scanned {} PHP file(s) under {} (read-only, offline); Laravel: {}, PHP: {}. Source code shows pins and dependencies, not the negotiated TLS group; run pq-doctor scan in the runtime too.",
        src.php_files,
        root.display(),
        laravel,
        composer.php.as_deref().unwrap_or("unknown"),
    );
    Ok(Scan {
        findings,
        footer,
        fixes: src.fixes,
        root,
        php_files: src.php_files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("pq-doctor-code-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d.join(name)
    }

    fn write(root: &Path, rel: &str, body: &str) {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, body).unwrap();
    }

    fn laravel(root: &Path) {
        write(
            root,
            "composer.json",
            r#"{"require":{"php":"^8.3","laravel/framework":"^13.0","paragonie/pqcrypto_compat":"^0.4"}}"#,
        );
        write(
            root,
            "composer.lock",
            r#"{"packages":[{"name":"laravel/framework","version":"v13.46.0"},{"name":"paragonie/pqcrypto_compat","version":"v0.4.0"}],"packages-dev":[]}"#,
        );
        write(
            root,
            "config/database.php",
            r#"<?php
return ['connections' => ['pgsql' => [
    'driver' => 'pgsql',
    'sslmode' => env('DB_SSLMODE', 'prefer'),
]]];
"#,
        );
        write(
            root,
            "app/Http.php",
            r#"<?php
Http::get('https://example.com');
"#,
        );
        write(
            root,
            "app/Signing.php",
            r#"<?php
$sig = Compat::mldsa65_sign($key, $payload);
$name = 'MLKEM1024'; // a label, not a library call
"#,
        );
    }

    #[test]
    fn laravel_repo_reports_runtime_and_database_unknowns_and_pq_use() {
        let root = tmp("laravel");
        fs::create_dir_all(&root).unwrap();
        laravel(&root);
        let scan = scan(&root).unwrap();
        let checks: Vec<_> = scan
            .findings
            .iter()
            .map(|f| (f.check.as_str(), f.status))
            .collect();
        assert!(
            checks.contains(&("code-pq-crypto", Status::Info)),
            "{checks:?}"
        );
        assert!(
            checks.contains(&("code-laravel-db", Status::Unknown)),
            "{checks:?}"
        );
        assert!(
            checks.contains(&("code-php-runtime", Status::Unknown)),
            "{checks:?}"
        );
        assert!(!checks.iter().any(|(_, s)| *s == Status::NotPq));
        let pq = scan
            .findings
            .iter()
            .find(|f| f.check == "code-pq-crypto")
            .unwrap();
        assert!(pq.detail.contains("ML-DSA-65"), "{}", pq.detail);
        assert!(!pq.detail.contains("ML-KEM"), "{}", pq.detail);
        let runtime = scan
            .findings
            .iter()
            .find(|f| f.check == "code-php-runtime")
            .unwrap();
        assert!(
            runtime.detail.contains("Laravel v13.46.0"),
            "{}",
            runtime.detail
        );
        assert!(
            runtime.detail.contains("1 outbound HTTP call site"),
            "{}",
            runtime.detail
        );
        let db = scan
            .findings
            .iter()
            .find(|f| f.check == "code-laravel-db")
            .unwrap();
        assert!(db.detail.contains("prefer"), "{}", db.detail);
        assert!(db.fix.is_some());
    }

    #[test]
    fn php_pins_are_not_pq_ready_and_have_fix() {
        let root = tmp("pins");
        fs::create_dir_all(&root).unwrap();
        write(
            &root,
            "app/Legacy.php",
            r#"<?php
$ctx = stream_context_create(['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT]]);
curl_setopt($ch, CURLOPT_SSLVERSION, CURLOPT_SSLVERSION_TLSv1_2);
curl_setopt($ch, CURLOPT_SSL_EC_CURVES, 'prime256v1');
// CURLOPT_SSLVERSION CURLOPT_SSLVERSION_TLSv1_2 is a comment
"#,
        );
        let scan = scan(&root).unwrap();
        let row = scan
            .findings
            .iter()
            .find(|f| f.check == "code-php-tls")
            .unwrap();
        assert_eq!(row.status, Status::NotPq);
        assert_eq!(row.items.len(), 3, "{:?}", row.items);
        assert!(row.fix.is_some());
    }

    #[test]
    fn sslmode_disable_is_not_pq_ready() {
        let root = tmp("disable");
        fs::create_dir_all(&root).unwrap();
        write(
            &root,
            "config/database.php",
            "<?php return ['sslmode' => 'disable'];",
        );
        let scan = scan(&root).unwrap();
        let row = scan
            .findings
            .iter()
            .find(|f| f.check == "code-laravel-db")
            .unwrap();
        assert_eq!(row.status, Status::NotPq);
        assert!(row.detail.contains("plaintext"), "{}", row.detail);
    }

    #[test]
    fn openssl_conf_pin_is_flagged() {
        let root = tmp("cnf");
        fs::create_dir_all(&root).unwrap();
        write(
            &root,
            "docker/openssl.cnf",
            "[system_default_sect]\nGroups = prime256v1:secp384r1\n",
        );
        let scan = scan(&root).unwrap();
        let row = scan
            .findings
            .iter()
            .find(|f| f.check == "code-openssl-conf")
            .unwrap();
        assert_eq!(row.status, Status::NotPq);
        assert!(row.items[0].name.ends_with("docker/openssl.cnf:2"));
    }

    #[test]
    fn safe_fixes_render_and_apply() {
        let root = tmp("fixes");
        fs::create_dir_all(&root).unwrap();
        laravel(&root);
        write(
            &root,
            "docker/openssl.cnf",
            "[system_default_sect]\nGroups = prime256v1:secp384r1\n",
        );
        let first = scan(&root).unwrap();
        assert_eq!(first.fixes.len(), 2, "{:?}", first.fixes);
        let diff = render_diff(&first.fixes);
        assert!(diff.contains("--- a/config/database.php"), "{diff}");
        assert!(diff.contains("verify-full"), "{diff}");
        assert!(
            diff.contains("+Groups = X25519MLKEM768:prime256v1:secp384r1"),
            "{diff}"
        );
        let changed = apply_fixes(&first.root, &first.fixes).unwrap();
        assert!(changed.contains(&"config/database.php".to_string()));
        assert!(changed.contains(&"docker/openssl.cnf".to_string()));
        let db = fs::read_to_string(root.join("config/database.php")).unwrap();
        assert!(db.contains("env('DB_SSLMODE', 'verify-full')"), "{db}");
        let cnf = fs::read_to_string(root.join("docker/openssl.cnf")).unwrap();
        assert!(
            cnf.contains("Groups = X25519MLKEM768:prime256v1:secp384r1"),
            "{cnf}"
        );
        let rescan = scan(&root).unwrap();
        assert!(rescan.fixes.is_empty());
    }

    #[test]
    fn vendor_tests_and_dotenv_are_not_scanned() {
        let root = tmp("skip");
        fs::create_dir_all(&root).unwrap();
        write(
            &root,
            "vendor/Bad.php",
            "<?php STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT;",
        );
        write(
            &root,
            "tests/BadTest.php",
            "<?php STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT;",
        );
        write(
            &root,
            ".env",
            "APP_KEY=secret\nSSL=STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT\n",
        );
        let scan = scan(&root).unwrap();
        assert!(!scan.findings.iter().any(|f| f.check == "code-php-tls"));
    }
}
