//! `code`: read a repository's source (PHP/Laravel, Node/JavaScript/TypeScript,
//! Go, Java, Python, Ruby, Rust, Bash, C, Swift, Kotlin, Objective-C,
//! Terraform or CloudFormation) and report post-quantum gaps visible in code.
//!
//! This is deliberately source-level evidence: it finds hard-coded TLS
//! protocol/group pins, database TLS policy defaults, outbound HTTP clients
//! and post-quantum crypto library use. It never runs the scanned code, changes
//! a file or contacts the network; a code row cannot prove what a runtime
//! negotiates.

use std::collections::{BTreeMap, BTreeSet};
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
    ".bundle",
    ".cache",
    "Carthage",
    ".git",
    ".hg",
    ".mypy_cache",
    ".next",
    ".pytest_cache",
    ".ruby-lsp",
    ".ruff_cache",
    ".svn",
    ".tox",
    ".turbo",
    ".venv",
    ".yarn",
    "__pycache__",
    "__tests__",
    "build",
    "coverage",
    "dist",
    "node_modules",
    "Pods",
    "site-packages",
    "spec",
    "storage",
    "target",
    "test",
    "testdata",
    "tests",
    "vendor",
    "venv",
];

pub struct Scan {
    pub findings: Vec<Finding>,
    pub footer: String,
    pub fixes: Vec<SafeFix>,
    pub root: PathBuf,
    /// Source files read across all supported stacks.
    pub source_files: usize,
    /// Data-at-rest and key-custody inventory collected during the scan.
    pub data: crate::code_data::Inventory,
    /// Compact scan counts (also in JSON `summary`) for comparing runs.
    pub counts: serde_json::Value,
}

/// A mechanical, safe edit: one source line changed to another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeFix {
    pub path: String,
    pub line: usize,
    pub description: String,
    pub old: String,
    pub new: String,
    /// Why the change matters, shown by `code --diff` and `code --write`.
    pub why: String,
    /// What must be true before the change is applied safely.
    pub prerequisite: String,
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
    db_connection: Option<(Option<String>, String)>,
    docker_stages: Vec<crate::code_deploy::DockerStage>,
    compose_images: Vec<crate::code_deploy::ComposeImage>,
    docker_db_driver: Option<&'static str>,
    ignored_deploy_files: usize,
    fixes: Vec<SafeFix>,
    crypto_uses: Vec<crate::code_crypto::CryptoUse>,
    node: NodeSource,
    go: GoSource,
    java: JavaSource,
    python: PythonSource,
    ruby: RubySource,
    rust: RustSource,
    bash: LangSource,
    c_lang: LangSource,
    swift: LangSource,
    kotlin: LangSource,
    objc: LangSource,
    terraform: LangSource,
    cloudformation: LangSource,
    deploy: LangSource,
    data: crate::code_data::Inventory,
    cloud: crate::code_cloud::Inventory,
    signing: crate::code_sign::Inventory,
    mtls: crate::code_mtls::Inventory,
    ssh: crate::code_ssh::Inventory,
}

#[derive(Debug, Default)]
struct LangSource {
    files: usize,
    http_calls: Vec<Loc>,
    pq_calls: Vec<Loc>,
    tls_pins: Vec<Loc>,
}

#[derive(Debug, Default)]
struct NodeSource {
    files: usize,
    server_files: usize,
    browser_files: usize,
    tooling_files: usize,
    http_calls: Vec<Loc>,
    pq_calls: Vec<Loc>,
    tls_pins: Vec<Loc>,
}

#[derive(Debug, Default)]
struct GoSource {
    files: usize,
    http_calls: Vec<Loc>,
    pq_calls: Vec<Loc>,
    tls_pins: Vec<Loc>,
}

#[derive(Debug, Default)]
struct JavaSource {
    files: usize,
    http_calls: Vec<Loc>,
    pq_calls: Vec<Loc>,
    tls_pins: Vec<Loc>,
}

#[derive(Debug, Default)]
struct PythonSource {
    files: usize,
    http_calls: Vec<Loc>,
    pq_calls: Vec<Loc>,
    tls_pins: Vec<Loc>,
}

#[derive(Debug, Default)]
struct RubySource {
    files: usize,
    http_calls: Vec<Loc>,
    pq_calls: Vec<Loc>,
    tls_pins: Vec<Loc>,
}

#[derive(Debug, Default)]
struct RustSource {
    files: usize,
    http_calls: Vec<Loc>,
    pq_calls: Vec<Loc>,
    tls_pins: Vec<Loc>,
}

#[derive(Debug, Default)]
struct NodeInfo {
    /// `engines.node` from package.json, or `.nvmrc` / `.node-version`.
    engine: Option<String>,
    /// Which file declared `engine`.
    engine_source: Option<String>,
    /// `@types/node` range from package.json. Types only: it does not pin
    /// the deployed Node runtime, but it is useful context when the runtime
    /// version is not declared.
    types_node: Option<String>,
    /// Direct post-quantum packages listed in package.json.
    pq_packages: Vec<String>,
    present: bool,
}

#[derive(Debug, Default)]
struct GoInfo {
    /// The `go` directive from go.mod (or a toolchain line).
    version: Option<String>,
    present: bool,
}

#[derive(Debug, Default)]
struct JavaInfo {
    /// `java.version`/compiler release from pom.xml, or Gradle compatibility setting.
    version: Option<String>,
    present: bool,
}

#[derive(Debug, Default)]
struct PythonInfo {
    /// `requires-python` from pyproject.toml or `.python-version`.
    version: Option<String>,
    present: bool,
}

#[derive(Debug, Default)]
struct RubyInfo {
    /// Ruby version from Gemfile or `.ruby-version`.
    version: Option<String>,
    present: bool,
}

#[derive(Debug, Default)]
struct RustInfo {
    /// `rust-version` from Cargo.toml or a toolchain file.
    version: Option<String>,
    present: bool,
}

#[derive(Debug, Default)]
struct SwiftInfo {
    /// `swift-tools-version` from Package.swift or `.swift-version`.
    version: Option<String>,
    present: bool,
}

#[derive(Debug, Default)]
struct KotlinInfo {
    /// Kotlin plugin/compiler version from Gradle build files.
    version: Option<String>,
    present: bool,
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

fn is_php_file(lower: &str) -> bool {
    lower.ends_with(".php") || lower.ends_with(".phtml") || lower.ends_with(".inc")
}

fn is_js_file(lower: &str) -> bool {
    if lower.ends_with(".d.ts") || lower.ends_with(".min.js") || lower.ends_with(".min.mjs") {
        return false;
    }
    [".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

fn is_go_file(lower: &str) -> bool {
    lower.ends_with(".go") && !lower.ends_with("_test.go")
}

fn is_python_file(lower: &str) -> bool {
    lower.ends_with(".py")
        && !lower.starts_with("test_")
        && !lower.ends_with("_test.py")
        && lower != "conftest.py"
}

fn is_ruby_file(lower: &str) -> bool {
    (lower.ends_with(".rb") || lower.ends_with(".rake"))
        && !lower.ends_with("_spec.rb")
        && !lower.ends_with("_test.rb")
}

fn is_rust_file(lower: &str) -> bool {
    lower.ends_with(".rs")
}

fn is_java_file(lower: &str) -> bool {
    lower.ends_with(".java")
}

fn is_java_config_file(lower: &str) -> bool {
    let name = lower.rsplit('/').next().unwrap_or(lower);
    name.ends_with(".properties") || name == "java.security"
}

fn is_bash_file(lower: &str) -> bool {
    lower.ends_with(".sh") || lower.ends_with(".bash")
}

fn is_c_file(lower: &str) -> bool {
    lower.ends_with(".c") || lower.ends_with(".h")
}

fn is_swift_file(lower: &str) -> bool {
    lower.ends_with(".swift")
}

fn is_kotlin_file(lower: &str) -> bool {
    lower.ends_with(".kt") || lower.ends_with(".kts")
}

fn is_gradle_build_file(lower: &str) -> bool {
    lower.ends_with(".gradle") || lower.ends_with(".gradle.kts")
}

fn is_objc_file(lower: &str) -> bool {
    lower.ends_with(".m") || lower.ends_with(".mm")
}

fn is_terraform_file(lower: &str) -> bool {
    lower.ends_with(".tf") || lower.ends_with(".tf.json")
}

fn is_iac_candidate(lower: &str) -> bool {
    let name = lower.rsplit('/').next().unwrap_or(lower);
    (name.ends_with(".yaml") || name.ends_with(".yml") || name.ends_with(".json"))
        && name != "package-lock.json"
        && name != "composer.lock"
}

fn is_dockerfile(lower: &str) -> bool {
    let name = lower.rsplit('/').next().unwrap_or(lower);
    name == "dockerfile"
        || name.starts_with("dockerfile.")
        || name.ends_with(".dockerfile")
        || name == "containerfile"
        || name.starts_with("containerfile.")
}

fn is_compose_file(lower: &str) -> bool {
    let name = lower.rsplit('/').next().unwrap_or(lower);
    (name.starts_with("docker-compose.") || name.starts_with("compose."))
        && (name.ends_with(".yml") || name.ends_with(".yaml"))
}

fn is_server_config_file(lower: &str) -> bool {
    if is_openssl_cnf(lower) {
        return false;
    }
    let name = lower.rsplit('/').next().unwrap_or(lower);
    if !(name.ends_with(".conf") || name.ends_with(".cfg")) {
        return false;
    }
    name.starts_with("nginx")
        || name.ends_with(".nginx.conf")
        || name.starts_with("httpd")
        || name.starts_with("apache")
        || name.starts_with("haproxy")
        || name.ends_with(".haproxy.cfg")
        || lower.contains("/nginx/")
        || lower.contains("/apache")
        || lower.contains("/httpd/")
        || lower.contains("/haproxy/")
        || lower.contains("/conf.d/")
}

fn dir_has_extension(dir: &Path, ext: &str) -> bool {
    fs::read_dir(dir)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .any(|e| {
            e.file_name()
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(ext)
        })
}

fn is_openssl_cnf(lower: &str) -> bool {
    let name = lower.rsplit('/').next().unwrap_or(lower);
    (name.starts_with("openssl") && (name.ends_with(".cnf") || name.ends_with(".cnf.in")))
        || name == "openssl.cnf"
}

fn walk(dir: &Path, files: &mut Vec<PathBuf>) -> Result<()> {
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
            walk(&path, files)?;
        } else if file_type.is_file() {
            let lower = name.to_ascii_lowercase();
            let lower_path = path.to_string_lossy().to_ascii_lowercase();
            if is_php_file(&lower)
                || is_js_file(&lower)
                || is_go_file(&lower)
                || is_java_file(&lower)
                || is_java_config_file(&lower)
                || is_python_file(&lower)
                || is_ruby_file(&lower)
                || is_rust_file(&lower)
                || is_bash_file(&lower)
                || is_c_file(&lower)
                || is_swift_file(&lower)
                || is_kotlin_file(&lower)
                || is_gradle_build_file(&lower)
                || is_objc_file(&lower)
                || is_terraform_file(&lower)
                || is_dockerfile(&lower)
                || is_compose_file(&lower)
                || is_server_config_file(&lower)
                || is_iac_candidate(&lower)
                || is_openssl_cnf(&lower)
                || crate::code_ssh::is_config_file(&lower_path)
                || crate::code_data::is_keystore_file(&lower)
            {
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

fn node_info(root: &Path) -> NodeInfo {
    let mut info = NodeInfo::default();
    if let Some(text) = read_text(&root.join("package.json")) {
        info.present = true;
        if let Ok(v) = serde_json::from_str::<Value>(&text) {
            info.engine = v
                .get("engines")
                .and_then(|e| e.get("node"))
                .and_then(Value::as_str)
                .map(str::to_string);
            if info.engine.is_some() {
                info.engine_source = Some("package.json engines.node".into());
            }
            let mut packages = BTreeSet::new();
            for key in [
                "dependencies",
                "devDependencies",
                "optionalDependencies",
                "peerDependencies",
            ] {
                if let Some(deps) = v.get(key).and_then(Value::as_object) {
                    if (key == "dependencies" || key == "devDependencies")
                        && info.types_node.is_none()
                    {
                        info.types_node = deps
                            .get("@types/node")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                    }
                    for name in deps.keys() {
                        if is_pq_package(name) {
                            packages.insert(name.clone());
                        }
                    }
                }
            }
            info.pq_packages = packages.into_iter().collect();
        }
    }
    if info.engine.is_none() {
        for name in [".nvmrc", ".node-version"] {
            if let Some(text) = read_text(&root.join(name)) {
                let version = text.trim();
                if !version.is_empty() {
                    info.present = true;
                    info.engine = Some(version.to_string());
                    info.engine_source = Some(name.into());
                    break;
                }
            }
        }
    }
    info
}

fn go_info(root: &Path) -> GoInfo {
    let mut info = GoInfo::default();
    if let Some(text) = read_text(&root.join("go.mod")) {
        info.present = true;
        for line in text.lines() {
            let t = line.trim();
            if let Some(v) = t.strip_prefix("go ") {
                info.version = Some(v.trim().to_string());
            } else if let Some(v) = t.strip_prefix("toolchain ") {
                if info.version.is_none() {
                    info.version = Some(v.trim().to_string());
                }
            }
        }
    }
    info
}

/// Extract the value and optional env variable/default around a PHP
/// `env('NAME', 'default')` or literal string.
fn quoted_values(rhs: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = rhs.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\'' && c != '"' && c != '`' {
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

/// Drop an inline `//` comment outside string literals (JS/TS and Go).
pub(crate) fn strip_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && q != b'`' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' | b'"' | b'`' => {
                quote = Some(b);
                i += 1;
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => return &line[..i],
            _ => i += 1,
        }
    }
    line
}

/// String literal values that appear after any of `keys` on a line.
fn values_after_keys(line: &str, keys: &[&str]) -> Vec<String> {
    let lower = line.to_ascii_lowercase();
    let pos = keys.iter().filter_map(|k| lower.find(k)).min();
    pos.map(|p| quoted_values(&line[p..])).unwrap_or_default()
}

/// Property values on this line, or the next non-empty line when the value
/// starts below the property name (multi-line JS/TS options objects).
fn property_values(lines: &[String], i: usize, keys: &[&str]) -> Vec<String> {
    let line = &lines[i];
    let vals = values_after_keys(line, keys);
    if !vals.is_empty() {
        return vals;
    }
    let lower = line.to_ascii_lowercase();
    let Some(pos) = keys.iter().filter_map(|k| lower.find(k)).min() else {
        return Vec::new();
    };
    let tail = line[pos..].trim_end();
    if tail.ends_with(':') || tail.ends_with('=') || tail.ends_with("=>") || tail.ends_with('(') {
        for next in lines.iter().skip(i + 1).take(3) {
            let t = next.trim();
            if t.is_empty() || t.starts_with("//") || t.starts_with('*') || t.starts_with("/*") {
                continue;
            }
            let vals = quoted_values(next);
            if !vals.is_empty() {
                return vals;
            }
            if t.ends_with(',') || t.ends_with(';') || t.contains('}') {
                break;
            }
        }
    }
    Vec::new()
}

fn is_tls_below_13(value: &str) -> bool {
    let v = value.trim().to_ascii_lowercase();
    if v.is_empty() || v == "tlsv1.3" || v == "tlsv1_3" {
        return false;
    }
    v == "tlsv1" || v.starts_with("tlsv1.") || v.starts_with("tlsv1_") || v.starts_with("sslv")
}

fn is_legacy_secure_protocol(value: &str) -> bool {
    let v = value.trim().to_ascii_lowercase();
    if v.starts_with("tlsv1_3")
        || v == "tls_method"
        || v.starts_with("sslv23")
        || v == "tls_client_method"
        || v == "tls_server_method"
    {
        return false;
    }
    v.starts_with("tlsv1") || v.starts_with("sslv")
}

fn is_classical_curve(value: &str) -> bool {
    let v = value.trim().to_ascii_lowercase();
    if v.is_empty() || v == "auto" || v.contains("mlkem") || v.contains("kyber") {
        return false;
    }
    v.chars().any(|c| c.is_ascii_alphabetic())
}

/// Collect a Go `{ ... }` initializer block starting at line `i`.
fn go_block(lines: &[String], i: usize) -> String {
    let mut out = String::new();
    let mut depth = 0i32;
    let mut saw_open = false;
    for line in lines.iter().skip(i).take(25) {
        out.push_str(line);
        out.push(' ');
        for c in line.chars() {
            match c {
                '{' => {
                    depth += 1;
                    saw_open = true;
                }
                '}' => depth -= 1,
                _ => {}
            }
        }
        if saw_open && depth <= 0 {
            break;
        }
        if !saw_open && (line.contains(';') || line.trim_end().ends_with(',')) {
            break;
        }
    }
    out
}

fn is_pq_package(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    l.contains("post-quantum")
        || l.contains("postquantum")
        || l.contains("ml-kem")
        || l.contains("mlkem")
        || l.contains("ml-dsa")
        || l.contains("mldsa")
        || l.contains("kyber")
        || l.contains("pqcrypto")
}

/// First source location behind an outbound-call summary, so the row points
/// at a real file without requiring `--verbose`.
fn file_word(n: usize) -> &'static str {
    if n == 1 {
        "file"
    } else {
        "files"
    }
}

fn file_count(n: usize, kind: &str) -> String {
    format!("{n} {kind} {}", file_word(n))
}

fn call_sites(n: usize, kind: &str) -> String {
    format!("{n} {kind} call site{}", if n == 1 { "" } else { "s" })
}

fn use_phrase(n: usize, kind: &str, clients: &str, first: &str) -> String {
    format!(
        "{} {} {clients}{first}",
        call_sites(n, kind),
        if n == 1 { "uses" } else { "use" }
    )
}

fn first_at(locs: &[Loc]) -> String {
    locs.first()
        .map(|l| format!(" (first: {})", l.label()))
        .unwrap_or_default()
}

fn leading_version(v: &str) -> Option<(u32, Option<u32>)> {
    let digits: String = v
        .trim_start_matches(|c: char| !c.is_ascii_digit())
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let mut parts = digits.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().and_then(|p| p.parse().ok());
    Some((major, minor))
}

/// Whether a declared Node line is known to bundle OpenSSL 3.5+ (Node 22.20+
/// or Node 24+). Unpinned ranges like `>=22` do not guarantee the patch.
fn node_line_is_ready(engine: &str) -> bool {
    crate::version_table::evaluate_version("node", engine).unwrap_or(false)
}

fn node_upgrade_advice(engine: Option<&str>) -> String {
    use crate::version_table::{
        NODE_ADVICE as target, NODE_BLOCKED_RANGE, NODE_HIGH_ENGINE, NODE_LOW_ENGINE,
        NODE_MIN_LINE_NUM, NODE_RECOMMENDED_LINE, NODE_RECOMMENDED_LINE_NUM, NODE_RECOMMENDED_PIN,
    };
    match engine {
        None => format!(
            "Upgrade and pin {target}: add \"engines\": {{\"node\": \"{NODE_HIGH_ENGINE}\"}} (or \"{NODE_LOW_ENGINE}\") to package.json, or put {NODE_RECOMMENDED_LINE} in .nvmrc."
        ),
        Some(v) if node_line_is_ready(v) => format!(
            "Node {v} targets a PQ-ready line; pin the exact patch and verify with `node -p process.versions.openssl`."
        ),
        Some(v) if leading_version(v).is_some_and(|(maj, _)| maj == NODE_MIN_LINE_NUM) => format!(
            "Node {v} permits {NODE_BLOCKED_RANGE}, which bundle OpenSSL without ML-KEM; pin {NODE_LOW_ENGINE} or {NODE_RECOMMENDED_PIN}."
        ),
        Some(v) if leading_version(v).is_some_and(|(maj, _)| maj > NODE_MIN_LINE_NUM && maj < NODE_RECOMMENDED_LINE_NUM) => format!(
            "Node {v} bundles OpenSSL without ML-KEM; move to {NODE_RECOMMENDED_LINE} ({target})."
        ),
        Some(v) => format!(
            "Node {v} is below a PQ-ready line; upgrade to {target} and pin {NODE_HIGH_ENGINE} or {NODE_LOW_ENGINE}."
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JsKind {
    Server,
    Browser,
    Tooling,
}

fn js_file_kind(lower: &str, text: &str) -> JsKind {
    let name = lower.rsplit('/').next().unwrap_or(lower);
    if lower.starts_with("scripts/")
        || lower.starts_with("tools/")
        || lower.starts_with("docker/")
        || lower.starts_with("docs/")
        || lower.starts_with("doc/")
        || lower.starts_with("documentation/")
        || name.contains(".config.")
        || name.starts_with("vite.")
        || name.starts_with("eslint.")
        || name.starts_with("prettier.")
        || name.starts_with("postcss.")
        || name.starts_with("tailwind.")
        || name.starts_with("vitest.")
        || name.starts_with("playwright.")
        || name.starts_with("cypress.")
    {
        return JsKind::Tooling;
    }
    let text_l = text.to_ascii_lowercase();
    if lower.starts_with("resources/")
        || lower.starts_with("public/")
        || lower.starts_with("frontend/")
        || lower.starts_with("client/")
        || name.ends_with(".jsx")
        || name.ends_with(".tsx")
        || text_l.contains("from 'react'")
        || text_l.contains("from \"react\"")
        || text_l.contains("from '@inertiajs/")
        || text_l.contains("from \"@inertiajs/")
        || text_l.contains("from 'vue'")
        || text_l.contains("from \"vue\"")
        || text_l.contains("from 'svelte'")
        || text_l.contains("from \"svelte\"")
        || text_l.contains("from 'solid-js'")
        || text_l.contains("from \"solid-js\"")
        || text_l.contains("document.")
        || text_l.contains("window.")
        || text_l.contains("localstorage")
        || text_l.contains("addeventlistener")
    {
        return JsKind::Browser;
    }
    JsKind::Server
}

fn scan_node_file(rel: &str, text: &str, out: &mut NodeSource, kind: JsKind) {
    let server = kind == JsKind::Server;
    let cleaned: Vec<String> = text
        .lines()
        .map(|l| strip_line_comment(l).to_string())
        .collect();
    for (i, line) in cleaned.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("/*") || trimmed.starts_with('*') {
            continue;
        }
        let l = line.to_ascii_lowercase();
        let max_vals = property_values(&cleaned, i, &["maxversion", "max_version"]);
        let protocol_vals = property_values(&cleaned, i, &["secureprotocol", "secure_protocol"]);
        let curve_vals = property_values(&cleaned, i, &["ecdhcurve", "ecdh_curve"]);
        let pin = if max_vals.iter().any(|v| is_tls_below_13(v)) {
            Some("maxVersion pins TLS below 1.3")
        } else if protocol_vals.iter().any(|v| is_legacy_secure_protocol(v)) {
            Some("secureProtocol forces TLS below 1.3")
        } else if curve_vals.iter().any(|v| is_classical_curve(v)) {
            Some("ecdhCurve pins groups without ML-KEM")
        } else {
            None
        };
        if let Some(what) = if server { pin } else { None } {
            if out.tls_pins.len() < 50 {
                out.tls_pins.push(Loc {
                    path: rel.to_string(),
                    line: i + 1,
                    what: what.to_string(),
                });
            }
        }

        let http = if (l.contains("fetch(")
            && !l.contains("function fetch")
            && !l.contains("const fetch")
            && !l.contains("let fetch")
            && !l.contains("var fetch")
            && !l.contains("fetch ="))
            || l.contains("axios.")
            || l.contains("axios(")
            || l.contains("https.request(")
            || l.contains("http.request(")
            || l.contains("https.get(")
            || l.contains("http.get(")
        {
            Some("fetch()/axios/http(s)")
        } else {
            None
        };
        if let Some(what) = if server { http } else { None } {
            if out.http_calls.len() < 50 {
                out.http_calls.push(Loc {
                    path: rel.to_string(),
                    line: i + 1,
                    what: what.to_string(),
                });
            }
        }

        let pq = [
            "ml-kem-768",
            "ml-kem-1024",
            "mlkem768",
            "mlkem1024",
            "ml-dsa-65",
            "mldsa65",
            "@noble/post-quantum",
            "crystals-kyber",
            "pqcrypto",
        ]
        .iter()
        .find(|token| l.contains(*token));
        if let Some(token) = pq {
            if kind != JsKind::Tooling && out.pq_calls.len() < 50 {
                out.pq_calls.push(Loc {
                    path: rel.to_string(),
                    line: i + 1,
                    what: (*token).to_string(),
                });
            }
        }
    }
}

fn scan_go_file(rel: &str, text: &str, out: &mut GoSource) {
    let raw: Vec<&str> = text.lines().collect();
    let cleaned: Vec<String> = raw
        .iter()
        .map(|l| strip_line_comment(l).to_string())
        .collect();
    for (i, line) in cleaned.iter().enumerate() {
        let trimmed = line.trim();
        let l = line.to_ascii_lowercase();
        let raw_trim = raw[i].trim();
        let raw_l = raw_trim.to_ascii_lowercase();
        let debug_disable = if raw_trim.starts_with("//go:debug")
            && (raw_l.contains("tlsmlkem=0") || raw_l.contains("tlskyber=0"))
        {
            Some(if raw_l.contains("tlskyber=0") {
                "tlskyber=0 disables hybrid ML-KEM"
            } else {
                "tlsmlkem=0 disables hybrid ML-KEM"
            })
        } else if l.contains("tlsmlkem=0") {
            Some("tlsmlkem=0 disables hybrid ML-KEM")
        } else if l.contains("tlskyber=0") {
            Some("tlskyber=0 disables hybrid ML-KEM")
        } else {
            None
        };
        let max_pin = if let Some(pos) = l.find("maxversion") {
            let after = &l[pos + "maxversion".len()..];
            let legacy = [
                "versiontls10",
                "versiontls11",
                "versiontls12",
                "versionssl30",
                "0x0301",
                "0x0302",
                "0x0303",
            ]
            .iter()
            .any(|v| after.contains(v));
            let tls13 = after.contains("versiontls13") || after.contains("0x0304");
            legacy && !tls13
        } else {
            false
        };
        let curve_pin = if l.contains("curvepreferences") {
            let block = go_block(&cleaned, i).to_ascii_lowercase();
            let has_mlkem = block.contains("mlkem") || block.contains("kyber");
            let has_classical = [
                "curvep256",
                "curvep384",
                "curvep521",
                "tls.x25519",
                "x25519",
            ]
            .iter()
            .any(|c| block.contains(c));
            has_classical && !has_mlkem
        } else {
            false
        };
        let pin = if let Some(what) = debug_disable {
            Some(what.to_string())
        } else if max_pin {
            Some("MaxVersion caps TLS below 1.3".to_string())
        } else if curve_pin {
            Some("CurvePreferences pins groups without X25519MLKEM768".to_string())
        } else {
            None
        };
        if let Some(what) = pin {
            if out.tls_pins.len() < 50 {
                out.tls_pins.push(Loc {
                    path: rel.to_string(),
                    line: i + 1,
                    what,
                });
            }
        }

        if trimmed.is_empty() || trimmed.starts_with("/*") || trimmed.starts_with('*') {
            continue;
        }

        let http = [
            ("http.get(", "net/http"),
            ("http.post(", "net/http"),
            ("http.head(", "net/http"),
            ("http.newrequest(", "net/http"),
            ("http.newrequestwithcontext(", "net/http"),
            ("http.client{", "net/http"),
            ("http.defaultclient", "net/http"),
            ("http.transport{", "net/http"),
            ("grpc.dial(", "gRPC"),
            ("grpc.dialcontext(", "gRPC"),
            ("grpc.newclient(", "gRPC"),
            ("tls.dial(", "crypto/tls"),
            ("tls.dialwithdialer(", "crypto/tls"),
        ]
        .iter()
        .find(|(token, _)| l.contains(*token));
        if let Some((_, what)) = http {
            if out.http_calls.len() < 50 {
                out.http_calls.push(Loc {
                    path: rel.to_string(),
                    line: i + 1,
                    what: (*what).to_string(),
                });
            }
        }

        let pq = [
            ("crypto/mlkem", "crypto/mlkem"),
            ("crypto/mldsa", "crypto/mldsa"),
            ("crypto/hpke", "crypto/hpke"),
            ("circl/kem/mlkem", "circl/kem/mlkem"),
            ("circl/sign/mldsa", "circl/sign/mldsa"),
            ("cloudflare/circl", "cloudflare/circl"),
        ]
        .iter()
        .find(|(token, _)| l.contains(*token));
        if let Some((_, what)) = pq {
            if out.pq_calls.len() < 50 {
                out.pq_calls.push(Loc {
                    path: rel.to_string(),
                    line: i + 1,
                    what: (*what).to_string(),
                });
            }
        }
    }
}

fn python_info(root: &Path) -> PythonInfo {
    let mut info = PythonInfo::default();
    for name in ["pyproject.toml", "requirements.txt", "Pipfile", "setup.py"] {
        if let Some(text) = read_text(&root.join(name)) {
            info.present = true;
            if name == "pyproject.toml" {
                for line in text.lines() {
                    let t = line.trim();
                    if t.starts_with('#') || !t.contains("requires-python") {
                        continue;
                    }
                    if let Some(v) = values_after_keys(t, &["requires-python"])
                        .into_iter()
                        .next()
                    {
                        info.version = Some(v);
                        break;
                    }
                }
            }
        }
    }
    if let Some(text) = read_text(&root.join(".python-version")) {
        let version = text.trim();
        if !version.is_empty() {
            info.present = true;
            info.version = Some(version.to_string());
        }
    }
    info
}

fn ruby_info(root: &Path) -> RubyInfo {
    let mut info = RubyInfo::default();
    if let Some(text) = read_text(&root.join("Gemfile")) {
        info.present = true;
        for line in text.lines() {
            let t = line.trim();
            if t.starts_with('#') || (!t.starts_with("ruby ") && !t.starts_with("ruby\t")) {
                continue;
            }
            if let Some(v) = quoted_values(t).into_iter().next() {
                info.version = Some(v);
                break;
            }
        }
    }
    if let Some(text) = read_text(&root.join(".ruby-version")) {
        let version = text.trim();
        if !version.is_empty() {
            info.present = true;
            info.version = Some(version.to_string());
        }
    }
    info
}

fn rust_info(root: &Path) -> RustInfo {
    let mut info = RustInfo::default();
    if let Some(text) = read_text(&root.join("Cargo.toml")) {
        info.present = true;
        for line in text.lines() {
            let t = line.trim();
            if t.starts_with('#') || !t.contains("rust-version") {
                continue;
            }
            if let Some(v) = values_after_keys(t, &["rust-version"]).into_iter().next() {
                info.version = Some(v);
                break;
            }
        }
    }
    if info.version.is_none() {
        if let Some(text) = read_text(&root.join(".rust-toolchain")) {
            let version = text.trim();
            if !version.is_empty() {
                info.present = true;
                info.version = Some(version.to_string());
            }
        }
        if let Some(text) = read_text(&root.join("rust-toolchain.toml")) {
            info.present = true;
            for line in text.lines() {
                let t = line.trim();
                if t.starts_with("channel") {
                    if let Some(v) = quoted_values(t).into_iter().next() {
                        info.version = Some(v);
                        break;
                    }
                }
            }
        }
    }
    info
}

/// Drop an inline `#` comment outside string literals (Python and Ruby).
pub(crate) fn strip_hash_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && q != b'\'' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' | b'"' | b'`' => {
                quote = Some(b);
                i += 1;
            }
            b'#' => return &line[..i],
            _ => i += 1,
        }
    }
    line
}

fn is_legacy_tls_text(text: &str) -> bool {
    let l = text.to_ascii_lowercase();
    if l.contains("sslv23") || l.contains("tls_method") {
        return false;
    }
    if l.contains("tlsv1_3")
        || l.contains("tlsv1.3")
        || l.contains("tls1_3")
        || l.contains("tls13")
        || l.contains("tlsv13")
        || l.contains("tls_1_3")
    {
        return false;
    }
    [
        "tlsv1_2", "tlsv1.2", "tlsv1_1", "tlsv1.1", "tlsv1", "tls1_2", "tls1_1", "tls1.2",
        "tls1.1", "tls1", "tls12", "tls11", "tls_1_2", "tls_1_1", "tls_1_0", "tls_1", "sslv3",
        "sslv2", "ssl3", "ssl2",
    ]
    .iter()
    .any(|t| l.contains(t))
}

/// Collect a parenthesized call/argument block starting at line `i`.
fn paren_block(lines: &[String], i: usize) -> String {
    let mut out = String::new();
    let mut depth = 0i32;
    let mut saw_open = false;
    for line in lines.iter().skip(i).take(25) {
        out.push_str(line);
        out.push(' ');
        for c in line.chars() {
            match c {
                '(' => {
                    depth += 1;
                    saw_open = true;
                }
                ')' => depth -= 1,
                _ => {}
            }
        }
        if saw_open && depth <= 0 {
            break;
        }
        if !saw_open && (line.contains(';') || line.ends_with(',')) {
            break;
        }
    }
    out
}

fn scan_python_file(rel: &str, text: &str, out: &mut PythonSource) {
    let raw: Vec<&str> = text.lines().collect();
    let mut triple: Option<&str> = None;
    for (i, raw_line) in raw.iter().enumerate() {
        let t = raw_line.trim();
        if let Some(q) = triple {
            if raw_line.contains(q) {
                triple = None;
            }
            continue;
        }
        if t.starts_with("\"\"\"") || t.starts_with("'''") {
            let q = if t.starts_with("\"\"\"") {
                "\"\"\""
            } else {
                "'''"
            };
            if !t[3..].contains(q) {
                triple = Some(q);
            }
            continue;
        }
        let line = strip_hash_comment(raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let l = line.to_ascii_lowercase();
        let pin = if l.contains("op_no_tlsv1_3") || l.contains("op_no_tls1_3") {
            Some("OP_NO_TLSv1_3 disables TLS 1.3")
        } else if let Some(name) = [
            ("protocol_tlsv1_2", "PROTOCOL_TLSv1_2"),
            ("protocol_tlsv1_1", "PROTOCOL_TLSv1_1"),
            ("protocol_tlsv1", "PROTOCOL_TLSv1"),
            ("protocol_sslv3", "PROTOCOL_SSLv3"),
            ("protocol_sslv2", "PROTOCOL_SSLv2"),
        ]
        .iter()
        .find(|(token, _)| l.contains(*token))
        .map(|(_, name)| *name)
        {
            Some(match name {
                "PROTOCOL_TLSv1_2" => "PROTOCOL_TLSv1_2 pins TLS below 1.3",
                "PROTOCOL_TLSv1_1" => "PROTOCOL_TLSv1_1 pins TLS below 1.3",
                "PROTOCOL_TLSv1" => "PROTOCOL_TLSv1 pins TLS below 1.3",
                _ => "SSL protocol constant pins TLS below 1.3",
            })
        } else if let Some(pos) = l.find("maximum_version") {
            let after = &l[pos + "maximum_version".len()..];
            if is_legacy_tls_text(after) {
                Some("maximum_version caps TLS below 1.3")
            } else {
                None
            }
        } else {
            None
        };
        if let Some(what) = pin {
            if out.tls_pins.len() < 50 {
                out.tls_pins.push(Loc {
                    path: rel.to_string(),
                    line: i + 1,
                    what: what.to_string(),
                });
            }
        }

        let http = [
            ("requests.", "requests"),
            ("httpx.", "httpx"),
            ("urllib.request.", "urllib"),
            ("urllib3.", "urllib3"),
            ("aiohttp.", "aiohttp"),
            ("http.client.httpsconnection", "http.client"),
            ("pycurl.", "pycurl"),
        ]
        .iter()
        .find(|(token, _)| l.contains(*token));
        if let Some((_, what)) = http {
            if out.http_calls.len() < 50 {
                out.http_calls.push(Loc {
                    path: rel.to_string(),
                    line: i + 1,
                    what: (*what).to_string(),
                });
            }
        }

        let pq = [
            "ml_kem",
            "mlkem",
            "ml_dsa",
            "kyber_py",
            "dilithium_py",
            "oqs.keyencapsulation",
            "oqs.signature",
            "oqs.kem",
            "pyoqs",
            "liboqs",
            "pqcrypto",
        ]
        .iter()
        .find(|token| l.contains(*token));
        if let Some(token) = pq {
            if out.pq_calls.len() < 50 {
                out.pq_calls.push(Loc {
                    path: rel.to_string(),
                    line: i + 1,
                    what: (*token).to_string(),
                });
            }
        }
    }
}

fn scan_ruby_file(rel: &str, text: &str, out: &mut RubySource) {
    let raw: Vec<&str> = text.lines().collect();
    let mut in_block_comment = false;
    for (i, raw_line) in raw.iter().enumerate() {
        let rt = raw_line.trim();
        if rt.starts_with("=begin") {
            in_block_comment = true;
            continue;
        }
        if in_block_comment {
            if rt.starts_with("=end") {
                in_block_comment = false;
            }
            continue;
        }
        let line = strip_hash_comment(raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let l = line.to_ascii_lowercase();
        let pin = if l.contains("op_no_tlsv1_3") || l.contains("op_no_tls1_3") {
            Some("OP_NO_TLSv1_3 disables TLS 1.3")
        } else if let Some(pos) = ["max_version", "ssl_version"]
            .iter()
            .filter_map(|k| l.find(k))
            .min()
        {
            let after = &l[pos..];
            if is_legacy_tls_text(after) {
                Some(if after.contains("max_version") {
                    "max_version caps TLS below 1.3"
                } else {
                    "ssl_version pins TLS below 1.3"
                })
            } else {
                None
            }
        } else {
            None
        };
        if let Some(what) = pin {
            if out.tls_pins.len() < 50 {
                out.tls_pins.push(Loc {
                    path: rel.to_string(),
                    line: i + 1,
                    what: what.to_string(),
                });
            }
        }

        let http = [
            ("net::http", "Net::HTTP"),
            ("faraday", "Faraday"),
            ("httparty", "HTTParty"),
            ("restclient", "RestClient"),
            ("excon", "Excon"),
        ]
        .iter()
        .find(|(token, _)| l.contains(*token));
        if let Some((_, what)) = http {
            if out.http_calls.len() < 50 {
                out.http_calls.push(Loc {
                    path: rel.to_string(),
                    line: i + 1,
                    what: (*what).to_string(),
                });
            }
        }

        let pq = [
            "ml_kem",
            "mlkem",
            "ml_dsa",
            "kyber",
            "dilithium",
            "oqs.",
            "oqs::",
            "require 'oqs'",
            "require \"oqs\"",
            "liboqs",
            "open_quantum_safe",
            "pqcrypto",
        ]
        .iter()
        .find(|token| l.contains(*token));
        if let Some(token) = pq {
            if out.pq_calls.len() < 50 {
                out.pq_calls.push(Loc {
                    path: rel.to_string(),
                    line: i + 1,
                    what: (*token).to_string(),
                });
            }
        }
    }
}

fn scan_rust_file(rel: &str, text: &str, out: &mut RustSource) {
    let raw: Vec<&str> = text.lines().collect();
    let cleaned: Vec<String> = raw
        .iter()
        .map(|l| strip_line_comment(l).to_string())
        .collect();
    let mut skip_test = false;
    let mut skip_depth = 0i32;
    let mut pending_test = false;
    for (i, line) in cleaned.iter().enumerate() {
        let trimmed = line.trim();
        if skip_test {
            for c in line.chars() {
                if c == '{' {
                    skip_depth += 1;
                } else if c == '}' {
                    skip_depth -= 1;
                }
            }
            if skip_depth <= 0 {
                skip_test = false;
            }
            continue;
        }
        if pending_test {
            let mut depth = 0i32;
            for c in line.chars() {
                if c == '{' {
                    depth += 1;
                } else if c == '}' {
                    depth -= 1;
                }
            }
            if depth > 0 {
                skip_test = true;
                skip_depth = depth;
            }
            pending_test = false;
            continue;
        }
        let is_test_attr = trimmed.starts_with("#[cfg(test)]")
            || trimmed.starts_with("#[test]")
            || trimmed.starts_with("#[tokio::test]");
        if is_test_attr {
            let mut depth = 0i32;
            for c in line.chars() {
                if c == '{' {
                    depth += 1;
                } else if c == '}' {
                    depth -= 1;
                }
            }
            if depth > 0 {
                skip_test = true;
                skip_depth = depth;
            } else if !trimmed.ends_with(';') {
                pending_test = true;
            }
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with("/*") || trimmed.starts_with('*') {
            continue;
        }
        let l = line.to_ascii_lowercase();
        let pin = if l.contains("no_tlsv1_3") || l.contains("no_tls1_3") {
            Some("NO_TLSV1_3 disables TLS 1.3")
        } else if l.contains("with_protocol_versions") {
            let block = paren_block(&cleaned, i).to_ascii_lowercase();
            if is_legacy_tls_text(&block) {
                Some("with_protocol_versions restricts rustls to TLS below 1.3")
            } else {
                None
            }
        } else if let Some(pos) = ["max_protocol_version", "max_proto_version"]
            .iter()
            .filter_map(|k| l.find(k))
            .min()
        {
            let after = &l[pos..];
            if is_legacy_tls_text(after) {
                Some("max_protocol_version caps TLS below 1.3")
            } else {
                None
            }
        } else {
            None
        };
        if let Some(what) = pin {
            if out.tls_pins.len() < 50 {
                out.tls_pins.push(Loc {
                    path: rel.to_string(),
                    line: i + 1,
                    what: what.to_string(),
                });
            }
        }

        let http = [
            ("reqwest::", "reqwest"),
            ("hyper::client", "hyper"),
            ("ureq::", "ureq"),
            ("surf::", "surf"),
            ("isahc::", "isahc"),
            ("attohttpc::", "attohttpc"),
            ("http_req::", "http_req"),
            ("curl::easy", "curl"),
        ]
        .iter()
        .find(|(token, _)| l.contains(*token));
        if let Some((_, what)) = http {
            if out.http_calls.len() < 50 {
                out.http_calls.push(Loc {
                    path: rel.to_string(),
                    line: i + 1,
                    what: (*what).to_string(),
                });
            }
        }

        let pq = [
            "ml_kem",
            "ml-kem",
            "mlkem",
            "ml_dsa",
            "ml-dsa",
            "mldsa",
            "pqcrypto",
            "liboqs",
            "oqs::",
            "fips203",
            "fips204",
            "kyber",
            "dilithium",
        ]
        .iter()
        .find(|token| l.contains(*token));
        if let Some(token) = pq {
            if out.pq_calls.len() < 50 {
                out.pq_calls.push(Loc {
                    path: rel.to_string(),
                    line: i + 1,
                    what: (*token).to_string(),
                });
            }
        }
    }
}

fn java_version_from_line(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    for (pat, len) in [
        ("version_", "version_".len()),
        ("javalanguageversion.of(", "javalanguageversion.of(".len()),
        ("sourcecompatibility", "sourcecompatibility".len()),
        ("targetcompatibility", "targetcompatibility".len()),
    ] {
        if let Some(pos) = lower.find(pat) {
            let rest = &line[pos + len..];
            let mut out = String::new();
            let mut started = false;
            for c in rest.chars() {
                if c.is_ascii_digit() {
                    out.push(c);
                    started = true;
                } else if started && (c == '.' || c == '_') {
                    out.push(if c == '_' { '.' } else { c });
                } else if started {
                    break;
                }
            }
            let v = out.trim_end_matches('.').to_string();
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

fn java_info(root: &Path) -> JavaInfo {
    let mut info = JavaInfo::default();
    if let Some(text) = read_text(&root.join("pom.xml")) {
        info.present = true;
        'pom: for line in text.lines() {
            let t = line.trim();
            for tag in [
                "java.version",
                "maven.compiler.release",
                "maven.compiler.source",
                "maven.compiler.target",
                "release",
            ] {
                let open = format!("<{tag}>");
                let close = format!("</{tag}>");
                if let Some(start) = t.find(&open) {
                    let rest = &t[start + open.len()..];
                    if let Some(end) = rest.find(&close) {
                        let v = rest[..end].trim();
                        if !v.is_empty() {
                            info.version = Some(v.to_string());
                            break 'pom;
                        }
                    }
                }
            }
        }
    }
    for name in ["build.gradle"] {
        if let Some(text) = read_text(&root.join(name)) {
            info.present = true;
            if info.version.is_none() {
                for line in text.lines() {
                    let t = line.trim();
                    if t.starts_with("//") || t.starts_with("/*") || t.starts_with('*') {
                        continue;
                    }
                    if let Some(v) = java_version_from_line(t) {
                        info.version = Some(v);
                        break;
                    }
                }
            }
        }
    }
    info
}

fn java_property_pin(line: &str) -> Option<String> {
    let l = line.to_ascii_lowercase();
    if let Some(pos) = l.find("jdk.tls.disabledalgorithms") {
        let after = &l[pos..];
        if after.contains("tlsv1.3") || after.contains("tlsv1_3") {
            return Some("jdk.tls.disabledAlgorithms disables TLS 1.3".to_string());
        }
        if after.contains("mlkem") {
            return Some("jdk.tls.disabledAlgorithms disables hybrid ML-KEM".to_string());
        }
        return None;
    }
    if let Some(pos) = ["jdk.tls.namedgroups", "jdk.tls.server.defaultgroups"]
        .iter()
        .filter_map(|k| l.find(k))
        .min()
    {
        let after = &l[pos..];
        if after.contains("mlkem") {
            return None;
        }
        if [
            "secp256r1",
            "secp384r1",
            "secp521r1",
            "x25519",
            "ffdhe2048",
            "ffdhe3072",
            "ffdhe4096",
            "secp256k1",
        ]
        .iter()
        .any(|g| after.contains(g))
        {
            return Some("jdk.tls.namedGroups pins groups without X25519MLKEM768".to_string());
        }
        return None;
    }
    let protocol_keys = [
        "jdk.tls.client.protocols",
        "jdk.tls.server.protocols",
        "https.protocols",
    ];
    if let Some((key, pos)) = protocol_keys
        .iter()
        .filter_map(|k| l.find(k).map(|p| (*k, p)))
        .min_by_key(|(_, p)| *p)
    {
        let after = &l[pos..];
        if after.contains("tlsv1.3") || after.contains("tlsv1_3") {
            return None;
        }
        if [
            "tlsv1.2", "tlsv1_1", "tlsv1.1", "tlsv1", "tlsv1_2", "sslv3", "sslv2",
        ]
        .iter()
        .any(|t| after.contains(t))
        {
            return Some(format!("{key} pins TLS below 1.3"));
        }
    }
    None
}

fn scan_java_file(rel: &str, text: &str, out: &mut JavaSource) {
    let raw: Vec<&str> = text.lines().collect();
    let cleaned: Vec<String> = raw
        .iter()
        .map(|l| strip_line_comment(l).to_string())
        .collect();
    let mut in_block = false;
    for (i, line) in cleaned.iter().enumerate() {
        let raw_trim = raw[i].trim();
        if in_block {
            if raw_trim.contains("*/") {
                in_block = false;
            }
            continue;
        }
        if raw_trim.starts_with("/*") {
            if !raw_trim.contains("*/") {
                in_block = true;
            }
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('*') {
            continue;
        }
        let l = line.to_ascii_lowercase();
        let pin = if let Some(what) = java_property_pin(line) {
            Some(what)
        } else if l.contains("sslcontext.getinstance") {
            let vals = values_after_keys(line, &["getinstance"]);
            if vals.iter().any(|v| is_tls_below_13(v)) {
                Some("SSLContext.getInstance pins TLS below 1.3".to_string())
            } else {
                None
            }
        } else if l.contains("setprotocols") || l.contains("setenabledprotocols") {
            let block = paren_block(&cleaned, i);
            if is_legacy_tls_text(&block) {
                Some("setProtocols pins TLS below 1.3".to_string())
            } else {
                None
            }
        } else {
            None
        };
        if let Some(what) = pin {
            if out.tls_pins.len() < 50 {
                out.tls_pins.push(Loc {
                    path: rel.to_string(),
                    line: i + 1,
                    what,
                });
            }
        }

        let http = [
            ("httpclient.newhttpclient", "java.net.http"),
            ("httpclient.newbuilder", "java.net.http"),
            ("httprequest.newbuilder", "java.net.http"),
            ("httpurlconnection", "HttpURLConnection"),
            ("new url(", "java.net.URL"),
            ("resttemplate", "RestTemplate"),
            ("webclient", "WebClient"),
            ("okhttpclient", "OkHttp"),
            ("retrofit", "Retrofit"),
            ("closeablehttpclient", "Apache HttpClient"),
            ("httpclients.", "Apache HttpClient"),
            ("feign", "Feign"),
        ]
        .iter()
        .find(|(token, _)| l.contains(*token));
        if let Some((_, what)) = http {
            if out.http_calls.len() < 50 {
                out.http_calls.push(Loc {
                    path: rel.to_string(),
                    line: i + 1,
                    what: (*what).to_string(),
                });
            }
        }

        let pq = [
            "ml-kem",
            "ml_kem",
            "mlkem",
            "ml-dsa",
            "ml_dsa",
            "mldsa",
            "kyber",
            "dilithium",
            "sphincs",
            "org.bouncycastle.pqc",
            "bouncycastle.pqc",
            "liboqs",
            "pqcrypto",
        ]
        .iter()
        .find(|token| l.contains(*token));
        if let Some(token) = pq {
            if out.pq_calls.len() < 50 {
                out.pq_calls.push(Loc {
                    path: rel.to_string(),
                    line: i + 1,
                    what: (*token).to_string(),
                });
            }
        }
    }
}

fn scan_java_config_file(rel: &str, text: &str, out: &mut JavaSource) {
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
            continue;
        }
        if let Some(what) = java_property_pin(line) {
            if out.tls_pins.len() < 50 {
                out.tls_pins.push(Loc {
                    path: rel.to_string(),
                    line: i + 1,
                    what,
                });
            }
        }
    }
}

fn push_loc(out: &mut Vec<Loc>, rel: &str, line: usize, what: impl Into<String>) {
    if out.len() < 50 {
        out.push(Loc {
            path: rel.to_string(),
            line,
            what: what.into(),
        });
    }
}

fn swift_info(root: &Path) -> SwiftInfo {
    let mut info = SwiftInfo::default();
    if let Some(text) = read_text(&root.join("Package.swift")) {
        info.present = true;
        for line in text.lines() {
            let t = line.trim();
            let lower = t.to_ascii_lowercase();
            if let Some(pos) = lower.find("swift-tools-version") {
                let after = &t[pos..];
                let mut started = false;
                let mut out = String::new();
                for c in after.chars() {
                    if c == ':' {
                        started = true;
                    } else if started {
                        if c.is_ascii_digit() || c == '.' {
                            out.push(c);
                        } else if !out.is_empty() {
                            break;
                        }
                    }
                }
                let v = out.trim_end_matches('.').to_string();
                if !v.is_empty() {
                    info.version = Some(v);
                    break;
                }
            }
        }
    }
    if let Some(text) = read_text(&root.join(".swift-version")) {
        let version = text.trim();
        if !version.is_empty() {
            info.present = true;
            info.version = Some(version.to_string());
        }
    }
    if root.join("Podfile").is_file() {
        info.present = true;
    }
    info
}

fn kotlin_info(root: &Path) -> KotlinInfo {
    let mut info = KotlinInfo::default();
    for name in ["build.gradle.kts", "build.gradle"] {
        if let Some(text) = read_text(&root.join(name)) {
            info.present = true;
            if info.version.is_none() {
                for line in text.lines() {
                    let t = line.trim();
                    let lower = t.to_ascii_lowercase();
                    if t.starts_with("//") || t.starts_with("/*") || t.starts_with('*') {
                        continue;
                    }
                    if lower.contains("kotlin") && lower.contains("version") {
                        if let Some(v) = values_after_keys(t, &["version"]).into_iter().next() {
                            if v.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                                info.version = Some(v);
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    info
}

fn is_legacy_apple_tls(text: &str) -> bool {
    let l = text.to_ascii_lowercase();
    if l.contains("tlsv13")
        || l.contains("tlsv1_3")
        || l.contains("tlsv1.3")
        || l.contains("tlsprotocol13")
        || l.contains("tls_protocol_version_tlsv13")
        || l.contains("tlsv1.3")
    {
        return false;
    }
    [
        "tlsv12",
        "tlsv11",
        "tlsv10",
        "tlsv1",
        "tlsv1_2",
        "tlsv1_1",
        "tlsv1_0",
        "tlsv1.2",
        "tlsv1.1",
        "tlsv1.0",
        "tlsprotocol12",
        "tlsprotocol11",
        "tlsprotocol10",
        "tlsprotocol1",
        "ktlsprotocol12",
        "ktlsprotocol11",
        "ktlsprotocol10",
        "ktlsprotocol1",
        "tls_protocol_version_tlsv12",
        "tls_protocol_version_tlsv11",
        "tls_protocol_version_tlsv10",
        "tls_protocol_version_tlsv1",
        "sslv3",
        "ksslprotocol3",
    ]
    .iter()
    .any(|t| l.contains(t))
}

fn elb_policy_issue(text: &str) -> Option<String> {
    let v = text.to_ascii_lowercase();
    if !v.contains("elbsecuritypolicy") {
        return None;
    }
    if v.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|part| part == "pq")
    {
        return None;
    }
    if v.contains("tls13") {
        return Some(
            "ELB ssl_policy is TLS 1.3 but not a PQ policy (no PQ in the policy name)".to_string(),
        );
    }
    Some("legacy ELB ssl_policy does not offer TLS 1.3".to_string())
}

fn iac_tls_pin(line: &str) -> Option<String> {
    let l = line.to_ascii_lowercase();
    if let Some(pos) = ["ssl_policy", "sslpolic"]
        .iter()
        .filter_map(|k| l.find(k))
        .min()
    {
        let after = &l[pos..];
        if let Some(what) = elb_policy_issue(after) {
            return Some(what);
        }
    }
    if let Some(pos) = [
        "ssl_max_protocol_version",
        "sslmaxprotocolversion",
        "max_protocol_version",
        "maxprotocolversion",
        "ssl-max-version",
        "ssl-max-ver",
        "ssl-max-protocol",
    ]
    .iter()
    .filter_map(|k| l.find(k))
    .min()
    {
        let after = &l[pos..];
        if is_legacy_tls_text(after) {
            return Some("max protocol version pins TLS below 1.3".to_string());
        }
    }
    if let Some(pos) = ["ssl_protocols", "sslprotocols", "ssl-protocols"]
        .iter()
        .filter_map(|k| l.find(k))
        .min()
    {
        let after = &l[pos..];
        if is_legacy_tls_text(after) {
            return Some("ssl_protocols leaves out TLS 1.3".to_string());
        }
    }
    if let Some(pos) = [
        "ssl_ecdh_curve",
        "ssl_ecdh_curves",
        "sslecdhcurve",
        "sslecdhcurves",
        "ssl-ecdh-curve",
        "ssl-ecdh-curves",
        "ssl_groups",
        "sslgroups",
        "ssl-groups",
        "ssl_named_groups",
        "sslnamedgroups",
        "ssl-named-groups",
        "ssl-curves",
    ]
    .iter()
    .filter_map(|k| l.find(k))
    .min()
    {
        let after = &l[pos..];
        if !after.contains("mlkem")
            && [
                "prime256v1",
                "secp256r1",
                "secp384r1",
                "secp521r1",
                "x25519",
                "p-256",
            ]
            .iter()
            .any(|g| after.contains(g))
        {
            return Some("SSL group list pins groups without X25519MLKEM768".to_string());
        }
    }
    bash_tls_pin(&l).map(str::to_string)
}

fn bash_tls_pin(lower: &str) -> Option<&'static str> {
    if lower.contains("tlsmlkem=0") || lower.contains("tlskyber=0") {
        return Some("GODEBUG tlsmlkem=0 disables hybrid ML-KEM");
    }
    if lower.contains("openssl")
        && lower.contains("s_client")
        && !lower.contains("-tls1_3")
        && ["-tls1_2", "-tls1_1", "-tls1_0", "-tls1", "-sslv3"]
            .iter()
            .any(|t| lower.contains(t))
    {
        return Some("openssl s_client pins TLS below 1.3");
    }
    if !(lower.contains("--tlsv1.3") || lower.contains("--tlsv1_3"))
        && [
            "--tlsv1.2",
            "--tlsv1.1",
            "--tlsv1.0",
            "--tlsv1_2",
            "--tlsv1_1",
            "--tlsv1",
        ]
        .iter()
        .any(|t| lower.contains(t))
    {
        return Some("curl --tlsv1.x pins TLS below 1.3");
    }
    if let Some(pos) = lower.find("--tls-max") {
        let after = &lower[pos..];
        if !after.contains("1.3")
            && (after.contains("1.2")
                || after.contains("1.1")
                || after.contains("1.0")
                || after.contains("tlsv1"))
        {
            return Some("curl --tls-max pins TLS below 1.3");
        }
    }
    if let Some(pos) = lower.find("--curves") {
        let after = &lower[pos..];
        if !after.contains("mlkem")
            && [
                "prime256v1",
                "secp256r1",
                "secp384r1",
                "secp521r1",
                "x25519",
                "p-256",
            ]
            .iter()
            .any(|g| after.contains(g))
        {
            return Some("curl --curves pins groups without ML-KEM");
        }
    }
    if let Some(pos) = lower.find("secure-protocol") {
        let after = &lower[pos..];
        if !(after.contains("tlsv1_3") || after.contains("tlsv1.3") || after.contains("tlsv13"))
            && (after.contains("tlsv1_2")
                || after.contains("tlsv1_1")
                || after.contains("tlsv1")
                || after.contains("sslv3")
                || after.contains("tlsv1.2"))
        {
            return Some("wget --secure-protocol pins TLS below 1.3");
        }
    }
    None
}

fn scan_bash_file(rel: &str, text: &str, out: &mut LangSource) {
    for (i, raw) in text.lines().enumerate() {
        let line = strip_hash_comment(raw);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let l = line.to_ascii_lowercase();
        if let Some(what) = bash_tls_pin(&l) {
            push_loc(&mut out.tls_pins, rel, i + 1, what);
        }
        let http = if l.contains("curl ") || l.contains("curl\t") || l.starts_with("curl") {
            Some("curl")
        } else if l.contains("wget ") || l.starts_with("wget") {
            Some("wget")
        } else if l.contains("openssl s_client") {
            Some("openssl s_client")
        } else {
            None
        };
        if let Some(what) = http {
            push_loc(&mut out.http_calls, rel, i + 1, what);
        }
        if let Some(token) = [
            "ml-kem", "ml_kem", "mlkem", "ml-dsa", "ml_dsa", "mldsa", "liboqs", "pqcrypto", "oqs",
        ]
        .iter()
        .find(|token| l.contains(*token))
        {
            push_loc(&mut out.pq_calls, rel, i + 1, *token);
        }
    }
}

fn scan_c_file(rel: &str, text: &str, out: &mut LangSource) {
    let raw: Vec<&str> = text.lines().collect();
    let cleaned: Vec<String> = raw
        .iter()
        .map(|l| strip_line_comment(l).to_string())
        .collect();
    let mut in_block = false;
    for (i, line) in cleaned.iter().enumerate() {
        let raw_trim = raw[i].trim();
        if in_block {
            if raw_trim.contains("*/") {
                in_block = false;
            }
            continue;
        }
        if raw_trim.starts_with("/*") {
            if !raw_trim.contains("*/") {
                in_block = true;
            }
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('*') {
            continue;
        }
        let l = line.to_ascii_lowercase();
        let pin = if l.contains("ssl_op_no_tlsv1_3") || l.contains("no_tlsv1_3") {
            Some("SSL_OP_NO_TLSv1_3 disables TLS 1.3".to_string())
        } else if let Some(pos) = l.find("curlopt_sslversion") {
            let after = &l[pos..];
            if is_legacy_tls_text(after) {
                Some("CURLOPT_SSLVERSION pins TLS below 1.3".to_string())
            } else {
                None
            }
        } else if let Some(pos) = l.find("curlopt_ssl_ec_curves") {
            let vals = quoted_values(&line[pos..]);
            if vals.iter().any(|v| {
                let v = v.trim().to_ascii_lowercase();
                !v.is_empty() && !v.contains("mlkem")
            }) {
                Some("CURLOPT_SSL_EC_CURVES pins groups without ML-KEM".to_string())
            } else {
                None
            }
        } else if let Some(pos) = l.find("set_max_proto_version") {
            let after = &l[pos..];
            if is_legacy_tls_text(after) {
                Some("max protocol version caps TLS below 1.3".to_string())
            } else {
                None
            }
        } else if let Some(pos) = ["set1_groups", "set1_curves"]
            .iter()
            .filter_map(|k| l.find(k))
            .min()
        {
            let vals = quoted_values(&line[pos..]);
            if vals.iter().any(|v| {
                let v = v.trim().to_ascii_lowercase();
                !v.is_empty() && !v.contains("mlkem")
            }) {
                Some("SSL group list pins groups without ML-KEM".to_string())
            } else {
                None
            }
        } else {
            None
        };
        if let Some(what) = pin {
            push_loc(&mut out.tls_pins, rel, i + 1, what);
        }
        let http = [
            ("curl_easy_init", "libcurl"),
            ("curl_easy_perform", "libcurl"),
            ("curl_multi_add_handle", "libcurl"),
            ("curl_multi_perform", "libcurl"),
            ("curl_global_init", "libcurl"),
            ("ssl_connect(", "OpenSSL"),
            ("ssl_do_handshake(", "OpenSSL"),
            ("gnutls_handshake", "GnuTLS"),
            ("mbedtls_ssl_handshake", "mbedTLS"),
        ]
        .iter()
        .find(|(token, _)| l.contains(*token));
        if let Some((_, what)) = http {
            push_loc(&mut out.http_calls, rel, i + 1, *what);
        }
        if let Some(token) = [
            "ml-kem",
            "ml_kem",
            "mlkem",
            "ml-dsa",
            "ml_dsa",
            "mldsa",
            "oqs_",
            "liboqs",
            "pqcrypto",
            "kyber",
            "dilithium",
            "sphincs",
        ]
        .iter()
        .find(|token| l.contains(*token))
        {
            push_loc(&mut out.pq_calls, rel, i + 1, *token);
        }
    }
}

fn scan_swift_file(rel: &str, text: &str, out: &mut LangSource) {
    let raw: Vec<&str> = text.lines().collect();
    let cleaned: Vec<String> = raw
        .iter()
        .map(|l| strip_line_comment(l).to_string())
        .collect();
    let mut in_block = false;
    for (i, line) in cleaned.iter().enumerate() {
        let raw_trim = raw[i].trim();
        if in_block {
            if raw_trim.contains("*/") {
                in_block = false;
            }
            continue;
        }
        if raw_trim.starts_with("/*") {
            if !raw_trim.contains("*/") {
                in_block = true;
            }
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('*') {
            continue;
        }
        let l = line.to_ascii_lowercase();
        let pin = if let Some(pos) = [
            "tlsmaximumsupportedprotocolversion",
            "tlsmaximumsupportedprotocol",
            "maximumtlsversion",
        ]
        .iter()
        .filter_map(|k| l.find(k))
        .min()
        {
            let after = &l[pos..];
            if is_legacy_apple_tls(after) {
                Some("TLSMaximumSupportedProtocol pins TLS below 1.3".to_string())
            } else {
                None
            }
        } else if let Some(pos) = l.find("set_max_tls_protocol_version") {
            let after = &l[pos..];
            if is_legacy_apple_tls(after) {
                Some(
                    "sec_protocol_options_set_max_tls_protocol_version caps TLS below 1.3"
                        .to_string(),
                )
            } else {
                None
            }
        } else {
            None
        };
        if let Some(what) = pin {
            push_loc(&mut out.tls_pins, rel, i + 1, what);
        }
        let http = [
            ("urlsessiondatatask", "URLSession"),
            ("urlsession", "URLSession"),
            ("datatask(", "URLSession"),
            ("uploadtask(", "URLSession"),
            ("downloadtask(", "URLSession"),
            ("alamofire", "Alamofire"),
            ("af.request", "Alamofire"),
            ("moya", "Moya"),
            ("nwconnection", "Network.framework"),
        ]
        .iter()
        .find(|(token, _)| l.contains(*token));
        if let Some((_, what)) = http {
            push_loc(&mut out.http_calls, rel, i + 1, *what);
        }
        if let Some(token) = [
            "ml-kem",
            "ml_kem",
            "mlkem",
            "ml-dsa",
            "ml_dsa",
            "mldsa",
            "liboqs",
            "oqs.",
            "pqcrypto",
            "kyber",
            "dilithium",
            "sphincs",
        ]
        .iter()
        .find(|token| l.contains(*token))
        {
            push_loc(&mut out.pq_calls, rel, i + 1, *token);
        }
    }
}

fn scan_kotlin_file(rel: &str, text: &str, out: &mut LangSource) {
    let raw: Vec<&str> = text.lines().collect();
    let cleaned: Vec<String> = raw
        .iter()
        .map(|l| strip_line_comment(l).to_string())
        .collect();
    let mut in_block = false;
    for (i, line) in cleaned.iter().enumerate() {
        let raw_trim = raw[i].trim();
        if in_block {
            if raw_trim.contains("*/") {
                in_block = false;
            }
            continue;
        }
        if raw_trim.starts_with("/*") {
            if !raw_trim.contains("*/") {
                in_block = true;
            }
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('*') {
            continue;
        }
        let l = line.to_ascii_lowercase();
        let pin = if let Some(what) = java_property_pin(line) {
            Some(what)
        } else if l.contains("sslcontext.getinstance") {
            let vals = values_after_keys(line, &["getinstance"]);
            if vals.iter().any(|v| is_tls_below_13(v)) {
                Some("SSLContext.getInstance pins TLS below 1.3".to_string())
            } else {
                None
            }
        } else if l.contains("setprotocols") || l.contains("setenabledprotocols") {
            let block = paren_block(&cleaned, i);
            if is_legacy_tls_text(&block) {
                Some("setProtocols pins TLS below 1.3".to_string())
            } else {
                None
            }
        } else if l.contains("tlsversions") {
            let block = paren_block(&cleaned, i);
            if is_legacy_tls_text(&block) {
                Some("OkHttp tlsVersions pins TLS below 1.3".to_string())
            } else {
                None
            }
        } else {
            None
        };
        if let Some(what) = pin {
            push_loc(&mut out.tls_pins, rel, i + 1, what);
        }
        let http = [
            ("httpclient.newhttpclient", "java.net.http"),
            ("httpclient.newbuilder", "java.net.http"),
            ("httprequest.newbuilder", "java.net.http"),
            ("httpurlconnection", "HttpURLConnection"),
            ("new url(", "java.net.URL"),
            ("resttemplate", "RestTemplate"),
            ("webclient", "WebClient"),
            ("okhttpclient", "OkHttp"),
            ("retrofit", "Retrofit"),
            ("ktorclient", "Ktor"),
            ("closeablehttpclient", "Apache HttpClient"),
            ("httpclients.", "Apache HttpClient"),
            ("feign", "Feign"),
        ]
        .iter()
        .find(|(token, _)| l.contains(*token));
        if let Some((_, what)) = http {
            push_loc(&mut out.http_calls, rel, i + 1, *what);
        }
        if let Some(token) = [
            "ml-kem",
            "ml_kem",
            "mlkem",
            "ml-dsa",
            "ml_dsa",
            "mldsa",
            "kyber",
            "dilithium",
            "sphincs",
            "org.bouncycastle.pqc",
            "bouncycastle.pqc",
            "liboqs",
            "pqcrypto",
        ]
        .iter()
        .find(|token| l.contains(*token))
        {
            push_loc(&mut out.pq_calls, rel, i + 1, *token);
        }
    }
}

fn scan_objc_file(rel: &str, text: &str, out: &mut LangSource) {
    let raw: Vec<&str> = text.lines().collect();
    let cleaned: Vec<String> = raw
        .iter()
        .map(|l| strip_line_comment(l).to_string())
        .collect();
    let mut in_block = false;
    for (i, line) in cleaned.iter().enumerate() {
        let raw_trim = raw[i].trim();
        if in_block {
            if raw_trim.contains("*/") {
                in_block = false;
            }
            continue;
        }
        if raw_trim.starts_with("/*") {
            if !raw_trim.contains("*/") {
                in_block = true;
            }
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('*') {
            continue;
        }
        let l = line.to_ascii_lowercase();
        let pin = if let Some(pos) = l.find("tlsmaximumsupportedprotocol") {
            let after = &l[pos..];
            if is_legacy_apple_tls(after) {
                Some("TLSMaximumSupportedProtocol pins TLS below 1.3".to_string())
            } else {
                None
            }
        } else if let Some(pos) = l.find("set_max_tls_protocol_version") {
            let after = &l[pos..];
            if is_legacy_apple_tls(after) {
                Some(
                    "sec_protocol_options_set_max_tls_protocol_version caps TLS below 1.3"
                        .to_string(),
                )
            } else {
                None
            }
        } else if let Some(pos) = l.find("sslsetprotocolversionmax") {
            let after = &l[pos..];
            if is_legacy_apple_tls(after) {
                Some("SSLSetProtocolVersionMax pins TLS below 1.3".to_string())
            } else {
                None
            }
        } else if l.contains("cfstreamsocketsecuritylevel") && is_legacy_apple_tls(&l) {
            Some("CFStream TLS level pins TLS below 1.3".to_string())
        } else {
            None
        };
        if let Some(what) = pin {
            push_loc(&mut out.tls_pins, rel, i + 1, what);
        }
        let http = [
            ("nsurlsessiondatatask", "NSURLSession"),
            ("nsurlsession", "NSURLSession"),
            ("nsurlconnection", "NSURLConnection"),
            ("nsurlrequest", "NSURLRequest"),
            ("afhttpsessionmanager", "AFNetworking"),
            ("afnetworking", "AFNetworking"),
        ]
        .iter()
        .find(|(token, _)| l.contains(*token));
        if let Some((_, what)) = http {
            push_loc(&mut out.http_calls, rel, i + 1, *what);
        }
        if let Some(token) = [
            "ml-kem",
            "ml_kem",
            "mlkem",
            "ml-dsa",
            "ml_dsa",
            "mldsa",
            "liboqs",
            "oqs.",
            "pqcrypto",
            "kyber",
            "dilithium",
            "sphincs",
        ]
        .iter()
        .find(|token| l.contains(*token))
        {
            push_loc(&mut out.pq_calls, rel, i + 1, *token);
        }
    }
}

fn scan_terraform_file(rel: &str, text: &str, out: &mut LangSource) {
    for (i, raw) in text.lines().enumerate() {
        let no_slash = strip_line_comment(raw);
        let line = strip_hash_comment(no_slash);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("/*") || trimmed.starts_with('*') {
            continue;
        }
        if let Some(what) = iac_tls_pin(line) {
            push_loc(&mut out.tls_pins, rel, i + 1, what);
        }
        let l = line.to_ascii_lowercase();
        if let Some(token) = [
            "ml-kem", "ml_kem", "mlkem", "ml-dsa", "ml_dsa", "mldsa", "pqcrypto", "liboqs",
        ]
        .iter()
        .find(|token| l.contains(*token))
        {
            push_loc(&mut out.pq_calls, rel, i + 1, *token);
        }
    }
}

pub(crate) fn is_cloudformation_template(text: &str) -> bool {
    text.contains("AWSTemplateFormatVersion")
        || (text.contains("AWS::") && (text.contains("Resources") || text.contains("\"Type\"")))
}

fn scan_cloudformation_file(rel: &str, text: &str, out: &mut LangSource) -> bool {
    if !is_cloudformation_template(text) {
        return false;
    }
    for (i, raw) in text.lines().enumerate() {
        let no_slash = strip_line_comment(raw);
        let line = strip_hash_comment(no_slash);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("/*") || trimmed.starts_with('*') {
            continue;
        }
        if let Some(what) = iac_tls_pin(line) {
            push_loc(&mut out.tls_pins, rel, i + 1, what);
        }
        let l = line.to_ascii_lowercase();
        if let Some(token) = [
            "ml-kem", "ml_kem", "mlkem", "ml-dsa", "ml_dsa", "mldsa", "pqcrypto", "liboqs",
        ]
        .iter()
        .find(|token| l.contains(*token))
        {
            push_loc(&mut out.pq_calls, rel, i + 1, *token);
        }
    }
    true
}

pub(crate) fn is_k8s_manifest(text: &str) -> bool {
    let api = text.contains("apiVersion:") || text.contains("\"apiVersion\"");
    let kind = text.contains("kind:") || text.contains("\"kind\"");
    api && kind
}

pub(crate) fn is_helm_values(lower: &str) -> bool {
    let name = lower.rsplit('/').next().unwrap_or(lower);
    (name == "values.yaml"
        || name == "values.yml"
        || (name.starts_with("values-") && (name.ends_with(".yaml") || name.ends_with(".yml"))))
        && !name.starts_with("values.schema")
}

fn deploy_tls_pin(line: &str) -> Option<String> {
    if let Some(what) = java_property_pin(line) {
        return Some(what);
    }
    iac_tls_pin(line)
}

fn scan_deploy_file(rel: &str, text: &str, out: &mut LangSource) {
    for (i, raw) in text.lines().enumerate() {
        let no_slash = strip_line_comment(raw);
        let line = strip_hash_comment(no_slash);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("/*") || trimmed.starts_with('*') {
            continue;
        }
        if let Some(what) = deploy_tls_pin(line) {
            push_loc(&mut out.tls_pins, rel, i + 1, what);
        }
        let l = line.to_ascii_lowercase();
        if let Some(token) = [
            "ml-kem", "ml_kem", "mlkem", "ml-dsa", "ml_dsa", "mldsa", "pqcrypto", "liboqs",
        ]
        .iter()
        .find(|token| l.contains(*token))
        {
            push_loc(&mut out.pq_calls, rel, i + 1, *token);
        }
    }
}

fn scan_kubernetes_or_helm_file(rel: &str, text: &str, out: &mut LangSource) -> bool {
    let lower = rel.to_ascii_lowercase();
    if !(is_k8s_manifest(text) || is_helm_values(&lower)) {
        return false;
    }
    scan_deploy_file(rel, text, out);
    true
}

fn server_tls_pin(line: &str) -> Option<String> {
    let l = line.to_ascii_lowercase();
    if let Some(what) = iac_tls_pin(line) {
        return Some(what);
    }
    if let Some(pos) = l.find("sslprotocol") {
        let after = &l[pos..];
        if after.contains("-tlsv1.3") || after.contains("-tlsv13") {
            return Some("SSLProtocol disables TLS 1.3".to_string());
        }
        if !after.contains("all") && is_legacy_tls_text(after) {
            return Some("SSLProtocol pins TLS below 1.3".to_string());
        }
    }
    if let Some(pos) = ["sslopensslconfcmd", "ssl_conf_command"]
        .iter()
        .filter_map(|k| l.find(k))
        .min()
    {
        let after = &l[pos..];
        if (after.contains("groups") || after.contains("curves"))
            && !after.contains("mlkem")
            && [
                "prime256v1",
                "secp256r1",
                "secp384r1",
                "secp521r1",
                "x25519",
                "p-256",
            ]
            .iter()
            .any(|g| after.contains(g))
        {
            return Some("SSLOpenSSLConfCmd Curves pins groups without X25519MLKEM768".to_string());
        }
    }
    if let Some(pos) = ["ssl-max-ver", "ssl-max-version", "ssl-max-protocol"]
        .iter()
        .filter_map(|k| l.find(k))
        .min()
    {
        let after = &l[pos..];
        if is_legacy_tls_text(after) {
            return Some("ssl-max-ver pins TLS below 1.3".to_string());
        }
    }
    if !l.contains("force-tlsv13")
        && [
            "force-tlsv12",
            "force-tlsv11",
            "force-tlsv10",
            "force-sslv3",
        ]
        .iter()
        .any(|t| l.contains(t))
    {
        return Some("HAProxy force-tlsv1x pins TLS below 1.3".to_string());
    }
    if let Some(pos) = ["ssl-default-bind-curves", "ssl-bind-curves"]
        .iter()
        .filter_map(|k| l.find(k))
        .min()
    {
        let after = &l[pos..];
        if !after.contains("mlkem")
            && [
                "prime256v1",
                "secp256r1",
                "secp384r1",
                "secp521r1",
                "x25519",
                "p-256",
            ]
            .iter()
            .any(|g| after.contains(g))
        {
            return Some("ssl-default-bind-curves pins groups without X25519MLKEM768".to_string());
        }
    }
    None
}

fn server_has_tls_directive(lower: &str) -> bool {
    [
        "ssl_protocols",
        "sslprotocol",
        "ssl_ecdh_curve",
        "ssl_ecdh_curves",
        "ssl_groups",
        "ssl_conf_command",
        "sslopensslconfcmd",
        "ssl-max-ver",
        "ssl-max-version",
        "ssl-max-protocol",
        "force-tlsv",
        "ssl-default-bind-curves",
        "ssl-bind-curves",
        "ssl-protocols",
        "ssl-ecdh-curve",
        "ssl-curves",
        "ssl-named-groups",
    ]
    .iter()
    .any(|t| lower.contains(t))
}

fn scan_server_config_file(rel: &str, text: &str, out: &mut LangSource) -> bool {
    let mut recognized = false;
    for (i, raw) in text.lines().enumerate() {
        let line = strip_hash_comment(raw);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let l = line.to_ascii_lowercase();
        if server_has_tls_directive(&l) {
            recognized = true;
        }
        if let Some(what) = server_tls_pin(line) {
            push_loc(&mut out.tls_pins, rel, i + 1, what);
        }
        if let Some(token) = [
            "ml-kem", "ml_kem", "mlkem", "ml-dsa", "ml_dsa", "mldsa", "pqcrypto", "liboqs",
        ]
        .iter()
        .find(|token| l.contains(*token))
        {
            push_loc(&mut out.pq_calls, rel, i + 1, *token);
        }
    }
    recognized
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

/// Laravel's `'default' => env('DB_CONNECTION', 'mysql')` line: the env
/// variable (if any) and its fallback driver.
fn parse_default_connection(text: &str) -> Option<(Option<String>, String)> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with('*')
            || trimmed.starts_with("/*")
        {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if !(lower.starts_with("'default'") || lower.starts_with("\"default\""))
            || !trimmed.contains("=>")
        {
            continue;
        }
        let Some((_, rhs)) = trimmed.split_once("=>") else {
            continue;
        };
        let values = quoted_values(rhs);
        if values.is_empty() {
            continue;
        }
        if lower.contains("env(") && values.len() >= 2 {
            return Some((Some(values[0].clone()), values[1].to_ascii_lowercase()));
        }
        return Some((None, values[0].to_ascii_lowercase()));
    }
    None
}

fn db_connection_note(default: &Option<(Option<String>, String)>) -> String {
    match default {
        Some((Some(env), name)) if name == "pgsql" => format!(
            "The config's default connection is 'pgsql' via env('{env}', 'pgsql'), so this block is active unless the environment overrides {env} to another driver."
        ),
        Some((None, name)) if name == "pgsql" => {
            "The config's default connection is 'pgsql', so this block is active unless the environment overrides DB_CONNECTION to another driver.".to_string()
        }
        Some((Some(env), name)) => format!(
            "The config's default connection is '{name}' via env('{env}', '{name}'), not 'pgsql', so this edit only changes the pgsql block and may be unused. Confirm the app actually uses PostgreSQL (DB_CONNECTION=pgsql or a PostgreSQL DATABASE_URL) in every environment; where the default stays '{name}', configure TLS certificate/hostname verification for that driver instead."
        ),
        Some((None, name)) => format!(
            "The config's default connection is '{name}', not 'pgsql', so this edit only changes the pgsql block and may be unused. Confirm the app actually uses PostgreSQL (DB_CONNECTION=pgsql or a PostgreSQL DATABASE_URL) in every environment; where the default stays '{name}', configure TLS certificate/hostname verification for that driver instead."
        ),
        None => "The config's default connection could not be read; confirm the app actually uses PostgreSQL (DB_CONNECTION=pgsql or a PostgreSQL DATABASE_URL) or this pgsql block may be unused.".to_string(),
    }
}

fn docker_driver_note(
    default: &Option<(Option<String>, String)>,
    driver: Option<&'static str>,
) -> Option<String> {
    let driver = driver?;
    let expected = if driver.starts_with("PostgreSQL") {
        "pgsql"
    } else if driver.starts_with("MySQL") {
        "mysql"
    } else if driver.starts_with("SQL Server") {
        "sqlsrv"
    } else {
        return None;
    };
    match default {
        Some((_, name)) if name != expected => Some(format!(
            "The Dockerfile installs {driver}, which points to {expected} even though the config fallback is '{name}'; confirm DB_CONNECTION={expected} (or the matching override) in every environment."
        )),
        _ => None,
    }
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

/// Human notes for the safe fixes, printed to stderr alongside `--diff` and
/// before `--write`: what each line changes, why it matters, and what to
/// check before applying it. Lines are indented and wrapped to a readable
/// width; the diff on stdout stays a plain unified diff.
pub fn render_fix_notes(fixes: &[SafeFix], st: &crate::ui::Style) -> String {
    if fixes.is_empty() {
        return String::new();
    }
    let mut st = *st;
    st.width = st.width.min(100);
    let st = &st;
    let redact = |s: &str| match crate::redact::active() {
        Some(r) => r.text(s),
        None => s.to_string(),
    };
    let mut sorted = fixes.to_vec();
    sorted.sort_by(|a, b| a.path.cmp(&b.path).then(a.line.cmp(&b.line)));
    let mut out = String::from("\n");
    let header = redact(&format!(
        "Safe fix{} ({}):",
        if sorted.len() == 1 { "" } else { "es" },
        sorted.len()
    ));
    out.push_str(&format!("  {}\n", st.bold(&header)));
    for f in &sorted {
        out.push('\n');
        out.push_str(&format!(
            "  {}\n",
            st.bold(&redact(&format!("{}:{}", f.path, f.line)))
        ));
        for line in crate::ui::wrap(&redact(&f.description), st.width.saturating_sub(4)) {
            out.push_str(&format!("    {}\n", st.dim(&line)));
        }
        out.push_str(&wrapped_note("Why:", &redact(&f.why), 4, st));
        out.push_str(&wrapped_note(
            "Before applying:",
            &redact(&f.prerequisite),
            4,
            st,
        ));
    }
    out.push('\n');
    out.push_str(&format!("  {}\n", st.bold("How to apply")));
    out.push_str(
        "    - In place, checking each line still matches first: pq-doctor code --write\n",
    );
    out.push_str(
        "    - Or apply the diff from the repository root: pq-doctor code --diff | git apply\n",
    );
    let note = "The diff on stdout is a plain unified diff; these notes are on stderr, so piping stdout or saving it with -o keeps it patchable. Safe fixes are mechanical only: other rows (TLS pins, runtimes, crypto use) still need `pq-doctor code --fix`.";
    for line in crate::ui::wrap(note, st.width.saturating_sub(4)) {
        out.push_str(&format!("    {}\n", st.dim(&line)));
    }
    out
}

fn wrapped_note(label: &str, text: &str, indent: usize, st: &crate::ui::Style) -> String {
    let prefix = format!("{}{} ", " ".repeat(indent), st.bold(label));
    let continuation = " ".repeat(indent + label.chars().count() + 1);
    let width = st
        .width
        .saturating_sub(indent + label.chars().count() + 1)
        .max(20);
    let mut out = String::new();
    for (i, line) in crate::ui::wrap(text, width).into_iter().enumerate() {
        if i == 0 {
            out.push_str(&prefix);
        } else {
            out.push_str(&continuation);
        }
        out.push_str(&line);
        out.push('\n');
    }
    out
}

/// Color a unified diff for a terminal: removed lines red, added lines green,
/// hunk headers cyan and file headers bold. Without color it is unchanged.
pub fn colorize_diff(diff: &str, st: &crate::ui::Style) -> String {
    if !st.color {
        return diff.to_string();
    }
    let mut out = String::with_capacity(diff.len() + diff.len() / 4);
    for line in diff.split_inclusive('\n') {
        let (body, ending) = split_ending(line);
        let styled = if body.starts_with("--- ") || body.starts_with("+++ ") {
            st.bold(body)
        } else if body.starts_with("@@") {
            st.diff_hunk(body)
        } else if body.starts_with('+') {
            st.diff_added(body)
        } else if body.starts_with('-') {
            st.diff_removed(body)
        } else {
            body.to_string()
        };
        out.push_str(&styled);
        out.push_str(ending);
    }
    out
}

/// Standard unified diff of the safe fixes, sorted by path and line, with
/// three lines of context so `git apply` and `patch` accept it directly.
/// Reads the affected files under `root` to build the context.
pub fn render_diff(root: &Path, fixes: &[SafeFix]) -> String {
    let mut by_path: BTreeMap<&str, Vec<&SafeFix>> = BTreeMap::new();
    for f in fixes {
        by_path.entry(&f.path).or_default().push(f);
    }
    let mut out = String::new();
    for (rel, mut list) in by_path {
        let path = root.join(rel);
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let original: Vec<String> = text.lines().map(str::to_string).collect();
        let mut new = original.clone();
        list.sort_by_key(|f| f.line);
        for f in list {
            let Some(idx) = f.line.checked_sub(1) else {
                continue;
            };
            if idx < new.len() {
                new[idx] = f.new.clone();
            }
        }
        let changed: Vec<usize> = (0..original.len())
            .filter(|&i| original[i] != new[i])
            .collect();
        if changed.is_empty() {
            continue;
        }
        // Cluster changes within 2*3 context lines into one hunk.
        const CONTEXT: usize = 3;
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        for i in changed {
            let start = i.saturating_sub(CONTEXT);
            let end = (i + CONTEXT + 1).min(new.len());
            match ranges.last_mut() {
                Some((_, last_end)) if start <= *last_end => *last_end = end,
                _ => ranges.push((start, end)),
            }
        }
        out.push_str(&format!("--- a/{rel}\n+++ b/{rel}\n"));
        for (start, end) in ranges {
            let count = end - start;
            out.push_str(&format!(
                "@@ -{},{} +{},{} @@\n",
                start + 1,
                count,
                start + 1,
                count
            ));
            for i in start..end {
                if original[i] == new[i] {
                    out.push_str(&format!(" {}\n", original[i]));
                } else {
                    out.push_str(&format!("-{}\n+{}\n", original[i], new[i]));
                }
            }
        }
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

fn is_crypto_source(lower: &str, text: &str) -> bool {
    is_php_file(lower)
        || is_js_file(lower)
        || is_go_file(lower)
        || is_java_file(lower)
        || is_python_file(lower)
        || is_ruby_file(lower)
        || is_rust_file(lower)
        || is_bash_file(lower)
        || is_c_file(lower)
        || is_swift_file(lower)
        || is_kotlin_file(lower)
        || is_objc_file(lower)
        || is_terraform_file(lower)
        || (is_iac_candidate(lower) && is_cloudformation_template(text))
}

fn scan_sources(root: &Path, files: &[PathBuf]) -> Result<Source> {
    let mut src = Source::default();
    for path in files {
        let r = rel(root, path);
        let lower = r.to_ascii_lowercase();
        if crate::code_data::is_keystore_file(&lower) {
            src.data.keystore_file(&r);
            continue;
        }
        let Some(text) = read_text(path) else {
            continue;
        };
        crate::code_data::scan_file(&r, &text, &lower, &mut src.data);
        crate::code_cloud::scan_file(&r, &text, &lower, &mut src.cloud);
        crate::code_sign::scan_file(&r, &text, &lower, &mut src.signing);
        crate::code_mtls::scan_file(&r, &text, &lower, &mut src.mtls);
        crate::code_ssh::scan_file(&r, &text, &lower, &mut src.ssh);
        if is_crypto_source(&lower, &text) {
            crate::code_crypto::scan_file(&r, &text, &lower, &mut src.crypto_uses);
        }
        if is_php_file(&lower) {
            src.php_files += 1;
            if r == "config/database.php" {
                src.sslmode = parse_sslmode(&text);
                src.db_connection = parse_default_connection(&text);
                let conn_note = db_connection_note(&src.db_connection);
                if let Some((value, _, _, line)) = &src.sslmode {
                    if matches!(value.as_str(), "disable" | "allow" | "prefer") {
                        if let Some(old_line) = text.lines().nth(line.saturating_sub(1)) {
                            if let Some(new_line) = replace_sslmode(old_line, value) {
                                let why = match value.as_str() {
                                    "disable" => "sslmode=disable sends database traffic in plaintext.".to_string(),
                                    "allow" => "sslmode=allow tries plaintext first and only then TLS, and does not verify the server certificate or hostname; database traffic can be downgraded or intercepted.".to_string(),
                                    _ => "sslmode=prefer tries TLS but silently falls back to plaintext when TLS is unavailable and does not verify the server certificate or hostname; an active attacker can downgrade or impersonate the database.".to_string(),
                                };
                                src.fixes.push(SafeFix {
                                    path: r.clone(),
                                    line: *line,
                                    description: format!(
                                        "set PostgreSQL sslmode default from {value} to verify-full"
                                    ),
                                    old: old_line.to_string(),
                                    new: new_line,
                                    why: format!(
                                        "{why} verify-full requires TLS and verifies both the CA chain and hostname; it also lets libpq negotiate TLS 1.3 with X25519MLKEM768 when the server and client support it."
                                    ),
                                    prerequisite: format!(
                                        "The PostgreSQL server must have TLS enabled and the app must trust its CA certificate (set sslrootcert in the connection config or install the CA in the system trust store). With verify-full, a missing or untrusted CA, or a hostname mismatch, makes connections fail instead of falling back to plaintext. Check DB_SSLMODE, environment overrides and deployment configs so they do not re-enable a weaker mode. {conn_note}"
                                    ),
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
        } else if is_js_file(&lower) {
            let kind = js_file_kind(&lower, &text);
            src.node.files += 1;
            match kind {
                JsKind::Server => src.node.server_files += 1,
                JsKind::Browser => src.node.browser_files += 1,
                JsKind::Tooling => src.node.tooling_files += 1,
            }
            scan_node_file(&r, &text, &mut src.node, kind);
        } else if is_go_file(&lower) {
            src.go.files += 1;
            scan_go_file(&r, &text, &mut src.go);
        } else if is_java_file(&lower) {
            src.java.files += 1;
            scan_java_file(&r, &text, &mut src.java);
        } else if is_java_config_file(&lower) {
            scan_java_config_file(&r, &text, &mut src.java);
        } else if is_python_file(&lower) {
            if !crate::code_deploy::is_tooling_path(&lower) {
                src.python.files += 1;
                scan_python_file(&r, &text, &mut src.python);
            }
        } else if is_ruby_file(&lower) {
            src.ruby.files += 1;
            scan_ruby_file(&r, &text, &mut src.ruby);
        } else if is_rust_file(&lower) {
            src.rust.files += 1;
            scan_rust_file(&r, &text, &mut src.rust);
        } else if is_bash_file(&lower) {
            if !crate::code_deploy::is_tooling_path(&lower) {
                src.bash.files += 1;
                scan_bash_file(&r, &text, &mut src.bash);
            }
        } else if is_c_file(&lower) {
            src.c_lang.files += 1;
            scan_c_file(&r, &text, &mut src.c_lang);
        } else if is_swift_file(&lower) {
            src.swift.files += 1;
            scan_swift_file(&r, &text, &mut src.swift);
        } else if is_kotlin_file(&lower) {
            src.kotlin.files += 1;
            scan_kotlin_file(&r, &text, &mut src.kotlin);
        } else if is_objc_file(&lower) {
            src.objc.files += 1;
            scan_objc_file(&r, &text, &mut src.objc);
        } else if is_terraform_file(&lower) {
            src.terraform.files += 1;
            scan_terraform_file(&r, &text, &mut src.terraform);
        } else if is_dockerfile(&lower) || is_compose_file(&lower) {
            if crate::code_deploy::is_deploy_scaffolding(&lower) {
                src.ignored_deploy_files += 1;
            } else {
                src.deploy.files += 1;
                scan_deploy_file(&r, &text, &mut src.deploy);
                if is_dockerfile(&lower) {
                    src.docker_stages
                        .extend(crate::code_deploy::scan_dockerfile(&r, &text));
                    if src.docker_db_driver.is_none() {
                        src.docker_db_driver = crate::code_deploy::php_pdo_driver(&text);
                    }
                } else if is_compose_file(&lower) {
                    src.compose_images
                        .extend(crate::code_deploy::scan_compose(&r, &text));
                }
            }
        } else if is_server_config_file(&lower)
            && scan_server_config_file(&r, &text, &mut src.deploy)
        {
            src.deploy.files += 1;
        } else if is_iac_candidate(&lower)
            && scan_cloudformation_file(&r, &text, &mut src.cloudformation)
        {
            src.cloudformation.files += 1;
        } else if is_iac_candidate(&lower)
            && scan_kubernetes_or_helm_file(&r, &text, &mut src.deploy)
        {
            src.deploy.files += 1;
        }

        if is_openssl_cnf(&lower) {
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
                                    why: "An OpenSSL Groups/Curves line that leaves out ML-KEM prevents TLS 1.3 from negotiating the hybrid X25519MLKEM768 group, even on OpenSSL 3.5+. Putting X25519MLKEM768 first makes post-quantum key exchange preferred while keeping the listed classical fallbacks.".to_string(),
                                    prerequisite: "The process that loads this openssl*.cnf must use OpenSSL 3.5+ (older versions may reject X25519MLKEM768 and fail to start). Make sure the file is actually loaded via OPENSSL_CONF or the default openssl.cnf path, then restart the affected service.".to_string(),
                                });
                            }
                        }
                    }
                }
            }
        }
    }
    src.cloud.finish();
    if let Some(extra) = docker_driver_note(&src.db_connection, src.docker_db_driver) {
        for fix in src
            .fixes
            .iter_mut()
            .filter(|f| f.path == "config/database.php")
        {
            fix.prerequisite.push(' ');
            fix.prerequisite.push_str(&extra);
        }
    }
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

fn items_many(groups: &[&[Loc]]) -> Vec<Item> {
    groups
        .iter()
        .flat_map(|g| g.iter())
        .take(MAX_ITEMS)
        .map(|l| Item {
            name: l.label(),
            status: None,
            detail: l.what.clone(),
        })
        .collect()
}

fn pq_algorithm(what: &str) -> &'static str {
    let w = what.to_ascii_lowercase();
    if w.contains("mldsa")
        || w.contains("ml-dsa")
        || w.contains("ml_dsa")
        || w.contains("dilithium")
        || w.contains("fips204")
    {
        "ML-DSA-65"
    } else if w.contains("mlkem")
        || w.contains("ml-kem")
        || w.contains("ml_kem")
        || w.contains("kyber")
        || w.contains("fips203")
    {
        "ML-KEM"
    } else {
        "post-quantum crypto"
    }
}

fn pq_row(composer: &Composer, node: &NodeInfo, src: &Source) -> Option<Finding> {
    let pkg = composer
        .pq_compat_lock
        .as_deref()
        .or(composer.pq_compat.as_deref());
    let php_locs = &src.pq_calls;
    let node_locs = &src.node.pq_calls;
    let go_locs = &src.go.pq_calls;
    let java_locs = &src.java.pq_calls;
    let python_locs = &src.python.pq_calls;
    let ruby_locs = &src.ruby.pq_calls;
    let rust_locs = &src.rust.pq_calls;
    let bash_locs = &src.bash.pq_calls;
    let c_locs = &src.c_lang.pq_calls;
    let swift_locs = &src.swift.pq_calls;
    let kotlin_locs = &src.kotlin.pq_calls;
    let objc_locs = &src.objc.pq_calls;
    let terraform_locs = &src.terraform.pq_calls;
    let cfn_locs = &src.cloudformation.pq_calls;
    let deploy_locs = &src.deploy.pq_calls;
    let total = php_locs.len()
        + node_locs.len()
        + go_locs.len()
        + java_locs.len()
        + python_locs.len()
        + ruby_locs.len()
        + rust_locs.len()
        + bash_locs.len()
        + c_locs.len()
        + swift_locs.len()
        + kotlin_locs.len()
        + objc_locs.len()
        + terraform_locs.len()
        + cfn_locs.len()
        + deploy_locs.len();
    if pkg.is_none() && node.pq_packages.is_empty() && total == 0 {
        return None;
    }
    let mut algos = BTreeSet::new();
    for loc in php_locs
        .iter()
        .chain(node_locs)
        .chain(go_locs)
        .chain(java_locs)
        .chain(python_locs)
        .chain(ruby_locs)
        .chain(rust_locs)
        .chain(bash_locs)
        .chain(c_locs)
        .chain(swift_locs)
        .chain(kotlin_locs)
        .chain(objc_locs)
        .chain(terraform_locs)
        .chain(cfn_locs)
        .chain(deploy_locs)
    {
        algos.insert(pq_algorithm(&loc.what));
    }
    if algos.is_empty() && !node.pq_packages.is_empty() {
        algos.insert("post-quantum crypto");
    }
    let pkg_text = pkg
        .map(|p| format!(" via paragonie/pqcrypto_compat {p}"))
        .unwrap_or_default();
    let node_pkg_text = if node.pq_packages.is_empty() {
        String::new()
    } else {
        format!("; Node packages: {}", node.pq_packages.join(", "))
    };
    let detail = if total > 0 {
        let algos_text = algos.into_iter().collect::<Vec<_>>().join(" and ");
        if node_locs.is_empty()
            && go_locs.is_empty()
            && java_locs.is_empty()
            && python_locs.is_empty()
            && ruby_locs.is_empty()
            && rust_locs.is_empty()
            && bash_locs.is_empty()
            && c_locs.is_empty()
            && swift_locs.is_empty()
            && kotlin_locs.is_empty()
            && objc_locs.is_empty()
            && terraform_locs.is_empty()
            && cfn_locs.is_empty()
            && deploy_locs.is_empty()
            && node.pq_packages.is_empty()
        {
            format!(
                "Uses {algos_text} in {} PHP location{}{pkg_text}. Post-quantum signatures/KEM use in application code; this is not a key-exchange verdict.",
                php_locs.len(),
                if php_locs.len() == 1 { "" } else { "s" }
            )
        } else {
            let mut parts = Vec::new();
            if !php_locs.is_empty() {
                parts.push(format!("{} PHP", php_locs.len()));
            }
            if !node_locs.is_empty() {
                parts.push(format!("{} Node/TypeScript", node_locs.len()));
            }
            if !go_locs.is_empty() {
                parts.push(format!("{} Go", go_locs.len()));
            }
            if !java_locs.is_empty() {
                parts.push(format!("{} Java", java_locs.len()));
            }
            if !python_locs.is_empty() {
                parts.push(format!("{} Python", python_locs.len()));
            }
            if !ruby_locs.is_empty() {
                parts.push(format!("{} Ruby", ruby_locs.len()));
            }
            if !rust_locs.is_empty() {
                parts.push(format!("{} Rust", rust_locs.len()));
            }
            if !bash_locs.is_empty() {
                parts.push(format!("{} Bash", bash_locs.len()));
            }
            if !c_locs.is_empty() {
                parts.push(format!("{} C", c_locs.len()));
            }
            if !swift_locs.is_empty() {
                parts.push(format!("{} Swift", swift_locs.len()));
            }
            if !kotlin_locs.is_empty() {
                parts.push(format!("{} Kotlin", kotlin_locs.len()));
            }
            if !objc_locs.is_empty() {
                parts.push(format!("{} Objective-C", objc_locs.len()));
            }
            if !terraform_locs.is_empty() {
                parts.push(format!("{} Terraform", terraform_locs.len()));
            }
            if !cfn_locs.is_empty() {
                parts.push(format!("{} CloudFormation", cfn_locs.len()));
            }
            if !deploy_locs.is_empty() {
                parts.push(format!("{} deployment config", deploy_locs.len()));
            }
            format!(
                "Uses {algos_text} in {total} location{} ({}){pkg_text}{node_pkg_text}. Post-quantum signatures/KEM use in application code; this is not a key-exchange verdict.",
                if total == 1 { "" } else { "s" },
                parts.join(", ")
            )
        }
    } else if pkg.is_some() && node.pq_packages.is_empty() {
        format!(
            "paragonie/pqcrypto_compat {pkg} is installed; no direct ML-DSA/ML-KEM calls found in application code.",
            pkg = pkg.unwrap_or("unknown")
        )
    } else {
        let mut bits = Vec::new();
        if let Some(p) = pkg {
            bits.push(format!("paragonie/pqcrypto_compat {p}"));
        }
        if !node.pq_packages.is_empty() {
            bits.push(format!("Node package(s) {}", node.pq_packages.join(", ")));
        }
        format!(
            "{} installed; no direct post-quantum crypto calls found in application code.",
            bits.join(" and ")
        )
    };
    Some(
        Finding::new("Post-quantum crypto use", Status::Info, detail)
            .with_check("code-pq-crypto")
            .with_items(items_many(&[
                php_locs,
                node_locs,
                go_locs,
                java_locs,
                python_locs,
                ruby_locs,
                rust_locs,
                bash_locs,
                c_locs,
                swift_locs,
                kotlin_locs,
                objc_locs,
                terraform_locs,
                cfn_locs,
                deploy_locs,
            ])),
    )
}

fn has_pq_use(composer: &Composer, node: &NodeInfo, src: &Source) -> bool {
    composer.pq_compat_lock.is_some()
        || composer.pq_compat.is_some()
        || !node.pq_packages.is_empty()
        || [
            &src.pq_calls,
            &src.node.pq_calls,
            &src.go.pq_calls,
            &src.java.pq_calls,
            &src.python.pq_calls,
            &src.ruby.pq_calls,
            &src.rust.pq_calls,
            &src.bash.pq_calls,
            &src.c_lang.pq_calls,
            &src.swift.pq_calls,
            &src.kotlin.pq_calls,
            &src.objc.pq_calls,
            &src.terraform.pq_calls,
            &src.cloudformation.pq_calls,
            &src.deploy.pq_calls,
        ]
        .into_iter()
        .any(|locs| !locs.is_empty())
}

fn crypto_inventory_row(composer: &Composer, node: &NodeInfo, src: &Source) -> Option<Finding> {
    if src.crypto_uses.is_empty() {
        return None;
    }
    let mut uses = src.crypto_uses.clone();
    uses.sort_by(|a, b| a.path.cmp(&b.path).then(a.line.cmp(&b.line)));
    let mut by_alg: BTreeMap<&'static str, BTreeMap<&'static str, usize>> = BTreeMap::new();
    for u in &uses {
        *by_alg
            .entry(u.algorithm)
            .or_default()
            .entry(u.role)
            .or_default() += 1;
    }
    let summary = by_alg
        .iter()
        .map(|(alg, roles)| {
            let n: usize = roles.values().sum();
            let parts = roles
                .iter()
                .map(|(role, count)| format!("{count} {role}"))
                .collect::<Vec<_>>()
                .join(", ");
            format!("{alg} ({n}: {parts})")
        })
        .collect::<Vec<_>>()
        .join("; ");
    let pq_present = has_pq_use(composer, node, src);
    let status = if pq_present {
        Status::Partial
    } else {
        Status::NotPq
    };
    let pq_note = if pq_present {
        "Post-quantum crypto calls or packages are also present; migrate the remaining classical uses."
    } else {
        "No post-quantum crypto calls or packages were found in application code."
    };
    let detail = format!(
        "{} in application code: {summary}. Source inventory only: keys and runtime algorithms are not verified. {pq_note} Replace signatures with ML-DSA and key establishment with ML-KEM where supported; see --fix.",
        call_sites(uses.len(), "classical public-key crypto")
    );
    let items: Vec<Item> = uses
        .iter()
        .take(MAX_ITEMS)
        .map(|u| Item {
            name: format!("{}:{}", u.path, u.line),
            status: None,
            detail: match (u.jose_alg, u.cose_alg) {
                (Some(alg), _) | (None, Some(alg)) => {
                    format!("{alg} ({}) {} ({})", u.algorithm, u.role, u.api)
                }
                (None, None) => format!("{} {} ({})", u.algorithm, u.role, u.api),
            },
        })
        .collect();
    let fix = remedy(
        "Application code calls classical public-key algorithms (RSA, ECDSA/EC, EdDSA, DSA or ECDH) or pins a classical JWT/JOSE signing algorithm, so those application signatures and keys are not post-quantum.",
        vec![
            step("Review every call site listed under the row and decide which keys sign data, authenticate tokens, wrap keys or establish application-level sessions."),
            step("Migrate signatures and key generation/verification to ML-DSA (for example Go crypto/mldsa, OpenSSL 3.5+ ML-DSA, liboqs, Bouncy Castle PQC, pqcrypto_compat, @noble/post-quantum or the cryptography package) and key agreement/KEM to ML-KEM where supported. Dual-sign or keep both paths during migration so old clients still verify."),
            step("Check that the JWT/JOSE library and token consumers support the chosen ML-DSA algorithm before changing alg values; HMAC-based HS* algorithms are symmetric and outside this public-key inventory."),
            code(
                "Re-scan the source, inventory key files and grade live endpoints:",
                "pq-doctor code . --fix\npq-doctor keys ./certs\npq-doctor signatures https://api.example.com",
            ),
        ],
        "pq-doctor code . --strict",
    );
    Some(
        Finding::new("Application crypto use", status, detail)
            .with_check("code-crypto-inventory")
            .with_items(items)
            .with_fix(fix),
    )
}

fn php_runtime_row(composer: &Composer, src: &Source) -> Option<Finding> {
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
        use_phrase(
            src.http_calls.len(),
            "outbound HTTP",
            "Laravel Http::/Guzzle/curl",
            &first_at(&src.http_calls),
        )
    };
    let pins = if src.tls_pins.is_empty() && src.openssl_pins.is_empty() {
        "No TLS protocol or group pin was found in code; "
    } else {
        "TLS protocol/group pins were also found in code (see PHP TLS configuration). "
    };
    let detail = format!(
        "{stack}; {http}. Outbound HTTP, mail and other PHP clients use PHP's OpenSSL. Upgrade to PHP on OpenSSL 3.5+ (for example php:*-trixie / Debian 13 or Ubuntu 26.04 base). {pins}run pq-doctor scan in the deployed runtime and probe the upstream endpoint."
    );
    let fix = remedy(
        "PHP's OpenSSL decides outbound TLS. Source code cannot show which group the runtime negotiates, in either direction. Measure the deployed runtime.",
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
        Finding::new("PHP runtime TLS", Status::Info, detail)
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
            Status::NotPq,
            format!(
                "PostgreSQL sslmode defaults to {value}{env_text} ({raw} at {where_}). That allows a plaintext fallback and skips certificate/hostname verification; not PQ ready. Require verify-full, then probe the database."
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
            Status::Info,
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
    let mut steps = steps;
    if src.db_connection.is_some() || src.docker_db_driver.is_some() {
        let mut notes = vec![db_connection_note(&src.db_connection)];
        if let Some(extra) = docker_driver_note(&src.db_connection, src.docker_db_driver) {
            notes.push(extra);
        }
        steps.push(step(format!("Connection check: {}", notes.join(" "))));
    }
    let mut detail = detail;
    if let Some(extra) = docker_driver_note(&src.db_connection, src.docker_db_driver) {
        detail.push(' ');
        detail.push_str(&extra);
    }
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
            step("Upgrade the PHP runtime and libcurl's OpenSSL to 3.5+ (for example a php:*-trixie / Debian 13 or Ubuntu 26.04 base image)."),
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

fn node_pins_row(src: &Source) -> Option<Finding> {
    if src.node.tls_pins.is_empty() {
        return None;
    }
    let first = &src.node.tls_pins[0];
    let detail = format!(
        "{} TLS pin(s) in Node/TypeScript code prevent TLS 1.3 or hybrid ML-KEM (first: {} at {}); remove the pin and let Node's OpenSSL use the runtime defaults.",
        src.node.tls_pins.len(),
        first.what,
        first.label()
    );
    let fix = remedy(
        "Node/TypeScript code pins TLS below 1.3 or groups without ML-KEM, so those connections cannot negotiate hybrid ML-KEM.",
        vec![
            step("Remove the maxVersion / secureProtocol / ecdhCurve pin listed under the row, or include TLS 1.3 and X25519MLKEM768 explicitly."),
            step(format!("Upgrade the Node runtime to {}.", crate::version_table::NODE_ADVICE)),
            step("Re-run `pq-doctor code` and `pq-doctor scan` on the runtime."),
        ],
        "pq-doctor code . --fix",
    );
    Some(
        Finding::new("Node TLS configuration", Status::NotPq, detail)
            .with_check("code-node-tls")
            .with_items(items(&src.node.tls_pins))
            .with_fix(fix),
    )
}

fn go_pins_row(src: &Source) -> Option<Finding> {
    if src.go.tls_pins.is_empty() {
        return None;
    }
    let first = &src.go.tls_pins[0];
    let detail = format!(
        "{} TLS pin(s) in Go code prevent TLS 1.3 or hybrid ML-KEM (first: {} at {}); remove the pin and let crypto/tls use Go's defaults.",
        src.go.tls_pins.len(),
        first.what,
        first.label()
    );
    let fix = remedy(
        "Go code caps TLS below 1.3, pins classical curves or disables hybrid ML-KEM, so those connections cannot negotiate X25519MLKEM768.",
        vec![
            step("Remove the MaxVersion / CurvePreferences / tlsmlkem=0 / tlskyber=0 pin listed under the row, or include tls.VersionTLS13 and tls.X25519MLKEM768 explicitly."),
            step(format!("Build and deploy with {} (X25519MLKEM768 is enabled by default).", crate::version_table::GO_ADVICE)),
            step("Re-run `pq-doctor code` and `pq-doctor scan` on the runtime."),
        ],
        "pq-doctor code . --fix",
    );
    Some(
        Finding::new("Go TLS configuration", Status::NotPq, detail)
            .with_check("code-go-tls")
            .with_items(items(&src.go.tls_pins))
            .with_fix(fix),
    )
}

fn node_runtime_row(node: &NodeInfo, src: &Source) -> Option<Finding> {
    if src.node.files == 0 && !node.present {
        return None;
    }
    // A browser/frontend-only or build-tooling JS tree is not a Node server:
    // its fetch/axios calls run in the visitor's browser or at build time.
    if src.node.files > 0 && src.node.server_files == 0 {
        return None;
    }
    let stack = match node.engine.as_deref() {
        Some(version) => match node.engine_source.as_deref() {
            Some(source) => format!("Node {version} ({source})"),
            None => format!("Node {version}"),
        },
        None => {
            let mut s =
                "Node version not declared (no package.json engines.node or .nvmrc)".to_string();
            if let Some(types) = &node.types_node {
                s.push_str(&format!("; @types/node {types} only types the runtime"));
            }
            s
        }
    };
    let http = if src.node.http_calls.is_empty() {
        "no outbound HTTP call sites found".to_string()
    } else {
        use_phrase(
            src.node.http_calls.len(),
            "outbound HTTP",
            "fetch()/axios/http(s)",
            &first_at(&src.node.http_calls),
        )
    };
    let pins = if src.node.tls_pins.is_empty() && src.openssl_pins.is_empty() {
        "No TLS protocol or group pin was found in code; "
    } else {
        "TLS protocol/group pins were also found in code (see Node TLS configuration). "
    };
    let advice = node_upgrade_advice(node.engine.as_deref());
    let mut detail = format!(
        "{stack}; {http}. Outbound HTTPS, mail and other Node TLS clients use Node's OpenSSL. {advice} {pins}run pq-doctor scan in the deployed runtime and probe the upstream endpoint."
    );
    if src.node.browser_files > 0 || src.node.tooling_files > 0 {
        detail.push_str(&format!(
            " ({} browser/frontend {} and {} build-tooling {} not counted as Node runtime.)",
            src.node.browser_files,
            file_word(src.node.browser_files),
            src.node.tooling_files,
            file_word(src.node.tooling_files)
        ));
    }
    let mut node_steps = vec![code(
        "Measure the deployed Node runtime:",
        "node -p \"process.version + ' ' + process.versions.openssl\"",
    )];
    match node.engine.as_deref() {
        Some(v) if node_line_is_ready(v) => node_steps.push(step(
            "Pin the exact Node patch in package.json engines.node and .nvmrc; verify with `node -p process.versions.openssl`.",
        )),
        Some(_) => node_steps.push(step(format!(
            "Upgrade to {}, and pin it: package.json engines.node {} (or {}) and .nvmrc {}. For containers rebuild on node:{}-alpine or node:{}-bookworm-slim with a pinned digest.",
            crate::version_table::NODE_ADVICE,
            crate::version_table::NODE_HIGH_ENGINE,
            crate::version_table::NODE_LOW_ENGINE,
            crate::version_table::NODE_NVMRC_PIN,
            crate::version_table::NODE_RECOMMENDED_LINE,
            crate::version_table::NODE_RECOMMENDED_LINE,
        ))),
        None => node_steps.push(step(format!(
            "Pin {}: package.json engines.node {} (or {}) and .nvmrc {}.",
            crate::version_table::NODE_ADVICE,
            crate::version_table::NODE_HIGH_ENGINE,
            crate::version_table::NODE_LOW_ENGINE,
            crate::version_table::NODE_NVMRC_PIN,
        ))),
    }
    node_steps.push(step(
        "Run `pq-doctor scan` on the host or `pq-doctor docker` / `pq-doctor k8s` on the deployed runtime.",
    ));
    node_steps.push(step(
        "No code change is needed if the runtime negotiates X25519MLKEM768; use `pq-doctor probe` or `--online` to confirm.",
    ));
    let fix = remedy(
        "Node's OpenSSL decides outbound TLS. Source code cannot show which group the runtime negotiates, in either direction. Measure the deployed runtime.",
        node_steps,
        "pq-doctor scan   # Node outbound; pq-doctor probe <upstream>",
    );
    Some(
        Finding::new("Node runtime TLS", Status::Info, detail)
            .with_check("code-node-runtime")
            .with_items(items(&src.node.http_calls))
            .with_fix(fix),
    )
}

fn go_runtime_row(go: &GoInfo, src: &Source) -> Option<Finding> {
    if src.go.files == 0 && !go.present {
        return None;
    }
    let version = go.version.as_deref().unwrap_or("unknown");
    let stack = format!("Go {version}");
    let http = if src.go.http_calls.is_empty() {
        "no outbound HTTP/gRPC/TLS call sites found".to_string()
    } else {
        use_phrase(
            src.go.http_calls.len(),
            "outbound HTTP/gRPC/TLS",
            "net/http/gRPC/crypto/tls",
            &first_at(&src.go.http_calls),
        )
    };
    let pins = if src.go.tls_pins.is_empty() && src.openssl_pins.is_empty() {
        "No TLS protocol or group pin was found in code; "
    } else {
        "TLS protocol/group pins were also found in code (see Go TLS configuration). "
    };
    let go_advice = crate::version_table::GO_ADVICE;
    let go_min = crate::version_table::GO_MIN_LINE;
    let detail = format!(
        "{stack}; {http}. Go's crypto/tls decides outbound TLS; {go_advice} enables X25519MLKEM768 by default (set `go {go_min}` in go.mod and build with {go_advice}). {pins}run pq-doctor scan on the deployed runtime and probe the upstream endpoint."
    );
    let fix = remedy(
        "Go's crypto/tls decides outbound TLS; source code cannot prove the deployed build's negotiated group.",
        vec![
            code(
                format!("Check the Go toolchain used to build the deployed binary ({go_advice} enables X25519MLKEM768 by default):"),
                "go version",
            ),
            step(format!("Upgrade builds to {go_advice} (go.mod `go {go_min}` or newer) and remove any MaxVersion / CurvePreferences / tlsmlkem=0 pin listed under the row.")),
            step("Run `pq-doctor scan` on the deployed runtime and probe the upstream endpoint."),
        ],
        "pq-doctor scan   # Go outbound; pq-doctor probe <upstream>",
    );
    Some(
        Finding::new("Go runtime TLS", Status::Info, detail)
            .with_check("code-go-runtime")
            .with_items(items(&src.go.http_calls))
            .with_fix(fix),
    )
}

fn python_pins_row(src: &Source) -> Option<Finding> {
    if src.python.tls_pins.is_empty() {
        return None;
    }
    let first = &src.python.tls_pins[0];
    let detail = format!(
        "{} TLS pin(s) in Python code prevent TLS 1.3 or hybrid ML-KEM (first: {} at {}); remove the pin and let Python's ssl/OpenSSL use the runtime defaults.",
        src.python.tls_pins.len(),
        first.what,
        first.label()
    );
    let fix = remedy(
        "Python code pins TLS below 1.3 or disables TLS 1.3, so those connections cannot negotiate hybrid ML-KEM.",
        vec![
            step("Remove the maximum_version / ssl.PROTOCOL_TLSv1_2 / SSLContext protocol / OP_NO_TLSv1_3 pin listed under the row, or include TLS 1.3 explicitly."),
            step("Upgrade the Python runtime's OpenSSL to 3.5+ (or rebuild the image on a distro/Python build that ships it)."),
            step("Re-run `pq-doctor code` and `pq-doctor scan` on the runtime."),
        ],
        "pq-doctor code . --fix",
    );
    Some(
        Finding::new("Python TLS configuration", Status::NotPq, detail)
            .with_check("code-python-tls")
            .with_items(items(&src.python.tls_pins))
            .with_fix(fix),
    )
}

fn ruby_pins_row(src: &Source) -> Option<Finding> {
    if src.ruby.tls_pins.is_empty() {
        return None;
    }
    let first = &src.ruby.tls_pins[0];
    let detail = format!(
        "{} TLS pin(s) in Ruby code prevent TLS 1.3 or hybrid ML-KEM (first: {} at {}); remove the pin and let Ruby's OpenSSL use the runtime defaults.",
        src.ruby.tls_pins.len(),
        first.what,
        first.label()
    );
    let fix = remedy(
        "Ruby code pins TLS below 1.3 or disables TLS 1.3, so those connections cannot negotiate hybrid ML-KEM.",
        vec![
            step("Remove the max_version / ssl_version / OP_NO_TLSv1_3 pin listed under the row, or include TLS 1.3 explicitly."),
            step("Upgrade the Ruby runtime and its OpenSSL gem/library to OpenSSL 3.5+."),
            step("Re-run `pq-doctor code` and `pq-doctor scan` on the runtime."),
        ],
        "pq-doctor code . --fix",
    );
    Some(
        Finding::new("Ruby TLS configuration", Status::NotPq, detail)
            .with_check("code-ruby-tls")
            .with_items(items(&src.ruby.tls_pins))
            .with_fix(fix),
    )
}

fn rust_pins_row(src: &Source) -> Option<Finding> {
    if src.rust.tls_pins.is_empty() {
        return None;
    }
    let first = &src.rust.tls_pins[0];
    let detail = format!(
        "{} TLS pin(s) in Rust code prevent TLS 1.3 or hybrid ML-KEM (first: {} at {}); remove the pin and let rustls/native-tls/OpenSSL use the runtime defaults.",
        src.rust.tls_pins.len(),
        first.what,
        first.label()
    );
    let fix = remedy(
        "Rust code restricts TLS below 1.3 or disables TLS 1.3, so those connections cannot negotiate hybrid ML-KEM.",
        vec![
            step("Remove the with_protocol_versions / max_protocol_version / max_proto_version / NO_TLSV1_3 pin listed under the row, or include TLS 1.3 explicitly."),
            step("Use rustls 0.23.27+ with aws-lc-rs/ML-KEM enabled, or OpenSSL 3.5+ for native-tls/openssl."),
            step("Re-run `pq-doctor code` and `pq-doctor scan` on the runtime."),
        ],
        "pq-doctor code . --fix",
    );
    Some(
        Finding::new("Rust TLS configuration", Status::NotPq, detail)
            .with_check("code-rust-tls")
            .with_items(items(&src.rust.tls_pins))
            .with_fix(fix),
    )
}

fn python_runtime_row(python: &PythonInfo, src: &Source) -> Option<Finding> {
    if src.python.files == 0 && !python.present {
        return None;
    }
    let version = python.version.as_deref().unwrap_or("unknown");
    let stack = format!("Python {version}");
    let http = if src.python.http_calls.is_empty() {
        "no outbound HTTP call sites found".to_string()
    } else {
        use_phrase(
            src.python.http_calls.len(),
            "outbound HTTP",
            "requests/httpx/urllib/aiohttp/pycurl",
            &first_at(&src.python.http_calls),
        )
    };
    let pins = if src.python.tls_pins.is_empty() && src.openssl_pins.is_empty() {
        "No TLS protocol or group pin was found in code; "
    } else {
        "TLS protocol/group pins were also found in code (see Python TLS configuration). "
    };
    let detail = format!(
        "{stack}; {http}. Outbound HTTPS, mail and other Python TLS clients use Python's ssl/OpenSSL. Upgrade to Python 3.14.6+ official builds (OpenSSL 3.5+) or a distro build linked to OpenSSL 3.5+ (Debian 13/trixie, Ubuntu 26.04). {pins}run pq-doctor scan in the deployed runtime and probe the upstream endpoint."
    );
    let fix = remedy(
        "Python's ssl module uses the runtime OpenSSL. Source code cannot show which group the runtime negotiates, in either direction. Measure the deployed runtime.",
        vec![
            code(
                "Check the Python runtime's OpenSSL and upgrade to Python 3.14.6+ official builds or OpenSSL 3.5+:",
                "python3 -c 'import ssl; print(ssl.OPENSSL_VERSION)'",
            ),
            step("Run `pq-doctor scan` on the host or `pq-doctor docker` / `pq-doctor k8s` on the deployed runtime."),
            step("No code change is needed if the runtime negotiates X25519MLKEM768; use `pq-doctor probe` or `--online` to confirm."),
        ],
        "pq-doctor scan   # Python outbound; pq-doctor probe <upstream>",
    );
    Some(
        Finding::new("Python runtime TLS", Status::Info, detail)
            .with_check("code-python-runtime")
            .with_items(items(&src.python.http_calls))
            .with_fix(fix),
    )
}

fn ruby_runtime_row(ruby: &RubyInfo, src: &Source) -> Option<Finding> {
    if src.ruby.files == 0 && !ruby.present {
        return None;
    }
    let version = ruby.version.as_deref().unwrap_or("unknown");
    let stack = format!("Ruby {version}");
    let http = if src.ruby.http_calls.is_empty() {
        "no outbound HTTP call sites found".to_string()
    } else {
        use_phrase(
            src.ruby.http_calls.len(),
            "outbound HTTP",
            "Net::HTTP/Faraday/HTTParty/RestClient/Excon",
            &first_at(&src.ruby.http_calls),
        )
    };
    let pins = if src.ruby.tls_pins.is_empty() && src.openssl_pins.is_empty() {
        "No TLS protocol or group pin was found in code; "
    } else {
        "TLS protocol/group pins were also found in code (see Ruby TLS configuration). "
    };
    let detail = format!(
        "{stack}; {http}. Outbound HTTPS, mail and other Ruby TLS clients use Ruby's OpenSSL. Upgrade Ruby's OpenSSL to 3.5+ (or LibreSSL 4.3+). {pins}run pq-doctor scan in the deployed runtime and probe the upstream endpoint."
    );
    let fix = remedy(
        "Ruby's OpenSSL decides outbound TLS. Source code cannot show which group the runtime negotiates, in either direction. Measure the deployed runtime.",
        vec![
            code(
                "Check the Ruby runtime's OpenSSL and upgrade it to 3.5+ (or rebuild the image on a newer Ruby base image):",
                "ruby -ropenssl -e 'puts OpenSSL::OPENSSL_VERSION'",
            ),
            step("Run `pq-doctor scan` on the host or `pq-doctor docker` / `pq-doctor k8s` on the deployed runtime."),
            step("No code change is needed if the runtime negotiates X25519MLKEM768; use `pq-doctor probe` or `--online` to confirm."),
        ],
        "pq-doctor scan   # Ruby outbound; pq-doctor probe <upstream>",
    );
    Some(
        Finding::new("Ruby runtime TLS", Status::Info, detail)
            .with_check("code-ruby-runtime")
            .with_items(items(&src.ruby.http_calls))
            .with_fix(fix),
    )
}

fn rust_runtime_row(rust: &RustInfo, src: &Source) -> Option<Finding> {
    if src.rust.files == 0 && !rust.present {
        return None;
    }
    let version = rust.version.as_deref().unwrap_or("unknown");
    let stack = format!("Rust {version}");
    let http = if src.rust.http_calls.is_empty() {
        "no outbound HTTP call sites found".to_string()
    } else {
        use_phrase(
            src.rust.http_calls.len(),
            "outbound HTTP",
            "reqwest/hyper/ureq/surf/isahc/curl",
            &first_at(&src.rust.http_calls),
        )
    };
    let pins = if src.rust.tls_pins.is_empty() && src.openssl_pins.is_empty() {
        "No TLS protocol or group pin was found in code; "
    } else {
        "TLS protocol/group pins were also found in code (see Rust TLS configuration). "
    };
    let detail = format!(
        "{stack}; {http}. Rust TLS comes from crates such as rustls, native-tls or openssl; use rustls 0.23.27+ with aws-lc-rs or OpenSSL 3.5+. {pins}run pq-doctor scan on the deployed runtime and probe the upstream endpoint."
    );
    let fix = remedy(
        "Rust's TLS stack comes from the linked crate or OpenSSL; source code cannot prove the deployed build's negotiated group until it uses rustls 0.23.27+ with aws-lc-rs or OpenSSL 3.5+.",
        vec![
            code(
                "Check the TLS stack in Cargo.lock and the deployed binary; use rustls 0.23.27+ with aws-lc-rs/ML-KEM enabled or OpenSSL 3.5+:",
                "cargo tree -i rustls   # or: cargo tree -i openssl",
            ),
            step("Remove any protocol-version or curve pins listed under the row."),
            step("Run `pq-doctor scan` on the deployed runtime and probe the upstream endpoint."),
        ],
        "pq-doctor scan   # Rust outbound; pq-doctor probe <upstream>",
    );
    Some(
        Finding::new("Rust runtime TLS", Status::Info, detail)
            .with_check("code-rust-runtime")
            .with_items(items(&src.rust.http_calls))
            .with_fix(fix),
    )
}

fn java_pins_row(src: &Source) -> Option<Finding> {
    if src.java.tls_pins.is_empty() {
        return None;
    }
    let first = &src.java.tls_pins[0];
    let detail = format!(
        "{} TLS pin(s) in Java code/config prevent TLS 1.3 or hybrid ML-KEM (first: {} at {}); remove the pin and let JSSE use the runtime defaults.",
        src.java.tls_pins.len(),
        first.what,
        first.label()
    );
    let fix = remedy(
        "Java code or config pins TLS below 1.3, groups without ML-KEM or disables TLS 1.3, so those connections cannot negotiate hybrid ML-KEM.",
        vec![
            step("Remove the jdk.tls.client.protocols / jdk.tls.server.protocols / https.protocols / jdk.tls.namedGroups / jdk.tls.disabledAlgorithms / SSLContext / setProtocols pin listed under the row."),
            step("Upgrade the deployed JVM/JRE to JDK 25.0.5+ or 27+ (JEP 527) or use a JSSE provider with hybrid ML-KEM."),
            step("Re-run `pq-doctor code` and `pq-doctor scan` on the runtime."),
        ],
        "pq-doctor code . --fix",
    );
    Some(
        Finding::new("Java TLS configuration", Status::NotPq, detail)
            .with_check("code-java-tls")
            .with_items(items(&src.java.tls_pins))
            .with_fix(fix),
    )
}

fn java_runtime_row(java: &JavaInfo, src: &Source) -> Option<Finding> {
    if src.java.files == 0 && !java.present {
        return None;
    }
    let version = java.version.as_deref().unwrap_or("unknown");
    let stack = format!("Java {version}");
    let http = if src.java.http_calls.is_empty() {
        "no outbound HTTP call sites found".to_string()
    } else {
        use_phrase(
            src.java.http_calls.len(),
            "outbound HTTP",
            "java.net.http/HttpURLConnection/RestTemplate/WebClient/OkHttp/Apache HttpClient/Feign",
            &first_at(&src.java.http_calls),
        )
    };
    let pins = if src.java.tls_pins.is_empty() && src.openssl_pins.is_empty() {
        "No TLS protocol or group pin was found in code; "
    } else {
        "TLS protocol/group pins were also found in code (see Java TLS configuration). "
    };
    let detail = format!(
        "{stack}; {http}. Java TLS clients use the JVM's JSSE (SunJSSE or a third-party provider); JDK 25.0.5+ or 27+ enables X25519MLKEM768 by default (JEP 527). Upgrade to JDK 25.0.5+ or 27+ (or add a JSSE provider with hybrid ML-KEM). {pins}run pq-doctor scan on the deployed JVM/JRE and probe the upstream endpoint."
    );
    let fix = remedy(
        "Java TLS depends on the deployed JVM/JRE and JSSE provider; source code cannot prove ML-KEM until the runtime is upgraded and unpinned.",
        vec![
            code(
                "Check the deployed JVM/JRE version (an app that bundles a JRE uses that runtime, not the java on PATH):",
                "java -version",
            ),
            step("Upgrade to JDK 25.0.5+ or 27+ (JEP 527) or a JSSE provider with hybrid ML-KEM, and remove the protocol/group pins listed under the row."),
            step("Run `pq-doctor scan` on the host or `pq-doctor docker` / `pq-doctor k8s` on the deployed runtime, and `pq-doctor probe` against the upstream endpoint."),
        ],
        "pq-doctor scan   # Java outbound; pq-doctor probe <upstream>",
    );
    Some(
        Finding::new("Java runtime TLS", Status::Info, detail)
            .with_check("code-java-runtime")
            .with_items(items(&src.java.http_calls))
            .with_fix(fix),
    )
}

fn lang_pins_row(
    layer: &str,
    check: &str,
    lang: &str,
    locs: &[Loc],
    fix: Remedy,
) -> Option<Finding> {
    if locs.is_empty() {
        return None;
    }
    let first = &locs[0];
    let detail = format!(
        "{} TLS pin(s) in {lang} code/config prevent TLS 1.3 or hybrid ML-KEM (first: {} at {}); remove the pin and let the runtime use its defaults.",
        locs.len(),
        first.what,
        first.label()
    );
    Some(
        Finding::new(layer, Status::NotPq, detail)
            .with_check(check)
            .with_items(items(locs))
            .with_fix(fix),
    )
}

#[allow(clippy::too_many_arguments)]
fn runtime_note_row(
    layer: &str,
    check: &str,
    present: bool,
    locs: &[Loc],
    lead: String,
    has_pins: bool,
    pin_ref: &str,
    tail: &str,
    fix: Remedy,
) -> Option<Finding> {
    runtime_note_row_with_status(
        layer,
        check,
        Status::Info,
        present,
        locs,
        lead,
        has_pins,
        pin_ref,
        tail,
        fix,
    )
}

#[allow(clippy::too_many_arguments)]
fn runtime_note_row_with_status(
    layer: &str,
    check: &str,
    status: Status,
    present: bool,
    locs: &[Loc],
    lead: String,
    has_pins: bool,
    pin_ref: &str,
    tail: &str,
    fix: Remedy,
) -> Option<Finding> {
    if !present {
        return None;
    }
    let pins = if has_pins {
        format!("TLS protocol/group pins were also found in code (see {pin_ref}). ")
    } else {
        "No TLS protocol or group pin was found in code; ".to_string()
    };
    let detail = format!("{lead} {pins}{tail}");
    Some(
        Finding::new(layer, status, detail)
            .with_check(check)
            .with_items(items(locs))
            .with_fix(fix),
    )
}

fn bash_pins_row(src: &Source) -> Option<Finding> {
    lang_pins_row(
        "Bash TLS configuration",
        "code-bash-tls",
        "Bash",
        &src.bash.tls_pins,
        remedy(
            "Bash scripts pass TLS flags that pin below TLS 1.3 or groups without ML-KEM, so those commands cannot negotiate hybrid ML-KEM.",
            vec![
                step("Remove the curl --tlsv1.x / --tls-max / --curves, wget --secure-protocol, openssl s_client -tls1_x or GODEBUG=tlsmlkem=0 pin listed under the row."),
                step("Upgrade curl, wget and OpenSSL to 3.5+ (or rebuild the image on a distro that ships it)."),
                step("Re-run `pq-doctor code` and `pq-doctor scan` on the runtime."),
            ],
            "pq-doctor code . --fix",
        ),
    )
}

fn c_pins_row(src: &Source) -> Option<Finding> {
    lang_pins_row(
        "C TLS configuration",
        "code-c-tls",
        "C",
        &src.c_lang.tls_pins,
        remedy(
            "C code pins TLS below 1.3, groups without ML-KEM or disables TLS 1.3, so those connections cannot negotiate hybrid ML-KEM.",
            vec![
                step("Remove the CURLOPT_SSLVERSION / CURLOPT_SSL_EC_CURVES / set_max_proto_version / set1_groups / SSL_OP_NO_TLSv1_3 pin listed under the row, or include TLS 1.3 and X25519MLKEM768."),
                step("Link against OpenSSL 3.5+ and a libcurl built against it."),
                step("Re-run `pq-doctor code` and `pq-doctor scan` on the runtime."),
            ],
            "pq-doctor code . --fix",
        ),
    )
}

fn swift_pins_row(src: &Source) -> Option<Finding> {
    lang_pins_row(
        "Swift TLS configuration",
        "code-swift-tls",
        "Swift",
        &src.swift.tls_pins,
        remedy(
            "Swift code pins TLS below 1.3, so those connections cannot negotiate hybrid ML-KEM.",
            vec![
                step("Remove the maximum TLS version / set_max_tls_protocol_version pin listed under the row, or include TLS 1.3."),
                step("Use a current Apple OS (Apple system TLS) or SwiftNIO/OpenSSL 3.5+ on Linux/server."),
                step("Re-run `pq-doctor code` and `pq-doctor scan` on the runtime."),
            ],
            "pq-doctor code . --fix",
        ),
    )
}

fn kotlin_pins_row(src: &Source) -> Option<Finding> {
    lang_pins_row(
        "Kotlin TLS configuration",
        "code-kotlin-tls",
        "Kotlin",
        &src.kotlin.tls_pins,
        remedy(
            "Kotlin code pins TLS below 1.3 or disables TLS 1.3, so those connections cannot negotiate hybrid ML-KEM.",
            vec![
                step("Remove the JSSE protocol/group pin or OkHttp tlsVersions pin listed under the row, or include TLS 1.3 and X25519MLKEM768."),
                step("Upgrade the deployed JVM/JRE to JDK 25.0.5+ or 27+ (JEP 527) or a provider with hybrid ML-KEM."),
                step("Re-run `pq-doctor code` and `pq-doctor scan` on the runtime."),
            ],
            "pq-doctor code . --fix",
        ),
    )
}

fn objc_pins_row(src: &Source) -> Option<Finding> {
    lang_pins_row(
        "Objective-C TLS configuration",
        "code-objc-tls",
        "Objective-C",
        &src.objc.tls_pins,
        remedy(
            "Objective-C code pins TLS below 1.3, so those connections cannot negotiate hybrid ML-KEM.",
            vec![
                step("Remove the TLSMaximumSupportedProtocol / set_max_tls_protocol_version / SSLSetProtocolVersionMax / CFStream TLS level pin listed under the row, or include TLS 1.3."),
                step("Use a current Apple OS (Apple system TLS) or a bundled OpenSSL/BoringSSL/native-tls that supports ML-KEM."),
                step("Re-run `pq-doctor code` and `pq-doctor scan` on the runtime."),
            ],
            "pq-doctor code . --fix",
        ),
    )
}

fn terraform_pins_row(src: &Source) -> Option<Finding> {
    lang_pins_row(
        "Terraform TLS configuration",
        "code-terraform-tls",
        "Terraform",
        &src.terraform.tls_pins,
        remedy(
            "Terraform config pins a legacy TLS policy or embedded protocol/group setting, so the deployed resource cannot negotiate hybrid ML-KEM.",
            vec![
                step("Replace the legacy SslPolicy with a TLS 1.3 policy (ideally a PQ policy), and remove embedded ssl_protocols/ssl_groups/max-protocol pins listed under the row."),
                step("Re-run `pq-doctor code` and verify the deployed resources with `pq-doctor cloud aws` or `pq-doctor probe`."),
            ],
            "pq-doctor code . --fix",
        ),
    )
}

fn cloudformation_pins_row(src: &Source) -> Option<Finding> {
    lang_pins_row(
        "CloudFormation TLS configuration",
        "code-cloudformation-tls",
        "CloudFormation",
        &src.cloudformation.tls_pins,
        remedy(
            "CloudFormation template pins a legacy TLS policy or embedded protocol/group setting, so the deployed resource cannot negotiate hybrid ML-KEM.",
            vec![
                step("Replace the legacy SslPolicy with a TLS 1.3 policy (ideally a PQ policy), and remove embedded ssl_protocols/ssl_groups/max-protocol pins listed under the row."),
                step("Deploy the stack update and verify the deployed resources with `pq-doctor cloud aws` or `pq-doctor probe`."),
            ],
            "pq-doctor code . --fix",
        ),
    )
}

fn bash_runtime_row(src: &Source) -> Option<Finding> {
    let present = src.bash.files > 0;
    let http = if src.bash.http_calls.is_empty() {
        "no outbound TLS CLI call sites found".to_string()
    } else {
        use_phrase(
            src.bash.http_calls.len(),
            "outbound TLS CLI",
            "curl/wget/openssl s_client",
            &first_at(&src.bash.http_calls),
        )
    };
    let lead = format!(
        "Bash ({}); {http}. Bash scripts invoke external TLS clients whose linked OpenSSL/libcurl decides whether X25519MLKEM768 is offered.",
        file_count(src.bash.files, "Bash")
    );
    runtime_note_row(
        "Bash runtime TLS",
        "code-bash-runtime",
        present,
        &src.bash.http_calls,
        lead,
        !src.bash.tls_pins.is_empty() || !src.openssl_pins.is_empty(),
        "Bash TLS configuration",
        "run pq-doctor scan on the deployed runtime and probe the upstream endpoint.",
        remedy(
            "Bash outbound TLS depends on the linked curl/wget/OpenSSL; source code cannot prove ML-KEM until the runtime is upgraded and unpinned.",
            vec![
                code(
                    "Check curl, wget and OpenSSL versions; upgrade to OpenSSL 3.5+ (or rebuild the image):",
                    "curl -V && openssl version",
                ),
                step("Remove the TLS flags listed under the row."),
                step("Run `pq-doctor scan` on the host or `pq-doctor docker` / `pq-doctor k8s` on the deployed runtime."),
            ],
            "pq-doctor scan   # Bash outbound; pq-doctor probe <upstream>",
        ),
    )
}

fn c_runtime_row(src: &Source) -> Option<Finding> {
    let present = src.c_lang.files > 0;
    let http = if src.c_lang.http_calls.is_empty() {
        "no outbound TLS call sites found".to_string()
    } else {
        use_phrase(
            src.c_lang.http_calls.len(),
            "outbound TLS",
            "libcurl/OpenSSL/GnuTLS/mbedTLS",
            &first_at(&src.c_lang.http_calls),
        )
    };
    let lead = format!(
        "C ({}); {http}. The linked TLS library and its version decide whether X25519MLKEM768 is offered.",
        file_count(src.c_lang.files, "C")
    );
    runtime_note_row(
        "C runtime TLS",
        "code-c-runtime",
        present,
        &src.c_lang.http_calls,
        lead,
        !src.c_lang.tls_pins.is_empty() || !src.openssl_pins.is_empty(),
        "C TLS configuration",
        "run pq-doctor scan on the deployed runtime and probe the upstream endpoint.",
        remedy(
            "C outbound TLS depends on the linked library; source code cannot prove ML-KEM until the library is upgraded and unpinned.",
            vec![
                code(
                    "Check the linked TLS libraries (OpenSSL 3.5+, libcurl built against it):",
                    "pkg-config --modversion openssl   # or: ldd ./app | grep -E 'ssl|crypto'",
                ),
                step("Remove the TLS pins listed under the row."),
                step("Run `pq-doctor scan` on the host or `pq-doctor docker` / `pq-doctor k8s` on the deployed runtime."),
            ],
            "pq-doctor scan   # C outbound; pq-doctor probe <upstream>",
        ),
    )
}

fn swift_runtime_row(swift: &SwiftInfo, src: &Source) -> Option<Finding> {
    let present = src.swift.files > 0 || swift.present;
    let stack = match swift.version.as_deref() {
        Some(v) => format!("Swift {v}"),
        None => "Swift".to_string(),
    };
    let http = if src.swift.http_calls.is_empty() {
        "no outbound HTTP/TLS call sites found".to_string()
    } else {
        use_phrase(
            src.swift.http_calls.len(),
            "outbound HTTP/TLS",
            "URLSession/Alamofire/Moya/Network.framework",
            "",
        )
    };
    let lead = format!(
        "{stack}; {http}. On Apple platforms URLSession uses Apple system TLS; on Linux/server SwiftNIO/OpenSSL decides."
    );
    runtime_note_row(
        "Swift runtime TLS",
        "code-swift-runtime",
        present,
        &src.swift.http_calls,
        lead,
        !src.swift.tls_pins.is_empty() || !src.openssl_pins.is_empty(),
        "Swift TLS configuration",
        "run pq-doctor scan on the deployed runtime and probe the upstream endpoint.",
        remedy(
            "Swift TLS depends on Apple system TLS or SwiftNIO/OpenSSL; source code cannot prove ML-KEM until the runtime is current and unpinned.",
            vec![
                code(
                    "Check the deployment target and TLS stack (Apple system TLS needs a current OS; Linux/server needs swift-nio/OpenSSL 3.5+):",
                    "swift --version   # and check the deployed OS / Package.resolved",
                ),
                step("Remove the maximum TLS version pins listed under the row."),
                step("Run `pq-doctor scan` on the host or `pq-doctor docker` / `pq-doctor k8s` on the deployed runtime."),
            ],
            "pq-doctor scan   # Swift outbound; pq-doctor probe <upstream>",
        ),
    )
}

fn kotlin_runtime_row(kotlin: &KotlinInfo, src: &Source) -> Option<Finding> {
    let present = src.kotlin.files > 0 || kotlin.present;
    let stack = match kotlin.version.as_deref() {
        Some(v) => format!("Kotlin {v}"),
        None => "Kotlin".to_string(),
    };
    let http = if src.kotlin.http_calls.is_empty() {
        "no outbound HTTP call sites found".to_string()
    } else {
        use_phrase(
            src.kotlin.http_calls.len(),
            "outbound HTTP",
            "java.net.http/OkHttp/Retrofit/Ktor/RestTemplate/WebClient/Apache HttpClient/Feign",
            "",
        )
    };
    let lead = format!(
        "{stack}; {http}. Kotlin/JVM TLS uses JSSE (JDK 25.0.5+ or 27+ enables X25519MLKEM768 by default, JEP 527) or a client library's stack."
    );
    runtime_note_row(
        "Kotlin runtime TLS",
        "code-kotlin-runtime",
        present,
        &src.kotlin.http_calls,
        lead,
        !src.kotlin.tls_pins.is_empty() || !src.openssl_pins.is_empty(),
        "Kotlin TLS configuration",
        "run pq-doctor scan on the deployed JVM/JRE and probe the upstream endpoint.",
        remedy(
            "Kotlin/JVM TLS depends on the deployed JVM/JRE and provider; source code cannot prove ML-KEM until the runtime is upgraded and unpinned.",
            vec![
                code(
                    "Check the deployed JVM/JRE version (an app that bundles a JRE uses that runtime, not the java on PATH):",
                    "java -version",
                ),
                step("Upgrade to JDK 25.0.5+ or 27+ (JEP 527) or a JSSE provider with hybrid ML-KEM, and remove the pins listed under the row."),
                step("Run `pq-doctor scan` on the host or `pq-doctor docker` / `pq-doctor k8s` on the deployed runtime."),
            ],
            "pq-doctor scan   # Kotlin outbound; pq-doctor probe <upstream>",
        ),
    )
}

fn objc_runtime_row(src: &Source) -> Option<Finding> {
    let present = src.objc.files > 0;
    let http = if src.objc.http_calls.is_empty() {
        "no outbound HTTP/TLS call sites found".to_string()
    } else {
        use_phrase(
            src.objc.http_calls.len(),
            "outbound HTTP/TLS",
            "NSURLSession/NSURLConnection/AFNetworking",
            "",
        )
    };
    let lead = format!(
        "Objective-C ({}); {http}. On Apple platforms URLSession/NSURLConnection use Apple system TLS; a bundled OpenSSL/BoringSSL/native-tls library follows its own version.",
        file_count(src.objc.files, "Objective-C")
    );
    runtime_note_row(
        "Objective-C runtime TLS",
        "code-objc-runtime",
        present,
        &src.objc.http_calls,
        lead,
        !src.objc.tls_pins.is_empty() || !src.openssl_pins.is_empty(),
        "Objective-C TLS configuration",
        "run pq-doctor scan on the deployed runtime and probe the upstream endpoint.",
        remedy(
            "Objective-C TLS depends on Apple system TLS or a bundled library; source code cannot prove ML-KEM until the runtime is current and unpinned.",
            vec![
                code(
                    "Check the deployed OS and any bundled TLS library (Apple system TLS needs a current OS; bundled OpenSSL 3.5+):",
                    "sw_vers   # and check the linked OpenSSL/BoringSSL/native-tls in the app",
                ),
                step("Remove the maximum protocol pins listed under the row."),
                step("Run `pq-doctor scan` on the host or `pq-doctor docker` / `pq-doctor k8s` on the deployed runtime."),
            ],
            "pq-doctor scan   # Objective-C outbound; pq-doctor probe <upstream>",
        ),
    )
}

fn terraform_runtime_row(src: &Source) -> Option<Finding> {
    let present = src.terraform.files > 0;
    let lead = format!(
        "Terraform ({}); Terraform's own provider/state traffic uses Go's TLS, while configured resources use each cloud service's TLS policy or the deployed workload's TLS.",
        file_count(src.terraform.files, "Terraform")
    );
    runtime_note_row(
        "Terraform TLS",
        "code-terraform-runtime",
        present,
        &src.terraform.tls_pins,
        lead,
        !src.terraform.tls_pins.is_empty() || !src.openssl_pins.is_empty(),
        "Terraform TLS configuration",
        "verify the deployed resources with `pq-doctor cloud aws --online` or `pq-doctor probe <endpoint>`.",
        remedy(
            "Terraform itself is not the TLS endpoint; source code cannot prove what deployed resources or workloads negotiate.",
            vec![
                code(
                    "Inspect the deployed resources, not just the template:",
                    "pq-doctor cloud aws --online   # or: pq-doctor probe <endpoint>",
                ),
                step("Set ELB listener SslPolicy values to a TLS 1.3 policy (ideally a PQ policy) and remove embedded legacy TLS pins."),
                step("Re-run `pq-doctor code` and verify with `pq-doctor cloud aws` or `pq-doctor probe`."),
            ],
            "pq-doctor cloud aws --online   # or: pq-doctor probe <endpoint>",
        ),
    )
}

fn cloudformation_runtime_row(src: &Source) -> Option<Finding> {
    let present = src.cloudformation.files > 0;
    let lead = format!(
        "CloudFormation ({} template(s)); TLS is enforced by each AWS resource's service policy or the deployed workload's TLS, not by the template itself.",
        src.cloudformation.files
    );
    runtime_note_row(
        "CloudFormation TLS",
        "code-cloudformation-runtime",
        present,
        &src.cloudformation.tls_pins,
        lead,
        !src.cloudformation.tls_pins.is_empty() || !src.openssl_pins.is_empty(),
        "CloudFormation TLS configuration",
        "verify the deployed resources with `pq-doctor cloud aws --online` or `pq-doctor probe <endpoint>`.",
        remedy(
            "CloudFormation itself is not the TLS endpoint; source code cannot prove what deployed resources or workloads negotiate.",
            vec![
                code(
                    "Inspect the deployed resources, not just the template:",
                    "pq-doctor cloud aws --online   # or: pq-doctor probe <endpoint>",
                ),
                step("Set ELB listener SslPolicy values to a TLS 1.3 policy (ideally a PQ policy) and remove embedded legacy TLS pins."),
                step("Deploy the stack update and verify with `pq-doctor cloud aws` or `pq-doctor probe`."),
            ],
            "pq-doctor cloud aws --online   # or: pq-doctor probe <endpoint>",
        ),
    )
}

fn deploy_pins_row(src: &Source) -> Option<Finding> {
    if src.deploy.tls_pins.is_empty() {
        return None;
    }
    let first = &src.deploy.tls_pins[0];
    let detail = format!(
        "{} TLS pin(s) in Dockerfile/Compose/Kubernetes/Helm config prevent TLS 1.3 or hybrid ML-KEM (first: {} at {}); remove the pin and let the runtime use its defaults.",
        src.deploy.tls_pins.len(),
        first.what,
        first.label()
    );
    let fix = remedy(
        "Deployment configuration pins TLS below 1.3, groups without ML-KEM or disables TLS 1.3, so those containers or pods cannot negotiate hybrid ML-KEM.",
        vec![
            step("Remove the env var / command / config pin listed under the row, or include TLS 1.3 and X25519MLKEM768 explicitly."),
            step("Rebuild images on a runtime with OpenSSL 3.5+ (or a current JDK/Apple OS/Go toolchain) and redeploy the workload."),
            step("Re-run `pq-doctor code`, `pq-doctor docker` or `pq-doctor k8s`, and probe the endpoint."),
        ],
        "pq-doctor code . --fix",
    );
    Some(
        Finding::new("Deployment TLS configuration", Status::NotPq, detail)
            .with_check("code-deploy-tls")
            .with_items(items(&src.deploy.tls_pins))
            .with_fix(fix),
    )
}

fn combine_image_status(a: Status, b: Status) -> Status {
    match (a, b) {
        (Status::NotPq, _) | (_, Status::NotPq) => Status::NotPq,
        (Status::Pq, Status::Pq) => Status::Pq,
        _ => Status::Info,
    }
}

fn deploy_runtime_row(src: &Source, index: Option<&crate::code_deploy::Index>) -> Option<Finding> {
    let present =
        src.deploy.files > 0 || !src.docker_stages.is_empty() || !src.compose_images.is_empty();
    if !present {
        return None;
    }
    if src.docker_stages.is_empty() && src.compose_images.is_empty() {
        let lead = format!(
            "Deployment config ({}); deployed containers and pods use the image's runtime TLS stack (PHP/Node/Go/Java/Python/Ruby/Rust/OpenSSL), while TLS policies may be enforced by a proxy or cloud service.",
            file_count(src.deploy.files, "deployment config")
        );
        return runtime_note_row(
            "Deployment runtime TLS",
            "code-deploy-runtime",
            present,
            &src.deploy.tls_pins,
            lead,
            !src.deploy.tls_pins.is_empty() || !src.openssl_pins.is_empty(),
            "Deployment TLS configuration",
            "run pq-doctor scan, docker or k8s on the deployed runtime and probe the upstream endpoint.",
            deploy_remedy(Status::Info),
        );
    }

    let mut status = Status::Info;
    let mut final_items: Vec<Item> = Vec::new();
    let mut build_items: Vec<Item> = Vec::new();
    let mut compose_items: Vec<Item> = Vec::new();
    let mut stages: Vec<&crate::code_deploy::DockerStage> = src.docker_stages.iter().collect();
    // Final runtime stage(s) first, then build stages.
    stages.sort_by_key(|s| !s.final_stage);
    for stage in stages {
        let assessment =
            crate::code_deploy::assess_image_with_index(&stage.image, !stage.final_stage, index);
        let alias = stage
            .stage
            .as_deref()
            .map(|s| format!(" AS {s}"))
            .unwrap_or_default();
        let item_status = (assessment.status != Status::Info).then_some(assessment.status);
        if stage.final_stage {
            status = combine_image_status(status, assessment.status);
            final_items.push(Item {
                name: format!("{}:{}", stage.path, stage.line),
                status: item_status,
                detail: format!(
                    "final runtime stage FROM {}{alias}: {}",
                    stage.image, assessment.note
                ),
            });
        } else {
            build_items.push(Item {
                name: format!("{}:{}", stage.path, stage.line),
                status: item_status,
                detail: format!(
                    "build stage FROM {}{alias}: {}",
                    stage.image, assessment.note
                ),
            });
        }
    }
    for image in &src.compose_images {
        let assessment = crate::code_deploy::assess_image_with_index(&image.image, false, index);
        let item_status = (assessment.status != Status::Info).then_some(assessment.status);
        compose_items.push(Item {
            name: format!("{}:{}", image.path, image.line),
            status: item_status,
            detail: format!(
                "compose service '{}' image {}: {}",
                image.service, image.image, assessment.note
            ),
        });
    }
    if src.docker_stages.iter().all(|s| !s.final_stage) && !src.compose_images.is_empty() {
        for image in &src.compose_images {
            let a = crate::code_deploy::assess_image_with_index(&image.image, false, index);
            status = combine_image_status(status, a.status);
        }
    }
    let mut items_out = final_items;
    items_out.extend(build_items);
    items_out.extend(compose_items);
    let pins = if src.deploy.tls_pins.is_empty() && src.openssl_pins.is_empty() {
        "No TLS protocol or group pin was found in code."
    } else {
        "TLS protocol/group pins were also found in code (see Deployment TLS configuration)."
    };
    let ignored = if src.ignored_deploy_files > 0 {
        format!(
            "{} legacy/tooling deployment {} ignored (not production runtime). ",
            src.ignored_deploy_files,
            file_word(src.ignored_deploy_files)
        )
    } else {
        String::new()
    };
    let ignored = ignored.trim_end();
    let ignored_text = if ignored.is_empty() {
        String::new()
    } else {
        format!(" {ignored}")
    };
    let detail = format!(
        "{} image(s) from Dockerfile/Compose assessed (inferred; list below).{ignored_text} {pins} Verify the built image with `pq-doctor image` and the runtime with `pq-doctor scan`/`probe`.",
        src.docker_stages.len() + src.compose_images.len()
    );
    Some(
        Finding::new("Deployment runtime TLS", status, detail)
            .with_check("code-deploy-runtime")
            .with_items(items_out)
            .with_fix(deploy_remedy(status)),
    )
}

fn deploy_remedy(status: Status) -> Remedy {
    if status == Status::NotPq {
        return remedy(
            "A container base image in the deployment config uses a runtime or database version that cannot negotiate hybrid ML-KEM.",
            vec![
                step("Change the final runtime/image to a base with OpenSSL 3.5+ (for PHP use php:<version>-fpm-trixie or Debian 13; for Ubuntu use 26.04+; for PostgreSQL upgrade to 18+ or put a PQ-capable proxy in front) and rebuild."),
                step("Check the built image with `pq-doctor image` / `pq-doctor scan` and probe the upstream endpoints."),
                step("Re-run `pq-doctor code . --fix` and `pq-doctor probe <endpoint>`."),
            ],
            "pq-doctor image .   # then: pq-doctor probe <upstream>",
        );
    }
    remedy(
        "Deployment config alone cannot prove what the container or pod negotiates; build and deploy the runtime fixes.",
        vec![
            code(
                "Audit the built image, running workload and upstream endpoint:",
                "pq-doctor image .   # or: pq-doctor docker --fix / pq-doctor k8s --fix\npq-doctor probe <upstream>",
            ),
            step("Pin the runtime base image (and its Debian/OpenSSL variant) so it does not drift; remove env/protocol/group pins listed under the row."),
            step("Re-run `pq-doctor code`, `pq-doctor scan`/`docker`/`k8s` and `pq-doctor probe`."),
        ],
        "pq-doctor image .   # or: pq-doctor docker --fix; pq-doctor probe <endpoint>",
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

/// Walk up from `path` to the nearest repository root (a manifest such as
/// `composer.json`, `package.json`, `go.mod`, `pom.xml`, `pyproject.toml`,
/// `Gemfile`, `Cargo.toml` or `.git`), so `pq-doctor code` works from any
/// subdirectory.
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
        if dir.join("composer.json").is_file()
            || dir.join("package.json").is_file()
            || dir.join("go.mod").is_file()
            || dir.join("go.work").is_file()
            || dir.join("pom.xml").is_file()
            || dir.join("build.gradle").is_file()
            || dir.join("build.gradle.kts").is_file()
            || dir.join("Package.swift").is_file()
            || dir.join("Podfile").is_file()
            || dir.join("pyproject.toml").is_file()
            || dir.join("requirements.txt").is_file()
            || dir.join("setup.py").is_file()
            || dir.join("Gemfile").is_file()
            || dir.join(".ruby-version").is_file()
            || dir.join("Cargo.toml").is_file()
            || dir.join("template.yaml").is_file()
            || dir.join("template.yml").is_file()
            || dir.join("cloudformation.yaml").is_file()
            || dir.join("Dockerfile").is_file()
            || dir.join("Containerfile").is_file()
            || dir.join("docker-compose.yml").is_file()
            || dir.join("docker-compose.yaml").is_file()
            || dir.join("compose.yml").is_file()
            || dir.join("compose.yaml").is_file()
            || dir.join("Chart.yaml").is_file()
            || dir_has_extension(dir, ".tf")
            || dir.join(".git").exists()
        {
            return Ok(dir.to_path_buf());
        }
    }
    Ok(start)
}

/// Scan `root` (source, shell, C/Apple, JVM, Terraform or CloudFormation)
/// read-only, without the index lookup used by the internal tests.
#[cfg(test)]
pub fn scan(root: &Path) -> Result<Scan> {
    scan_with_index(root, None)
}

/// Scan `root` read-only, optionally consulting a loaded Post-Quantum Index
/// dataset for Dockerfile and Compose images. The caller is responsible for
/// loading the index (the CLI fetches it only with `--online`).
pub fn scan_with_index(root: &Path, index: Option<&crate::code_deploy::Index>) -> Result<Scan> {
    let root = find_root(root)?;
    if !root.is_dir() {
        bail!("{} is not a directory", root.display());
    }
    let mut files = Vec::new();
    walk(&root, &mut files)?;
    let composer = composer_info(&root);
    let node = node_info(&root);
    let go = go_info(&root);
    let java = java_info(&root);
    let python = python_info(&root);
    let ruby = ruby_info(&root);
    let rust = rust_info(&root);
    let swift = swift_info(&root);
    let kotlin = kotlin_info(&root);
    let src = scan_sources(&root, &files)?;

    let mut findings = Vec::new();
    if let Some(f) = pq_row(&composer, &node, &src) {
        findings.push(f);
    }
    if let Some(f) = crypto_inventory_row(&composer, &node, &src) {
        findings.push(f);
    }
    if let Some(f) = crate::code_data::data_at_rest_row(&src.data) {
        findings.push(f);
    }
    if let Some(f) = crate::code_data::key_custody_row(&src.data) {
        findings.push(f);
    }
    if let Some(f) = crate::code_cloud::cloud_tls_row(&src.cloud) {
        findings.push(f);
    }
    if let Some(f) = crate::code_cloud::cloud_storage_row(&src.cloud) {
        findings.push(f);
    }
    if let Some(f) = crate::code_sign::code_signing_row(&src.signing) {
        findings.push(f);
    }
    if let Some(f) = crate::code_mtls::code_mtls_row(&src.mtls) {
        findings.push(f);
    }
    if let Some(f) = crate::code_ssh::code_ssh_row(&src.ssh) {
        findings.push(f);
    }
    if let Some(f) = php_pins_row(&src) {
        findings.push(f);
    }
    if let Some(f) = node_pins_row(&src) {
        findings.push(f);
    }
    if let Some(f) = go_pins_row(&src) {
        findings.push(f);
    }
    if let Some(f) = java_pins_row(&src) {
        findings.push(f);
    }
    if let Some(f) = python_pins_row(&src) {
        findings.push(f);
    }
    if let Some(f) = ruby_pins_row(&src) {
        findings.push(f);
    }
    if let Some(f) = rust_pins_row(&src) {
        findings.push(f);
    }
    if let Some(f) = bash_pins_row(&src) {
        findings.push(f);
    }
    if let Some(f) = c_pins_row(&src) {
        findings.push(f);
    }
    if let Some(f) = swift_pins_row(&src) {
        findings.push(f);
    }
    if let Some(f) = kotlin_pins_row(&src) {
        findings.push(f);
    }
    if let Some(f) = objc_pins_row(&src) {
        findings.push(f);
    }
    if let Some(f) = terraform_pins_row(&src) {
        findings.push(f);
    }
    if let Some(f) = cloudformation_pins_row(&src) {
        findings.push(f);
    }
    if let Some(f) = deploy_pins_row(&src) {
        findings.push(f);
    }
    if let Some(f) = openssl_conf_row(&src) {
        findings.push(f);
    }
    if let Some(f) = db_row(&src) {
        findings.push(f);
    }
    if let Some(f) = php_runtime_row(&composer, &src) {
        findings.push(f);
    }
    if let Some(f) = node_runtime_row(&node, &src) {
        findings.push(f);
    }
    if let Some(f) = go_runtime_row(&go, &src) {
        findings.push(f);
    }
    if let Some(f) = java_runtime_row(&java, &src) {
        findings.push(f);
    }
    if let Some(f) = python_runtime_row(&python, &src) {
        findings.push(f);
    }
    if let Some(f) = ruby_runtime_row(&ruby, &src) {
        findings.push(f);
    }
    if let Some(f) = rust_runtime_row(&rust, &src) {
        findings.push(f);
    }
    if let Some(f) = bash_runtime_row(&src) {
        findings.push(f);
    }
    if let Some(f) = c_runtime_row(&src) {
        findings.push(f);
    }
    if let Some(f) = swift_runtime_row(&swift, &src) {
        findings.push(f);
    }
    if let Some(f) = kotlin_runtime_row(&kotlin, &src) {
        findings.push(f);
    }
    if let Some(f) = objc_runtime_row(&src) {
        findings.push(f);
    }
    if let Some(f) = terraform_runtime_row(&src) {
        findings.push(f);
    }
    if let Some(f) = cloudformation_runtime_row(&src) {
        findings.push(f);
    }
    if let Some(f) = deploy_runtime_row(&src, index) {
        findings.push(f);
    }

    let has_php = src.php_files > 0 || composer.php.is_some() || composer.laravel.is_some();
    let has_node = src.node.files > 0 || node.present;
    let has_go = src.go.files > 0 || go.present;
    let has_java = src.java.files > 0 || java.present;
    let has_python = src.python.files > 0 || python.present;
    let has_ruby = src.ruby.files > 0 || ruby.present;
    let has_rust = src.rust.files > 0 || rust.present;
    let has_bash = src.bash.files > 0;
    let has_c = src.c_lang.files > 0;
    let has_swift = src.swift.files > 0 || swift.present;
    let has_kotlin = src.kotlin.files > 0 || kotlin.present;
    let has_objc = src.objc.files > 0;
    let has_terraform = src.terraform.files > 0;
    let has_cfn = src.cloudformation.files > 0;
    let has_deploy = src.deploy.files > 0;
    let source_files = src.php_files
        + src.node.files
        + src.go.files
        + src.java.files
        + src.python.files
        + src.ruby.files
        + src.rust.files
        + src.bash.files
        + src.c_lang.files
        + src.swift.files
        + src.kotlin.files
        + src.objc.files
        + src.terraform.files
        + src.cloudformation.files
        + src.deploy.files;
    let laravel = composer
        .laravel_lock
        .as_deref()
        .or(composer.laravel.as_deref())
        .unwrap_or("not detected");
    let mode = if index.is_some() {
        "read-only; Post-Quantum Index consulted"
    } else {
        "read-only, offline"
    };
    let footer = if has_node
        || has_go
        || has_java
        || has_python
        || has_ruby
        || has_rust
        || has_bash
        || has_c
        || has_swift
        || has_kotlin
        || has_objc
        || has_terraform
        || has_cfn
        || has_deploy
    {
        let mut scanned = Vec::new();
        if has_php {
            scanned.push(file_count(src.php_files, "PHP"));
        }
        if has_node {
            scanned.push(file_count(src.node.files, "Node/TypeScript"));
        }
        if has_go {
            scanned.push(file_count(src.go.files, "Go"));
        }
        if has_java {
            scanned.push(file_count(src.java.files, "Java"));
        }
        if has_python {
            scanned.push(file_count(src.python.files, "Python"));
        }
        if has_ruby {
            scanned.push(file_count(src.ruby.files, "Ruby"));
        }
        if has_rust {
            scanned.push(file_count(src.rust.files, "Rust"));
        }
        if has_bash {
            scanned.push(file_count(src.bash.files, "Bash"));
        }
        if has_c {
            scanned.push(file_count(src.c_lang.files, "C"));
        }
        if has_swift {
            scanned.push(file_count(src.swift.files, "Swift"));
        }
        if has_kotlin {
            scanned.push(file_count(src.kotlin.files, "Kotlin"));
        }
        if has_objc {
            scanned.push(file_count(src.objc.files, "Objective-C"));
        }
        if has_terraform {
            scanned.push(file_count(src.terraform.files, "Terraform"));
        }
        if has_cfn {
            scanned.push(format!(
                "{} CloudFormation template(s)",
                src.cloudformation.files
            ));
        }
        if has_deploy {
            scanned.push(file_count(src.deploy.files, "deployment config"));
        }
        let scanned_text = if scanned.is_empty() {
            "0 source files".to_string()
        } else {
            scanned.join(", ")
        };
        let mut stacks = Vec::new();
        if has_php {
            stacks.push(format!(
                "Laravel: {}, PHP: {}",
                laravel,
                composer.php.as_deref().unwrap_or("unknown")
            ));
        }
        if has_node {
            stacks.push(match node.engine.as_deref() {
                Some(v) => match node.engine_source.as_deref() {
                    Some(source) => format!("Node: {v} ({source})"),
                    None => format!("Node: {v}"),
                },
                None => format!(
                    "Node: not declared (pin {})",
                    crate::version_table::NODE_ADVICE
                ),
            });
        }
        if has_go {
            stacks.push(format!(
                "Go: {}",
                go.version.as_deref().unwrap_or("unknown")
            ));
        }
        if has_java {
            stacks.push(format!(
                "Java: {}",
                java.version.as_deref().unwrap_or("unknown")
            ));
        }
        if has_python {
            stacks.push(format!(
                "Python: {}",
                python.version.as_deref().unwrap_or("unknown")
            ));
        }
        if has_ruby {
            stacks.push(format!(
                "Ruby: {}",
                ruby.version.as_deref().unwrap_or("unknown")
            ));
        }
        if has_rust {
            stacks.push(format!(
                "Rust: {}",
                rust.version.as_deref().unwrap_or("unknown")
            ));
        }
        if has_bash {
            stacks.push("Bash".to_string());
        }
        if has_c {
            stacks.push("C".to_string());
        }
        if has_swift {
            stacks.push(format!(
                "Swift: {}",
                swift.version.as_deref().unwrap_or("unknown")
            ));
        }
        if has_kotlin {
            stacks.push(format!(
                "Kotlin: {}",
                kotlin.version.as_deref().unwrap_or("unknown")
            ));
        }
        if has_objc {
            stacks.push("Objective-C".to_string());
        }
        if has_terraform {
            stacks.push("Terraform".to_string());
        }
        if has_cfn {
            stacks.push("CloudFormation".to_string());
        }
        if has_deploy {
            stacks.push("Deployment configs".to_string());
        }
        let _stacks_text = if stacks.is_empty() {
            "no supported stack detected".to_string()
        } else {
            stacks.join("; ")
        };
        let mut text = format!("Scanned {scanned_text} under {} ({mode}).", root.display());
        if has_node {
            text.push_str(&format!(
                " Node/TypeScript files: {} scanned, {} browser/frontend excluded, {} build-tooling excluded.",
                src.node.files, src.node.browser_files, src.node.tooling_files
            ));
        }
        text
    } else {
        format!(
            "Scanned {} under {} ({mode}).",
            file_count(src.php_files, "PHP"),
            root.display(),
        )
    };
    let counts = serde_json::json!({
        "scanned_source_files": source_files,
        "node": {
            "scanned": src.node.files,
            "server": src.node.server_files,
            "browser_excluded": src.node.browser_files,
            "tooling_excluded": src.node.tooling_files,
        }
    });
    Ok(Scan {
        findings,
        footer,
        fixes: src.fixes,
        root,
        source_files,
        data: src.data,
        counts,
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
return [
    'default' => env('DB_CONNECTION', 'mysql'),
    'connections' => ['pgsql' => [
        'driver' => 'pgsql',
        'sslmode' => env('DB_SSLMODE', 'prefer'),
    ]],
];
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
    fn laravel_repo_reports_runtime_and_database_notes_and_pq_use() {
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
            checks.contains(&("code-laravel-db", Status::NotPq)),
            "{checks:?}"
        );
        assert!(
            checks.contains(&("code-php-runtime", Status::Info)),
            "{checks:?}"
        );
        assert!(
            checks
                .iter()
                .filter(|(_, s)| *s == Status::NotPq)
                .all(|(c, _)| *c == "code-laravel-db"),
            "{checks:?}"
        );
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
    fn parses_laravel_default_connection() {
        assert_eq!(
            parse_default_connection("'default' => env('DB_CONNECTION', 'mysql'),"),
            Some((Some("DB_CONNECTION".to_string()), "mysql".to_string()))
        );
        assert_eq!(
            parse_default_connection("'default' => 'pgsql',"),
            Some((None, "pgsql".to_string()))
        );
        assert_eq!(
            parse_default_connection("return ['connections' => []];"),
            None
        );
        assert!(
            db_connection_note(&Some((Some("DB_CONNECTION".into()), "mysql".into())))
                .contains("not 'pgsql'")
        );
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
    fn sslmode_verify_full_is_info_not_unknown() {
        let root = tmp("verify-full");
        fs::create_dir_all(&root).unwrap();
        write(
            &root,
            "config/database.php",
            "<?php return ['sslmode' => 'verify-full'];",
        );
        let scan = scan(&root).unwrap();
        let row = scan
            .findings
            .iter()
            .find(|f| f.check == "code-laravel-db")
            .unwrap();
        assert_eq!(row.status, Status::Info);
        assert!(scan.findings.iter().all(|f| f.status != Status::Unknown));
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
        let diff = render_diff(&first.root, &first.fixes);
        assert!(diff.contains("--- a/config/database.php"), "{diff}");
        assert!(diff.contains("verify-full"), "{diff}");
        assert!(diff.contains(" 'driver' => 'pgsql',"), "{diff}");
        assert!(
            diff.contains("+Groups = X25519MLKEM768:prime256v1:secp384r1"),
            "{diff}"
        );
        let notes = render_fix_notes(&first.fixes, &crate::ui::Style::plain(90));
        assert!(notes.contains("Why:"), "{notes}");
        assert!(notes.contains("Before applying:"), "{notes}");
        assert!(notes.contains("sslrootcert"), "{notes}");
        assert!(notes.contains("default connection is 'mysql'"), "{notes}");
        assert!(notes.contains("DB_CONNECTION=pgsql"), "{notes}");
        assert!(notes.contains("OpenSSL 3.5+"), "{notes}");
        assert!(
            notes.contains("pq-doctor code --diff | git apply"),
            "{notes}"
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
    fn colorize_diff_marks_lines() {
        let raw = "--- a/x\n+++ b/x\n@@ -1 +1 @@\n old\n-old\n+new\n";
        let st = crate::ui::Style {
            color: true,
            truecolor: false,
            width: 90,
            layout: crate::ui::Layout::Plain,
            verbose: false,
        };
        let out = colorize_diff(raw, &st);
        assert!(out.contains("\x1b[1m--- a/x\x1b[0m"), "{out}");
        assert!(out.contains("\x1b[36m@@ -1 +1 @@\x1b[0m"), "{out}");
        assert!(out.contains("\x1b[31m-old\x1b[0m"), "{out}");
        assert!(out.contains("\x1b[32m+new\x1b[0m"), "{out}");
        assert!(out.contains(" old\n"), "{out}");
        assert_eq!(colorize_diff(raw, &crate::ui::Style::plain(90)), raw);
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

    #[test]
    fn node_repo_flags_tls_pins_and_reports_runtime_and_pq_use() {
        let root = tmp("node");
        fs::create_dir_all(&root).unwrap();
        write(
            &root,
            "package.json",
            r#"{"engines":{"node":">=22"},"dependencies":{"@noble/post-quantum":"^0.4.0"}}"#,
        );
        write(
            &root,
            "src/client.ts",
            r#"import tls from 'node:tls';
const agent = new tls.Agent({
  maxVersion: 'TLSv1.2',
  ecdhCurve: 'prime256v1',
});
await fetch('https://example.com');
const key = crypto.generateKeyPairSync('ml-kem-768');
"#,
        );
        let scan = scan(&root).unwrap();
        let checks: Vec<_> = scan
            .findings
            .iter()
            .map(|f| (f.check.as_str(), f.status))
            .collect();
        assert!(
            checks.contains(&("code-node-tls", Status::NotPq)),
            "{checks:?}"
        );
        assert!(
            checks.contains(&("code-node-runtime", Status::Info)),
            "{checks:?}"
        );
        assert!(
            checks.contains(&("code-pq-crypto", Status::Info)),
            "{checks:?}"
        );
        assert!(!checks.iter().any(|(_, s)| *s == Status::Pq));
        let pins = scan
            .findings
            .iter()
            .find(|f| f.check == "code-node-tls")
            .unwrap();
        assert_eq!(pins.items.len(), 2, "{:?}", pins.items);
        assert!(
            pins.items.iter().any(|i| i.detail.contains("maxVersion")),
            "{:?}",
            pins.items
        );
        assert!(
            pins.items.iter().any(|i| i.detail.contains("ecdhCurve")),
            "{:?}",
            pins.items
        );
        assert!(pins.fix.is_some());
        let runtime = scan
            .findings
            .iter()
            .find(|f| f.check == "code-node-runtime")
            .unwrap();
        assert!(runtime.detail.contains("Node >=22"), "{}", runtime.detail);
        assert!(
            runtime.detail.contains("package.json engines.node"),
            "{}",
            runtime.detail
        );
        assert!(
            runtime.detail.contains("1 outbound HTTP call site"),
            "{}",
            runtime.detail
        );
        assert!(runtime.fix.is_some());
        let pq = scan
            .findings
            .iter()
            .find(|f| f.check == "code-pq-crypto")
            .unwrap();
        assert!(pq.detail.contains("ML-KEM"), "{}", pq.detail);
        assert!(pq.detail.contains("Node/TypeScript"), "{}", pq.detail);
        assert!(pq.detail.contains("@noble/post-quantum"), "{}", pq.detail);
        assert!(
            scan.footer.contains("1 Node/TypeScript file"),
            "{}",
            scan.footer
        );
        assert!(
            scan.footer
                .contains("Node/TypeScript files: 1 scanned, 0 browser/frontend excluded, 0 build-tooling excluded"),
            "{}",
            scan.footer
        );
        assert_eq!(scan.counts["node"]["scanned"], 1);
        assert_eq!(scan.source_files, 1);
    }

    #[test]
    fn node_upgrade_advice_tracks_the_declared_lower_bound() {
        for (engine, permits) in [
            (">=22.0.0", true),
            (">=22", true),
            ("22", true),
            ("^22.3.0", true),
            (">=22.20.0", false),
            (">=24", false),
        ] {
            let advice = node_upgrade_advice(Some(engine));
            assert_eq!(
                advice.contains("permits 22.0 to 22.19"),
                permits,
                "{engine}: {advice}"
            );
            if permits {
                assert!(
                    advice.contains("pin >=22.20.0 or >=24"),
                    "{engine}: {advice}"
                );
            } else {
                assert!(advice.contains("PQ-ready line"), "{engine}: {advice}");
            }
        }
    }

    #[test]
    fn node_allow_tls13_and_mlkem_is_not_flagged() {
        let root = tmp("node-good");
        fs::create_dir_all(&root).unwrap();
        write(&root, "package.json", r#"{"engines":{"node":"22"}}"#);
        write(
            &root,
            "src/good.ts",
            r#"tls.connect({ minVersion: 'TLSv1.2', maxVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768:X25519' });
// maxVersion: 'TLSv1.2'
const maxVersion = 'TLSv1.3';
"#,
        );
        let scan = scan(&root).unwrap();
        assert!(
            !scan.findings.iter().any(|f| f.check == "code-node-tls"),
            "{:?}",
            scan.findings.iter().map(|f| &f.check).collect::<Vec<_>>()
        );
    }

    #[test]
    fn node_multiline_property_pin_is_flagged() {
        let root = tmp("node-multiline");
        fs::create_dir_all(&root).unwrap();
        write(
            &root,
            "src/tls.ts",
            r#"const opts = {
  maxVersion:
    'TLSv1.2',
  ecdhCurve:
    'prime256v1',
};
"#,
        );
        let scan = scan(&root).unwrap();
        let row = scan
            .findings
            .iter()
            .find(|f| f.check == "code-node-tls")
            .unwrap();
        assert_eq!(row.status, Status::NotPq);
        assert_eq!(row.items.len(), 2, "{:?}", row.items);
        assert_eq!(row.items[0].name, "src/tls.ts:2");
        assert_eq!(row.items[1].name, "src/tls.ts:4");
    }

    #[test]
    fn go_repo_flags_tls_pins_and_reports_runtime_and_pq_use() {
        let root = tmp("go");
        fs::create_dir_all(&root).unwrap();
        write(&root, "go.mod", "module example.com/app\n\ngo 1.24.0\n");
        write(
            &root,
            "main.go",
            r#"package main

import (
    "crypto/mlkem"
    "crypto/tls"
    "net/http"
)

func main() {
    _ = http.Client{}
    cfg := &tls.Config{
        MaxVersion: tls.VersionTLS12,
        CurvePreferences: []tls.CurveID{
            tls.CurveP256,
            tls.X25519,
        },
    }
    _ = cfg
}
"#,
        );
        let scan = scan(&root).unwrap();
        let checks: Vec<_> = scan
            .findings
            .iter()
            .map(|f| (f.check.as_str(), f.status))
            .collect();
        assert!(
            checks.contains(&("code-go-tls", Status::NotPq)),
            "{checks:?}"
        );
        assert!(
            checks.contains(&("code-go-runtime", Status::Info)),
            "{checks:?}"
        );
        assert!(
            checks.contains(&("code-pq-crypto", Status::Info)),
            "{checks:?}"
        );
        assert!(!checks.iter().any(|(_, s)| *s == Status::Pq));
        let pins = scan
            .findings
            .iter()
            .find(|f| f.check == "code-go-tls")
            .unwrap();
        assert_eq!(pins.items.len(), 2, "{:?}", pins.items);
        assert!(
            pins.items.iter().any(|i| i.detail.contains("MaxVersion")),
            "{:?}",
            pins.items
        );
        assert!(
            pins.items
                .iter()
                .any(|i| i.detail.contains("CurvePreferences")),
            "{:?}",
            pins.items
        );
        let runtime = scan
            .findings
            .iter()
            .find(|f| f.check == "code-go-runtime")
            .unwrap();
        assert!(runtime.detail.contains("Go 1.24.0"), "{}", runtime.detail);
        assert!(
            runtime
                .detail
                .contains("1 outbound HTTP/gRPC/TLS call site"),
            "{}",
            runtime.detail
        );
        let pq = scan
            .findings
            .iter()
            .find(|f| f.check == "code-pq-crypto")
            .unwrap();
        assert!(pq.detail.contains("ML-KEM"), "{}", pq.detail);
        assert!(pq.detail.contains("Go"), "{}", pq.detail);
        assert!(scan.footer.contains("1 Go file"), "{}", scan.footer);
        assert_eq!(scan.source_files, 1);
    }

    #[test]
    fn go_allow_tls13_mlkem_curves_and_classical_cipher_suites_is_not_flagged() {
        let root = tmp("go-good");
        fs::create_dir_all(&root).unwrap();
        write(&root, "go.mod", "module example.com/app\n\ngo 1.24.0\n");
        write(
            &root,
            "main.go",
            r#"package main

import "crypto/tls"

func main() {
    _ = &tls.Config{
        MinVersion:       tls.VersionTLS12,
        MaxVersion:       tls.VersionTLS13,
        CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256},
        CipherSuites:     []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
    }
}
"#,
        );
        let scan = scan(&root).unwrap();
        assert!(
            !scan.findings.iter().any(|f| f.check == "code-go-tls"),
            "{:?}",
            scan.findings.iter().map(|f| &f.check).collect::<Vec<_>>()
        );
    }

    #[test]
    fn go_debug_directive_disabling_mlkem_is_flagged() {
        let root = tmp("go-debug");
        fs::create_dir_all(&root).unwrap();
        write(&root, "go.mod", "module example.com/app\n\ngo 1.24.0\n");
        write(&root, "main.go", "//go:debug tlsmlkem=0\npackage main\n");
        let scan = scan(&root).unwrap();
        let row = scan
            .findings
            .iter()
            .find(|f| f.check == "code-go-tls")
            .unwrap();
        assert_eq!(row.status, Status::NotPq);
        assert!(
            row.items[0].detail.contains("tlsmlkem=0"),
            "{:?}",
            row.items
        );
    }

    #[test]
    fn node_modules_and_go_test_files_are_not_scanned() {
        let root = tmp("skip-node-go");
        fs::create_dir_all(&root).unwrap();
        write(
            &root,
            "node_modules/Bad.js",
            "tls.connect({ maxVersion: 'TLSv1.2' });",
        );
        write(
            &root,
            "tests/Bad.ts",
            "tls.connect({ maxVersion: 'TLSv1.2' });",
        );
        write(
            &root,
            "vendor/Bad.go",
            "package bad\nvar _ = tls.Config{MaxVersion: tls.VersionTLS12}\n",
        );
        write(
            &root,
            "main_test.go",
            "package main\nvar _ = tls.Config{MaxVersion: tls.VersionTLS12}\n",
        );
        let scan = scan(&root).unwrap();
        assert!(!scan.findings.iter().any(|f| f.check == "code-node-tls"));
        assert!(!scan.findings.iter().any(|f| f.check == "code-go-tls"));
    }
    #[test]
    fn python_repo_flags_tls_pins_and_reports_runtime_and_pq_use() {
        let root = tmp("python");
        fs::create_dir_all(&root).unwrap();
        write(
            &root,
            "pyproject.toml",
            "[project]\nrequires-python = \">=3.12\"\n",
        );
        write(&root, "requirements.txt", "pqcrypto==0.8\n");
        write(
            &root,
            "app/client.py",
            r#"import ssl
import requests
from pqcrypto.kem import ml_kem_768

ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)
ctx.maximum_version = ssl.TLSVersion.TLSv1_2
ctx.options |= ssl.OP_NO_TLSv1_3
requests.get("https://example.com")
"#,
        );
        let scan = scan(&root).unwrap();
        let checks: Vec<_> = scan
            .findings
            .iter()
            .map(|f| (f.check.as_str(), f.status))
            .collect();
        assert!(
            checks.contains(&("code-python-tls", Status::NotPq)),
            "{checks:?}"
        );
        assert!(
            checks.contains(&("code-python-runtime", Status::Info)),
            "{checks:?}"
        );
        assert!(
            checks.contains(&("code-pq-crypto", Status::Info)),
            "{checks:?}"
        );
        assert!(!checks.iter().any(|(_, s)| *s == Status::Pq));
        let pins = scan
            .findings
            .iter()
            .find(|f| f.check == "code-python-tls")
            .unwrap();
        assert_eq!(pins.items.len(), 3, "{:?}", pins.items);
        assert!(pins.fix.is_some());
        let runtime = scan
            .findings
            .iter()
            .find(|f| f.check == "code-python-runtime")
            .unwrap();
        assert!(
            runtime.detail.contains("Python >=3.12"),
            "{}",
            runtime.detail
        );
        assert!(
            runtime.detail.contains("1 outbound HTTP call site"),
            "{}",
            runtime.detail
        );
        let pq = scan
            .findings
            .iter()
            .find(|f| f.check == "code-pq-crypto")
            .unwrap();
        assert!(pq.detail.contains("ML-KEM"), "{}", pq.detail);
        assert!(pq.detail.contains("Python"), "{}", pq.detail);
        assert!(scan.footer.contains("1 Python file"), "{}", scan.footer);
        assert_eq!(scan.source_files, 1);
    }

    #[test]
    fn python_allow_tls13_minimum_and_no_tls12_is_not_flagged() {
        let root = tmp("python-good");
        fs::create_dir_all(&root).unwrap();
        write(
            &root,
            "src/safe.py",
            r#"'''ssl.PROTOCOL_TLSv1_2
maximum_version = ssl.TLSVersion.TLSv1_2
'''
import ssl
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.maximum_version = ssl.TLSVersion.TLSv1_3
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.options |= ssl.OP_NO_TLSv1_2
"#,
        );
        let scan = scan(&root).unwrap();
        assert!(
            !scan.findings.iter().any(|f| f.check == "code-python-tls"),
            "{:?}",
            scan.findings.iter().map(|f| &f.check).collect::<Vec<_>>()
        );
    }

    #[test]
    fn ruby_repo_flags_tls_pins_and_reports_runtime_and_pq_use() {
        let root = tmp("ruby");
        fs::create_dir_all(&root).unwrap();
        write(&root, "Gemfile", "ruby \"3.3.0\"\n");
        write(
            &root,
            "app/client.rb",
            r#"require "net/http"
require "openssl"
ctx = OpenSSL::SSL::SSLContext.new
ctx.max_version = OpenSSL::SSL::TLS1_2_VERSION
ctx.ssl_version = :TLSv1_2
ctx.options |= OpenSSL::SSL::OP_NO_TLSv1_3
Net::HTTP.get(URI("https://example.com"))
require "pqcrypto/ml_kem"
"#,
        );
        let scan = scan(&root).unwrap();
        let checks: Vec<_> = scan
            .findings
            .iter()
            .map(|f| (f.check.as_str(), f.status))
            .collect();
        assert!(
            checks.contains(&("code-ruby-tls", Status::NotPq)),
            "{checks:?}"
        );
        assert!(
            checks.contains(&("code-ruby-runtime", Status::Info)),
            "{checks:?}"
        );
        assert!(
            checks.contains(&("code-pq-crypto", Status::Info)),
            "{checks:?}"
        );
        let pins = scan
            .findings
            .iter()
            .find(|f| f.check == "code-ruby-tls")
            .unwrap();
        assert_eq!(pins.items.len(), 3, "{:?}", pins.items);
        let runtime = scan
            .findings
            .iter()
            .find(|f| f.check == "code-ruby-runtime")
            .unwrap();
        assert!(runtime.detail.contains("Ruby 3.3.0"), "{}", runtime.detail);
        assert!(
            runtime.detail.contains("1 outbound HTTP call site"),
            "{}",
            runtime.detail
        );
        let pq = scan
            .findings
            .iter()
            .find(|f| f.check == "code-pq-crypto")
            .unwrap();
        assert!(pq.detail.contains("ML-KEM"), "{}", pq.detail);
        assert!(pq.detail.contains("Ruby"), "{}", pq.detail);
        assert!(scan.footer.contains("1 Ruby file"), "{}", scan.footer);
        assert_eq!(scan.source_files, 1);
    }

    #[test]
    fn ruby_allow_tls13_minimum_and_block_comments_is_not_flagged() {
        let root = tmp("ruby-good");
        fs::create_dir_all(&root).unwrap();
        write(
            &root,
            "src/safe.rb",
            r#"=begin
ctx.max_version = OpenSSL::SSL::TLS1_2_VERSION
=end
ctx.max_version = OpenSSL::SSL::TLS1_3_VERSION
ctx.min_version = OpenSSL::SSL::TLS1_2_VERSION
ctx.ssl_version = :TLSv1_3
ctx.options |= OpenSSL::SSL::OP_NO_TLSv1_2
"#,
        );
        let scan = scan(&root).unwrap();
        assert!(
            !scan.findings.iter().any(|f| f.check == "code-ruby-tls"),
            "{:?}",
            scan.findings.iter().map(|f| &f.check).collect::<Vec<_>>()
        );
    }

    #[test]
    fn rust_repo_flags_tls_pins_and_reports_runtime_and_pq_use() {
        let root = tmp("rust");
        fs::create_dir_all(&root).unwrap();
        write(
            &root,
            "Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nrust-version = \"1.89\"\n",
        );
        write(
            &root,
            "src/main.rs",
            r#"use rustls::ClientConfig;
fn main() {
    let _ = rustls::ClientConfig::builder()
        .with_protocol_versions(&[
            &rustls::version::TLS12,
        ]);
    let _ = native_tls::TlsConnector::builder()
        .max_protocol_version(Some(native_tls::Protocol::Tlsv12));
    let _ = reqwest::get("https://example.com");
    let _ = ml_kem::MlKem768;
}
"#,
        );
        let scan = scan(&root).unwrap();
        let checks: Vec<_> = scan
            .findings
            .iter()
            .map(|f| (f.check.as_str(), f.status))
            .collect();
        assert!(
            checks.contains(&("code-rust-tls", Status::NotPq)),
            "{checks:?}"
        );
        assert!(
            checks.contains(&("code-rust-runtime", Status::Info)),
            "{checks:?}"
        );
        assert!(
            checks.contains(&("code-pq-crypto", Status::Info)),
            "{checks:?}"
        );
        let pins = scan
            .findings
            .iter()
            .find(|f| f.check == "code-rust-tls")
            .unwrap();
        assert_eq!(pins.items.len(), 2, "{:?}", pins.items);
        let runtime = scan
            .findings
            .iter()
            .find(|f| f.check == "code-rust-runtime")
            .unwrap();
        assert!(runtime.detail.contains("Rust 1.89"), "{}", runtime.detail);
        assert!(
            runtime.detail.contains("1 outbound HTTP call site"),
            "{}",
            runtime.detail
        );
        let pq = scan
            .findings
            .iter()
            .find(|f| f.check == "code-pq-crypto")
            .unwrap();
        assert!(pq.detail.contains("ML-KEM"), "{}", pq.detail);
        assert!(pq.detail.contains("Rust"), "{}", pq.detail);
        assert!(scan.footer.contains("1 Rust file"), "{}", scan.footer);
        assert_eq!(scan.source_files, 1);
    }

    #[test]
    fn rust_allow_tls13_and_no_tls12_is_not_flagged() {
        let root = tmp("rust-good");
        fs::create_dir_all(&root).unwrap();
        write(
            &root,
            "src/main.rs",
            r#"fn main() {
    let _ = rustls::ClientConfig::builder()
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12]);
    let _ = native_tls::TlsConnector::builder()
        .max_protocol_version(Some(native_tls::Protocol::Tlsv13));
    let _ = openssl::ssl::SslContextBuilder::set_options(SslOptions::NO_TLSV1_2);
}
"#,
        );
        let scan = scan(&root).unwrap();
        assert!(
            !scan.findings.iter().any(|f| f.check == "code-rust-tls"),
            "{:?}",
            scan.findings.iter().map(|f| &f.check).collect::<Vec<_>>()
        );
    }

    #[test]
    fn python_ruby_rust_dependency_and_test_files_are_not_scanned() {
        let root = tmp("skip-python-ruby-rust");
        fs::create_dir_all(&root).unwrap();
        write(&root, "venv/Bad.py", "ssl.PROTOCOL_TLSv1_2");
        write(&root, "src/test_bad.py", "ssl.PROTOCOL_TLSv1_2");
        write(
            &root,
            "vendor/Bad.rb",
            "ctx.max_version = OpenSSL::SSL::TLS1_2_VERSION",
        );
        write(
            &root,
            "src/foo_spec.rb",
            "ctx.max_version = OpenSSL::SSL::TLS1_2_VERSION",
        );
        write(
            &root,
            "target/Bad.rs",
            "with_protocol_versions(&[&rustls::version::TLS12])",
        );
        write(
            &root,
            "tests/Bad.rs",
            "with_protocol_versions(&[&rustls::version::TLS12])",
        );
        write(
            &root,
            "src/lib.rs",
            "#[cfg(test)]\nmod tests {\n    fn t() {\n        let _ = with_protocol_versions(&[&rustls::version::TLS12]);\n    }\n}\n",
        );
        let scan = scan(&root).unwrap();
        assert!(!scan.findings.iter().any(|f| f.check == "code-python-tls"));
        assert!(!scan.findings.iter().any(|f| f.check == "code-ruby-tls"));
        assert!(!scan.findings.iter().any(|f| f.check == "code-rust-tls"));
    }
    #[test]
    fn java_repo_flags_tls_pins_and_reports_runtime_and_pq_use() {
        let root = tmp("java");
        fs::create_dir_all(&root).unwrap();
        write(
            &root,
            "pom.xml",
            "<project><properties><java.version>21</java.version></properties></project>\n",
        );
        write(
            &root,
            "src/main/resources/application.properties",
            "jdk.tls.client.protocols=TLSv1.2\n",
        );
        write(
            &root,
            "src/main/java/App.java",
            r#"import java.net.http.HttpClient;
import java.security.KeyPairGenerator;
class App {
    void run() throws Exception {
        System.setProperty("jdk.tls.disabledAlgorithms", "TLSv1.3");
        System.setProperty("jdk.tls.namedGroups", "secp256r1");
        javax.net.ssl.SSLContext.getInstance("TLSv1.2");
        javax.net.ssl.SSLParameters p = new javax.net.ssl.SSLParameters();
        p.setProtocols(new String[]{"TLSv1.2"});
        HttpClient.newHttpClient();
        KeyPairGenerator.getInstance("ML-KEM");
    }
}
"#,
        );
        let scan = scan(&root).unwrap();
        let checks: Vec<_> = scan
            .findings
            .iter()
            .map(|f| (f.check.as_str(), f.status))
            .collect();
        assert!(
            checks.contains(&("code-java-tls", Status::NotPq)),
            "{checks:?}"
        );
        assert!(
            checks.contains(&("code-java-runtime", Status::Info)),
            "{checks:?}"
        );
        assert!(
            checks.contains(&("code-pq-crypto", Status::Info)),
            "{checks:?}"
        );
        assert!(!checks.iter().any(|(_, s)| *s == Status::Pq));
        let pins = scan
            .findings
            .iter()
            .find(|f| f.check == "code-java-tls")
            .unwrap();
        assert_eq!(pins.items.len(), 5, "{:?}", pins.items);
        assert!(
            pins.items
                .iter()
                .any(|i| i.name.ends_with("application.properties:1")),
            "{:?}",
            pins.items
        );
        assert!(pins.fix.is_some());
        let runtime = scan
            .findings
            .iter()
            .find(|f| f.check == "code-java-runtime")
            .unwrap();
        assert!(runtime.detail.contains("Java 21"), "{}", runtime.detail);
        assert!(
            runtime.detail.contains("1 outbound HTTP call site"),
            "{}",
            runtime.detail
        );
        let pq = scan
            .findings
            .iter()
            .find(|f| f.check == "code-pq-crypto")
            .unwrap();
        assert!(pq.detail.contains("ML-KEM"), "{}", pq.detail);
        assert!(pq.detail.contains("Java"), "{}", pq.detail);
        assert!(scan.footer.contains("1 Java file"), "{}", scan.footer);
        assert_eq!(scan.source_files, 1);
    }

    #[test]
    fn java_allow_tls13_and_mlkem_groups_is_not_flagged() {
        let root = tmp("java-good");
        fs::create_dir_all(&root).unwrap();
        write(
            &root,
            "src/main/resources/application.properties",
            "jdk.tls.client.protocols=TLSv1.3,TLSv1.2\njdk.tls.namedGroups=X25519MLKEM768:X25519\njdk.tls.disabledAlgorithms=TLSv1.1\n",
        );
        write(
            &root,
            "src/main/java/Safe.java",
            r#"class Safe {
    void run() throws Exception {
        // jdk.tls.client.protocols=TLSv1.2
        System.setProperty("jdk.tls.namedGroups", "x25519mlkem768,secp256r1");
        javax.net.ssl.SSLContext.getInstance("TLSv1.3");
        javax.net.ssl.SSLParameters p = new javax.net.ssl.SSLParameters();
        p.setProtocols(new String[]{"TLSv1.3", "TLSv1.2"});
    }
}
"#,
        );
        let scan = scan(&root).unwrap();
        assert!(
            !scan.findings.iter().any(|f| f.check == "code-java-tls"),
            "{:?}",
            scan.findings.iter().map(|f| &f.check).collect::<Vec<_>>()
        );
    }

    #[test]
    fn plain_javascript_node_repo_is_scanned() {
        let root = tmp("node-js");
        fs::create_dir_all(&root).unwrap();
        write(&root, "package.json", r#"{"engines":{"node":">=22"}}"#);
        write(
            &root,
            "src/server.js",
            r#"const tls = require('tls');
const opts = { maxVersion: 'TLSv1.2' };
fetch('https://example.com');
"#,
        );
        let scan = scan(&root).unwrap();
        let checks: Vec<_> = scan
            .findings
            .iter()
            .map(|f| (f.check.as_str(), f.status))
            .collect();
        assert!(
            checks.contains(&("code-node-tls", Status::NotPq)),
            "{checks:?}"
        );
        assert!(
            checks.contains(&("code-node-runtime", Status::Info)),
            "{checks:?}"
        );
        let runtime = scan
            .findings
            .iter()
            .find(|f| f.check == "code-node-runtime")
            .unwrap();
        assert!(
            runtime.detail.contains("1 outbound HTTP call site"),
            "{}",
            runtime.detail
        );
        assert!(
            scan.footer.contains("1 Node/TypeScript file"),
            "{}",
            scan.footer
        );
        assert_eq!(scan.source_files, 1);
    }
    #[test]
    fn bash_repo_flags_tls_pins_and_allows_tls13() {
        let root = tmp("bash");
        fs::create_dir_all(&root).unwrap();
        write(
            &root,
            "deploy/connect.sh",
            r#"#!/usr/bin/env bash
curl --tlsv1.2 https://example.com
curl --tls-max 1.2 https://example.com
wget --secure-protocol=TLSv1_2 https://example.com
openssl s_client -tls1_2 -connect example.com:443
curl --curves prime256v1 https://example.com
"#,
        );
        let scan = scan(&root).unwrap();
        let checks: Vec<_> = scan
            .findings
            .iter()
            .map(|f| (f.check.as_str(), f.status))
            .collect();
        assert!(
            checks.contains(&("code-bash-tls", Status::NotPq)),
            "{checks:?}"
        );
        assert!(
            checks.contains(&("code-bash-runtime", Status::Info)),
            "{checks:?}"
        );
        let pins = scan
            .findings
            .iter()
            .find(|f| f.check == "code-bash-tls")
            .unwrap();
        assert_eq!(pins.items.len(), 5, "{:?}", pins.items);
        let runtime = scan
            .findings
            .iter()
            .find(|f| f.check == "code-bash-runtime")
            .unwrap();
        assert!(
            runtime.detail.contains("5 outbound TLS CLI call site"),
            "{}",
            runtime.detail
        );
        assert!(scan.footer.contains("1 Bash file"), "{}", scan.footer);
        assert_eq!(scan.source_files, 1);

        let good = tmp("bash-good");
        fs::create_dir_all(&good).unwrap();
        write(
            &good,
            "connect.sh",
            r#"#!/usr/bin/env bash
# curl --tlsv1.2 https://example.com
curl --tlsv1.3 https://example.com
wget --secure-protocol=TLSv1_3 https://example.com
openssl s_client -tls1_3 -connect example.com:443
curl --tls-max 1.3 --curves X25519MLKEM768:X25519 https://example.com
"#,
        );
        let scan = super::scan(&good).unwrap();
        assert!(
            !scan.findings.iter().any(|f| f.check == "code-bash-tls"),
            "{:?}",
            scan.findings.iter().map(|f| &f.check).collect::<Vec<_>>()
        );
    }

    #[test]
    fn c_repo_flags_tls_pins_and_allows_tls13() {
        let root = tmp("c");
        fs::create_dir_all(&root).unwrap();
        write(
            &root,
            "src/net.c",
            r#"#include <curl/curl.h>
#include <openssl/ssl.h>
void f() {
    curl_easy_init();
    curl_easy_setopt(h, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);
    curl_easy_setopt(h, CURLOPT_SSL_EC_CURVES, "prime256v1");
    SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set1_groups_list(ctx, "P-256");
    SSL_CTX_set_options(ctx, SSL_OP_NO_TLSv1_3);
    EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
}
"#,
        );
        let scan = scan(&root).unwrap();
        let checks: Vec<_> = scan
            .findings
            .iter()
            .map(|f| (f.check.as_str(), f.status))
            .collect();
        assert!(
            checks.contains(&("code-c-tls", Status::NotPq)),
            "{checks:?}"
        );
        assert!(
            checks.contains(&("code-c-runtime", Status::Info)),
            "{checks:?}"
        );
        assert!(
            checks.contains(&("code-pq-crypto", Status::Info)),
            "{checks:?}"
        );
        let pins = scan
            .findings
            .iter()
            .find(|f| f.check == "code-c-tls")
            .unwrap();
        assert_eq!(pins.items.len(), 5, "{:?}", pins.items);
        let runtime = scan
            .findings
            .iter()
            .find(|f| f.check == "code-c-runtime")
            .unwrap();
        assert!(
            runtime.detail.contains("1 outbound TLS call site"),
            "{}",
            runtime.detail
        );
        let pq = scan
            .findings
            .iter()
            .find(|f| f.check == "code-pq-crypto")
            .unwrap();
        assert!(pq.detail.contains("ML-KEM"), "{}", pq.detail);
        assert!(pq.detail.contains("C"), "{}", pq.detail);
        assert!(scan.footer.contains("1 C file"), "{}", scan.footer);

        let good = tmp("c-good");
        fs::create_dir_all(&good).unwrap();
        write(
            &good,
            "src/safe.c",
            r#"#include <curl/curl.h>
void f() {
    curl_easy_setopt(h, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_3);
    curl_easy_setopt(h, CURLOPT_SSL_EC_CURVES, "X25519MLKEM768:X25519");
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");
    SSL_CTX_set_options(ctx, SSL_OP_NO_TLSv1_2);
    // CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2
}
"#,
        );
        let scan = super::scan(&good).unwrap();
        assert!(
            !scan.findings.iter().any(|f| f.check == "code-c-tls"),
            "{:?}",
            scan.findings.iter().map(|f| &f.check).collect::<Vec<_>>()
        );
    }

    #[test]
    fn swift_repo_flags_tls_pins_and_allows_tls13() {
        let root = tmp("swift");
        fs::create_dir_all(&root).unwrap();
        write(&root, "Podfile", "platform :ios, '18.0'\n");
        write(&root, ".swift-version", "6.0\n");
        write(
            &root,
            "Sources/App/Net.swift",
            r#"import Foundation
let config = URLSessionConfiguration.default
config.tlsMaximumSupportedProtocol = .TLSv12
let session = URLSession.shared
sec_protocol_options_set_max_tls_protocol_version(opts, .TLSv12)
// config.tlsMaximumSupportedProtocol = .TLSv12
let _ = MLKEM768()
"#,
        );
        let scan = scan(&root).unwrap();
        let checks: Vec<_> = scan
            .findings
            .iter()
            .map(|f| (f.check.as_str(), f.status))
            .collect();
        assert!(
            checks.contains(&("code-swift-tls", Status::NotPq)),
            "{checks:?}"
        );
        assert!(
            checks.contains(&("code-swift-runtime", Status::Info)),
            "{checks:?}"
        );
        let pins = scan
            .findings
            .iter()
            .find(|f| f.check == "code-swift-tls")
            .unwrap();
        assert_eq!(pins.items.len(), 2, "{:?}", pins.items);
        let runtime = scan
            .findings
            .iter()
            .find(|f| f.check == "code-swift-runtime")
            .unwrap();
        assert!(
            runtime.detail.contains("2 outbound HTTP/TLS call site"),
            "{}",
            runtime.detail
        );
        let pq = scan
            .findings
            .iter()
            .find(|f| f.check == "code-pq-crypto")
            .unwrap();
        assert!(pq.detail.contains("ML-KEM"), "{}", pq.detail);
        assert!(pq.detail.contains("Swift"), "{}", pq.detail);
        assert!(scan.footer.contains("1 Swift file"), "{}", scan.footer);

        let good = tmp("swift-good");
        fs::create_dir_all(&good).unwrap();
        write(
            &good,
            "Sources/Safe.swift",
            r#"let config = URLSessionConfiguration.default
config.tlsMaximumSupportedProtocol = .TLSv13
sec_protocol_options_set_max_tls_protocol_version(opts, .TLSv13)
// config.tlsMaximumSupportedProtocol = .TLSv12
"#,
        );
        let scan = super::scan(&good).unwrap();
        assert!(
            !scan.findings.iter().any(|f| f.check == "code-swift-tls"),
            "{:?}",
            scan.findings.iter().map(|f| &f.check).collect::<Vec<_>>()
        );
    }

    #[test]
    fn kotlin_repo_flags_tls_pins_and_allows_tls13() {
        let root = tmp("kotlin");
        fs::create_dir_all(&root).unwrap();
        write(
            &root,
            "build.gradle.kts",
            "plugins { kotlin(\"jvm\") version \"2.1.0\" }\n",
        );
        write(
            &root,
            "src/main/kotlin/App.kt",
            r#"fun run() {
    System.setProperty("jdk.tls.client.protocols", "TLSv1.2")
    javax.net.ssl.SSLContext.getInstance("TLSv1.2")
    val p = javax.net.ssl.SSLParameters()
    p.setProtocols(arrayOf("TLSv1.2"))
    val spec = ConnectionSpec.Builder().tlsVersions(TlsVersion.TLS_1_2).build()
    HttpClient.newHttpClient()
    OkHttpClient()
    KeyPairGenerator.getInstance("ML-KEM")
}
"#,
        );
        let scan = scan(&root).unwrap();
        let checks: Vec<_> = scan
            .findings
            .iter()
            .map(|f| (f.check.as_str(), f.status))
            .collect();
        assert!(
            checks.contains(&("code-kotlin-tls", Status::NotPq)),
            "{checks:?}"
        );
        assert!(
            checks.contains(&("code-kotlin-runtime", Status::Info)),
            "{checks:?}"
        );
        let pins = scan
            .findings
            .iter()
            .find(|f| f.check == "code-kotlin-tls")
            .unwrap();
        assert_eq!(pins.items.len(), 4, "{:?}", pins.items);
        let runtime = scan
            .findings
            .iter()
            .find(|f| f.check == "code-kotlin-runtime")
            .unwrap();
        assert!(
            runtime.detail.contains("2 outbound HTTP call site"),
            "{}",
            runtime.detail
        );
        assert!(scan.footer.contains("2 Kotlin files"), "{}", scan.footer);

        let good = tmp("kotlin-good");
        fs::create_dir_all(&good).unwrap();
        write(
            &good,
            "src/Safe.kt",
            r#"fun run() {
    System.setProperty("jdk.tls.client.protocols", "TLSv1.3,TLSv1.2")
    javax.net.ssl.SSLContext.getInstance("TLSv1.3")
    val p = javax.net.ssl.SSLParameters()
    p.setProtocols(arrayOf("TLSv1.3", "TLSv1.2"))
    val spec = ConnectionSpec.Builder().tlsVersions(TlsVersion.TLS_1_3, TlsVersion.TLS_1_2).build()
}
"#,
        );
        let scan = super::scan(&good).unwrap();
        assert!(
            !scan.findings.iter().any(|f| f.check == "code-kotlin-tls"),
            "{:?}",
            scan.findings.iter().map(|f| &f.check).collect::<Vec<_>>()
        );
    }

    #[test]
    fn objc_repo_flags_tls_pins_and_allows_tls13() {
        let root = tmp("objc");
        fs::create_dir_all(&root).unwrap();
        write(
            &root,
            "App/Net.m",
            r#"#import <Foundation/Foundation.h>
void run() {
    NSURLSessionConfiguration *c = [NSURLSessionConfiguration defaultSessionConfiguration];
    c.TLSMaximumSupportedProtocol = kTLSProtocol12;
    sec_protocol_options_set_max_tls_protocol_version(opts, tls_protocol_version_TLSv12);
    SSLSetProtocolVersionMax(ctx, kTLSProtocol12);
    NSURLSessionDataTask *t = [session dataTaskWithRequest:req];
    id oqs = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
}
"#,
        );
        let scan = scan(&root).unwrap();
        let checks: Vec<_> = scan
            .findings
            .iter()
            .map(|f| (f.check.as_str(), f.status))
            .collect();
        assert!(
            checks.contains(&("code-objc-tls", Status::NotPq)),
            "{checks:?}"
        );
        assert!(
            checks.contains(&("code-objc-runtime", Status::Info)),
            "{checks:?}"
        );
        let pins = scan
            .findings
            .iter()
            .find(|f| f.check == "code-objc-tls")
            .unwrap();
        assert_eq!(pins.items.len(), 3, "{:?}", pins.items);
        let runtime = scan
            .findings
            .iter()
            .find(|f| f.check == "code-objc-runtime")
            .unwrap();
        assert!(
            runtime.detail.contains("2 outbound HTTP/TLS call site"),
            "{}",
            runtime.detail
        );
        let pq = scan
            .findings
            .iter()
            .find(|f| f.check == "code-pq-crypto")
            .unwrap();
        assert!(pq.detail.contains("ML-KEM"), "{}", pq.detail);
        assert!(pq.detail.contains("Objective-C"), "{}", pq.detail);
        assert!(
            scan.footer.contains("1 Objective-C file"),
            "{}",
            scan.footer
        );

        let good = tmp("objc-good");
        fs::create_dir_all(&good).unwrap();
        write(
            &good,
            "App/Safe.m",
            r#"void run() {
    c.TLSMaximumSupportedProtocol = kTLSProtocol13;
    sec_protocol_options_set_max_tls_protocol_version(opts, tls_protocol_version_TLSv13);
    SSLSetProtocolVersionMax(ctx, kTLSProtocol13);
    // c.TLSMaximumSupportedProtocol = kTLSProtocol12;
}
"#,
        );
        let scan = super::scan(&good).unwrap();
        assert!(
            !scan.findings.iter().any(|f| f.check == "code-objc-tls"),
            "{:?}",
            scan.findings.iter().map(|f| &f.check).collect::<Vec<_>>()
        );
    }

    #[test]
    fn terraform_repo_flags_legacy_policies_and_embedded_pins() {
        let root = tmp("terraform");
        fs::create_dir_all(&root).unwrap();
        write(
            &root,
            "main.tf",
            r#"terraform {
  required_version = ">= 1.6"
}
resource "aws_lb_listener" "https" {
  ssl_policy = "ELBSecurityPolicy-2016-08"
}
resource "kubernetes_config_map" "nginx" {
  data = {
    "nginx.conf" = <<EOF
      ssl_protocols TLSv1.2;
      ssl_ecdh_curve prime256v1:secp384r1;
    EOF
  }
}
"#,
        );
        let scan = scan(&root).unwrap();
        let checks: Vec<_> = scan
            .findings
            .iter()
            .map(|f| (f.check.as_str(), f.status))
            .collect();
        assert!(
            checks.contains(&("code-terraform-tls", Status::NotPq)),
            "{checks:?}"
        );
        assert!(
            checks.contains(&("code-terraform-runtime", Status::Info)),
            "{checks:?}"
        );
        let pins = scan
            .findings
            .iter()
            .find(|f| f.check == "code-terraform-tls")
            .unwrap();
        assert_eq!(pins.items.len(), 3, "{:?}", pins.items);
        assert!(scan.footer.contains("1 Terraform file"), "{}", scan.footer);

        let good = tmp("terraform-good");
        fs::create_dir_all(&good).unwrap();
        write(
            &good,
            "main.tf",
            r#"resource "aws_lb_listener" "https" {
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"
  # ssl_policy = "ELBSecurityPolicy-2016-08"
}
resource "kubernetes_config_map" "nginx" {
  data = {
    "nginx.conf" = "ssl_protocols TLSv1.3 TLSv1.2; ssl_ecdh_curve X25519MLKEM768:X25519;"
  }
}
"#,
        );
        let scan = super::scan(&good).unwrap();
        assert!(
            !scan
                .findings
                .iter()
                .any(|f| f.check == "code-terraform-tls"),
            "{:?}",
            scan.findings.iter().map(|f| &f.check).collect::<Vec<_>>()
        );
    }

    #[test]
    fn cloudformation_template_flags_legacy_policies_and_ignores_plain_yaml() {
        let root = tmp("cfn");
        fs::create_dir_all(&root).unwrap();
        write(
            &root,
            "template.yaml",
            r#"AWSTemplateFormatVersion: '2010-09-09'
Resources:
  Listener:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      Protocol: HTTPS
      SslPolicy: ELBSecurityPolicy-2016-08
  Config:
    Type: AWS::Config::ConfigRule
    Properties:
      InputParameters:
        nginx: "ssl_protocols TLSv1.2;"
        curves: "ssl_ecdh_curve prime256v1;"
"#,
        );
        let scan = scan(&root).unwrap();
        let checks: Vec<_> = scan
            .findings
            .iter()
            .map(|f| (f.check.as_str(), f.status))
            .collect();
        assert!(
            checks.contains(&("code-cloudformation-tls", Status::NotPq)),
            "{checks:?}"
        );
        assert!(
            checks.contains(&("code-cloudformation-runtime", Status::Info)),
            "{checks:?}"
        );
        let pins = scan
            .findings
            .iter()
            .find(|f| f.check == "code-cloudformation-tls")
            .unwrap();
        assert_eq!(pins.items.len(), 3, "{:?}", pins.items);
        assert!(
            scan.footer.contains("1 CloudFormation template(s)"),
            "{}",
            scan.footer
        );

        let good = tmp("cfn-good");
        fs::create_dir_all(&good).unwrap();
        write(
            &good,
            "template.yaml",
            r#"AWSTemplateFormatVersion: '2010-09-09'
Resources:
  Listener:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      SslPolicy: ELBSecurityPolicy-TLS13-1-2-PQ-2025-09
  Config:
    Type: AWS::Config::ConfigRule
    Properties:
      InputParameters:
        nginx: "ssl_protocols TLSv1.3 TLSv1.2; ssl_ecdh_curve X25519MLKEM768:X25519;"
"#,
        );
        let scan = super::scan(&good).unwrap();
        assert!(
            !scan
                .findings
                .iter()
                .any(|f| f.check == "code-cloudformation-tls"),
            "{:?}",
            scan.findings.iter().map(|f| &f.check).collect::<Vec<_>>()
        );

        let plain = tmp("plain-yaml");
        fs::create_dir_all(&plain).unwrap();
        write(&plain, "config.yaml", "ssl_protocols: TLSv1.2\n");
        let scan = super::scan(&plain).unwrap();
        assert!(!scan
            .findings
            .iter()
            .any(|f| f.check.starts_with("code-cloudformation-")));
        assert_eq!(scan.source_files, 0);
    }
    #[test]
    fn dockerfile_and_compose_flags_env_command_pins() {
        let root = tmp("deploy-docker");
        fs::create_dir_all(&root).unwrap();
        write(
            &root,
            "Dockerfile",
            r#"FROM node:22
ENV NODE_OPTIONS="--tls-max 1.2"
ENV JAVA_TOOL_OPTIONS="-Djdk.tls.client.protocols=TLSv1.2"
ENV GODEBUG=tlsmlkem=0
RUN curl --tlsv1.2 https://example.com
"#,
        );
        write(
            &root,
            "docker-compose.yml",
            r#"services:
  app:
    image: myapp
    environment:
      NODE_OPTIONS: "--tls-max 1.2"
    command: "curl --tlsv1.2 https://example.com"
"#,
        );
        let scan = scan(&root).unwrap();
        let checks: Vec<_> = scan
            .findings
            .iter()
            .map(|f| (f.check.as_str(), f.status))
            .collect();
        assert!(
            checks.contains(&("code-deploy-tls", Status::NotPq)),
            "{checks:?}"
        );
        assert!(
            checks.contains(&("code-deploy-runtime", Status::Info)),
            "{checks:?}"
        );
        let pins = scan
            .findings
            .iter()
            .find(|f| f.check == "code-deploy-tls")
            .unwrap();
        assert_eq!(pins.items.len(), 6, "{:?}", pins.items);
        assert!(
            pins.items.iter().any(|i| i.name == "Dockerfile:2"),
            "{:?}",
            pins.items
        );
        assert!(
            pins.items.iter().any(|i| i.name == "docker-compose.yml:5"),
            "{:?}",
            pins.items
        );
        assert!(
            scan.footer.contains("2 deployment config files"),
            "{}",
            scan.footer
        );
        assert_eq!(scan.source_files, 2);

        let good = tmp("deploy-docker-good");
        fs::create_dir_all(&good).unwrap();
        write(
            &good,
            "Dockerfile",
            r#"FROM node:22
ENV NODE_OPTIONS="--tls-max 1.3"
ENV JAVA_TOOL_OPTIONS="-Djdk.tls.client.protocols=TLSv1.3,TLSv1.2"
ENV GODEBUG=tlsmlkem=1
RUN curl --tlsv1.3 https://example.com
"#,
        );
        write(
            &good,
            "compose.yaml",
            r#"services:
  app:
    environment:
      NODE_OPTIONS: "--tls-max 1.3"
    command: "curl --tlsv1.3 https://example.com"
"#,
        );
        let scan = super::scan(&good).unwrap();
        assert!(
            !scan.findings.iter().any(|f| f.check == "code-deploy-tls"),
            "{:?}",
            scan.findings.iter().map(|f| &f.check).collect::<Vec<_>>()
        );
    }

    #[test]
    fn kubernetes_and_helm_config_flags_pins_and_allows_tls13() {
        let root = tmp("deploy-k8s");
        fs::create_dir_all(&root).unwrap();
        write(
            &root,
            "k8s/deployment.yaml",
            r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: app
spec:
  template:
    spec:
      containers:
        - name: app
          image: app:latest
          env:
            - name: NODE_OPTIONS
              value: "--tls-max 1.2"
            - name: JAVA_TOOL_OPTIONS
              value: "-Djdk.tls.client.protocols=TLSv1.2"
"#,
        );
        write(
            &root,
            "helm/values.yaml",
            "ingress:\n  sslProtocols: \"TLSv1.2\"\n",
        );
        let scan = scan(&root).unwrap();
        let pins = scan
            .findings
            .iter()
            .find(|f| f.check == "code-deploy-tls")
            .unwrap();
        assert_eq!(pins.status, Status::NotPq);
        assert_eq!(pins.items.len(), 3, "{:?}", pins.items);
        assert!(
            pins.items
                .iter()
                .any(|i| i.name == "k8s/deployment.yaml:13"),
            "{:?}",
            pins.items
        );
        assert!(
            pins.items.iter().any(|i| i.name == "helm/values.yaml:2"),
            "{:?}",
            pins.items
        );
        assert!(
            scan.footer.contains("2 deployment config files"),
            "{}",
            scan.footer
        );

        let good = tmp("deploy-k8s-good");
        fs::create_dir_all(&good).unwrap();
        write(
            &good,
            "k8s/safe.yaml",
            r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: app
spec:
  template:
    spec:
      containers:
        - name: app
          env:
            - name: NODE_OPTIONS
              value: "--tls-max 1.3"
            - name: JAVA_TOOL_OPTIONS
              value: "-Djdk.tls.client.protocols=TLSv1.3,TLSv1.2"
"#,
        );
        write(
            &good,
            "helm/values.yaml",
            "ingress:\n  sslProtocols: \"TLSv1.3 TLSv1.2\"\n  sslEcdhCurve: \"X25519MLKEM768:X25519\"\n",
        );
        let scan = super::scan(&good).unwrap();
        assert!(
            !scan.findings.iter().any(|f| f.check == "code-deploy-tls"),
            "{:?}",
            scan.findings.iter().map(|f| &f.check).collect::<Vec<_>>()
        );
    }
    #[test]
    fn server_config_files_flag_nginx_apache_haproxy_pins_and_allow_tls13() {
        let root = tmp("server-config");
        fs::create_dir_all(&root).unwrap();
        write(
            &root,
            "nginx/nginx.conf",
            "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
        );
        write(
            &root,
            "apache/httpd.conf",
            "SSLProtocol TLSv1.2\nSSLOpenSSLConfCmd Curves prime256v1\n",
        );
        write(
            &root,
            "haproxy/haproxy.cfg",
            "bind :443 ssl crt /etc/ssl/x ssl-max-ver TLSv1.2\nbind :8443 ssl crt /etc/ssl/x force-tlsv12\n",
        );
        let scan = scan(&root).unwrap();
        let pins = scan
            .findings
            .iter()
            .find(|f| f.check == "code-deploy-tls")
            .unwrap();
        assert_eq!(pins.status, Status::NotPq);
        assert_eq!(pins.items.len(), 6, "{:?}", pins.items);
        for expected in [
            "nginx/nginx.conf:2",
            "nginx/nginx.conf:3",
            "apache/httpd.conf:1",
            "apache/httpd.conf:2",
            "haproxy/haproxy.cfg:1",
            "haproxy/haproxy.cfg:2",
        ] {
            assert!(
                pins.items.iter().any(|i| i.name == expected),
                "{expected} in {:?}",
                pins.items
            );
        }
        assert!(
            scan.footer.contains("3 deployment config files"),
            "{}",
            scan.footer
        );

        let good = tmp("server-config-good");
        fs::create_dir_all(&good).unwrap();
        write(
            &good,
            "nginx/nginx.conf",
            "server {\n  ssl_protocols TLSv1.3 TLSv1.2;\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n}\n",
        );
        write(
            &good,
            "apache/httpd.conf",
            "SSLProtocol all -SSLv3\nSSLOpenSSLConfCmd Curves X25519MLKEM768:X25519\n",
        );
        write(
            &good,
            "haproxy/haproxy.cfg",
            "bind :443 ssl crt /etc/ssl/x ssl-max-ver TLSv1.3\nbind :8443 ssl crt /etc/ssl/x force-tlsv13\n",
        );
        let scan = super::scan(&good).unwrap();
        assert!(
            !scan.findings.iter().any(|f| f.check == "code-deploy-tls"),
            "{:?}",
            scan.findings.iter().map(|f| &f.check).collect::<Vec<_>>()
        );
    }

    #[test]
    fn ingress_annotations_flag_protocols_and_curves() {
        let root = tmp("ingress-annotations");
        fs::create_dir_all(&root).unwrap();
        write(
            &root,
            "k8s/ingress.yaml",
            r#"apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: app
  annotations:
    nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1.2"
    nginx.ingress.kubernetes.io/ssl-ecdh-curve: "prime256v1"
spec:
  rules: []
"#,
        );
        let scan = scan(&root).unwrap();
        let pins = scan
            .findings
            .iter()
            .find(|f| f.check == "code-deploy-tls")
            .unwrap();
        assert_eq!(pins.status, Status::NotPq);
        assert_eq!(pins.items.len(), 2, "{:?}", pins.items);
        assert!(
            pins.items.iter().any(|i| i.name == "k8s/ingress.yaml:6"),
            "{:?}",
            pins.items
        );
        assert!(
            pins.items.iter().any(|i| i.name == "k8s/ingress.yaml:7"),
            "{:?}",
            pins.items
        );

        let good = tmp("ingress-annotations-good");
        fs::create_dir_all(&good).unwrap();
        write(
            &good,
            "k8s/ingress.yaml",
            r#"apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: app
  annotations:
    nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1.3 TLSv1.2"
    nginx.ingress.kubernetes.io/ssl-ecdh-curve: "X25519MLKEM768:X25519"
spec:
  rules: []
"#,
        );
        let scan = super::scan(&good).unwrap();
        assert!(
            !scan.findings.iter().any(|f| f.check == "code-deploy-tls"),
            "{:?}",
            scan.findings.iter().map(|f| &f.check).collect::<Vec<_>>()
        );
    }
}
