//! `pq-doctor code`: the PHP/Laravel, Node/TypeScript and Go source scanner,
//! its JSON envelope, SARIF output, `--plan` and `--strict`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const SCHEMA: &str = include_str!("../docs/reference/report.schema.json");

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pq-doctor"));
    c.env("NO_COLOR", "1");
    c
}

fn tmp(name: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("pq-doctor-code-it-{}-{n}", std::process::id()));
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

fn laravel_fixture() -> PathBuf {
    let root = tmp("repo");
    fs::create_dir_all(&root).unwrap();
    write(
        &root,
        "composer.json",
        r#"{"require":{"php":"^8.3","laravel/framework":"^13.0","paragonie/pqcrypto_compat":"^0.4"}}"#,
    );
    write(
        &root,
        "composer.lock",
        r#"{"packages":[{"name":"laravel/framework","version":"v13.46.0"},{"name":"paragonie/pqcrypto_compat","version":"v0.4.0"}],"packages-dev":[]}"#,
    );
    write(
        &root,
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
        &root,
        "app/Services/Signer.php",
        r#"<?php
$signature = Compat::mldsa65_sign($key, $payload);
Http::get('https://example.com');
"#,
    );
    write(
        &root,
        "vendor/Ignore.php",
        "<?php stream_context_create(['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT]]);",
    );
    root
}

fn validate(args: &[&str]) -> serde_json::Value {
    let out = bin().args(args).output().unwrap();
    assert!(
        matches!(out.status.code(), Some(0 | 2 | 3)),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let schema: serde_json::Value = serde_json::from_str(SCHEMA).unwrap();
    let validator = jsonschema::draft202012::new(&schema).unwrap();
    let errors: Vec<String> = validator
        .iter_errors(&v)
        .map(|e| format!("{e} at {}", e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{args:?}:\n{}", errors.join("\n"));
    v
}

#[test]
fn code_laravel_fixture_matches_the_schema() {
    let root = laravel_fixture();
    let v = validate(&["code", root.to_str().unwrap(), "--json"]);
    assert_eq!(v["scope"], "code");
    let checks: Vec<(&str, &str)> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["check"].as_str().unwrap(), f["status"].as_str().unwrap()))
        .collect();
    assert!(checks.contains(&("code-pq-crypto", "info")), "{checks:?}");
    assert!(
        checks.contains(&("code-laravel-db", "not_pq")),
        "{checks:?}"
    );
    assert!(checks.contains(&("code-php-runtime", "info")), "{checks:?}");
    // vendor/ is skipped: no PHP TLS pin from it, and prefer is the only red row.
    assert!(!checks.contains(&("code-php-tls", "not_pq")), "{checks:?}");
    assert_eq!(
        checks.iter().filter(|(_, s)| *s == "not_pq").count(),
        1,
        "{checks:?}"
    );
    assert!(checks.iter().all(|(_, s)| *s != "unknown"), "{checks:?}");
}

#[test]
fn code_pin_fails_strict_and_sarif_has_a_result() {
    let root = tmp("pinned");
    fs::create_dir_all(&root).unwrap();
    write(
        &root,
        "app/Legacy.php",
        "<?php\n$ctx = ['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT]];\n",
    );
    let out = bin()
        .args(["code", root.to_str().unwrap(), "--strict", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let out = bin()
        .args(["code", root.to_str().unwrap(), "--format", "sarif"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let sarif: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    let hit = results
        .iter()
        .find(|r| r["ruleId"] == "code-php-tls")
        .unwrap();
    let loc = &hit["locations"][0]["physicalLocation"];
    assert_eq!(loc["artifactLocation"]["uri"], "app/Legacy.php");
    assert_eq!(loc["region"]["startLine"], 2);
}

#[test]
fn code_diff_prints_without_writing_and_write_applies_fix() {
    let root = laravel_fixture();
    let db = root.join("config/database.php");
    let before = fs::read_to_string(&db).unwrap();

    let out = bin()
        .args(["code", root.to_str().unwrap(), "--diff"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let diff = String::from_utf8_lossy(&out.stdout);
    assert!(diff.contains("--- a/config/database.php"), "{diff}");
    assert!(
        diff.contains("-        'sslmode' => env('DB_SSLMODE', 'prefer'),"),
        "{diff}"
    );
    assert!(
        diff.contains("+        'sslmode' => env('DB_SSLMODE', 'verify-full'),"),
        "{diff}"
    );
    // The explanation goes to stderr, so stdout stays a plain patch.
    let notes = String::from_utf8_lossy(&out.stderr);
    assert!(notes.contains("Safe fix (1):"), "{notes}");
    assert!(notes.contains("Why:"), "{notes}");
    assert!(notes.contains("falls back to plaintext"), "{notes}");
    assert!(notes.contains("Before applying:"), "{notes}");
    assert!(notes.contains("sslrootcert"), "{notes}");
    assert!(notes.contains("default connection is 'mysql'"), "{notes}");
    assert!(notes.contains("DB_CONNECTION=pgsql"), "{notes}");
    assert!(notes.contains("git apply"), "{notes}");
    assert!(
        !diff.contains("Why:"),
        "notes must not pollute stdout: {diff}"
    );
    assert!(
        !diff.contains("Before applying:"),
        "notes must not pollute stdout: {diff}"
    );
    assert!(
        diff.contains(" 'driver' => 'pgsql',"),
        "context lines make the patch apply with plain git apply: {diff}"
    );
    for line in diff.lines() {
        assert!(
            line.starts_with("--- ")
                || line.starts_with("+++ ")
                || line.starts_with("@@ ")
                || line.starts_with(' ')
                || line.starts_with('-')
                || line.starts_with('+'),
            "unexpected line in patch: {line:?}"
        );
    }
    let patch = root.join("fix.patch");
    let out = bin()
        .args([
            "code",
            root.to_str().unwrap(),
            "--diff",
            "-o",
            patch.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read_to_string(&patch).unwrap(), diff);
    let saved_notes = String::from_utf8_lossy(&out.stderr);
    assert!(saved_notes.contains("Before applying:"), "{saved_notes}");
    assert!(saved_notes.contains("Wrote"), "{saved_notes}");
    let out = bin()
        .args([
            "code",
            root.to_str().unwrap(),
            "--diff",
            "--color",
            "always",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let colored = String::from_utf8_lossy(&out.stdout);
    assert!(colored.contains("\x1b[31m-"), "{colored}");
    assert!(colored.contains("\x1b[32m+"), "{colored}");
    assert!(colored.contains("\x1b[36m@@"), "{colored}");
    let colored_notes = String::from_utf8_lossy(&out.stderr);
    assert!(colored_notes.contains("\x1b[1m"), "{colored_notes}");
    assert!(colored_notes.contains("\n\n  "), "{colored_notes}");
    assert_eq!(
        fs::read_to_string(&db).unwrap(),
        before,
        "--diff must not write"
    );

    let out = bin()
        .args(["code", root.to_str().unwrap(), "--write", "--json"])
        .output()
        .unwrap();
    let write_notes = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{}", write_notes);
    assert!(write_notes.contains("Before applying:"), "{write_notes}");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let db_row = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "code-laravel-db")
        .unwrap();
    assert!(
        db_row["detail"].as_str().unwrap().contains("verify-full"),
        "{db_row}"
    );
    let after = fs::read_to_string(&db).unwrap();
    assert!(
        after.contains("env('DB_SSLMODE', 'verify-full')"),
        "{after}"
    );

    // --diff cannot be combined with --json.
    let out = bin()
        .args(["code", root.to_str().unwrap(), "--diff", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn code_finds_the_repository_root_from_a_subdirectory() {
    let root = laravel_fixture();
    let sub = root.join("app");
    let out = bin()
        .args(["code", sub.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let checks: Vec<&str> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["check"].as_str().unwrap())
        .collect();
    assert!(checks.contains(&"code-laravel-db"), "{checks:?}");
    assert!(checks.contains(&"code-php-runtime"), "{checks:?}");
}

#[test]
fn audit_no_host_combines_code_and_targets() {
    let root = laravel_fixture();
    let out = bin()
        .args([
            "audit",
            root.to_str().unwrap(),
            "--no-host",
            "--json",
            "--target",
            "foo://bad",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let schema: serde_json::Value = serde_json::from_str(SCHEMA).unwrap();
    let validator = jsonschema::draft202012::new(&schema).unwrap();
    let errors: Vec<String> = validator
        .iter_errors(&v)
        .map(|e| format!("{e} at {}", e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    assert_eq!(v["scope"], "audit");
    assert_eq!(v["asset"], root.file_name().unwrap().to_str().unwrap());
    let layers: Vec<&str> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["layer"].as_str().unwrap())
        .collect();
    assert!(
        layers.contains(&"Database TLS config (PostgreSQL)"),
        "{layers:?}"
    );
    assert!(layers.contains(&"foo://bad"), "{layers:?}");
}

#[test]
fn audit_plan_describes_host_code_and_targets() {
    let root = laravel_fixture();
    let out = bin()
        .args([
            "audit",
            root.to_str().unwrap(),
            "--plan",
            "--json",
            "--target",
            "https://example.com",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(plan["command"], "audit");
    assert!(plan["outbound"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x.as_str().unwrap().contains("https://example.com")));
}

#[test]
fn code_plan_lists_the_path_and_nothing_else() {
    let root = laravel_fixture();
    let out = bin()
        .args(["code", root.to_str().unwrap(), "--plan", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(plan["command"], "code");
    assert!(
        plan["reads"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p.as_str() == Some(root.to_str().unwrap())),
        "{plan}"
    );
    assert_eq!(plan["outbound"], serde_json::json!(["none"]));
}

fn node_fixture() -> PathBuf {
    let root = tmp("node-repo");
    fs::create_dir_all(root.join("src")).unwrap();
    write(
        &root,
        "package.json",
        r#"{"engines":{"node":">=22"},"dependencies":{"@noble/post-quantum":"^0.4.0"}}"#,
    );
    write(
        &root,
        "src/client.ts",
        r#"import tls from 'node:tls';
const opts = { maxVersion: 'TLSv1.2' };
await fetch('https://example.com');
const key = crypto.generateKeyPairSync('ml-kem-768');
"#,
    );
    root
}

fn go_fixture() -> PathBuf {
    let root = tmp("go-repo");
    fs::create_dir_all(root.join("cmd")).unwrap();
    write(&root, "go.mod", "module example.com/app\n\ngo 1.24.0\n");
    write(
        &root,
        "main.go",
        r#"package main

import "net/http"

func main() {
    _ = http.Client{}
}
"#,
    );
    root
}

#[test]
fn code_node_fixture_matches_schema_and_sarif() {
    let root = node_fixture();
    let v = validate(&["code", root.to_str().unwrap(), "--json"]);
    assert_eq!(v["scope"], "code");
    assert_eq!(v["summary"]["node"]["scanned"], 1, "{v}");
    assert_eq!(v["summary"]["node"]["browser_excluded"], 0, "{v}");
    let checks: Vec<(&str, &str)> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["check"].as_str().unwrap(), f["status"].as_str().unwrap()))
        .collect();
    assert!(checks.contains(&("code-node-tls", "not_pq")), "{checks:?}");
    assert!(
        checks.contains(&("code-node-runtime", "info")),
        "{checks:?}"
    );
    assert!(checks.contains(&("code-pq-crypto", "info")), "{checks:?}");
    assert!(!checks.iter().any(|(c, _)| c.starts_with("code-php-")));

    // Root detection walks up from src/ to package.json.
    let sub = root.join("src");
    let v = validate(&["code", sub.to_str().unwrap(), "--json"]);
    assert_eq!(v["scope"], "code");
    assert!(
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["check"] == "code-node-tls"),
        "{v}"
    );

    let out = bin()
        .args(["code", root.to_str().unwrap(), "--strict", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    let out = bin()
        .args(["code", root.to_str().unwrap(), "--format", "sarif"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let sarif: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let hit = sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["ruleId"] == "code-node-tls")
        .unwrap();
    let loc = &hit["locations"][0]["physicalLocation"];
    assert_eq!(loc["artifactLocation"]["uri"], "src/client.ts");
    assert_eq!(loc["region"]["startLine"], 2);
}

#[test]
fn code_go_fixture_schema_and_audit_auto_detection() {
    let root = go_fixture();
    let v = validate(&["code", root.to_str().unwrap(), "--json"]);
    let checks: Vec<&str> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["check"].as_str().unwrap())
        .collect();
    assert!(checks.contains(&"code-go-runtime"), "{checks:?}");
    assert!(!checks.iter().any(|c| c.starts_with("code-php-")));

    // `audit --no-host` includes the Go source scan, not only PHP.
    let v = validate(&["audit", root.to_str().unwrap(), "--no-host", "--json"]);
    assert_eq!(v["scope"], "audit");
    assert_eq!(v["asset"], root.file_name().unwrap().to_str().unwrap());
    let checks: Vec<&str> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["check"].as_str().unwrap())
        .collect();
    assert!(checks.contains(&"code-go-runtime"), "{checks:?}");

    // Root detection walks up from cmd/ to go.mod.
    let sub = root.join("cmd");
    let v = validate(&["code", sub.to_str().unwrap(), "--json"]);
    assert!(
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["check"] == "code-go-runtime"),
        "{v}"
    );
}

fn python_ruby_rust_fixture() -> PathBuf {
    let root = tmp("polyglot");
    fs::create_dir_all(root.join("app")).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    write(
        &root,
        "pyproject.toml",
        "[project]\nrequires-python = \">=3.12\"\n",
    );
    write(&root, "Gemfile", "ruby \"3.3.0\"\n");
    write(
        &root,
        "Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nrust-version = \"1.89\"\n",
    );
    write(
        &root,
        "app/client.py",
        "import ssl\nctx.maximum_version = ssl.TLSVersion.TLSv1_2\nimport requests\n",
    );
    write(
        &root,
        "app/client.rb",
        "ctx = OpenSSL::SSL::SSLContext.new\nctx.max_version = OpenSSL::SSL::TLS1_2_VERSION\nNet::HTTP.get(URI(\"https://example.com\"))\n",
    );
    write(
        &root,
        "src/main.rs",
        "fn main() {\n    let _ = rustls::ClientConfig::builder().with_protocol_versions(&[&rustls::version::TLS12]);\n    let _ = reqwest::get(\"https://example.com\");\n}\n",
    );
    root
}

#[test]
fn code_python_ruby_rust_fixture_matches_schema_and_strict() {
    let root = python_ruby_rust_fixture();
    let v = validate(&["code", root.to_str().unwrap(), "--json"]);
    assert_eq!(v["scope"], "code");
    let checks: Vec<(&str, &str)> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["check"].as_str().unwrap(), f["status"].as_str().unwrap()))
        .collect();
    for check in ["code-python-tls", "code-ruby-tls", "code-rust-tls"] {
        assert!(checks.contains(&(check, "not_pq")), "{checks:?}");
    }
    for check in [
        "code-python-runtime",
        "code-ruby-runtime",
        "code-rust-runtime",
    ] {
        assert!(checks.contains(&(check, "info")), "{checks:?}");
    }

    let out = bin()
        .args(["code", root.to_str().unwrap(), "--strict", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    let out = bin()
        .args(["code", root.to_str().unwrap(), "--format", "sarif"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let sarif: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    for (check, file) in [
        ("code-python-tls", "app/client.py"),
        ("code-ruby-tls", "app/client.rb"),
        ("code-rust-tls", "src/main.rs"),
    ] {
        let hit = results.iter().find(|r| r["ruleId"] == check).unwrap();
        assert_eq!(
            hit["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            file
        );
    }

    // `audit --no-host` includes all supported stacks.
    let v = validate(&["audit", root.to_str().unwrap(), "--no-host", "--json"]);
    assert_eq!(v["scope"], "audit");
    let checks: Vec<&str> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["check"].as_str().unwrap())
        .collect();
    assert!(checks.contains(&"code-python-tls"), "{checks:?}");
    assert!(checks.contains(&"code-ruby-tls"), "{checks:?}");
    assert!(checks.contains(&"code-rust-tls"), "{checks:?}");
}

fn java_fixture() -> PathBuf {
    let root = tmp("java-repo");
    fs::create_dir_all(root.join("src/main/java")).unwrap();
    write(
        &root,
        "pom.xml",
        "<project><properties><java.version>21</java.version></properties></project>\n",
    );
    write(
        &root,
        "src/main/java/App.java",
        r#"import java.net.http.HttpClient;
class App {
    void run() {
        System.setProperty("jdk.tls.client.protocols", "TLSv1.2");
        HttpClient.newHttpClient();
    }
}
"#,
    );
    root
}

#[test]
fn code_java_fixture_matches_schema_and_strict() {
    let root = java_fixture();
    let v = validate(&["code", root.to_str().unwrap(), "--json"]);
    assert_eq!(v["scope"], "code");
    let checks: Vec<(&str, &str)> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["check"].as_str().unwrap(), f["status"].as_str().unwrap()))
        .collect();
    assert!(checks.contains(&("code-java-tls", "not_pq")), "{checks:?}");
    assert!(
        checks.contains(&("code-java-runtime", "info")),
        "{checks:?}"
    );

    // Root detection walks up from src/main/java to pom.xml.
    let sub = root.join("src/main/java");
    let v = validate(&["code", sub.to_str().unwrap(), "--json"]);
    assert!(
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["check"] == "code-java-tls"),
        "{v}"
    );

    let out = bin()
        .args(["code", root.to_str().unwrap(), "--strict", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    let out = bin()
        .args(["code", root.to_str().unwrap(), "--format", "sarif"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let sarif: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let hit = sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["ruleId"] == "code-java-tls")
        .unwrap();
    let loc = &hit["locations"][0]["physicalLocation"];
    assert_eq!(loc["artifactLocation"]["uri"], "src/main/java/App.java");
    assert_eq!(loc["region"]["startLine"], 4);

    let v = validate(&["audit", root.to_str().unwrap(), "--no-host", "--json"]);
    assert!(
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["check"] == "code-java-tls"),
        "{v}"
    );
}

fn extra_stacks_fixture() -> PathBuf {
    let root = tmp("extra-stacks");
    fs::create_dir_all(&root).unwrap();
    write(
        &root,
        "main.tf",
        "resource \"aws_lb_listener\" \"https\" {\n  ssl_policy = \"ELBSecurityPolicy-2016-08\"\n}\n",
    );
    write(
        &root,
        "template.yaml",
        "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  Listener:\n    Type: AWS::ElasticLoadBalancingV2::Listener\n    Properties:\n      SslPolicy: ELBSecurityPolicy-2016-08\n",
    );
    write(&root, "deploy.sh", "curl --tlsv1.2 https://example.com\n");
    write(
        &root,
        "net.c",
        "void f() { curl_easy_setopt(h, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2); }\n",
    );
    write(
        &root,
        "App.swift",
        "let c = URLSessionConfiguration.default\nc.tlsMaximumSupportedProtocol = .TLSv12\n",
    );
    write(
        &root,
        "App.kt",
        "fun f() { System.setProperty(\"jdk.tls.client.protocols\", \"TLSv1.2\") }\n",
    );
    write(
        &root,
        "Net.m",
        "void f() { c.TLSMaximumSupportedProtocol = kTLSProtocol12; }\n",
    );
    write(
        &root,
        "Dockerfile",
        "FROM node:22\nENV NODE_OPTIONS=\"--tls-max 1.2\"\n",
    );
    fs::create_dir_all(root.join("deploy")).unwrap();
    write(
        &root,
        "deploy/k8s.yaml",
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg\ndata:\n  ssl_protocols: \"TLSv1.2\"\n",
    );
    root
}

#[test]
fn code_extra_stacks_fixture_matches_schema_and_sarif() {
    let root = extra_stacks_fixture();
    let v = validate(&["code", root.to_str().unwrap(), "--json"]);
    assert_eq!(v["scope"], "code");
    let checks: Vec<(&str, &str)> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["check"].as_str().unwrap(), f["status"].as_str().unwrap()))
        .collect();
    for check in [
        "code-bash-tls",
        "code-c-tls",
        "code-swift-tls",
        "code-kotlin-tls",
        "code-objc-tls",
        "code-terraform-tls",
        "code-cloudformation-tls",
        "code-deploy-tls",
    ] {
        assert!(checks.contains(&(check, "not_pq")), "{checks:?}");
    }

    let out = bin()
        .args(["code", root.to_str().unwrap(), "--strict", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    let out = bin()
        .args(["code", root.to_str().unwrap(), "--format", "sarif"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let sarif: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    for (check, file, line) in [
        ("code-bash-tls", "deploy.sh", 1),
        ("code-terraform-tls", "main.tf", 2),
        ("code-cloudformation-tls", "template.yaml", 6),
        ("code-deploy-tls", "Dockerfile", 2),
    ] {
        let hit = results.iter().find(|r| r["ruleId"] == check).unwrap();
        let loc = &hit["locations"][0]["physicalLocation"];
        assert_eq!(loc["artifactLocation"]["uri"], file);
        assert_eq!(loc["region"]["startLine"], line);
    }

    let v = validate(&["audit", root.to_str().unwrap(), "--no-host", "--json"]);
    assert!(
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["check"] == "code-cloudformation-tls"),
        "{v}"
    );
    assert!(
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["check"] == "code-deploy-tls"),
        "{v}"
    );
}

#[test]
fn code_inventories_application_public_key_crypto_use() {
    let root = tmp("crypto-app");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("app")).unwrap();
    write(&root, "package.json", r#"{"name":"app"}"#);
    write(
        &root,
        "src/auth.ts",
        r#"import jwt from 'jsonwebtoken';
// crypto.generateKeyPairSync('rsa');
const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const token = jwt.sign(payload, privateKey, { algorithm: 'RS256' });
"#,
    );
    write(
        &root,
        "app/Signer.php",
        "<?php\n$key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC]);\nopenssl_sign($data, $sig, $key);\n",
    );
    write(
        &root,
        "main.tf",
        "resource \"tls_private_key\" \"app\" {\n  algorithm = \"RSA\"\n}\n",
    );

    let v = validate(&["code", root.to_str().unwrap(), "--json"]);
    let row = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "code-crypto-inventory")
        .expect("crypto inventory row");
    assert_eq!(row["status"], "not_pq", "{row}");
    let detail = row["detail"].as_str().unwrap();
    assert!(detail.contains("RSA"), "{detail}");
    assert!(detail.contains("JWT signing algorithm"), "{detail}");
    assert!(detail.contains("EC"), "{detail}");
    assert!(detail.contains("Source inventory only"), "{detail}");
    let items: Vec<&str> = row["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["detail"].as_str().unwrap())
        .collect();
    assert_eq!(items.len(), 5, "{items:?}");
    assert!(items.iter().any(|d| d.contains("JWT signing algorithm")));
    assert!(items.iter().any(|d| d.contains("tls_private_key")));
    assert!(items
        .iter()
        .any(|d| d.contains("ECDSA/EC") || d.contains("EC key generation")));
    // The commented-out call must not be counted.
    assert!(
        row["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["name"] != "src/auth.ts:2"),
        "{row}"
    );
    assert!(row["fix"]["steps"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["text"].as_str().unwrap().contains("ML-DSA")));

    let out = bin()
        .args(["code", root.to_str().unwrap(), "--strict", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    // With a post-quantum library present, the row becomes partly ready.
    write(
        &root,
        "package.json",
        r#"{"name":"app","dependencies":{"@noble/post-quantum":"^0.4.0"}}"#,
    );
    let v = validate(&["code", root.to_str().unwrap(), "--json"]);
    let row = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "code-crypto-inventory")
        .unwrap();
    assert_eq!(row["status"], "partial", "{row}");
}

#[test]
fn code_deep_inspects_deployment_images_browser_tooling_and_crypto_maps() {
    let root = tmp("deep-repo");
    fs::create_dir_all(root.join("config")).unwrap();
    fs::create_dir_all(root.join("resources/js")).unwrap();
    fs::create_dir_all(root.join("scripts")).unwrap();
    fs::create_dir_all(root.join("app")).unwrap();
    fs::create_dir_all(root.join("docker/8.3")).unwrap();
    write(
        &root,
        "package.json",
        r#"{"engines":{"node":">=22.0.0"},"scripts":{"build":"vite build"},"devDependencies":{"react":"^19","vite":"^7"}}"#,
    );
    write(
        &root,
        "config/database.php",
        "<?php\nreturn [\n  'default' => env('DB_CONNECTION', 'mysql'),\n  'connections' => ['pgsql' => [\n    'driver' => 'pgsql',\n    'sslmode' => env('DB_SSLMODE', 'prefer'),\n  ]],\n];\n",
    );
    write(
        &root,
        "Dockerfile",
        "FROM node:22-bookworm AS public\nRUN yarn build\nFROM php:8.3-fpm AS backend\nRUN docker-php-ext-install pdo pdo_pgsql\n",
    );
    write(&root, "docker/8.3/Dockerfile", "FROM ubuntu:22.04\n");
    write(
        &root,
        "docker-compose.yml",
        "services:\n  db:\n    image: pgvector/pgvector:pg16\n  redis:\n    image: redis:alpine\n  mail:\n    image: axllent/mailpit:latest\n",
    );
    write(
        &root,
        "resources/js/App.tsx",
        "import React from 'react';\nfetch('/api/items');\n",
    );
    write(
        &root,
        "scripts/check.py",
        "import requests\nrequests.get('https://example.com')\n",
    );
    write(
        &root,
        "scripts/wait.sh",
        "curl --tlsv1.2 https://example.com\n",
    );
    write(&root, "vite.config.ts", "export default {};\n");
    write(
        &root,
        "app/Jwt.php",
        "<?php\n/**\n * Access tokens are RS256 JWTs.\n */\n$description = 'Generate the RS256 key pair for MCP OAuth access tokens';\n$header = ['alg' => 'RS256'];\n$signature = '';\nopenssl_sign($input, $signature, $private, OPENSSL_ALGO_SHA256);\n$ec = ['P-256' => 'ES256'];\n$ed = ['Ed25519' => 'EdDSA'];\n",
    );

    let v = validate(&["code", root.to_str().unwrap(), "--json"]);
    let checks: Vec<(&str, &str)> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["check"].as_str().unwrap(), f["status"].as_str().unwrap()))
        .collect();
    assert!(
        !checks.iter().any(|(c, _)| *c == "code-node-runtime"),
        "{checks:?}"
    );
    assert!(
        !checks.iter().any(|(c, _)| *c == "code-python-runtime"),
        "{checks:?}"
    );
    assert!(
        !checks.iter().any(|(c, _)| *c == "code-bash-runtime"),
        "{checks:?}"
    );
    assert!(checks.iter().all(|(_, s)| *s != "unknown"), "{checks:?}");

    let crypto = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "code-crypto-inventory")
        .unwrap();
    let crypto_items = crypto["items"].as_array().unwrap();
    assert_eq!(crypto_items.len(), 4, "{crypto}");
    assert!(
        crypto_items.iter().all(|i| i["name"] != "app/Jwt.php:3"
            && i["name"] != "app/Jwt.php:4"
            && i["name"] != "app/Jwt.php:5"),
        "{crypto_items:?}"
    );
    assert!(crypto["detail"].as_str().unwrap().contains("ECDSA"));
    assert!(crypto["detail"].as_str().unwrap().contains("EdDSA"));

    let deploy = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "code-deploy-runtime")
        .unwrap();
    assert_eq!(deploy["status"], "info", "{deploy}");
    let detail = deploy["detail"].as_str().unwrap();
    assert!(
        detail.contains("legacy/tooling deployment file ignored"),
        "{detail}"
    );
    assert!(detail.contains("Verify the built image"), "{detail}");
    let deploy_items = deploy["items"].as_array().unwrap();
    let all_items = deploy_items
        .iter()
        .map(|i| format!("{} {}", i["name"], i["detail"]))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(all_items.contains("Dockerfile:3"), "{all_items}");
    assert!(all_items.contains("php:8.3-fpm"), "{all_items}");
    assert!(all_items.contains("node:22-bookworm"), "{all_items}");
    assert!(all_items.contains("pgvector/pgvector:pg16"), "{all_items}");
    assert!(all_items.contains("PostgreSQL 16"), "{all_items}");
    assert!(!deploy_items
        .iter()
        .any(|i| i["name"].as_str().unwrap().starts_with("docker/8.3/")));
    // Final runtime stage first, then build stages, then Compose.
    assert_eq!(deploy_items[0]["name"], "Dockerfile:3", "{deploy_items:?}");

    let db = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "code-laravel-db")
        .unwrap();
    assert_eq!(db["status"], "not_pq", "{db}");
    let db_detail = db["detail"].as_str().unwrap();
    assert!(db_detail.contains("pdo_pgsql"), "{db_detail}");
    assert!(
        db_detail.contains("config fallback is 'mysql'"),
        "{db_detail}"
    );
    assert!(db["fix"]["steps"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["text"].as_str().unwrap().contains("pdo_pgsql")));

    let out = bin()
        .args(["code", root.to_str().unwrap(), "--diff"])
        .output()
        .unwrap();
    let notes = String::from_utf8_lossy(&out.stderr);
    assert!(notes.contains("pdo_pgsql"), "{notes}");
    assert!(notes.contains("PostgreSQL"), "{notes}");

    // An explicit old base image makes the deployment runtime row red.
    write(
        &root,
        "Dockerfile",
        "FROM php:8.3-fpm-bookworm AS backend\nRUN docker-php-ext-install pdo pdo_pgsql\n",
    );
    let v = validate(&["code", root.to_str().unwrap(), "--json"]);
    let deploy = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "code-deploy-runtime")
        .unwrap();
    assert_eq!(deploy["status"], "not_pq", "{deploy}");
    let details = deploy["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["detail"].as_str().unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(details.contains("Debian 12 bookworm"), "{details}");
    assert!(details.contains("OpenSSL 3.0"), "{details}");
}

#[test]
fn code_inventories_data_at_rest_and_key_custody() {
    let root = tmp("data");
    fs::create_dir_all(&root).unwrap();
    write(&root, "package.json", r#"{"engines":{"node":">=22"}}"#);
    write(
        &root,
        "src/crypto.js",
        "const a = crypto.createCipheriv('aes-256-gcm', key, iv);\nconst b = crypto.createCipheriv('aes-128-cbc', key, iv);\n",
    );
    write(
        &root,
        "infra/kms.tf",
        "resource \"aws_kms_key\" \"pq\" {\n  key_spec = \"ML_DSA_65\"\n}\nresource \"aws_kms_key\" \"classic\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n",
    );
    write(
        &root,
        "infra/main.tf",
        "resource \"aws_db_instance\" \"db\" {\n  storage_encrypted = true\n}\n",
    );
    fs::create_dir_all(root.join("certs")).unwrap();
    fs::write(root.join("certs/app.p12"), b"fake-keystore\0bytes").unwrap();

    let v = validate(&["code", root.to_str().unwrap(), "--json"]);
    let find = |check: &str| {
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["check"] == check)
            .unwrap_or_else(|| panic!("missing {check}"))
    };
    let data = find("code-data-at-rest");
    assert_eq!(data["status"], "partial", "{data}");
    let data_detail = data["detail"].as_str().unwrap();
    assert!(data_detail.contains("AES-256-GCM"), "{data_detail}");
    assert!(data_detail.contains("AES-128-CBC"), "{data_detail}");
    assert!(data_detail.contains("not verified"), "{data_detail}");
    let data_items = data["items"].as_array().unwrap();
    assert!(
        data_items
            .iter()
            .any(|i| i["detail"].as_str().unwrap().contains("AES-256-GCM") && i["status"] == "pq"),
        "{data_items:?}"
    );
    assert!(
        data_items
            .iter()
            .any(|i| i["detail"].as_str().unwrap().contains("AES-128-CBC")
                && i["status"] == "partial"),
        "{data_items:?}"
    );
    assert!(
        data_items.iter().any(|i| i["detail"]
            .as_str()
            .unwrap()
            .contains("at-rest encryption enabled")
            && i["status"] == "info"),
        "{data_items:?}"
    );

    let custody = find("code-key-custody");
    assert_eq!(custody["status"], "partial", "{custody}");
    let custody_detail = custody["detail"].as_str().unwrap();
    assert!(
        custody_detail.contains("ML-DSA/ML-KEM/SLH-DSA key spec"),
        "{custody_detail}"
    );
    assert!(
        custody_detail.contains("classical asymmetric key spec"),
        "{custody_detail}"
    );
    assert!(
        custody_detail.contains("keystore/truststore file(s) inventoried by path only"),
        "{custody_detail}"
    );
    let custody_items = custody["items"].as_array().unwrap();
    assert!(custody_items
        .iter()
        .any(|i| i["name"] == "certs/app.p12" && i["status"] == "info"));
    assert!(custody_items
        .iter()
        .any(|i| i["name"] == "infra/kms.tf:2" && i["status"] == "pq"));
    assert!(custody_items
        .iter()
        .any(|i| i["name"] == "infra/kms.tf:5" && i["status"] == "not_pq"));
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| f["status"] != "unknown"));

    // Weak mode and explicitly disabled storage encryption are not PQ ready
    // and fail --strict.
    let weak = tmp("data-weak");
    fs::create_dir_all(&weak).unwrap();
    write(&weak, "package.json", r#"{"engines":{"node":">=22"}}"#);
    write(
        &weak,
        "src/legacy.js",
        "const a = crypto.createCipheriv('aes-256-ecb', key, iv);\n",
    );
    write(
        &weak,
        "infra/main.tf",
        "resource \"aws_db_instance\" \"db\" {\n  storage_encrypted = false\n}\n",
    );
    let out = bin()
        .args(["code", weak.to_str().unwrap(), "--strict", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let data = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "code-data-at-rest")
        .unwrap();
    assert_eq!(data["status"], "not_pq", "{data}");
    assert!(data["detail"].as_str().unwrap().contains("AES-256-ECB"));
    let data_items = data["items"].as_array().unwrap();
    assert!(data_items
        .iter()
        .any(|i| i["detail"].as_str().unwrap().contains("ECB mode")));
    assert!(data_items.iter().any(|i| i["detail"]
        .as_str()
        .unwrap()
        .contains("at-rest encryption disabled")));
}

#[test]
fn code_signing_and_notarization_are_inventoried() {
    let root = tmp("signing");
    fs::create_dir_all(&root).unwrap();
    write(&root, "package.json", r#"{"engines":{"node":">=22"}}"#);
    write(
        &root,
        "scripts/release.sh",
        "#!/bin/sh
codesign --force --deep --sign \"$IDENTITY\" App.app
xcrun notarytool submit App.zip
signtool sign /fd sha256 /f cert.pfx App.exe
",
    );
    write(
        &root,
        "build.gradle.kts",
        "android {\n  signingConfigs {\n    create(\"release\") {\n      storeFile = file(\"release.jks\")\n      keyAlias = \"release\"\n      keyAlgorithm = \"RSA\"\n    }\n  }\n}\n",
    );
    let v = validate(&["code", root.to_str().unwrap(), "--json"]);
    let row = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "code-signing")
        .unwrap();
    assert_eq!(row["status"], "not_pq", "{row}");
    let detail = row["detail"].as_str().unwrap();
    assert!(
        detail.contains("code-signing/notarization reference(s)"),
        "{detail}"
    );
    assert!(detail.contains("classical signing key"), "{detail}");
    let items = row["items"].as_array().unwrap();
    assert!(items
        .iter()
        .any(|i| i["name"] == "scripts/release.sh:2" && i["status"] == "info"));
    assert!(items
        .iter()
        .any(|i| i["name"] == "scripts/release.sh:3" && i["status"] == "info"));
    assert!(items
        .iter()
        .any(|i| i["name"] == "scripts/release.sh:4" && i["status"] == "info"));
    assert!(items
        .iter()
        .any(|i| i["name"] == "build.gradle.kts:6" && i["status"] == "not_pq"));
    assert!(row["fix"].as_object().is_some());
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| f["status"] != "unknown"));

    // A repo with only generic signing tooling is info, not a false blocker.
    let info_root = tmp("signing-info");
    fs::create_dir_all(&info_root).unwrap();
    write(&info_root, "package.json", r#"{"engines":{"node":">=22"}}"#);
    write(
        &info_root,
        "scripts/sign.sh",
        "#!/bin/sh\njarsigner app.jar signing-key\n",
    );
    let out = bin()
        .args(["code", info_root.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let row = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "code-signing")
        .unwrap();
    assert_eq!(row["status"], "info", "{row}");

    // Explicit post-quantum signing config is judged pq; mixing with a
    // classical path is partial.
    let pq_root = tmp("signing-pq");
    fs::create_dir_all(&pq_root).unwrap();
    write(&pq_root, "package.json", r#"{"engines":{"node":">=22"}}"#);
    write(
        &pq_root,
        "build.gradle",
        "signingConfigs { keyAlgorithm = \"ML-DSA-65\" }\n",
    );
    let out = bin()
        .args(["code", pq_root.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let row = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "code-signing")
        .unwrap();
    assert_eq!(row["status"], "pq", "{row}");
}

#[test]
fn code_inventories_mtls_configuration() {
    let root = tmp("mtls");
    fs::create_dir_all(&root).unwrap();
    write(&root, "package.json", r#"{"engines":{"node":">=22"}}"#);
    write(
        &root,
        "deploy/nginx.conf",
        "server {\n  ssl_verify_client on;\n  ssl_client_certificate /etc/ssl/client-ca.pem;\n}\n",
    );
    write(
        &root,
        "src/server.go",
        "config := &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert}\n",
    );
    write(&root, "src/app.py", "ctx.verify_mode = ssl.CERT_REQUIRED\n");
    let v = validate(&["code", root.to_str().unwrap(), "--json"]);
    let row = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "code-mtls")
        .unwrap();
    assert_eq!(row["status"], "info", "{row}");
    assert!(row["detail"]
        .as_str()
        .unwrap()
        .contains("4 mTLS/client-certificate configuration reference(s)"));
    let items = row["items"].as_array().unwrap();
    assert_eq!(items.len(), 4);
    assert!(items
        .iter()
        .any(|i| i["name"] == "deploy/nginx.conf:2" && i["status"] == "info"));
    assert!(items
        .iter()
        .any(|i| i["name"] == "src/server.go:1" && i["status"] == "info"));
    assert!(items
        .iter()
        .any(|i| i["name"] == "src/app.py:1" && i["status"] == "info"));
    assert!(row["fix"].as_object().is_some());
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| f["status"] != "unknown"));
}

#[test]
fn code_inventories_ssh_configuration() {
    let root = tmp("ssh-config");
    fs::create_dir_all(&root).unwrap();
    write(&root, "package.json", r#"{"engines":{"node":">=22"}}"#);
    write(
        &root,
        "deploy/sshd_config",
        "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nHostKeyAlgorithms ssh-ed25519\nHostKey /etc/ssh/ssh_host_ed25519_key\n",
    );
    let v = validate(&["code", root.to_str().unwrap(), "--json"]);
    let row = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "code-ssh")
        .unwrap();
    assert_eq!(row["status"], "partial", "{row}");
    assert!(row["detail"].as_str().unwrap().contains("KexAlgorithms"));
    let items = row["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    assert!(items.iter().any(|i| i["name"] == "deploy/sshd_config:1"));
    assert!(row["fix"].as_object().is_some());

    let pq_root = tmp("ssh-config-pq");
    fs::create_dir_all(&pq_root).unwrap();
    write(&pq_root, "package.json", r#"{"engines":{"node":">=22"}}"#);
    write(
        &pq_root,
        "etc/ssh/sshd_config.d/pq.conf",
        "KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ssh-mldsa65\nPubkeyAcceptedAlgorithms ssh-mldsa65\n",
    );
    let v = validate(&["code", pq_root.to_str().unwrap(), "--json"]);
    let row = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "code-ssh")
        .unwrap();
    assert_eq!(row["status"], "pq", "{row}");

    let default_root = tmp("ssh-config-default");
    fs::create_dir_all(&default_root).unwrap();
    write(
        &default_root,
        "package.json",
        r#"{"engines":{"node":">=22"}}"#,
    );
    write(&default_root, "sshd_config", "PermitRootLogin no\n");
    let v = validate(&["code", default_root.to_str().unwrap(), "--json"]);
    let row = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "code-ssh")
        .unwrap();
    assert_eq!(row["status"], "info", "{row}");
    assert!(row["detail"]
        .as_str()
        .unwrap()
        .contains("no explicit KexAlgorithms"));
}

#[test]
fn code_flags_cloud_iac_tls_and_storage_defaults() {
    let root = tmp("cloud-iac");
    fs::create_dir_all(&root).unwrap();
    write(&root, "package.json", r#"{"engines":{"node":">=22"}}"#);
    write(
        &root,
        "infra/main.tf",
        r#"resource "aws_cloudfront_distribution" "cdn" {
  default_cache_behavior {
    viewer_protocol_policy = "allow-all"
  }
  viewer_certificate {
    minimum_protocol_version = "TLSv1.1_2016"
  }
}
resource "aws_lb_listener" "https" {
  protocol = "HTTPS"
}
resource "aws_lb_listener" "classic_tls13" {
  protocol = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}
resource "aws_db_instance" "db" {}
resource "aws_ebs_volume" "vol" {}
resource "aws_ebs_encryption_by_default" "ebs" {
  enabled = false
}
resource "aws_kms_key" "classic" {
  key_spec = "RSA_2048"
}
"#,
    );
    write(
        &root,
        "chart/values.yaml",
        "ingress:\n  enabled: true\n  tls: false\n  annotations:\n    nginx.ingress.kubernetes.io/ssl-redirect: \"false\"\n",
    );
    write(
        &root,
        "k8s/ingress.yaml",
        "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: app\nspec:\n  rules: []\n",
    );
    let v = validate(&["code", root.to_str().unwrap(), "--json"]);
    let find = |check: &str| {
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["check"] == check)
            .unwrap_or_else(|| panic!("missing {check}"))
    };
    let tls = find("code-cloud-tls");
    assert_eq!(tls["status"], "partial", "{tls}");
    let tls_items = tls["items"].as_array().unwrap();
    let tls_text = tls_items
        .iter()
        .map(|i| i["detail"].as_str().unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(tls_text.contains("viewer_protocol_policy"), "{tls_text}");
    assert!(tls_text.contains("has no ssl_policy"), "{tls_text}");
    assert!(tls_text.contains("ssl-redirect"), "{tls_text}");
    assert!(tls_text.contains("Ingress has no spec.tls"), "{tls_text}");
    assert!(tls_text.contains("(inferred)"), "{tls_text}");
    assert!(tls["fix"].as_object().is_some());

    let storage = find("code-cloud-storage");
    assert_eq!(storage["status"], "not_pq", "{storage}");
    let storage_text = storage["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["detail"].as_str().unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(storage_text.contains("storage_encrypted"), "{storage_text}");
    assert!(storage_text.contains("aws_ebs_volume"), "{storage_text}");
    assert!(storage_text.contains("(inferred)"), "{storage_text}");

    // Classical TLS 1.3 ELB policy is caught by the existing IaC TLS row.
    let tf_pins = find("code-terraform-tls");
    assert_eq!(tf_pins["status"], "not_pq", "{tf_pins}");
    assert!(
        tf_pins["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["detail"]
                .as_str()
                .unwrap()
                .contains("TLS 1.3 but not a PQ policy")),
        "{tf_pins}"
    );
    // KMS key specs stay in the key-custody row.
    let custody = find("code-key-custody");
    assert_eq!(custody["status"], "not_pq", "{custody}");
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| f["status"] != "unknown"));

    let out = bin()
        .args(["code", root.to_str().unwrap(), "--strict", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    let out = bin()
        .args(["code", root.to_str().unwrap(), "--format", "sarif"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let sarif: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    for check in ["code-cloud-tls", "code-cloud-storage"] {
        let hit = results.iter().find(|r| r["ruleId"] == check).unwrap();
        let uri = hit["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap();
        assert!(
            ["infra/main.tf", "chart/values.yaml", "k8s/ingress.yaml"].contains(&uri),
            "{check}: {uri}"
        );
    }
}

#[test]
fn code_cloud_iac_clean_config_has_no_cloud_rows() {
    let root = tmp("cloud-iac-clean");
    fs::create_dir_all(&root).unwrap();
    write(&root, "package.json", r#"{"engines":{"node":">=22"}}"#);
    write(
        &root,
        "infra/main.tf",
        r#"resource "aws_cloudfront_distribution" "cdn" {
  default_cache_behavior {
    viewer_protocol_policy = "redirect-to-https"
  }
  viewer_certificate {
    minimum_protocol_version = "TLSv1.2_2021"
  }
}
resource "aws_lb_listener" "https" {
  protocol = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
}
resource "aws_db_instance" "db" { storage_encrypted = true }
resource "aws_ebs_volume" "vol" { encrypted = true }
resource "aws_s3_bucket" "data" {}
resource "aws_s3_bucket_server_side_encryption_configuration" "data" {
  bucket = aws_s3_bucket.data.id
}
"#,
    );
    write(
        &root,
        "k8s/ingress.yaml",
        "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: app\nspec:\n  tls:\n    - hosts: [example.com]\n      secretName: tls\n  rules: []\n",
    );
    write(
        &root,
        "chart/values.yaml",
        "ingress:\n  enabled: true\n  tls:\n    - secretName: tls\n      hosts: [example.com]\n  annotations:\n    nginx.ingress.kubernetes.io/ssl-redirect: \"true\"\n",
    );
    let v = validate(&["code", root.to_str().unwrap(), "--json"]);
    let checks: Vec<&str> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["check"].as_str().unwrap())
        .collect();
    assert!(
        !checks.contains(&"code-cloud-tls") && !checks.contains(&"code-cloud-storage"),
        "{checks:?}"
    );
}

#[test]
fn code_without_declared_node_shows_logo_and_target_versions() {
    let root = tmp("node-undeclared");
    fs::create_dir_all(root.join("src")).unwrap();
    write(
        &root,
        "package.json",
        r#"{"name":"site","private":true,"devDependencies":{"@types/node":"^24.1.0"}}"#,
    );
    write(
        &root,
        "src/server.ts",
        "export async function load() { return fetch('https://example.com'); }\n",
    );
    let out = bin()
        .args(["code", root.to_str().unwrap(), "--strict", "--fix"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("█▀▀▄ ▄▀▀█"), "{text}");
    assert!(text.contains("Node version not declared"), "{text}");
    assert!(text.contains("@types/node ^24.1.0"), "{text}");
    assert!(text.contains("Node 24.x LTS"), "{text}");
    assert!(text.contains("22.20+ LTS"), "{text}");
    assert!(text.contains("engines.node"), "{text}");
    assert!(text.contains("src/server.ts:1"), "{text}");
    assert!(text.contains("Nothing to judge (exit 3)"), "{text}");
    assert!(
        text.contains("pq-doctor code . --fix") || text.contains("node -p"),
        "{text}"
    );
}

#[test]
fn code_writes_github_summary_and_annotations() {
    let root = tmp("node-github-summary");
    fs::create_dir_all(root.join("src")).unwrap();
    write(
        &root,
        "package.json",
        r#"{"engines":{"node":">=22"},"devDependencies":{"@types/node":"^24.1.0"}}"#,
    );
    write(
        &root,
        "src/server.ts",
        "export async function load() { return fetch('https://example.com'); }\n",
    );
    let summary = root.join("summary.md");
    let out = bin()
        .args([
            "code",
            root.to_str().unwrap(),
            "--color",
            "never",
            "--github-summary",
            summary.to_str().unwrap(),
            "--github-annotations",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let log = String::from_utf8_lossy(&out.stdout);
    assert!(log.contains("█▀▀▄ ▄▀▀█"), "{log}");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("::notice file=src/server.ts,line=1,title=pq-doctor · Node runtime TLS::"),
        "{err}"
    );
    assert!(err.contains("Node 24.x LTS"), "{err}");
    let md = fs::read_to_string(&summary).unwrap();
    assert!(md.starts_with("## pq-doctor · code\n"), "{md}");
    assert!(
        md.contains("**Nothing judged** · 1 info row not judged"),
        "{md}"
    );
    assert!(md.contains("source scan only"), "{md}");
    assert!(md.contains("| info | Node runtime TLS |"), "{md}");
    assert!(md.contains("Node 24.x LTS"), "{md}");
    assert!(md.contains("engines.node"), "{md}");
    assert!(md.contains("node-github-summary"), "{md}");

    // A second run appends a separate block.
    let out = bin()
        .args([
            "code",
            root.to_str().unwrap(),
            "--github-summary",
            summary.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let md = fs::read_to_string(&summary).unwrap();
    assert_eq!(md.matches("## pq-doctor · code").count(), 2, "{md}");
}

#[test]
fn audit_json_carries_the_source_scan_counts() {
    let root = tmp("audit-counts");
    fs::create_dir_all(root.join("src")).unwrap();
    write(&root, "package.json", r#"{"engines":{"node":">=22"}}"#);
    write(
        &root,
        "src/server.ts",
        "export const g = () => fetch('https://example.com');\n",
    );
    write(&root, "src/App.tsx", "import React from 'react';\n");
    let v = validate(&["audit", root.to_str().unwrap(), "--no-host", "--json"]);
    assert_eq!(v["scope"], "audit");
    assert_eq!(v["summary"]["node"]["scanned"], 2, "{v}");
    assert_eq!(v["summary"]["node"]["server"], 1, "{v}");
    assert_eq!(v["summary"]["node"]["browser_excluded"], 1, "{v}");
    assert_eq!(v["summary"]["scanned_source_files"], 2, "{v}");
}
