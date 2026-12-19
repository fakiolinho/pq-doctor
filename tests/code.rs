//! `pq-doctor code`: the Laravel/PHP source scanner, its JSON envelope, SARIF
//! output, `--plan` and `--strict`.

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
return ['connections' => ['pgsql' => [
    'driver' => 'pgsql',
    'sslmode' => env('DB_SSLMODE', 'prefer'),
]]];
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
        checks.contains(&("code-laravel-db", "unknown")),
        "{checks:?}"
    );
    assert!(
        checks.contains(&("code-php-runtime", "unknown")),
        "{checks:?}"
    );
    // vendor/ is skipped, so it cannot make the report not_pq.
    assert!(!checks.iter().any(|(_, s)| *s == "not_pq"), "{checks:?}");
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
    assert!(
        results.iter().any(|r| r["ruleId"] == "code-php-tls"),
        "{sarif}"
    );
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
