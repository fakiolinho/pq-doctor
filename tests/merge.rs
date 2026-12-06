//! `pq-doctor merge`: real reports from `scan`, `probe` and `k8s`, merged
//! into a fleet report that matches the published schema.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

const SCHEMA: &str = include_str!("../docs/reference/report.schema.json");

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pq-doctor"));
    c.env("NO_COLOR", "1").env_remove("PQ_DOCTOR_REDACT_KEY");
    c
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pq-doctor-merge-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&str]) -> Output {
    bin().args(args).output().unwrap()
}

fn json_of(o: &Output) -> Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| {
        panic!(
            "{e}\n{}\n{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
    })
}

fn closed_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Three real reports (host, probe, k8s), an older copy of the host one,
/// and three files that are not reports.
fn samples(d: &Path) {
    let save = |name: &str, args: &[&str]| {
        let o = run(args);
        assert!(
            matches!(o.status.code(), Some(0 | 2)),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        std::fs::write(d.join(name), &o.stdout).unwrap();
        json_of(&o)
    };
    let host = save(
        "host.json",
        &[
            "scan",
            "--json",
            "--asset",
            "web-01",
            "--asset-label",
            "env=prod",
        ],
    );
    let target = format!("127.0.0.1:{}", closed_port());
    save(
        "probe.json",
        &[
            "probe",
            &target,
            "--json",
            "--timeout",
            "1",
            "--asset",
            "api.example.com",
            "--asset-label",
            "env=prod",
        ],
    );
    let svc = d.join("services.txt");
    std::fs::write(&svc, r#"{"items":[]}"#).unwrap();
    let sub = d.join("k8s");
    std::fs::create_dir_all(&sub).unwrap();
    let o = run(&[
        "k8s",
        "--services-json",
        svc.to_str().unwrap(),
        "--json",
        "--asset",
        "cluster-a",
        "--asset-label",
        "env=dev",
    ]);
    std::fs::write(sub.join("k8s.json"), &o.stdout).unwrap();
    // An older run of the same host: dropped unless --all.
    let mut old = host.clone();
    old["generated_at_unix"] = Value::from(1);
    old["labels"]["run"] = Value::from("old");
    std::fs::write(d.join("host-old.json"), old.to_string()).unwrap();
    std::fs::write(d.join("other.json"), r#"{"tool":"something-else"}"#).unwrap();
    std::fs::write(d.join("broken.json"), "{\"tool\": \"pq-doctor\",").unwrap();
    std::fs::write(
        d.join("future.json"),
        r#"{"tool":"pq-doctor","schema_version":"2.0","findings":[]}"#,
    )
    .unwrap();
    std::fs::write(d.join("notes.txt"), "not read: not .json").unwrap();
}

fn validate(v: &Value) {
    let schema: Value = serde_json::from_str(SCHEMA).unwrap();
    let validator = jsonschema::draft202012::new(&schema).expect("the schema compiles");
    let errors: Vec<String> = validator
        .iter_errors(v)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn merges_a_directory_into_a_fleet_report() {
    let d = dir("fleet");
    samples(&d);
    let o = run(&["merge", d.to_str().unwrap(), "--json"]);
    assert_eq!(o.status.code(), Some(0));
    let err = String::from_utf8_lossy(&o.stderr);
    // Every bad file is named, with why.
    assert!(err.contains("other.json: not a pq-doctor report"), "{err}");
    assert!(err.contains("broken.json: not JSON"), "{err}");
    assert!(err.contains("future.json: schema_version 2.0"), "{err}");
    assert!(!err.contains("notes.txt"), "{err}");
    let v = json_of(&o);
    validate(&v);
    assert_eq!(v["scope"], "fleet");
    assert_eq!(v["asset"], "fleet");
    let assets: Vec<(&str, &str)> = v["assets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| (a["asset"].as_str().unwrap(), a["scope"].as_str().unwrap()))
        .collect();
    assert_eq!(
        assets,
        [
            ("api.example.com", "probe"),
            ("cluster-a", "k8s"),
            ("web-01", "host")
        ]
    );
    // The newest host report was kept.
    let web = &v["assets"][2];
    assert!(web["generated_at_unix"].as_u64().unwrap() > 1);
    assert!(web["labels"].get("run").is_none());
    assert_eq!(v["summary"]["duplicates_dropped"], 1);
    assert_eq!(v["summary"]["reports_read"], 4);
    assert_eq!(v["summary"]["reports_skipped"], 3);
    // Every row is tagged, its id prefixed and unique.
    let findings = v["findings"].as_array().unwrap();
    assert!(!findings.is_empty());
    let mut ids = std::collections::HashSet::new();
    for f in findings {
        let a = f["asset"].as_str().unwrap();
        assert!(f["id"].as_str().unwrap().starts_with(&format!("{a}/")));
        assert!(ids.insert(f["id"].as_str().unwrap()));
    }
    // Totals: the sum of every asset's.
    let sum = |k: &str| -> u64 {
        v["assets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["coverage"][k].as_u64().unwrap())
            .sum()
    };
    assert_eq!(v["coverage"]["total"].as_u64().unwrap(), sum("total"));
    assert_eq!(v["coverage"]["pq"].as_u64().unwrap(), sum("pq"));
    assert_eq!(
        v["counts"]["total"].as_u64().unwrap(),
        findings.len() as u64
    );

    // --all keeps the older report too.
    let v = json_of(&run(&["merge", d.to_str().unwrap(), "--json", "--all"]));
    validate(&v);
    assert_eq!(v["assets"].as_array().unwrap().len(), 4);
    let ids: Vec<&str> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["id"].as_str().unwrap())
        .collect();
    let uniq: std::collections::HashSet<&&str> = ids.iter().collect();
    assert_eq!(uniq.len(), ids.len());
}

#[test]
fn table_groups_by_label_and_formats_render() {
    let d = dir("formats");
    samples(&d);
    let p = d.to_str().unwrap();
    let o = run(&["merge", p, "--group-by", "label:env"]);
    let t = String::from_utf8_lossy(&o.stdout);
    assert!(t.contains("env=dev (1 asset)"), "{t}");
    assert!(t.contains("env=prod (2 assets)"), "{t}");
    assert!(t.contains("Fleet: 3 assets"), "{t}");
    assert!(t.contains("1 older report dropped"), "{t}");

    let md = String::from_utf8(run(&["merge", p, "--format", "markdown"]).stdout).unwrap();
    assert!(md.starts_with("# pq-doctor fleet report"), "{md}");
    assert!(md.contains("| web-01 | host |"), "{md}");

    let html = String::from_utf8(run(&["merge", p, "--format", "html"]).stdout).unwrap();
    assert!(html.contains("pq-doctor · Fleet"));
    assert!(html.contains("id=\"aq\""));
    assert!(html.contains("Content-Security-Policy"));

    let sarif: Value =
        serde_json::from_slice(&run(&["merge", p, "--format", "sarif"]).stdout).unwrap();
    for r in sarif["runs"][0]["results"].as_array().unwrap() {
        let name = r["locations"][0]["logicalLocations"][0]["fullyQualifiedName"]
            .as_str()
            .unwrap();
        let asset = r["properties"]["asset"].as_str().unwrap();
        assert!(name.starts_with(&format!("{asset}/")), "{name}");
    }

    let bom: Value = serde_json::from_slice(&run(&["merge", p, "--cbom"]).stdout).unwrap();
    assert_eq!(bom["bomFormat"], "CycloneDX");

    // NDJSON on stdin.
    let lines: Vec<String> = ["host.json", "probe.json"]
        .iter()
        .map(|f| {
            let v: Value =
                serde_json::from_str(&std::fs::read_to_string(d.join(f)).unwrap()).unwrap();
            v.to_string()
        })
        .collect();
    use std::io::Write;
    let mut child = bin()
        .args(["merge", "-", "--json"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(lines.join("\n").as_bytes())
        .unwrap();
    let v = json_of(&child.wait_with_output().unwrap());
    assert_eq!(v["assets"].as_array().unwrap().len(), 2);
}

#[test]
fn redact_hides_asset_and_host_names() {
    let d = dir("redact");
    samples(&d);
    let o = run(&["merge", d.to_str().unwrap(), "--json", "--redact-key", "k"]);
    let out = String::from_utf8_lossy(&o.stdout);
    let v = json_of(&o);
    validate(&v);
    for name in ["web-01", "api.example.com", "cluster-a"] {
        assert!(!out.contains(name), "{name} in {out}");
    }
    let host = std::process::Command::new("hostname").output().unwrap();
    let host = String::from_utf8_lossy(&host.stdout).trim().to_string();
    if host.len() > 3 {
        assert!(!out.contains(&host), "hostname {host} in output");
    }
    assert!(v.get("machine_id").is_none());
    // The same key: the same pseudonyms.
    let again = json_of(&run(&[
        "merge",
        d.to_str().unwrap(),
        "--json",
        "--redact-key",
        "k",
    ]));
    assert_eq!(v["assets"], again["assets"]);
}

#[test]
fn strict_and_min_coverage_use_the_fleet_totals() {
    let d = dir("strict");
    let report = |asset: &str, status: &str| {
        format!(
            r#"{{"schema_version":"1.0","tool":"pq-doctor","generated_at_unix":5,"scope":"probe","asset":"{asset}","hostname":"h","os":"x",
            "findings":[{{"id":"tls:a","layer":"tls a:443","status":"{status}","detail":"","check":"tls"}}]}}"#
        )
    };
    std::fs::write(d.join("a.json"), report("a", "pq")).unwrap();
    std::fs::write(d.join("b.json"), report("b", "not_pq")).unwrap();
    let p = d.to_str().unwrap();
    assert_eq!(run(&["merge", p]).status.code(), Some(0));
    assert_eq!(run(&["merge", p, "--strict"]).status.code(), Some(2));
    assert_eq!(
        run(&["merge", p, "--min-coverage", "50"]).status.code(),
        Some(0)
    );
    assert_eq!(
        run(&["merge", p, "--min-coverage", "51"]).status.code(),
        Some(2)
    );
    // Nothing that is a report: exit 1.
    let e = dir("empty");
    std::fs::write(e.join("x.json"), "{}").unwrap();
    let o = run(&["merge", e.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("no pq-doctor reports to merge"));
    // A path that isn't there: exit 1.
    assert_eq!(
        run(&["merge", "/nonexistent/pq-doctor"]).status.code(),
        Some(1)
    );
}

#[test]
fn plan_lists_the_files_and_contacts_nothing() {
    let d = dir("plan");
    samples(&d);
    let o = run(&["merge", d.to_str().unwrap(), "-", "--plan", "--json"]);
    assert_eq!(o.status.code(), Some(0));
    let p = json_of(&o);
    assert_eq!(p["command"], "merge");
    let reads = p["reads"].as_array().unwrap();
    assert!(reads[0].as_str().unwrap().contains("every *.json"));
    assert!(reads[1].as_str().unwrap().starts_with("stdin"));
    assert_eq!(p["outbound"][0], "none");
}

/// The contract fleet consumers rely on (a server unpacks a fleet report into
/// one report per asset): every finding's `asset` (and `scope`, when it has
/// one) names an entry of `assets[]`, also when names are redacted.
#[test]
fn every_finding_names_an_entry_of_assets() {
    let d = dir("contract");
    samples(&d);
    for args in [
        vec!["--json"],
        vec!["--json", "--redact-key", "k"],
        vec!["--json", "--all"],
    ] {
        let mut a = vec!["merge", d.to_str().unwrap()];
        a.extend(args.iter().copied());
        let v = json_of(&run(&a));
        let assets: Vec<(String, String)> = v["assets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| {
                (
                    x["asset"].as_str().unwrap().to_string(),
                    x["scope"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        let findings = v["findings"].as_array().unwrap();
        assert!(!findings.is_empty(), "{args:?}");
        for f in findings {
            let asset = f["asset"].as_str().unwrap();
            let ok = match f.get("scope").and_then(|s| s.as_str()) {
                Some(scope) => assets.iter().any(|(a, s)| a == asset && s == scope),
                None => assets.iter().any(|(a, _)| a == asset),
            };
            assert!(ok, "{args:?}: finding asset {asset} not in assets[]");
        }
        // And each asset's row count is the number of findings tagged with it
        // (an asset may have none: a cluster with nothing to probe). With --all
        // one asset can appear once per report, so its entries are summed.
        for (a, _) in &assets {
            let n = findings.iter().filter(|f| f["asset"] == a.as_str()).count() as u64;
            let total: u64 = v["assets"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|x| x["asset"] == a.as_str())
                .map(|x| x["counts"]["total"].as_u64().unwrap())
                .sum();
            assert_eq!(total, n, "{args:?}: {a}");
        }
        // Without --all, each (asset, scope) appears once: safe to unpack.
        if !args.contains(&"--all") {
            let mut seen = std::collections::HashSet::new();
            assert!(
                assets.iter().all(|k| seen.insert(k.clone())),
                "{args:?}: duplicate asset"
            );
        }
    }
}
