//! The command line, end to end: output flags (`--format`, `--json`, `-o`),
//! per-command options and exit statuses.

use std::path::PathBuf;
use std::process::{Command, Output};

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pq-doctor"));
    c.env("NO_COLOR", "1");
    c
}

/// A path in a directory of its own: tests run in parallel threads of one
/// process, so a shared name would let one test read another's half-written file.
fn tmp(name: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("pq-doctor-cli-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d.join(name)
}

/// A saved report for `heal --from`: no host audit, no network.
fn saved_report() -> PathBuf {
    let p = tmp("saved.json");
    std::fs::write(
        &p,
        r#"{"findings":[
            {"layer":"tls db.internal:443","status":"not_pq","detail":"TLS 1.3, classical only: X25519","check":"tls"},
            {"layer":"<script>alert(1)</script>","status":"pq","detail":"\" onmouseover=alert(2)","check":"tls"}
        ]}"#,
    )
    .unwrap();
    p
}

fn run(args: &[&str]) -> Output {
    let o = bin().args(args).output().unwrap();
    assert!(
        o.status.success() || o.status.code() == Some(2),
        "{args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    o
}

fn without_time(json: &[u8]) -> serde_json::Value {
    let mut v: serde_json::Value = serde_json::from_slice(json).unwrap();
    v.as_object_mut().unwrap().remove("generated_at_unix");
    v
}

#[test]
fn format_json_equals_json() {
    let from = saved_report();
    let from = from.to_str().unwrap();
    let a = run(&["heal", "--from", from, "--json"]);
    let b = run(&["heal", "--from", from, "--format", "json"]);
    assert_eq!(without_time(&a.stdout), without_time(&b.stdout));
}

#[test]
fn output_writes_an_html_file() {
    let from = saved_report();
    let out = tmp("report.html");
    let o = run(&[
        "heal",
        "--from",
        from.to_str().unwrap(),
        "--format",
        "html",
        "-o",
        out.to_str().unwrap(),
    ]);
    assert!(o.stdout.is_empty(), "nothing on stdout with -o");
    assert!(String::from_utf8_lossy(&o.stderr).contains("Wrote "));
    let html = std::fs::read_to_string(&out).unwrap();
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("tls db.internal:443"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!html.contains("<script>alert"));
    // The inert JSON data block holds the raw value (JSON-escaped); check the page.
    let page = html
        .split("<script type=\"application/json\"")
        .next()
        .unwrap();
    assert!(!page.contains("\" onmouseover"));
}

#[test]
fn strict_exit_code_is_unchanged_with_html() {
    let from = saved_report();
    let o = bin()
        .args([
            "heal",
            "--from",
            from.to_str().unwrap(),
            "--format",
            "html",
            "--strict",
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stdout).contains("</html>"));
}

#[test]
fn json_and_format_conflict() {
    let o = bin()
        .args(["heal", "--json", "--format", "html"])
        .output()
        .unwrap();
    assert!(!o.status.success());
}

fn code(args: &[&str]) -> (Option<i32>, String, String) {
    let o = bin().args(args).output().unwrap();
    (
        o.status.code(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn usage_errors_exit_1_not_2() {
    let (c, _, err) = code(&["--no-such-flag"]);
    assert_eq!(c, Some(1), "{err}");
    let (c, _, _) = code(&["probe", "--timeout", "soon", "example.com"]);
    assert_eq!(c, Some(1));
    let (c, _, _) = code(&["completions"]);
    assert_eq!(c, Some(1), "a missing argument is a usage error too");
}

#[test]
fn help_and_version_exit_0() {
    for args in [
        &["--help"][..],
        &["-h"],
        &["--version"],
        &["help"],
        &["pcap", "--help"],
    ] {
        let (c, out, _) = code(args);
        assert_eq!(c, Some(0), "{args:?}");
        assert!(!out.is_empty(), "{args:?} prints on stdout");
    }
}

#[test]
fn options_of_other_commands_are_errors() {
    let (c, _, err) = code(&["heal", "--cbom"]);
    assert_eq!(c, Some(1));
    assert!(err.contains("'--cbom'"), "{err}");
    assert!(err.contains("--cbom applies to: scan, probe"), "{err}");
    let (c, _, err) = code(&["pcap", "x.pcap", "--ssh-port", "2222"]);
    assert_eq!(c, Some(1));
    assert!(err.contains("--ssh-port applies to: scan, heal"), "{err}");
    // Scan options before another command are refused the same way.
    let (c, _, err) = code(&["--domain", "example.com", "logs", "x.log"]);
    assert_eq!(c, Some(1));
    assert!(err.contains("--domain is a `scan` option"), "{err}");
    let (c, _, _) = code(&["heal", "--from", "x.json", "--ssh-port", "2222"]);
    assert_eq!(c, Some(1), "heal --from audits nothing locally");
}

#[test]
fn help_lists_only_the_commands_options() {
    let (_, out, _) = code(&["pcap", "--help"]);
    assert!(!out.contains("--ssh-port"), "{out}");
    assert!(!out.contains("--domain"), "{out}");
    assert!(out.contains("--strict") && out.contains("--json"), "{out}");
    let (_, out, _) = code(&["heal", "--help"]);
    assert!(
        !out.contains("--cbom") && !out.contains("--domain"),
        "{out}"
    );
    assert!(out.contains("--ssh-port"), "{out}");
}

#[test]
fn scan_options_still_work_without_a_command() {
    // `pq-doctor` runs scan; its options go before or after `scan`.
    for args in [
        &["--domain", "example.com", "--strict", "--plan"][..],
        &["--strict", "--ssh-port", "2222", "scan", "--plan"],
        &["scan", "--domain", "example.com", "--strict", "--plan"],
    ] {
        let (c, out, err) = code(args);
        assert_eq!(c, Some(0), "{args:?}: {err}");
        assert!(out.contains("`scan`"), "{args:?}: {out}");
    }
    let (_, out, _) = code(&["--ssh-port", "2222", "scan", "--plan"]);
    assert!(out.contains("127.0.0.1:2222"), "{out}");
}

#[test]
fn strict_not_pq_exits_2() {
    let from = saved_report();
    let (c, _, err) = code(&["heal", "--from", from.to_str().unwrap(), "--strict"]);
    assert_eq!(c, Some(2), "{err}");
    let (c, _, _) = code(&["heal", "--from", from.to_str().unwrap()]);
    assert_eq!(c, Some(0), "no --strict, no verdict in the status");
}

#[test]
fn strict_with_nothing_to_judge_exits_3() {
    let log = tmp("no-curve.log");
    std::fs::write(
        &log,
        "127.0.0.1 [06/Dec/2026] \"GET / HTTP/1.1\" 200 TLSv1.3\n",
    )
    .unwrap();
    let log = log.to_str().unwrap();
    for args in [
        &["logs", log, "--strict"][..],
        &["logs", log, "--strict", "--json"],
    ] {
        let (c, _, err) = code(args);
        assert_eq!(c, Some(3), "{args:?}: {err}");
    }
    let (c, _, _) = code(&["logs", log]);
    assert_eq!(c, Some(0), "without --strict an empty log is fine");
    let (c, _, _) = code(&["logs", log, "--strict", "--plan"]);
    assert_eq!(c, Some(0), "--plan judges nothing");

    // A capture without handshakes: a pcap header and no packets.
    let cap = tmp("empty.pcap");
    let mut hdr = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
    hdr.extend([0; 8]);
    hdr.extend(65535u32.to_le_bytes());
    hdr.extend(1u32.to_le_bytes());
    std::fs::write(&cap, hdr).unwrap();
    let (c, _, err) = code(&["pcap", cap.to_str().unwrap(), "--strict"]);
    assert_eq!(c, Some(3), "{err}");
}

#[test]
fn strict_with_a_pq_verdict_exits_0() {
    let log = tmp("pq.log");
    std::fs::write(&log, "1.2.3.4 \"GET /\" 200 TLSv1.3 X25519MLKEM768\n").unwrap();
    let (c, _, err) = code(&["logs", log.to_str().unwrap(), "--strict"]);
    assert_eq!(c, Some(0), "{err}");
}

#[test]
fn coverage_is_in_the_json() {
    let from = saved_report();
    let o = run(&["heal", "--from", from.to_str().unwrap(), "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(
        v["coverage"],
        serde_json::json!({"pq": 1, "partial": 0, "not_pq": 1, "unknown": 0, "total": 2, "percent": 50})
    );
    // logs counts connections.
    let log = tmp("half.log");
    std::fs::write(
        &log,
        "1.2.3.4 \"GET /\" 200 TLSv1.3 X25519MLKEM768\n1.2.3.4 \"GET /\" 200 TLSv1.3 x25519\n1.2.3.4 \"GET /\" 200 TLSv1.3 x25519\n",
    )
    .unwrap();
    let o = run(&["logs", log.to_str().unwrap(), "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["coverage"]["total"], 3);
    assert_eq!(v["coverage"]["percent"], 33, "rounded down");
    // Nothing judged: percent is null, not 0 or 100.
    let empty = tmp("empty-cov.log");
    std::fs::write(&empty, "no curve here\n").unwrap();
    let o = run(&["logs", empty.to_str().unwrap(), "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["coverage"]["total"], 0);
    assert!(v["coverage"]["percent"].is_null(), "{v}");
}

#[test]
fn coverage_is_in_the_table_and_html() {
    let from = saved_report();
    let from = from.to_str().unwrap();
    let (_, out, _) = code(&["heal", "--from", from]);
    assert!(out.contains("1 of 2 judged rows PQ ready (50%)"), "{out}");
    let (_, html, _) = code(&["heal", "--from", from, "--format", "html"]);
    assert!(html.contains("id=\"coverage\""), "no coverage line");
    assert!(html.contains("1 of 2 judged rows PQ ready (50%)"));
}

#[test]
fn min_coverage_exits_0_2_or_3() {
    let from = saved_report(); // 1 of 2 PQ ready: 50%
    let from = from.to_str().unwrap();
    let (c, _, err) = code(&["heal", "--from", from, "--min-coverage", "50"]);
    assert_eq!(c, Some(0), "{err}");
    let (c, _, err) = code(&["heal", "--from", from, "--min-coverage", "51"]);
    assert_eq!(c, Some(2), "{err}");
    let (c, _, _) = code(&["heal", "--from", from, "--min-coverage", "51", "--json"]);
    assert_eq!(c, Some(2), "same with --json");
    // --strict still fails on the classical row, whatever the threshold.
    let (c, _, _) = code(&["heal", "--from", from, "--min-coverage", "0", "--strict"]);
    assert_eq!(c, Some(2));

    let log = tmp("third.log");
    std::fs::write(
        &log,
        "1.2.3.4 \"GET /\" 200 TLSv1.3 X25519MLKEM768\n1.2.3.4 \"GET /\" 200 TLSv1.3 X25519MLKEM768\n1.2.3.4 \"GET /\" 200 TLSv1.3 x25519\n",
    )
    .unwrap();
    let log = log.to_str().unwrap();
    // 2 of 3 is 66.6%: 66, so 67 fails.
    let (c, _, _) = code(&["logs", log, "--min-coverage", "66"]);
    assert_eq!(c, Some(0));
    let (c, _, _) = code(&["logs", log, "--min-coverage", "67"]);
    assert_eq!(c, Some(2));

    // Nothing to judge: 3, even at 0.
    let empty = tmp("empty-min.log");
    std::fs::write(&empty, "no curve here\n").unwrap();
    for args in [
        &["logs", empty.to_str().unwrap(), "--min-coverage", "0"][..],
        &[
            "logs",
            empty.to_str().unwrap(),
            "--min-coverage",
            "80",
            "--json",
        ],
    ] {
        let (c, _, err) = code(args);
        assert_eq!(c, Some(3), "{args:?}: {err}");
    }
}

#[test]
fn min_coverage_is_validated_and_scoped() {
    for bad in ["101", "-1", "half", "80%"] {
        let (c, _, err) = code(&["heal", "--from", "x.json", "--min-coverage", bad]);
        assert_eq!(c, Some(1), "{bad}: {err}");
    }
    // Before or after `scan`, like --strict; --plan judges nothing.
    for args in [
        &["--min-coverage", "80", "--plan"][..],
        &["scan", "--min-coverage", "80", "--plan"],
        &["--min-coverage", "80", "scan", "--plan"],
    ] {
        let (c, _, err) = code(args);
        assert_eq!(c, Some(0), "{args:?}: {err}");
    }
    let (_, out, _) = code(&["probe", "--help"]);
    assert!(out.contains("--min-coverage <PERCENT>"), "{out}");
    let (c, _, err) = code(&["completions", "bash", "--min-coverage", "80"]);
    assert_eq!(c, Some(1), "{err}");
}

#[test]
fn privileged_is_gone() {
    // Removed in 0.12 (deprecated in 0.11.1): root or the capabilities decide.
    let o = bin().args(["--privileged", "--plan"]).output().unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("--privileged"));
}

/// An evidence pack (jackline-control-evidence-pack/1) signed with a fresh
/// Ed25519 key; `tamper` changes a file after signing. Returns the pack and
/// the signer's fingerprint.
fn evidence_pack(tamper: bool) -> (PathBuf, String) {
    use aws_lc_rs::digest::{digest, SHA256};
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    use base64::Engine;
    use std::io::Write;
    let b64 = base64::engine::general_purpose::STANDARD;
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let key = Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
    let pk = key.public_key().as_ref();
    let fp = hex(digest(&SHA256, pk).as_ref()).as_bytes()[..32]
        .chunks(4)
        .map(|c| String::from_utf8(c.to_vec()).unwrap())
        .collect::<Vec<_>>()
        .join(":");
    let files: Vec<(&str, &[u8])> =
        vec![("findings.json", b"[]"), ("README.txt", b"Evidence pack\n")];
    let manifest = serde_json::to_vec_pretty(&serde_json::json!({
        "format": "jackline-control-evidence-pack/1",
        "created_at": "2026-12-06T10:00:00Z",
        "created_at_unix": 1_796_551_200,
        "window": {"since_unix": 1_794_000_000, "until_unix": 1_796_551_200},
        "signing": {"algorithm": "Ed25519", "public_key": b64.encode(pk), "fingerprint": fp},
        "files": files.iter().map(|(p, b)| serde_json::json!({
            "path": p, "sha256": hex(digest(&SHA256, b).as_ref()), "bytes": b.len(),
        })).collect::<Vec<_>>(),
    }))
    .unwrap();
    let sig = format!("{}\n", b64.encode(key.sign(&manifest).as_ref()));
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    z.start_file("MANIFEST.json", opts).unwrap();
    z.write_all(&manifest).unwrap();
    z.start_file("MANIFEST.json.sig", opts).unwrap();
    z.write_all(sig.as_bytes()).unwrap();
    for (p, b) in &files {
        z.start_file(*p, opts).unwrap();
        z.write_all(if tamper && *p == "findings.json" {
            b"[1]"
        } else {
            b
        })
        .unwrap();
    }
    let path = tmp("pack.zip");
    std::fs::write(&path, z.finish().unwrap().into_inner()).unwrap();
    (path, fp)
}

#[test]
fn verify_exit_status_is_0_verified_2_not_1_unreadable() {
    let (good, fp) = evidence_pack(false);
    let good = good.to_str().unwrap();
    let o = bin().args(["verify", good]).output().unwrap();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        out.contains(&format!("Verified: signed by {fp}, 2 files intact")),
        "{out}"
    );

    // Pinned by fingerprint, colons or not.
    for key in [fp.clone(), fp.replace(':', "")] {
        let o = bin()
            .args(["verify", good, "--key", &key])
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(0), "{key}");
    }
    // Pinned to another signer.
    let o = bin()
        .args([
            "verify",
            good,
            "--key",
            "0000:0000:0000:0000:0000:0000:0000:0000",
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stdout).contains("signer: the pack was signed by key"));

    let (bad, _) = evidence_pack(true);
    let o = bin()
        .args(["verify", bad.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains("NOT verified: 1 problem"), "{out}");
    assert!(
        out.contains("findings.json: 3 bytes in the pack, the manifest says 2"),
        "{out}"
    );

    // JSON names the same problem.
    let o = bin()
        .args(["verify", bad.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["verified"], false);
    assert_eq!(v["signer"]["algorithm"], "Ed25519");
    assert!(v["pq_cosignature"].is_null());
    assert_eq!(v["format"], "jackline-control-evidence-pack/1");
    assert_eq!(v["window"]["until"], "2026-12-06T10:00:00Z");
    assert_eq!(v["files"][0]["status"], "changed");
    assert_eq!(v["problems"].as_array().unwrap().len(), 1);

    // Not a zip, a missing file, a malformed --key, --format html: 1.
    let junk = tmp("junk.zip");
    std::fs::write(&junk, "not a zip").unwrap();
    for args in [
        vec!["verify", junk.to_str().unwrap()],
        vec!["verify", "/nonexistent/pack.zip"],
        vec!["verify", good, "--key", "nope"],
        vec!["verify", good, "--format", "html"],
        vec!["verify", good, "--strict"],
    ] {
        let o = bin().args(&args).output().unwrap();
        assert_eq!(o.status.code(), Some(1), "{args:?}");
    }

    // --plan reads nothing and exits 0.
    let o = bin()
        .args(["verify", "/nonexistent/pack.zip", "--plan"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&o.stdout).contains("nothing is extracted"));
}

/// Run with the network turned off by the environment.
fn airgapped(args: &[&str]) -> (Option<i32>, String, String, std::time::Duration) {
    let start = std::time::Instant::now();
    let o = bin()
        .env("PQ_DOCTOR_NETWORK", "off")
        .args(args)
        .output()
        .unwrap();
    (
        o.status.code(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
        start.elapsed(),
    )
}

#[test]
fn air_gapped_probe_is_refused_without_dns() {
    let (code, out, err, took) = airgapped(&["probe", "example.com", "ssh://192.0.2.1"]);
    assert_eq!(code, Some(1), "{err}");
    assert!(
        err.contains("air-gapped by PQ_DOCTOR_NETWORK=off: refusing to contact example.com:443, 192.0.2.1:22 (probe)"),
        "{err}"
    );
    assert!(err.contains("look up no names"), "{err}");
    assert!(out.is_empty());
    assert!(
        err.contains(
            "Contacted: nothing outside this machine (air-gapped by PQ_DOCTOR_NETWORK=off)"
        ),
        "{err}"
    );
    // Refused before any lookup or connection: no resolver or connect timeout.
    // A DNS lookup or a connection attempt to an unroutable address takes far
    // longer; 10 s leaves room for a loaded CI runner starting the binary.
    assert!(took < std::time::Duration::from_secs(10), "{took:?}");
    // The flag does the same; a target on this machine is still fine.
    let o = bin()
        .args(["--airgapped", "probe", "example.com"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("air-gapped by --airgapped"));
}

#[test]
fn air_gapped_refuses_online_and_outside_targets() {
    let (code, _, err, _) = airgapped(&["scan", "--online"]);
    assert_eq!(code, Some(1));
    assert!(
        err.contains("--online is refused: this machine is air-gapped by PQ_DOCTOR_NETWORK=off"),
        "{err}"
    );
    let (code, _, err, _) = airgapped(&["--online", "heal", "--from", "x.json"]);
    assert_eq!(code, Some(1));
    assert!(err.contains("--online is refused"), "{err}");
    let (code, _, err, _) = airgapped(&["scan", "--domain", "shop.example.com"]);
    assert_eq!(code, Some(1));
    assert!(
        err.contains("refusing to contact shop.example.com:443, shop.example.com:22 (--domain)"),
        "{err}"
    );
    let (code, _, err, _) = airgapped(&["pcap", "--probe", "capture.pcap"]);
    assert_eq!(code, Some(1));
    assert!(
        err.contains("air-gapped by PQ_DOCTOR_NETWORK=off: pcap --probe"),
        "{err}"
    );
    let svc = tmp("svc.json");
    std::fs::write(
        &svc,
        r#"{"items":[{"metadata":{"name":"web","namespace":"shop"},"spec":{"type":"ClusterIP","ports":[{"name":"https","port":443,"protocol":"TCP"}]}}]}"#,
    )
    .unwrap();
    let (code, _, err, _) = airgapped(&["k8s", "--services-json", svc.to_str().unwrap()]);
    assert_eq!(code, Some(1), "{err}");
    assert!(
        err.contains("refusing to contact web.shop.svc:443 (k8s)"),
        "{err}"
    );
    // A bad value is an error, never a silent "on".
    let o = bin()
        .env("PQ_DOCTOR_NETWORK", "of")
        .args(["heal", "--from", "x.json"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("PQ_DOCTOR_NETWORK"));
}

#[test]
fn air_gapped_plan_shows_refusals() {
    let (code, out, _, _) = airgapped(&["probe", "example.com", "127.0.0.1:8443", "--plan"]);
    assert_eq!(code, Some(0));
    assert!(
        out.contains("REFUSED (air-gapped): example.com:443/tcp"),
        "{out}"
    );
    assert!(out.contains("  - 127.0.0.1:8443/tcp"), "{out}");
    assert!(
        out.contains("example.com:443/tcp: TLS handshake, then one HEAD / for appliance headers"),
        "{out}"
    );
    assert!(
        out.contains("Network policy\n  - air-gapped by PQ_DOCTOR_NETWORK=off"),
        "{out}"
    );
    assert!(!out.contains("DNS lookups"), "{out}");
}

#[test]
fn every_run_ends_with_what_it_contacted() {
    let o = bin()
        .args(["heal", "--from", saved_report().to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.trim_end()
            .ends_with("Contacted: nothing outside this machine"),
        "{err}"
    );
    // Nothing contacted: no `contacted` field.
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(v.get("contacted").is_none());
    // Generated output (completions, man) has no such line.
    let o = bin().args(["completions", "bash"]).output().unwrap();
    assert!(!String::from_utf8_lossy(&o.stderr).contains("Contacted"));
    // verify reads a file and contacts nothing: no line either.
    let o = bin()
        .args(["verify", "/nonexistent/pack.zip"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&o.stderr).contains("Contacted"));
}

/// `SizeOfStackReserve` from a PE image, or `None` when `path` is not one.
/// PE32+ (x86_64 and aarch64) stores it as a u64 at offset 72 of the optional
/// header; PE32 stores a u32 at the same offset.
fn pe_stack_reserve(path: &str) -> Option<u64> {
    let bytes = std::fs::read(path).ok()?;
    if bytes.get(..2) != Some(b"MZ") {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(bytes.get(0x3C..0x40)?.try_into().ok()?) as usize;
    if bytes.get(e_lfanew..e_lfanew + 4) != Some(b"PE\0\0") {
        return None;
    }
    // PE signature, then the 20-byte COFF header, then the optional header.
    let opt = e_lfanew + 24;
    let magic = u16::from_le_bytes(bytes.get(opt..opt + 2)?.try_into().ok()?);
    let at = opt + 72;
    match magic {
        0x20b => Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?)),
        0x10b => Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?) as u64),
        _ => None,
    }
}

#[test]
fn pe_stack_reserve_reads_the_optional_header() {
    let mut bytes = vec![0u8; 0x200];
    bytes[0] = b'M';
    bytes[1] = b'Z';
    bytes[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    let opt = 0x80 + 24;
    bytes[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    let at = opt + 72;
    bytes[at..at + 8].copy_from_slice(&(8 * 1024 * 1024u64).to_le_bytes());
    let path = tmp("tiny.exe");
    std::fs::write(&path, &bytes).unwrap();
    assert_eq!(
        pe_stack_reserve(path.to_str().unwrap()),
        Some(8 * 1024 * 1024)
    );

    bytes[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes());
    bytes[at..at + 4].copy_from_slice(&0x10_0000u32.to_le_bytes());
    std::fs::write(&path, &bytes).unwrap();
    assert_eq!(pe_stack_reserve(path.to_str().unwrap()), Some(0x10_0000));
    assert_eq!(pe_stack_reserve("/nonexistent/pq-doctor"), None);
}

/// Windows gives the main thread 1 MiB. Building the clap command (every
/// subcommand, including `cluster`) is recursive and needs more than that, so
/// the process died with STATUS_STACK_OVERFLOW before `--help`. Linux and
/// macOS already give 8 MiB; `.cargo/config.toml` reserves the same.
#[test]
fn windows_binary_reserves_an_8mb_stack() {
    let reserve = pe_stack_reserve(env!("CARGO_BIN_EXE_pq-doctor"));
    #[cfg(windows)]
    {
        let reserve = reserve.expect("pq-doctor.exe is not a PE image");
        assert!(
            reserve >= 8 * 1024 * 1024,
            "main-thread stack reserve is {reserve} bytes; clap needs 8 MiB on Windows or every command overflows"
        );
    }
    #[cfg(not(windows))]
    let _ = reserve;
}

#[test]
fn trace_url_is_validated() {
    let (code, _, err) = code(&[
        "--trace-url",
        "http://127.0.0.1/cdn-cgi/trace",
        "scan",
        "--plan",
    ]);
    assert_eq!(code, Some(1));
    assert!(err.contains("must start with https://"), "{err}");
    let o = bin()
        .args([
            "--trace-url",
            "https://127.0.0.1:8443/cdn-cgi/trace",
            "scan",
            "--plan",
        ])
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        out.contains("127.0.0.1:8443/tcp: one HTTPS GET of https://127.0.0.1:8443/cdn-cgi/trace"),
        "{out}"
    );
}

/// A fake IKEv2 responder on loopback: answers each IKE_SA_INIT with
/// `answer(request)`, and records the requests.
fn ike_responder(answer: fn(&[u8]) -> Vec<u8>) -> (u16, std::thread::JoinHandle<Vec<Vec<u8>>>) {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let port = sock.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let mut seen = Vec::new();
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let req = buf[..n].to_vec();
            let reply = answer(&req);
            seen.push(req);
            if reply.is_empty() {
                break;
            }
            sock.send_to(&reply, from).unwrap();
            if seen.len() >= 4 {
                break;
            }
        }
        seen
    });
    (port, h)
}

/// An IKE_SA_INIT response to `req` with these payloads (type, body).
fn ike_reply(req: &[u8], payloads: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut m = req[..8].to_vec();
    m.extend([7u8; 8]);
    m.push(payloads.first().map_or(0, |p| p.0));
    m.extend([0x20, 34, 0x20, 0, 0, 0, 0, 0, 0, 0, 0]);
    for (i, (_, b)) in payloads.iter().enumerate() {
        m.push(payloads.get(i + 1).map_or(0, |p| p.0));
        m.push(0);
        m.extend(((b.len() + 4) as u16).to_be_bytes());
        m.extend(b);
    }
    let l = m.len() as u32;
    m[24..28].copy_from_slice(&l.to_be_bytes());
    m
}

fn ike_sa(ke: u16, addke1: Option<u16>) -> Vec<u8> {
    let mut ts: Vec<(u8, u16)> = vec![(1, 20), (2, 5), (4, ke)];
    if let Some(a) = addke1 {
        ts.push((6, a));
    }
    let n = ts.len();
    let mut p = vec![0, 0, 0, 0, 1, 1, 0, n as u8];
    for (i, (t, id)) in ts.into_iter().enumerate() {
        let mut tr = vec![if i + 1 == n { 0 } else { 3 }, 0, 0, 8, t, 0];
        tr.extend(id.to_be_bytes());
        if t == 1 {
            tr[3] = 12;
            tr.extend([0x80, 0x0e, 0x01, 0x00]);
        }
        p.extend(tr);
    }
    let l = p.len() as u16;
    p[2..4].copy_from_slice(&l.to_be_bytes());
    p
}

fn ike_probe_json(port: u16) -> serde_json::Value {
    let o = bin()
        .env("PQ_DOCTOR_NETWORK", "off")
        .args(["probe", &format!("ike://127.0.0.1:{port}"), "--json"])
        .output()
        .unwrap();
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| {
        panic!(
            "{e}: {}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
    })
}

#[test]
fn ike_probe_reads_the_chosen_key_exchanges() {
    // Air-gapped is fine: the responder is on this machine.
    let (port, h) = ike_responder(|req| {
        ike_reply(
            req,
            &[
                (33, ike_sa(31, Some(36))),
                (34, [vec![0, 31, 0, 0], vec![5; 32]].concat()),
                (40, vec![6; 32]),
                (41, vec![0, 0, 0x40, 0x36]),
            ],
        )
    });
    let j = ike_probe_json(port);
    let f = &j["findings"][0];
    assert_eq!(f["status"], "pq", "{f}");
    assert_eq!(f["check"], "ike");
    assert_eq!(f["evidence"]["protocol"], "ike");
    assert_eq!(f["evidence"]["key_exchange"], "x25519");
    assert_eq!(f["evidence"]["pq_key_exchange"], "mlkem768");
    let seen = h.join().unwrap();
    assert_eq!(seen.len(), 1, "one request, nothing after IKE_SA_INIT");
    // IKEv2 IKE_SA_INIT from the initiator, offering ADDKE1 (type 6) = 36.
    let r = &seen[0];
    assert_eq!((r[17], r[18], r[19]), (0x20, 34, 0x08));
    assert!(r.windows(4).any(|w| w == [6, 0, 0, 36]));
}

#[test]
fn ike_probe_follows_invalid_ke_and_cookie_once() {
    let (port, h) = ike_responder(|req| {
        // First: a cookie. Then: ask for ecp256. Then: classical answer.
        let has_cookie = req[16] == 41;
        let group = {
            // Find the KE payload: walk the chain.
            let mut next = req[16];
            let mut at = 28;
            let mut g = 0;
            while next != 0 {
                let len = u16::from_be_bytes([req[at + 2], req[at + 3]]) as usize;
                if next == 34 {
                    g = u16::from_be_bytes([req[at + 4], req[at + 5]]);
                }
                next = req[at];
                at += len;
            }
            g
        };
        if !has_cookie {
            ike_reply(req, &[(41, [vec![0, 0, 0x40, 0x06], vec![9; 16]].concat())])
        } else if group != 19 {
            ike_reply(req, &[(41, vec![0, 0, 0, 17, 0, 19])])
        } else {
            ike_reply(
                req,
                &[
                    (33, ike_sa(19, Some(0))),
                    (34, [vec![0, 19, 0, 0], vec![5; 64]].concat()),
                    (40, vec![6; 32]),
                ],
            )
        }
    });
    let j = ike_probe_json(port);
    let f = &j["findings"][0];
    assert_eq!(f["status"], "not_pq", "{f}");
    assert!(
        f["detail"]
            .as_str()
            .unwrap()
            .contains("ecp256 only: it supports additional key exchanges"),
        "{f}"
    );
    let seen = h.join().unwrap();
    assert_eq!(seen.len(), 3);
    // The ecp256 retry carries an x||y key share (64 bytes) and the cookie.
    assert_eq!(seen[2][16], 41);
}

#[test]
fn air_gapped_ike_probe_is_refused() {
    let (code, _, err, _) = airgapped(&["probe", "ike://192.0.2.1"]);
    assert_eq!(code, Some(1), "{err}");
    assert!(
        err.contains("refusing to contact 192.0.2.1:500 (probe)"),
        "{err}"
    );
    let (code, out, _, _) = airgapped(&["probe", "vpn.example.com:500", "--plan"]);
    assert_eq!(code, Some(0));
    assert!(
        out.contains("REFUSED (air-gapped): vpn.example.com:500/udp: IKEv2 IKE_SA_INIT only"),
        "{out}"
    );
}
