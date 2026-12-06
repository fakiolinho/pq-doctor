//! Non-intrusive operation, end to end: `image` on archive fixtures (file
//! and stdin), `--redact` across every report format, `--rate` timing, and
//! `--plan` for the new modes. No network, no Docker daemon.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::Value;

const SCHEMA: &str = include_str!("../docs/reference/report.schema.json");

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pq-doctor"));
    c.env("NO_COLOR", "1");
    c
}

fn tmp(name: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("pq-doctor-ni-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d.join(name)
}

// --- A tiny tar writer for fixtures -------------------------------------

fn header(name: &str, size: usize, typ: u8, mode: u32, link: &str) -> [u8; 512] {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..107].copy_from_slice(format!("{mode:07o}").as_bytes());
    h[108..115].copy_from_slice(b"0000000");
    h[116..123].copy_from_slice(b"0000000");
    h[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
    h[136..147].copy_from_slice(b"00000000000");
    h[156] = typ;
    h[157..157 + link.len()].copy_from_slice(link.as_bytes());
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    h
}

#[derive(Default)]
struct Tar(Vec<u8>);

impl Tar {
    fn add(mut self, name: &str, data: &[u8], typ: u8, mode: u32, link: &str) -> Self {
        self.0
            .extend_from_slice(&header(name, data.len(), typ, mode, link));
        self.0.extend_from_slice(data);
        self.0
            .extend(std::iter::repeat_n(0u8, (512 - data.len() % 512) % 512));
        self
    }
    fn file(self, name: &str, data: &[u8]) -> Self {
        self.add(name, data, b'0', 0o644, "")
    }
    fn exe(self, name: &str, data: &[u8]) -> Self {
        self.add(name, data, b'0', 0o755, "")
    }
    fn done(mut self) -> Vec<u8> {
        self.0.extend([0u8; 1024]);
        self.0
    }
}

fn elf(strings: &[&[u8]]) -> Vec<u8> {
    let mut v = b"\x7fELF\x02\x01\x01".to_vec();
    v.extend([0u8; 200]);
    for s in strings {
        v.extend_from_slice(s);
        v.extend([0u8; 40]);
    }
    v
}

/// A `docker save` archive: Debian 12 with OpenSSL 3.0, a whited-out
/// leftover, and a Node.js with its own OpenSSL 3.5 in the top layer.
fn image_archive() -> Vec<u8> {
    let base = Tar::default()
        .file(
            "etc/os-release",
            b"NAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nID=debian\n",
        )
        .file(
            "usr/lib/x86_64-linux-gnu/libcrypto.so.3",
            &elf(&[b"OpenSSL 3.0.15 3 Sep 2024"]),
        )
        .file(
            "var/lib/dpkg/status",
            b"Package: libssl3\nStatus: install ok installed\nVersion: 3.0.15-1~deb12u1\n",
        )
        .exe(
            "usr/local/bin/legacy",
            &elf(&[b"OpenSSL 1.1.1w 11 Sep 2023", b"s hs traffic"]),
        )
        .done();
    let top = Tar::default()
        .exe(
            "usr/local/bin/node",
            &elf(&[
                b"https://nodejs.org/download/release/v22.12.0/",
                b"OpenSSL 3.5.4 30 Sep 2025",
            ]),
        )
        .file("usr/local/bin/.wh.legacy", b"")
        .done();
    let manifest = serde_json::json!([{
        "Config": "blobs/sha256/cc",
        "RepoTags": ["shop/api:1.4"],
        "Layers": ["blobs/sha256/aa", "blobs/sha256/bb"],
    }]);
    Tar::default()
        .file("blobs/sha256/aa", &base)
        .file("blobs/sha256/bb", &top)
        .file("blobs/sha256/cc", b"{}")
        .file("manifest.json", manifest.to_string().as_bytes())
        .done()
}

fn validate(out: &[u8]) -> Value {
    let schema: Value = serde_json::from_str(SCHEMA).unwrap();
    let validator = jsonschema::draft202012::new(&schema).unwrap();
    let v: Value = serde_json::from_slice(out).unwrap();
    let errors: Vec<String> = validator.iter_errors(&v).map(|e| e.to_string()).collect();
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    v
}

#[test]
fn image_from_a_file() {
    let p = tmp("img.tar");
    std::fs::write(&p, image_archive()).unwrap();
    let o = bin()
        .args(["image", p.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let v = validate(&o.stdout);
    assert_eq!(v["scope"], "image");
    assert_eq!(v["asset"], "shop/api:1.4");
    let rows = v["findings"].as_array().unwrap();
    let row = |layer: &str| {
        rows.iter()
            .find(|f| f["layer"] == layer)
            .unwrap_or_else(|| panic!("{layer}: {rows:#?}"))
    };
    assert_eq!(row("System OpenSSL")["status"], "not_pq");
    assert_eq!(row("Node.js outbound")["status"], "pq");
    assert!(rows
        .iter()
        .all(|f| !f["layer"].as_str().unwrap().contains("legacy")));
    // The fix plan rebuilds the image rather than upgrading inside it.
    let fix = row("System OpenSSL")["fix"].to_string();
    assert!(fix.contains("Rebuild the image"), "{fix}");
    // Nothing contacted, and --strict sees the classical row.
    let o = bin()
        .args(["image", p.to_str().unwrap(), "--strict"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("Contacted: nothing outside this machine"));
}

#[test]
fn image_from_stdin_gzipped() {
    use flate2::write::GzEncoder;
    let mut gz = GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&image_archive()).unwrap();
    let data = gz.finish().unwrap();
    let mut child = bin()
        .args(["image", "-", "--format", "markdown"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&data).unwrap();
    let o = child.wait_with_output().unwrap();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let md = String::from_utf8(o.stdout).unwrap();
    assert!(
        md.contains("Scope: image") && md.contains("Asset: shop/api:1.4"),
        "{md}"
    );
}

#[test]
fn image_errors_and_bombs_exit_1() {
    // Not an archive.
    let p = tmp("junk.tar");
    std::fs::write(&p, b"definitely not a tar file, just some bytes").unwrap();
    let o = bin().args(["image", p.to_str().unwrap()]).output().unwrap();
    assert_eq!(o.status.code(), Some(1));
    // A manifest naming a layer outside the archive.
    let evil = Tar::default()
        .file("manifest.json", br#"[{"Layers":["../../etc/passwd"]}]"#)
        .done();
    let p = tmp("evil.tar");
    std::fs::write(&p, evil).unwrap();
    let o = bin().args(["image", p.to_str().unwrap()]).output().unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("unsafe layer path"));
    // A missing file named like one is not taken for an image reference.
    let o = bin().args(["image", "./nope.tar"]).output().unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("no such file"));
}

#[test]
fn image_and_no_exec_plans() {
    let p = tmp("img.tar");
    std::fs::write(&p, image_archive()).unwrap();
    let o = bin()
        .args(["image", p.to_str().unwrap(), "--plan"])
        .output()
        .unwrap();
    let plan = String::from_utf8(o.stdout).unwrap();
    assert!(
        plan.contains("what `image` would do") && plan.contains("never extracted"),
        "{plan}"
    );
    let o = bin()
        .args(["image", "registry.example/app:1", "--plan", "--json"])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    let runs = v["runs"].to_string();
    assert!(
        runs.contains("docker image save registry.example/app:1"),
        "{runs}"
    );
    assert!(v["outbound"][0].as_str().unwrap().starts_with("none"));
    let o = bin()
        .args(["image", "registry.example/app:1", "--plan", "--online"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&o.stdout).contains("registry.example:443/tcp"));
    let o = bin()
        .args(["docker", "--no-exec", "--plan"])
        .output()
        .unwrap();
    let plan = String::from_utf8(o.stdout).unwrap();
    assert!(
        plan.contains("docker export") && plan.contains("no docker exec"),
        "{plan}"
    );
    // --no-exec doesn't take a binary to copy in.
    let o = bin()
        .args(["docker", "--no-exec", "--binary", "/bin/true"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
}

// --- --redact ------------------------------------------------------------

const SECRETS: &[&str] = &[
    "db.internal.corp.example",
    "payments.example.com",
    "10.20.30.40",
    "2001:db8:dead:beef::7",
    "/srv/customer-acme",
    "/home/alice-ops",
    "alice-ops",
    "secret-host-77",
    "shop-prod",
    "billing-db",
    "ab12cd34ef56",
];

fn sensitive_report() -> PathBuf {
    let p = tmp("sensitive.json");
    let r = serde_json::json!({"findings": [
        {"layer": "tls db.internal.corp.example:443", "status": "not_pq",
         "detail": "TLS 1.3, classical only: X25519 (10.20.30.40)", "check": "tls",
         "evidence": {"protocol": "tls", "endpoint": "db.internal.corp.example:443",
            "cert": {"subject": "CN=db.internal.corp.example", "issuer": "CN=Corp CA",
                     "key_algorithm": "EC", "signature_algorithm": "ecdsa-with-SHA256",
                     "not_before_unix": 0, "not_after_unix": 1, "sha256": "ab12cd34ef56", "pq": false}}},
        {"layer": "ssh [2001:db8:dead:beef::7]:22", "status": "pq", "detail": "mlkem768x25519-sha256", "check": "ssh"},
        {"layer": "svc shop-prod/billing-db:5432", "status": "not_pq", "detail": "billing-db.shop-prod.svc:5432 classical", "check": "postgres"},
        {"layer": "nginx config", "status": "not_pq",
         "detail": "ssl_ecdh_curve pins classical groups in /srv/customer-acme/nginx/site.conf, proxies to https://payments.example.com/api",
         "check": "nginx"},
        {"layer": "SSH keys (/home/alice-ops/.ssh)", "status": "info", "detail": "2 keys", "check": "ssh-keys",
         "items": [{"name": "alice-ops@secret-host-77", "detail": "ed25519"}]}
    ]});
    std::fs::write(&p, r.to_string()).unwrap();
    p
}

fn redacted(args: &[&str]) -> (String, String) {
    let o = bin()
        .args(args)
        .env("HOSTNAME", "secret-host-77")
        .env("USER", "alice-ops")
        .output()
        .unwrap();
    assert!(
        matches!(o.status.code(), Some(0 | 2)),
        "{args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    (
        String::from_utf8(o.stdout).unwrap(),
        String::from_utf8(o.stderr).unwrap(),
    )
}

#[test]
fn redact_leaves_no_host_ip_path_or_user_in_any_format() {
    let from = sensitive_report();
    let from = from.to_str().unwrap();
    // Without --redact they are all there (the test would mean nothing otherwise).
    let (plain, _) = redacted(&["heal", "--from", from, "--json"]);
    for s in &SECRETS[..9] {
        assert!(plain.contains(s), "{s} missing from the unredacted report");
    }
    for format in ["json", "html", "markdown", "sarif", "table"] {
        let (out, err) = redacted(&["heal", "--from", from, "--format", format, "--redact"]);
        for s in SECRETS {
            assert!(!out.contains(s), "{format}: {s} survived:\n{out}");
            assert!(!err.contains(s), "{format} stderr: {s} survived:\n{err}");
        }
        // The `from` path is in the command line: the HTML report withholds it.
        assert!(
            !out.contains("sensitive.json"),
            "{format}: the command line leaked"
        );
    }
    let (out, _) = redacted(&["heal", "--from", from, "--json", "--redact"]);
    let v = validate(out.as_bytes());
    assert!(v.get("machine_id").is_none());
    assert!(v["hostname"].as_str().unwrap().starts_with("host-"));
    // Statuses, checks and versions stay.
    let rows = v["findings"].as_array().unwrap();
    assert_eq!(rows[0]["status"], "not_pq");
    assert_eq!(rows[0]["check"], "tls");
    assert!(rows[1]["detail"]
        .as_str()
        .unwrap()
        .contains("mlkem768x25519-sha256"));
    assert_eq!(rows[0]["evidence"]["cert"]["issuer"], "CN=Corp CA");
    // Ids come from the redacted labels.
    assert!(
        rows[0]["id"].as_str().unwrap().starts_with("tls:host-"),
        "{}",
        rows[0]["id"]
    );
    // Pseudonyms are stable under a key, and differ between random keys.
    let keyed = |k: &str| {
        let (o, _) = redacted(&["heal", "--from", from, "--json", "--redact-key", k]);
        let v: Value = serde_json::from_str(&o).unwrap();
        v["findings"][0]["layer"].as_str().unwrap().to_string()
    };
    assert_eq!(keyed("k1"), keyed("k1"));
    assert_ne!(keyed("k1"), keyed("k2"));
    let random = |_: u8| {
        let (o, _) = redacted(&["heal", "--from", from, "--json", "--redact"]);
        let v: Value = serde_json::from_str(&o).unwrap();
        v["findings"][0]["layer"].as_str().unwrap().to_string()
    };
    assert_ne!(random(0), random(1));
}

#[test]
fn redact_covers_image_reports_and_the_cbom() {
    let p = tmp("img.tar");
    std::fs::write(&p, image_archive()).unwrap();
    let (out, _) = redacted(&["image", p.to_str().unwrap(), "--json", "--redact"]);
    let v = validate(out.as_bytes());
    assert!(v["asset"].as_str().unwrap().starts_with("asset-"));
    assert!(
        !out.contains("shop/api") && !out.contains("/usr/lib/x86_64-linux-gnu"),
        "{out}"
    );
    assert!(out.contains("OpenSSL 3.0.15"));
    let (cbom, _) = redacted(&["image", p.to_str().unwrap(), "--cbom", "--redact"]);
    assert!(!cbom.contains("/usr/local/bin/node"), "{cbom}");
}

// --- --rate --------------------------------------------------------------

fn closed_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

#[test]
fn rate_spaces_the_connections() {
    let port = closed_port();
    let targets: Vec<String> = (0..3).map(|_| format!("127.0.0.1:{port}")).collect();
    let mut args = vec!["probe", "--json", "--timeout", "1", "--rate", "5"];
    args.extend(targets.iter().map(String::as_str));
    let t = std::time::Instant::now();
    let o = bin().args(&args).output().unwrap();
    let took = t.elapsed();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    // 3 targets, 2 refused connections each: 6 slots at 5/s, the first at once.
    assert!(took >= std::time::Duration::from_millis(950), "{took:?}");
    assert!(took < std::time::Duration::from_secs(10), "{took:?}");
    // Bad values are usage errors.
    for bad in ["0", "fast", "-3"] {
        let o = bin()
            .args(["probe", "x.example", "--rate", bad])
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(1), "--rate {bad}");
    }
    let o = bin()
        .args(["probe", "x.example", "--parallel", "0"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    // --plan shows the pace.
    let o = bin()
        .args([
            "probe",
            "x.example",
            "--rate",
            "2",
            "--parallel",
            "4",
            "--plan",
        ])
        .output()
        .unwrap();
    let plan = String::from_utf8(o.stdout).unwrap();
    assert!(
        plan.contains("at most 2 new connections per second") && plan.contains("at most 4 targets"),
        "{plan}"
    );
}
