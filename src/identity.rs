//! Which machine a report is about: its hostname, a hashed machine id, the
//! OS, and the `--asset` / `--asset-label` flags. Everything is read
//! locally (a file, `ioreg`, `reg query`, `sw_vers`); nothing touches the
//! network.

use std::collections::BTreeMap;

use serde::Serialize;

/// The HMAC key for [`hash_machine_id`]. Changing it changes every
/// machine's id, so it carries a version.
pub const MACHINE_ID_KEY: &str = "pq-doctor machine-id v1";

/// The identity fields at the top of every report.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Identity {
    /// `--asset`, else the scope's default ([`probe_asset`],
    /// `k8s::cluster_asset`, `k8s::context_asset`), else the hostname.
    pub asset: String,
    pub hostname: String,
    /// HMAC-SHA256 of the OS machine id, keyed by [`MACHINE_ID_KEY`]; left
    /// out inside containers and when the OS has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    /// "macOS 27.2", "Ubuntu 24.04", "Windows 11".
    pub os: String,
    /// `--asset-label k=v`.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

impl Identity {
    /// Read this machine's identity, with the flags' asset and labels.
    pub fn collect(asset: Option<&str>, labels: &[(String, String)]) -> Identity {
        let hostname = hostname().unwrap_or_else(|| "unknown".into());
        Identity {
            asset: asset
                .map(str::to_string)
                .unwrap_or_else(|| hostname.clone()),
            hostname,
            machine_id: machine_id(),
            os: os_name(),
            // A key given twice: the last value wins.
            labels: labels.iter().cloned().collect(),
        }
    }
}

/// This machine's name.
pub fn hostname() -> Option<String> {
    for var in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(h) = std::env::var(var) {
            if !h.trim().is_empty() {
                return Some(h.trim().to_string());
            }
        }
    }
    if let Ok(h) = std::fs::read_to_string("/etc/hostname") {
        if !h.trim().is_empty() {
            return Some(h.trim().to_string());
        }
    }
    let out = std::process::Command::new("hostname").output().ok()?;
    let h = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !h.is_empty()).then_some(h)
}

/// The OS machine id, hashed: `None` inside a container (its id belongs to
/// the image, not the machine) or when there is none.
pub fn machine_id() -> Option<String> {
    if crate::docker::in_container() {
        return None;
    }
    raw_machine_id().map(|raw| hash_machine_id(&raw))
}

/// HMAC-SHA256 of the raw id (trimmed, lower-cased), keyed by
/// [`MACHINE_ID_KEY`], as hex: what systemd recommends for an
/// application-specific id, so the raw id never leaves the machine and
/// other tools' ids can't be matched to it.
pub fn hash_machine_id(raw: &str) -> String {
    use aws_lc_rs::hmac;
    let key = hmac::Key::new(hmac::HMAC_SHA256, MACHINE_ID_KEY.as_bytes());
    let tag = hmac::sign(&key, raw.trim().to_ascii_lowercase().as_bytes());
    tag.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// Where the raw machine id comes from, for `--plan`.
pub fn machine_id_source() -> &'static str {
    if cfg!(target_os = "macos") {
        "ioreg -rd1 -c IOPlatformExpertDevice (IOPlatformUUID)"
    } else if cfg!(windows) {
        "reg query HKLM\\SOFTWARE\\Microsoft\\Cryptography /v MachineGuid"
    } else {
        "/etc/machine-id (or /var/lib/dbus/machine-id)"
    }
}

fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(cmd).args(args).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(target_os = "macos")]
fn raw_machine_id() -> Option<String> {
    parse_ioreg(&run(
        "/usr/sbin/ioreg",
        &["-rd1", "-c", "IOPlatformExpertDevice"],
    )?)
}

#[cfg(windows)]
fn raw_machine_id() -> Option<String> {
    parse_machine_guid(&run(
        "reg",
        &[
            "query",
            r"HKLM\SOFTWARE\Microsoft\Cryptography",
            "/v",
            "MachineGuid",
        ],
    )?)
}

#[cfg(not(any(target_os = "macos", windows)))]
fn raw_machine_id() -> Option<String> {
    ["/etc/machine-id", "/var/lib/dbus/machine-id"]
        .iter()
        .find_map(|p| {
            let s = std::fs::read_to_string(p).ok()?;
            let s = s.trim();
            (!s.is_empty() && s != "uninitialized").then(|| s.to_string())
        })
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
/// The IOPlatformUUID from `ioreg -rd1 -c IOPlatformExpertDevice`.
pub fn parse_ioreg(out: &str) -> Option<String> {
    out.lines()
        .find(|l| l.contains("\"IOPlatformUUID\""))
        .and_then(|l| l.split('=').nth(1))
        .map(|v| v.trim().trim_matches('"').to_string())
        .filter(|v| !v.is_empty())
}

#[cfg_attr(not(windows), allow(dead_code))]
/// MachineGuid from `reg query ... /v MachineGuid`:
/// "    MachineGuid    REG_SZ    1b2c3d4e-...".
pub fn parse_machine_guid(out: &str) -> Option<String> {
    out.lines()
        .find(|l| l.trim_start().starts_with("MachineGuid"))
        .and_then(|l| l.split_whitespace().nth(2))
        .map(str::to_string)
}

/// The OS name and version.
pub fn os_name() -> String {
    if cfg!(target_os = "macos") {
        return match run("/usr/bin/sw_vers", &["-productVersion"]) {
            Some(v) if !v.trim().is_empty() => format!("macOS {}", v.trim()),
            _ => "macOS".into(),
        };
    }
    if cfg!(windows) {
        let build = run("cmd", &["/c", "ver"]).and_then(|v| crate::windows::parse_build(&v));
        let product = run(
            "reg",
            &[
                "query",
                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                "/v",
                "ProductName",
            ],
        );
        return windows_name(product.as_deref(), build.map(|b| b.0));
    }
    match std::fs::read_to_string("/etc/os-release") {
        Ok(s) => os_release_name(&s),
        Err(_) => std::env::consts::OS.to_string(),
    }
}

/// "Ubuntu 24.04" from /etc/os-release: NAME and VERSION_ID.
pub fn os_release_name(s: &str) -> String {
    let get = |k: &str| {
        s.lines()
            .find_map(|l| l.strip_prefix(&format!("{k}=")))
            .map(|v| v.trim().trim_matches('"').to_string())
            .filter(|v| !v.is_empty())
    };
    match (get("NAME"), get("VERSION_ID")) {
        (Some(n), Some(v)) => format!("{n} {v}"),
        (Some(n), None) => n,
        _ => get("PRETTY_NAME").unwrap_or_else(|| "Linux".into()),
    }
}

/// "Windows 11" from the build number (ProductName says "Windows 10" on
/// Windows 11 too); servers keep their ProductName.
pub fn windows_name(reg_product_name: Option<&str>, build: Option<u32>) -> String {
    let product = reg_product_name.and_then(|out| {
        out.lines()
            .find(|l| l.trim_start().starts_with("ProductName"))
            .and_then(|l| l.split_once("REG_SZ"))
            .map(|(_, v)| v.trim().to_string())
    });
    match (product, build) {
        (Some(p), _) if p.contains("Server") => p,
        (_, Some(b)) if b >= 22000 => "Windows 11".into(),
        (_, Some(_)) => "Windows 10".into(),
        (Some(p), None) => p,
        (None, None) => "Windows".into(),
    }
}

/// `host:port`, with an IPv6 address in brackets.
pub fn endpoint(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// `probe`'s default asset: the endpoint when exactly one target was given
/// (and it parsed), else `None` (the hostname).
pub fn probe_asset(given: usize, targets: &[crate::target::Target]) -> Option<String> {
    match targets {
        [t] if given == 1 => Some(endpoint(&t.host, t.port)),
        _ => None,
    }
}

/// Characters no identity value may hold.
fn has_control(s: &str) -> bool {
    s.chars().any(char::is_control)
}

/// `--asset NAME`: 1 to 256 characters, no control characters.
pub fn parse_asset(s: &str) -> Result<String, String> {
    if s.trim().is_empty() {
        return Err("the asset name is empty".into());
    }
    if s.chars().count() > 256 {
        return Err("the asset name is longer than 256 characters".into());
    }
    if has_control(s) {
        return Err("the asset name has a control character".into());
    }
    Ok(s.to_string())
}

/// `--asset-label KEY=VALUE`: a key of 1 to 63 of `A-Z a-z 0-9 _ . -`, a
/// value of at most 256 characters without control characters.
pub fn parse_label(s: &str) -> Result<(String, String), String> {
    let Some((k, v)) = s.split_once('=') else {
        return Err(format!("expected KEY=VALUE, got {s:?}"));
    };
    if k.is_empty() || k.len() > 63 {
        return Err(format!("label key {k:?} must be 1 to 63 characters"));
    }
    if !k
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    {
        return Err(format!(
            "label key {k:?} may only use letters, digits, '_', '.' and '-'"
        ));
    }
    if v.chars().count() > 256 {
        return Err(format!(
            "the value of label {k:?} is longer than 256 characters"
        ));
    }
    if has_control(v) {
        return Err(format!("the value of label {k:?} has a control character"));
    }
    Ok((k.to_string(), v.to_string()))
}

/// A value for `--supplier`, `--owner` or `--environment`: up to 256
/// characters, non-empty, no control characters.
pub fn parse_label_value(s: &str) -> Result<String, String> {
    let t = s.trim();
    if t.is_empty() {
        return Err("the value is empty".into());
    }
    if t.chars().count() > 256 {
        return Err("the value is longer than 256 characters".into());
    }
    if has_control(t) {
        return Err("the value has a control character".into());
    }
    Ok(t.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_id_is_hashed_with_the_app_key() {
        let h = hash_machine_id("4c4c4544-0042-3510-8051-b4c04f4a4d32\n");
        assert_eq!(h.len(), 64);
        assert!(h
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase()));
        assert!(!h.contains("4c4c4544"));
        // Case and whitespace don't change it: macOS prints upper case.
        assert_eq!(h, hash_machine_id("4C4C4544-0042-3510-8051-B4C04F4A4D32"));
        assert_ne!(h, hash_machine_id("4c4c4544-0042-3510-8051-b4c04f4a4d33"));
        // HMAC-SHA256, key "pq-doctor machine-id v1": pinned so a change is noticed.
        assert_eq!(hash_machine_id("abc"), {
            let key =
                aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, b"pq-doctor machine-id v1");
            aws_lc_rs::hmac::sign(&key, b"abc")
                .as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        });
    }

    #[test]
    fn parses_ioreg_and_reg() {
        let ioreg = "+-o J316sAP  <class IOPlatformExpertDevice>\n    {\n      \"IOPlatformSerialNumber\" = \"X\"\n      \"IOPlatformUUID\" = \"A1B2C3D4-0000-1111-2222-333344445555\"\n    }\n";
        assert_eq!(
            parse_ioreg(ioreg).as_deref(),
            Some("A1B2C3D4-0000-1111-2222-333344445555")
        );
        assert_eq!(parse_ioreg("nothing"), None);
        let reg = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography\r\n    MachineGuid    REG_SZ    1b2c3d4e-aaaa-bbbb-cccc-000011112222\r\n\r\n";
        assert_eq!(
            parse_machine_guid(reg).as_deref(),
            Some("1b2c3d4e-aaaa-bbbb-cccc-000011112222")
        );
    }

    #[test]
    fn os_names() {
        assert_eq!(
            os_release_name(
                "NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n"
            ),
            "Ubuntu 24.04"
        );
        assert_eq!(
            os_release_name("NAME=\"Arch Linux\"\nPRETTY_NAME=\"Arch Linux\"\n"),
            "Arch Linux"
        );
        assert_eq!(os_release_name(""), "Linux");
        let pn = |p: &str| format!("\r\n    ProductName    REG_SZ    {p}\r\n");
        assert_eq!(
            windows_name(Some(&pn("Windows 10 Pro")), Some(26100)),
            "Windows 11"
        );
        assert_eq!(
            windows_name(Some(&pn("Windows 10 Pro")), Some(19045)),
            "Windows 10"
        );
        assert_eq!(
            windows_name(Some(&pn("Windows Server 2025 Datacenter")), Some(26100)),
            "Windows Server 2025 Datacenter"
        );
        assert_eq!(windows_name(None, None), "Windows");
    }

    #[test]
    fn labels_are_validated() {
        assert_eq!(
            parse_label("env=prod").unwrap(),
            ("env".into(), "prod".into())
        );
        assert_eq!(parse_label("team.name=a=b").unwrap().1, "a=b");
        assert_eq!(parse_label("empty=").unwrap().1, "");
        for bad in [
            "noequals",
            "=v",
            "bad key=v",
            "k/x=v",
            "ключ=v",
            &format!("{}=v", "k".repeat(64)),
            &format!("k={}", "v".repeat(257)),
            "k=a\nb",
            "k=a\u{7}",
        ] {
            assert!(parse_label(bad).is_err(), "{bad:?}");
        }
        assert!(parse_label(&format!("{}=v", "k".repeat(63))).is_ok());
        assert!(parse_label(&format!("k={}", "é".repeat(256))).is_ok());
        assert!(parse_asset("web-01").is_ok());
        for bad in ["", "  ", "a\tb", &"x".repeat(257)] {
            assert!(parse_asset(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            parse_label_value("  Acme Payments  ").unwrap(),
            "Acme Payments"
        );
        assert_eq!(
            parse_label_value(&"é".repeat(256)).unwrap().chars().count(),
            256
        );
        for bad in ["", "  ", "a\u{1}b", &"x".repeat(257)] {
            assert!(parse_label_value(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn probe_asset_is_the_single_endpoint() {
        use crate::target::parse_target;
        let one = [parse_target("https://shop.example.com/path").unwrap()];
        assert_eq!(
            probe_asset(1, &one).as_deref(),
            Some("shop.example.com:443")
        );
        let db = [parse_target("postgres://db.internal:5433").unwrap()];
        assert_eq!(probe_asset(1, &db).as_deref(), Some("db.internal:5433"));
        let v6 = [parse_target("[2001:db8::1]:8443").unwrap()];
        assert_eq!(probe_asset(1, &v6).as_deref(), Some("[2001:db8::1]:8443"));
        let two = [
            parse_target("a.example.com").unwrap(),
            parse_target("b.example.com").unwrap(),
        ];
        assert_eq!(probe_asset(2, &two), None);
        // Two given, one of them unparseable: still several targets.
        assert_eq!(probe_asset(2, &one), None);
        assert_eq!(probe_asset(0, &[]), None);
    }

    #[test]
    fn collect_uses_the_hostname_as_the_default_asset() {
        let id = Identity::collect(None, &[("env".into(), "prod".into())]);
        assert_eq!(id.asset, id.hostname);
        assert_eq!(id.labels["env"], "prod");
        let id = Identity::collect(Some("web-01"), &[]);
        assert_eq!(id.asset, "web-01");
        let json = serde_json::to_value(&id).unwrap();
        assert!(json.get("labels").is_none(), "{json}");
    }
}
