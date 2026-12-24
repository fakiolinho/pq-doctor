//! VPNs on this machine (`scan`): strongSwan and Libreswan IKE proposals,
//! WireGuard tunnels; and appliance hints for `probe` rows.
//!
//! Sources:
//! - strongSwan: ML-KEM (`mlkem512/768/1024`, as `keN_` additional key
//!   exchanges) since 6.0.0,
//!   <https://strongswan.org/blog/2024/12/03/strongswan-6.0.0-released.html>,
//!   <https://docs.strongswan.org/docs/latest/config/proposals.html>; the
//!   default proposal has no ML-KEM.
//! - Libreswan: RFC 9370 and ML-KEM-768 since 5.4 (`addke1=ml_kem_768`, NSS
//!   3.118.1+), <https://github.com/libreswan/libreswan/blob/main/CHANGES>,
//!   <https://github.com/libreswan/libreswan/blob/v5.4/configs/d.ipsec.conf/sect/proposals.txt>;
//!   the default `ike=` has no ML-KEM.
//! - WireGuard: Curve25519 (<https://www.wireguard.com/protocol/>); wg(8):
//!   PresharedKey adds symmetric keying "for post-quantum resistance";
//!   Rosenpass (<https://rosenpass.eu/>) feeds WireGuard a PSK from a
//!   post-quantum key exchange.

use std::path::{Path, PathBuf};

use crate::heal::{Remedy, Step};
use crate::report::{Finding, Item, Status};

/// Runs a command: stdout and stderr, `None` if it isn't installed.
pub type Run<'a> = &'a (dyn Fn(&str, &[&str]) -> Option<String> + Sync);

/// `6.0.1` from `strongSwan 6.0.1 swanctl`, `Linux strongSwan U5.9.5/K6.1`,
/// `Libreswan 5.4` or `wireguard-tools v1.0.20210914 - ...`.
pub fn version(text: &str) -> Option<(u32, u32, u32)> {
    text.split_whitespace().find_map(|w| {
        let w = w.trim_start_matches(['U', 'v']);
        let w = w.split('/').next()?;
        let mut parts = w.split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next()?.parse().ok()?;
        let patch = parts
            .next()
            .map(|p| {
                p.chars()
                    .take_while(char::is_ascii_digit)
                    .collect::<String>()
                    .parse()
                    .unwrap_or(0)
            })
            .unwrap_or(0);
        Some((major, minor, patch))
    })
}

fn vstr(v: (u32, u32, u32)) -> String {
    format!("{}.{}.{}", v.0, v.1, v.2)
}

/// One IKE connection's proposals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conn {
    pub name: String,
    /// The `proposals`/`ike=` value; `None`: the default (no ML-KEM).
    pub ike: Option<String>,
    /// IKEv1 only (`keyexchange=ikev1`, `ikev2=no`).
    pub v1: bool,
}

/// ML-KEM in one proposal: `mlkem768`, `ke1_mlkem768` (strongSwan),
/// `ml_kem_768` / `addke1=ml_kem_768` (Libreswan).
fn has_mlkem(p: &str) -> bool {
    let p = p.to_ascii_lowercase();
    p.contains("mlkem") || p.contains("ml_kem") || p.contains("ml-kem")
}

/// strongSwan `keN_none`: the additional key exchange is optional.
fn optional_ke(p: &str) -> bool {
    p.to_ascii_lowercase()
        .split(['-', ';', ' '])
        .any(|t| t.len() == 8 && t.starts_with("ke") && t.ends_with("_none"))
}

pub fn judge(c: &Conn) -> (Status, String) {
    if c.v1 {
        return (
            Status::NotPq,
            "IKEv1: no post-quantum key exchange; move it to IKEv2".into(),
        );
    }
    let Some(ike) = c.ike.as_deref() else {
        return (Status::NotPq, "default proposals: no ML-KEM".into());
    };
    let props: Vec<&str> = ike
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty() && *p != "default")
        .collect();
    let pq = props.iter().filter(|p| has_mlkem(p)).count();
    let optional = props.iter().any(|p| has_mlkem(p) && optional_ke(p));
    let defaults = ike.split(',').any(|p| p.trim() == "default");
    if pq == 0 {
        (Status::NotPq, format!("{ike}: no ML-KEM"))
    } else if pq == props.len() && !optional && !defaults {
        (Status::Pq, format!("{ike}: ML-KEM required"))
    } else {
        (
            Status::Partial,
            format!("{ike}: ML-KEM offered, classical still accepted"),
        )
    }
}

/// `connections { <name> { proposals = ... } }` in swanctl.conf. A
/// connection without `proposals` uses the default (no ML-KEM).
pub fn swanctl_conns(text: &str) -> Vec<Conn> {
    let mut stack: Vec<String> = Vec::new();
    let mut out: Vec<Conn> = Vec::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(name) = line.strip_suffix('{') {
            let name = name.trim().to_string();
            if stack.len() == 1 && stack[0] == "connections" {
                out.push(Conn {
                    name: name.clone(),
                    ike: None,
                    v1: false,
                });
            }
            stack.push(name);
            continue;
        }
        if line.starts_with('}') {
            stack.pop();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let in_conn = stack.len() == 2 && stack[0] == "connections";
            if !in_conn {
                continue;
            }
            let Some(c) = out.last_mut() else { continue };
            match k.trim() {
                "proposals" => c.ike = Some(v.trim().to_string()),
                "version" => c.v1 = v.trim() == "1",
                _ => {}
            }
        }
    }
    out
}

/// `conn <name>` sections of ipsec.conf (strongSwan's stroke or Libreswan),
/// with `ike=`; `conn %default` applies to the others.
pub fn ipsec_conf_conns(text: &str) -> Vec<Conn> {
    let mut out: Vec<Conn> = Vec::new();
    let mut default = Conn {
        name: "%default".into(),
        ike: None,
        v1: false,
    };
    let mut in_default = false;
    let mut in_conn = false;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("");
        if line.trim().is_empty() {
            continue;
        }
        let indented = line.starts_with([' ', '\t']);
        let t = line.trim();
        if !indented {
            in_conn = false;
            in_default = false;
            if let Some(name) = t.strip_prefix("conn ") {
                let name = name.trim();
                if name == "%default" {
                    in_default = true;
                } else {
                    in_conn = true;
                    out.push(Conn {
                        name: name.to_string(),
                        ike: None,
                        v1: false,
                    });
                }
            }
            continue;
        }
        let Some((k, v)) = t.split_once('=') else {
            continue;
        };
        let target = if in_default {
            &mut default
        } else if in_conn {
            match out.last_mut() {
                Some(c) => c,
                None => continue,
            }
        } else {
            continue;
        };
        let v = v.trim().trim_matches('"');
        match k.trim() {
            "ike" => target.ike = Some(v.to_string()),
            "keyexchange" => target.v1 = v == "ikev1",
            "ikev2" => target.v1 = matches!(v, "no" | "never"),
            _ => {}
        }
    }
    for c in &mut out {
        if c.ike.is_none() {
            c.ike.clone_from(&default.ike);
        }
        c.v1 |= default.v1;
    }
    out
}

/// What reading a set of config files gave.
#[derive(Default)]
struct Read {
    conns: Vec<Conn>,
    files: usize,
    denied: Vec<PathBuf>,
}

impl Read {
    fn file(&mut self, p: &Path, parse: fn(&str) -> Vec<Conn>) {
        match std::fs::read_to_string(p) {
            Ok(t) => {
                self.files += 1;
                self.conns.extend(parse(&t));
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                self.denied.push(p.to_path_buf())
            }
            Err(_) => {}
        }
    }
    /// `dir/*.conf`.
    fn dir(&mut self, d: &Path, parse: fn(&str) -> Vec<Conn>) {
        match std::fs::read_dir(d) {
            Ok(rd) => {
                let mut v: Vec<PathBuf> = rd
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.extension().is_some_and(|e| e == "conf"))
                    .collect();
                v.sort();
                for p in v {
                    self.file(&p, parse);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                self.denied.push(d.to_path_buf())
            }
            Err(_) => {}
        }
    }
}

/// The row for an IPsec implementation: its version and its connections.
fn ipsec_row(
    product: &str,
    v: Option<(u32, u32, u32)>,
    first_pq: (u32, u32, u32),
    read: &Read,
) -> Finding {
    let ver = v
        .map(|v| format!("{product} {}", vstr(v)))
        .unwrap_or_else(|| product.into());
    let too_old = v.is_some_and(|v| v < first_pq);
    let items: Vec<Item> = read
        .conns
        .iter()
        .map(|c| {
            let (s, d) = judge(c);
            let (s, d) = if too_old && s != Status::NotPq {
                (Status::NotPq, format!("{d} (but {ver} can't use ML-KEM)"))
            } else {
                (s, d)
            };
            Item {
                name: c.name.clone(),
                status: Some(s),
                detail: d,
            }
        })
        .collect();
    if !read.denied.is_empty() {
        crate::privs::limited(
            crate::privs::Need::Config,
            format!("{product} config ({})", read.denied[0].display()),
        );
    }
    let old = format!("{ver}: no ML-KEM before {product} {}", vstr(first_pq));
    if items.is_empty() {
        if too_old {
            Finding::new(product, Status::NotPq, old)
        } else if !read.denied.is_empty() {
            Finding::new(
                product,
                Status::Unknown,
                format!(
                    "{ver}: can't read its config ({}): run with sudo to see its IKE proposals",
                    read.denied[0].display()
                ),
            )
        } else {
            Finding::new(
                product,
                Status::Info,
                format!("{ver}: no IKE connections configured"),
            )
        }
    } else {
        let n = items.len();
        let pq = items
            .iter()
            .filter(|i| i.status == Some(Status::Pq))
            .count();
        let classical = items
            .iter()
            .filter(|i| i.status == Some(Status::NotPq))
            .count();
        let status = if pq == n {
            Status::Pq
        } else if classical == n {
            Status::NotPq
        } else {
            Status::Partial
        };
        let mut detail = if too_old {
            old
        } else {
            format!(
                "{ver}: {pq} of {n} IKE connection{} require ML-KEM{}",
                if n == 1 { "" } else { "s" },
                if classical > 0 {
                    format!(", {classical} classical only")
                } else {
                    String::new()
                }
            )
        };
        if !read.denied.is_empty() {
            detail.push_str("; some config files are root-only: sudo shows more");
        }
        Finding::new(product, status, detail).with_items(items)
    }
}

/// The strongSwan and Libreswan rows.
pub fn ipsec(root: &Path, run: Run) -> Vec<Finding> {
    let mut out = Vec::new();
    let swanctl = run("swanctl", &["--version"]).filter(|o| o.contains("strongSwan"));
    let ipsec = run("ipsec", &["--version"]);
    let ipsec_strongswan = ipsec.as_deref().filter(|o| o.contains("strongSwan"));
    let libreswan = ipsec.as_deref().filter(|o| o.contains("Libreswan"));

    if swanctl.is_some() || ipsec_strongswan.is_some() {
        let v = swanctl
            .as_deref()
            .and_then(version)
            .or_else(|| ipsec_strongswan.and_then(version));
        let mut read = Read::default();
        for base in [
            "etc/swanctl",
            "etc/strongswan/swanctl",
            "usr/local/etc/swanctl",
        ] {
            let b = root.join(base);
            read.file(&b.join("swanctl.conf"), swanctl_conns);
            read.dir(&b.join("conf.d"), swanctl_conns);
        }
        if ipsec_strongswan.is_some() {
            for p in ["etc/ipsec.conf", "etc/strongswan/ipsec.conf"] {
                read.file(&root.join(p), ipsec_conf_conns);
            }
        }
        out.push(ipsec_row("strongSwan", v, (6, 0, 0), &read).with_check("strongswan"));
    }
    if let Some(text) = libreswan {
        let mut read = Read::default();
        read.file(&root.join("etc/ipsec.conf"), ipsec_conf_conns);
        read.dir(&root.join("etc/ipsec.d"), ipsec_conf_conns);
        out.push(ipsec_row("Libreswan", version(text), (5, 4, 0), &read).with_check("libreswan"));
    }
    out
}

/// `[Peer]` sections and how many set a PresharedKey, from a wg-quick
/// config. Key values are never kept.
pub fn wg_peers(conf: &str) -> (usize, usize) {
    let mut peers = 0;
    let mut psk = 0;
    for l in conf.lines() {
        let l = l.split('#').next().unwrap_or("").trim();
        if l.eq_ignore_ascii_case("[peer]") {
            peers += 1;
        } else if let Some((k, v)) = l.split_once('=') {
            if k.trim().eq_ignore_ascii_case("presharedkey") && !v.trim().is_empty() {
                psk += 1;
            }
        }
    }
    (peers, psk)
}

/// `wg show all preshared-keys` (root only): `iface\tpeer\tpsk|(none)`.
pub fn wg_show_peers(out: &str) -> Option<(usize, usize)> {
    let rows: Vec<Vec<&str>> = out
        .lines()
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .filter(|f| f.len() == 3)
        .collect();
    if rows.is_empty() {
        return None;
    }
    let psk = rows.iter().filter(|f| f[2].trim() != "(none)").count();
    Some((rows.len(), psk))
}

const ROSENPASS: &str = "https://rosenpass.eu/";

/// The WireGuard row.
pub fn wireguard(root: &Path, run: Run) -> Option<Finding> {
    let tools = run("wg", &["--version"]).filter(|o| o.contains("wireguard-tools"));
    let dirs: Vec<PathBuf> = [
        "etc/wireguard",
        "opt/homebrew/etc/wireguard",
        "usr/local/etc/wireguard",
    ]
    .iter()
    .map(|d| root.join(d))
    .filter(|d| d.exists())
    .collect();
    if tools.is_none() && dirs.is_empty() {
        return None;
    }
    let label = match tools.as_deref().and_then(version) {
        Some(v) => format!("WireGuard (wireguard-tools {})", vstr(v)),
        None => "WireGuard".to_string(),
    };
    // Running interfaces first (root), then the wg-quick configs.
    let mut seen = tools
        .is_some()
        .then(|| run("wg", &["show", "all", "preshared-keys"]))
        .flatten()
        .as_deref()
        .and_then(wg_show_peers);
    let mut tunnels = 0;
    let mut denied: Option<PathBuf> = None;
    if seen.is_none() {
        let mut total = (0, 0);
        for d in &dirs {
            match std::fs::read_dir(d) {
                Ok(rd) => {
                    for e in rd.flatten() {
                        let p = e.path();
                        if !p.extension().is_some_and(|x| x == "conf") {
                            continue;
                        }
                        match std::fs::read_to_string(&p) {
                            Ok(t) => {
                                tunnels += 1;
                                let (a, b) = wg_peers(&t);
                                total = (total.0 + a, total.1 + b);
                            }
                            Err(_) => denied = Some(p),
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    denied = Some(d.clone())
                }
                Err(_) => {}
            }
        }
        if tunnels > 0 {
            seen = Some(total);
        }
    }
    if let Some(p) = &denied {
        crate::privs::limited(
            crate::privs::Need::Config,
            format!("WireGuard config ({})", p.display()),
        );
    }
    let rosenpass =
        run("rosenpass", &["--version"]).is_some() || root.join("etc/rosenpass").exists();
    let rp = if rosenpass {
        format!("; Rosenpass is installed: it can feed the PSKs from a post-quantum key exchange ({ROSENPASS})")
    } else {
        String::new()
    };
    let f = match seen {
        Some((peers, psk)) if peers > 0 => {
            let psk_text = if psk == 0 {
                "no peer sets a PresharedKey".to_string()
            } else {
                format!(
                    "{psk} of {peers} peers set a PresharedKey, a mitigation only if it was shared over a post-quantum channel (it isn't a PQ key exchange)"
                )
            };
            Finding::new(
                label,
                Status::NotPq,
                format!("Curve25519 key exchange, not post-quantum; {psk_text}{rp}"),
            )
        }
        _ if denied.is_some() => Finding::new(
            label,
            Status::Unknown,
            format!(
                "can't read {} (root only): run with sudo to see the tunnels; WireGuard's key exchange is Curve25519, not post-quantum{rp}",
                denied.as_ref().map(|p| p.display().to_string()).unwrap_or_default()
            ),
        ),
        _ => Finding::new(
            label,
            Status::Info,
            format!("no WireGuard tunnels found; WireGuard's key exchange is Curve25519, not post-quantum{rp}"),
        ),
    };
    Some(f.with_check("wireguard"))
}

/// Every VPN row for `scan`.
pub fn audit(root: &Path, run: Run) -> Vec<Finding> {
    let mut v = ipsec(root, run);
    v.extend(wireguard(root, run));
    v
}

/// An appliance recognised from its default certificate or, for F5 and
/// NetScaler, from documented response cookies/headers. Cisco ASA and Palo
/// Alto are left out: their default names aren't documented, and their
/// headers are not distinctive enough.
pub struct Appliance {
    pub vendor: &'static str,
    /// The vendor's post-quantum documentation.
    pub doc: &'static str,
}

pub const FORTINET: Appliance = Appliance {
    vendor: "Fortinet (FortiGate or another Fortinet appliance)",
    doc: "https://docs.fortinet.com/document/fortigate/7.6.5/administration-guide/229631",
};
pub const NETSCALER: Appliance = Appliance {
    vendor: "Citrix NetScaler",
    doc: "https://docs.netscaler.com/en-us/citrix-adc/current-release/ssl/hybrid-pqc.html",
};
pub const F5: Appliance = Appliance {
    vendor: "F5 BIG-IP",
    doc: "https://techdocs.f5.com/en-us/bigip-17-5-1/big-ip-release-notes/big-ip-new-features.html",
};

/// Recognise an appliance from a certificate's subject and issuer (the CN,
/// or the whole name when there is no CN).
///
/// - Fortinet: factory certificates are issued by Fortinet's
///   `fortinet-subca*` CAs; some FortiGates use CN=FortiGate
///   (<https://community.fortinet.com/t5/FortiGate/Troubleshooting-Tip-The-Fortinet-Factory-certificate-shows-CN/ta-p/424996>).
/// - NetScaler: the self-signed `ns-server-certificate` is
///   `O=Citrix ANG, OU=NS Internal, CN=default XXXXXX`
///   (<https://docs.netscaler.com/us/en/citrix-adc/current-release/ssl/ssl-certificates/install-link-and-update-certificates.html>).
pub fn appliance(subject: &str, issuer: &str) -> Option<&'static Appliance> {
    let i = issuer.to_ascii_lowercase();
    if i.starts_with("fortinet-subca") || i.contains("o=fortinet") || subject == "FortiGate" {
        return Some(&FORTINET);
    }
    let netscaler_cn = |s: &str| {
        s.strip_prefix("default ").is_some_and(|r| {
            r.len() == 6
                && r.chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        })
    };
    if (netscaler_cn(subject) && issuer == subject) || i.contains("o=citrix ang") {
        return Some(&NETSCALER);
    }
    None
}

const HINT: &str = "; likely ";

/// Add "likely <vendor>" to a classical row whose certificate looks like an
/// appliance's default one.
pub fn appliance_hint(f: &mut Finding) {
    if !matches!(f.status, Status::NotPq | Status::Partial) || f.detail.contains(HINT) {
        return;
    }
    let Some(c) = f.evidence.as_ref().and_then(|e| e.cert.as_ref()) else {
        return;
    };
    if let Some(a) = appliance(&c.subject, &c.issuer) {
        f.detail.push_str(&format!(
            "{HINT}{} (its default certificate): check the vendor's firmware for ML-KEM support",
            a.vendor
        ));
    }
}

/// The appliance an HTTPS response names through its headers or cookies:
/// BIG-IP sets `BIGipServer…`, NetScaler sets `NSC_…` (and `NS-CACHE`).
/// Only those documented tells; a generic `Server` value is not enough.
fn header_appliance(headers: &[(String, String)]) -> Option<(&'static Appliance, &'static str)> {
    for (name, value) in headers {
        let n = name.as_str();
        let v = value.to_ascii_lowercase();
        if n == "set-cookie" && v.contains("bigipserver") {
            return Some((&F5, "BIGipServer cookie"));
        }
        if n == "set-cookie" && v.contains("nsc_") {
            return Some((&NETSCALER, "NSC_ cookie"));
        }
        if n == "server" && (v.contains("bigip") || v.contains("big-ip")) {
            return Some((&F5, "Server header"));
        }
        if n == "server" && (v.contains("ns-cache") || v.contains("netscaler")) {
            return Some((&NETSCALER, "Server header"));
        }
        if n.starts_with("x-citrix") || v.contains("citrix-adc") {
            return Some((&NETSCALER, "X-Citrix header"));
        }
        if n.starts_with("x-f5") {
            return Some((&F5, "X-F5 header"));
        }
    }
    None
}

/// Certificate first, then the response headers/cookies of an HTTPS probe.
pub fn appliance_hint_with_headers(f: &mut Finding, headers: &[(String, String)]) {
    appliance_hint(f);
    if !matches!(f.status, Status::NotPq | Status::Partial) || f.detail.contains(HINT) {
        return;
    }
    if let Some((a, why)) = header_appliance(headers) {
        f.detail.push_str(&format!(
            "{HINT}{} (its {why}): check the vendor's firmware for ML-KEM support",
            a.vendor
        ));
    }
}

/// The "F5 BIG-IP (BIGipServer cookie)" fragment of a row, if it has one.
/// Used by `--domain`'s inside/outside row and the fleet's cause grouping.
pub fn appliance_note(detail: &str) -> Option<String> {
    let rest = detail.split("; likely ").nth(1)?;
    Some(rest.split(": ").next().unwrap_or(rest).trim().to_string())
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

const VENDOR_DOCS: &str = "Appliances: Fortinet FortiOS 7.6 (https://docs.fortinet.com/document/fortigate/7.6.5/administration-guide/229631), Palo Alto PAN-OS 11.2/12.1 (https://docs.paloaltonetworks.com/network-security/quantum-security/administration/quantum-security-concepts/support-for-quantum-features), Cisco IOS XE 26.1 (https://blogs.cisco.com/developer/post-quantum-key-exchange-on-cisco-routers-ipsec-series-part-9): upgrade the firmware and add ML-KEM as an additional key exchange.";

/// Remedies for the VPN rows and appliance hints.
pub fn remedy(f: &Finding) -> Option<Remedy> {
    if matches!(f.status, Status::Pq | Status::Info) {
        return None;
    }
    let d = f.detail.as_str();
    if let Some(a) = [&FORTINET, &NETSCALER, &F5]
        .into_iter()
        .find(|a| d.contains(&format!("{HINT}{}", a.vendor)))
    {
        return Some(Remedy {
            summary: format!(
                "This looks like a {} appliance: its TLS comes from the vendor's firmware, not from software you can update on a box. Fix owned by: appliance firmware or configuration (network team / vendor).",
                a.vendor
            ),
            steps: vec![
                step(format!("Check the vendor's post-quantum documentation for the firmware that adds ML-KEM, and upgrade: {}", a.doc)),
                step("Then enable the hybrid group (X25519MLKEM768) in the TLS or SSL profile of this service; firmware updates often leave it off."),
                step("This is the network team's or the vendor's upgrade, not the server team's package update: use their firmware calendar."),
            ],
            verify: Some(crate::heal::probe_cmd(f)),
        });
    }
    let r = match f.check.as_str() {
        "ike" => Remedy {
            summary: "This IPsec VPN's IKEv2 key exchange is classical: recorded tunnel traffic could be decrypted later (harvest now, decrypt later).".into(),
            steps: vec![
                code(
                    "strongSwan 6.0+: add ML-KEM as an additional key exchange in swanctl.conf (both ends), then `swanctl --load-all`:",
                    "proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768",
                ),
                code(
                    "Libreswan 5.4+ (NSS 3.118.1+): in the conn, with IKE_INTERMEDIATE on:",
                    "ike=aes_gcm256-sha2_384;dh31;addke1=ml_kem_768\nintermediate=yes",
                ),
                step(VENDOR_DOCS),
                step("Both ends must support RFC 9370; keep a classical-only proposal for peers that don't until they are upgraded."),
            ],
            verify: Some(crate::heal::probe_cmd(f)),
        },
        "strongswan" if d.contains("no ML-KEM before") => Remedy {
            summary: "strongSwan before 6.0 has no ML-KEM.".into(),
            steps: vec![
                step("Upgrade to strongSwan 6.0 or newer (your distribution's package, or https://strongswan.org/download.html). ML-KEM needs the `ml` plugin, OpenSSL 3.5+ or AWS-LC, Botan 3.6+ or wolfSSL 5.7.4+."),
                code("Then add ML-KEM to the IKE proposals:", "proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768"),
            ],
            verify: Some("swanctl --version\npq-doctor scan".into()),
        },
        "strongswan" => Remedy {
            summary: "Some strongSwan connections negotiate a classical key exchange only.".into(),
            steps: vec![
                code(
                    "In swanctl.conf, give each connection's `proposals` an ML-KEM additional key exchange (both ends), then reload:",
                    "proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768\nsudo swanctl --load-all",
                ),
                step("`ke1_none` or a second proposal without ML-KEM keeps classical peers working while you migrate; drop it when every peer supports ML-KEM. See https://docs.strongswan.org/docs/latest/config/proposals.html."),
            ],
            verify: Some("pq-doctor scan --verbose   # the strongSwan row".into()),
        },
        "libreswan" if d.contains("no ML-KEM before") => Remedy {
            summary: "Libreswan before 5.4 has no ML-KEM.".into(),
            steps: vec![
                step("Upgrade to Libreswan 5.4 or newer, built with NSS 3.118.1 or newer (https://libreswan.org/)."),
                code("Then add ML-KEM to the conn:", "ike=aes_gcm256-sha2_384;dh31;addke1=ml_kem_768\nintermediate=yes"),
            ],
            verify: Some("ipsec --version\npq-doctor scan".into()),
        },
        "libreswan" => Remedy {
            summary: "Some Libreswan connections negotiate a classical key exchange only.".into(),
            steps: vec![
                code(
                    "Add an ML-KEM additional key exchange and IKE_INTERMEDIATE to each conn (both ends), then restart:",
                    "ike=aes_gcm256-sha2_384;dh31;addke1=ml_kem_768\nintermediate=yes\nsudo ipsec restart",
                ),
                step("See ipsec.conf(5) for your version: https://github.com/libreswan/libreswan/blob/v5.4/configs/d.ipsec.conf/sect/proposals.txt."),
            ],
            verify: Some("pq-doctor scan --verbose   # the Libreswan row".into()),
        },
        "wireguard" => Remedy {
            summary: "WireGuard's key exchange is Curve25519 and has no post-quantum option of its own.".into(),
            steps: vec![
                step(format!("Run Rosenpass next to WireGuard: it sets each peer's PresharedKey from a post-quantum key exchange and rotates it ({ROSENPASS}).")),
                step("A static PresharedKey (`wg genpsk`) helps only if it was exchanged over a post-quantum or offline channel; it is not a PQ key exchange."),
                step("For site-to-site links that must stay secret for years, IPsec with ML-KEM (strongSwan 6, Libreswan 5.4) is an alternative."),
            ],
            verify: None,
        },
        _ => return None,
    };
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(version("strongSwan 6.0.1 swanctl"), Some((6, 0, 1)));
        assert_eq!(version("strongSwan swanctl 5.9.5"), Some((5, 9, 5)));
        assert_eq!(
            version("Linux strongSwan U5.9.13/K6.8.0-45-generic"),
            Some((5, 9, 13))
        );
        assert_eq!(version("Libreswan 5.4"), Some((5, 4, 0)));
        // `swanctl --version` with no daemon running (strongSwan 6.1.0 image).
        assert_eq!(
            version("connecting to 'unix:///var/run/charon.vici' failed: No such file or directory\nstrongSwan 6.1.0 swanctl (--version/-V)\nshow version information"),
            Some((6, 1, 0))
        );
        assert_eq!(
            version("wireguard-tools v1.0.20210914 - https://git.zx2c4.com/wireguard-tools/"),
            Some((1, 0, 20210914))
        );
        assert_eq!(version("no version here"), None);
    }

    #[test]
    fn strongswan_proposals() {
        let conf = r#"
connections {
    # hybrid only
    site-a {
        version = 2
        proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768
        children {
            net { esp_proposals = aes256gcm16-x25519-ke1_mlkem768 }
        }
    }
    site-b {
        proposals = aes256-sha256-ecp256, aes256gcm16-prfsha384-x25519-ke1_mlkem768
    }
    site-c {
        proposals = aes256-sha256-x25519-ke1_mlkem768-ke1_none
    }
    roadwarrior {
        remote_addrs = %any
    }
    old {
        version = 1
        proposals = aes256-sha256-modp2048
    }
}
secrets { ike-1 { secret = x } }
"#;
        let c = swanctl_conns(conf);
        let names: Vec<&str> = c.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["site-a", "site-b", "site-c", "roadwarrior", "old"]);
        let s: Vec<Status> = c.iter().map(|c| judge(c).0).collect();
        assert_eq!(
            s,
            [
                Status::Pq,
                Status::Partial,
                Status::Partial,
                Status::NotPq,
                Status::NotPq
            ]
        );
        assert!(judge(&c[3]).1.contains("default"));
    }

    #[test]
    fn ipsec_conf_proposals() {
        let conf = "config setup\n  uniqueids=yes\n\nconn %default\n  ike=aes256-sha256-modp2048\n\nconn pq\n  ike=aes_gcm256-sha2_384;dh31;addke1=ml_kem_768\n  intermediate=yes\n\nconn plain\n  left=1.2.3.4\n\nconn v1\n  ikev2=no\n  ike=aes256-sha256;mlkem768\n";
        let c = ipsec_conf_conns(conf);
        assert_eq!(c.len(), 3);
        assert_eq!(judge(&c[0]).0, Status::Pq);
        assert_eq!(c[1].ike.as_deref(), Some("aes256-sha256-modp2048"));
        assert_eq!(judge(&c[1]).0, Status::NotPq);
        assert!(c[2].v1);
        assert_eq!(judge(&c[2]).0, Status::NotPq);
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pqd-vpn-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn strongswan_rows() {
        let root = tmp("sw");
        std::fs::create_dir_all(root.join("etc/swanctl/conf.d")).unwrap();
        std::fs::write(
            root.join("etc/swanctl/conf.d/a.conf"),
            "connections {\n a {\n  proposals = aes256-sha256-x25519-ke1_mlkem768\n }\n}\n",
        )
        .unwrap();
        let run6 =
            |c: &str, _: &[&str]| (c == "swanctl").then(|| "strongSwan 6.0.1 swanctl".to_string());
        let rows = ipsec(&root, &run6);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, Status::Pq, "{}", rows[0].detail);
        assert_eq!(rows[0].check, "strongswan");
        assert_eq!(rows[0].items.len(), 1);

        let run5 = |c: &str, _: &[&str]| match c {
            "ipsec" => Some("Linux strongSwan U5.9.5/K5.15.0".to_string()),
            _ => None,
        };
        let rows = ipsec(&root, &run5);
        assert_eq!(rows[0].status, Status::NotPq);
        assert!(rows[0].detail.contains("no ML-KEM before strongSwan 6.0.0"));
        assert!(remedy(&rows[0]).unwrap().summary.contains("before 6.0"));

        let none = |_: &str, _: &[&str]| None;
        assert!(ipsec(&root, &none).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn libreswan_rows() {
        let root = tmp("lw");
        std::fs::create_dir_all(root.join("etc/ipsec.d")).unwrap();
        std::fs::write(root.join("etc/ipsec.conf"), "config setup\n").unwrap();
        std::fs::write(
            root.join("etc/ipsec.d/s.conf"),
            "conn s\n  ike=aes_gcm256-sha2;dh19\n",
        )
        .unwrap();
        let run = |c: &str, _: &[&str]| (c == "ipsec").then(|| "Libreswan 5.4".to_string());
        let rows = ipsec(&root, &run);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].layer, "Libreswan");
        assert_eq!(rows[0].status, Status::NotPq);
        assert!(remedy(&rows[0]).unwrap().steps[0]
            .code
            .as_deref()
            .unwrap()
            .contains("addke1=ml_kem_768"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn wireguard_rows() {
        assert_eq!(
            wg_peers("[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = a\nPresharedKey = b\n[Peer]\nPublicKey = c\n"),
            (2, 1)
        );
        assert_eq!(
            wg_show_peers("wg0\tAAA=\tBBB=\nwg0\tCCC=\t(none)\n"),
            Some((2, 1))
        );
        assert_eq!(
            wg_show_peers("Unable to access interface: Operation not permitted\n"),
            None
        );
        let root = tmp("wg");
        std::fs::create_dir_all(root.join("etc/wireguard")).unwrap();
        std::fs::write(
            root.join("etc/wireguard/wg0.conf"),
            "[Interface]\n[Peer]\nPresharedKey = k\n",
        )
        .unwrap();
        let run = |c: &str, a: &[&str]| match (c, a.first().copied()) {
            ("wg", Some("--version")) => Some(
                "wireguard-tools v1.0.20210914 - https://git.zx2c4.com/wireguard-tools/"
                    .to_string(),
            ),
            ("wg", _) => Some("Unable to access interface: Operation not permitted".to_string()),
            _ => None,
        };
        let f = wireguard(&root, &run).unwrap();
        assert_eq!(f.status, Status::NotPq);
        assert_eq!(f.check, "wireguard");
        assert!(
            f.detail.contains("1 of 1 peers set a PresharedKey"),
            "{}",
            f.detail
        );
        assert!(!f.detail.contains("Rosenpass is installed"));
        assert!(remedy(&f).unwrap().steps[0].text.contains("rosenpass.eu"));
        let none = |_: &str, _: &[&str]| None;
        assert!(wireguard(&tmp("wg-none"), &none).is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn appliances() {
        assert_eq!(
            appliance("FGT60F0000000000", "fortinet-subca2001").map(|a| a.vendor),
            Some(FORTINET.vendor)
        );
        assert_eq!(
            appliance("FortiGate", "support").map(|a| a.doc),
            Some(FORTINET.doc)
        );
        assert_eq!(
            appliance("default OULLFT", "default OULLFT").map(|a| a.vendor),
            Some(NETSCALER.vendor)
        );
        // Not enough on their own.
        assert!(appliance("default OULLFT", "Let's Encrypt R3").is_none());
        assert!(appliance("localhost.localdomain", "localhost.localdomain").is_none());
        assert!(appliance("example.com", "R11").is_none());

        let mut f = Finding::new("tls fw:443", Status::NotPq, "X25519 only").with_check("tls");
        f.evidence = Some(crate::report::Evidence {
            protocol: "tls".into(),
            cert: Some(crate::cert::CertInfo {
                subject: "FortiGate".into(),
                issuer: "fortinet-subca2001".into(),
                key_algorithm: "RSA".into(),
                key_size: Some(2048),
                curve: None,
                signature_algorithm: "sha256WithRSAEncryption".into(),
                eku: Vec::new(),
                sans: Vec::new(),
                key_usage: Vec::new(),
                is_ca: None,
                path_len: None,
                ski: None,
                aki: None,
                policies: Vec::new(),
                crl_urls: Vec::new(),
                ocsp_urls: Vec::new(),
                ca_issuer_urls: Vec::new(),
                not_before_unix: 0,
                not_after_unix: 0,
                sha256: "00".into(),
                pq: false,
            }),
            ..Default::default()
        });
        appliance_hint(&mut f);
        assert!(f.detail.contains("likely Fortinet"), "{}", f.detail);
        let r = remedy(&f).unwrap();
        assert!(r.steps[0].text.contains("docs.fortinet.com"));
        // A post-quantum row gets no hint.
        let mut pq = f.clone();
        pq.status = Status::Pq;
        pq.detail = "X25519MLKEM768".into();
        appliance_hint(&mut pq);
        assert_eq!(pq.detail, "X25519MLKEM768");
    }

    #[test]
    fn appliance_headers() {
        let mut f5 = Finding::new("tls shop.example.com:443", Status::NotPq, "X25519 only")
            .with_check("tls");
        appliance_hint_with_headers(
            &mut f5,
            &[(
                "set-cookie".into(),
                "BIGipServerpool=1234; path=/; secure".into(),
            )],
        );
        assert!(f5.detail.contains("likely F5 BIG-IP"), "{}", f5.detail);
        assert!(f5.detail.contains("BIGipServer cookie"), "{}", f5.detail);
        let r = remedy(&f5).unwrap();
        assert!(r.summary.contains("Fix owned by"), "{}", r.summary);
        assert!(r.steps[0].text.contains("techdocs.f5.com"));

        let mut citrix = Finding::new("tls shop.example.com:443", Status::NotPq, "X25519 only")
            .with_check("tls");
        appliance_hint_with_headers(
            &mut citrix,
            &[("set-cookie".into(), "NSC_AAAC=abc; path=/".into())],
        );
        assert!(
            citrix.detail.contains("likely Citrix NetScaler"),
            "{}",
            citrix.detail
        );
        assert!(citrix.detail.contains("NSC_ cookie"), "{}", citrix.detail);

        // A generic server header is not an appliance.
        let mut generic = Finding::new("tls x:443", Status::NotPq, "X25519 only");
        appliance_hint_with_headers(&mut generic, &[("server".into(), "nginx".into())]);
        assert!(!generic.detail.contains("likely"), "{}", generic.detail);
        assert_eq!(
            appliance_note(&f5.detail).as_deref(),
            Some("F5 BIG-IP (its BIGipServer cookie)")
        );
        assert!(appliance_note("TLS 1.3, classical only").is_none());
    }
}
