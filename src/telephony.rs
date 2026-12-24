//! Telephony config audit: Asterisk (PJSIP), FreeSWITCH and Kamailio.
//!
//! Two questions per PBX or proxy:
//! - **Signalling**: is SIP on TLS, is TLS allowed to reach 1.3 (every PQ
//!   group needs it), and does the OpenSSL underneath offer ML-KEM?
//! - **Media**: is RTP encrypted, and how are the SRTP keys agreed? With
//!   SDES the keys travel inside SIP, so they are exactly as safe as the SIP
//!   hops that carry them; DTLS-SRTP is classical in today's stacks.
//!
//! Only config files are read. Nothing is sent to the PBX.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::report::{Finding, Status};

/// One `[section]` of an Asterisk-style .conf file.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Section {
    pub name: String,
    pub keys: BTreeMap<String, String>,
}

/// Parse Asterisk .conf syntax: `[name]` or `[name](template)`, `key=value`
/// or `key=>value`, `;` comments. Later keys win.
pub fn parse_conf(text: &str) -> Vec<Section> {
    let mut out: Vec<Section> = Vec::new();
    for raw in text.lines() {
        let line = raw.split(';').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let name = rest.split(']').next().unwrap_or("").trim().to_string();
            out.push(Section {
                name,
                keys: BTreeMap::new(),
            });
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let v = v.trim_start_matches('>');
            if let Some(sec) = out.last_mut() {
                sec.keys
                    .insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
    }
    out
}

/// `#include` / `#tryinclude` targets in an Asterisk .conf file.
fn includes(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            l.strip_prefix("#include")
                .or_else(|| l.strip_prefix("#tryinclude"))
                .map(|r| r.trim().trim_matches(['"', '<', '>']).to_string())
        })
        .filter(|s| !s.is_empty())
        .collect()
}

fn read(path: &Path) -> Option<String> {
    use std::io::Read as _;
    match std::fs::metadata(path) {
        Ok(m) if !m.is_file() || m.len() > 2 << 20 => return None,
        Ok(_) => {}
        Err(e) => {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                crate::privs::limited(crate::privs::Need::Config, path.display().to_string());
            }
            return None;
        }
    }
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                crate::privs::limited(crate::privs::Need::Config, path.display().to_string());
            }
            return None;
        }
    };
    let mut s = String::new();
    file.take((2 << 20) + 1).read_to_string(&mut s).ok()?;
    if s.len() > 2 << 20 {
        return None;
    }
    Some(s)
}

/// An info row for a PBX whose config exists but this user can't read: the
/// rows it would give need root, so say so instead of showing nothing.
fn unreadable_row(name: &str, file: &Path, check: &str) -> Vec<Finding> {
    let denied = file.exists()
        && matches!(std::fs::read_to_string(file), Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied);
    if !denied {
        return vec![];
    }
    vec![Finding::new(
        name,
        Status::Info,
        format!(
            "{} not readable as this user, so signalling and media weren't checked; `sudo pq-doctor scan` reads it and shows them",
            file.display()
        ),
    )
    .with_check(check)]
}

/// pjsip.conf plus its includes, relative to the Asterisk config dir.
fn asterisk_sections(dir: &Path) -> Option<Vec<Section>> {
    let main = read(&dir.join("pjsip.conf"))?;
    let mut text = main.clone();
    for inc in includes(&main) {
        let p = if Path::new(&inc).is_absolute() {
            PathBuf::from(&inc)
        } else {
            dir.join(&inc)
        };
        if let Some(t) = read(&p) {
            text.push('\n');
            text.push_str(&t);
        }
    }
    Some(parse_conf(&text))
}

/// TLS methods that can't reach TLS 1.3. `sslv23`/unset negotiate the highest.
fn method_blocks_tls13(method: &str) -> bool {
    matches!(
        method.to_ascii_lowercase().as_str(),
        "tlsv1" | "tlsv1_1" | "tlsv1_2" | "sslv2" | "sslv3"
    )
}

/// The OpenSSL verdict for a TLS endpoint that isn't pinned:
/// Some(true) = 3.5+, Some(false) = older, None = unknown.
fn tls_verdict(openssl_pq: Option<bool>) -> (Status, &'static str) {
    match openssl_pq {
        Some(true) => (Status::Pq, "TLS on OpenSSL 3.5+ (ML-KEM by default)"),
        Some(false) => (Status::NotPq, "TLS, but the system OpenSSL has no ML-KEM"),
        None => (Status::Unknown, "TLS; OpenSSL version unknown"),
    }
}

pub fn asterisk(dir: &Path, openssl_pq: Option<bool>) -> Vec<Finding> {
    let Some(sections) = asterisk_sections(dir) else {
        return unreadable_row("Asterisk config", &dir.join("pjsip.conf"), "asterisk-sip");
    };
    let mut out = Vec::new();

    // Signalling.
    let transports: Vec<&Section> = sections
        .iter()
        .filter(|s| s.keys.get("type").map(String::as_str) == Some("transport"))
        .collect();
    if !transports.is_empty() {
        let proto = |s: &Section| {
            s.keys
                .get("protocol")
                .map(|p| p.to_ascii_lowercase())
                .unwrap_or_else(|| "udp".into())
        };
        let plain: Vec<String> = transports
            .iter()
            .filter(|s| matches!(proto(s).as_str(), "udp" | "tcp" | "ws"))
            .map(|s| format!("{} ({})", s.name, proto(s)))
            .collect();
        let tls: Vec<&&Section> = transports
            .iter()
            .filter(|s| matches!(proto(s).as_str(), "tls" | "wss"))
            .collect();
        let pinned: Vec<String> = tls
            .iter()
            .filter_map(|s| {
                let m = s.keys.get("method")?;
                method_blocks_tls13(m).then(|| format!("{} (method={m})", s.name))
            })
            .collect();
        let (status, detail) = if tls.is_empty() {
            (
                Status::NotPq,
                format!("no TLS transport: SIP is plaintext on {}", plain.join(", ")),
            )
        } else if !pinned.is_empty() {
            (
                Status::NotPq,
                format!(
                    "TLS pinned below 1.3, so no PQ is possible: {}",
                    pinned.join(", ")
                ),
            )
        } else {
            let (st, what) = tls_verdict(openssl_pq);
            let names: Vec<&str> = tls.iter().map(|s| s.name.as_str()).collect();
            if plain.is_empty() || st != Status::Pq {
                (st, format!("{what}: {}", names.join(", ")))
            } else {
                (
                    Status::Partial,
                    format!(
                        "{what} on {}, but also plaintext: {}",
                        names.join(", "),
                        plain.join(", ")
                    ),
                )
            }
        };
        out.push(
            Finding::new("Asterisk SIP signalling", status, detail).with_check("asterisk-sip"),
        );
    }

    // Media.
    let endpoints: Vec<&Section> = sections
        .iter()
        .filter(|s| s.keys.get("type").map(String::as_str) == Some("endpoint"))
        .collect();
    if !endpoints.is_empty() {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for e in &endpoints {
            let m = e
                .keys
                .get("media_encryption")
                .map(|m| m.to_ascii_lowercase())
                .unwrap_or_else(|| "no".into());
            *counts.entry(m).or_default() += 1;
        }
        let none = counts.get("no").copied().unwrap_or(0);
        let sdes = counts.get("sdes").copied().unwrap_or(0);
        let dtls = counts.get("dtls").copied().unwrap_or(0);
        let total = endpoints.len();
        let (status, detail) = if none > 0 {
            (
                Status::NotPq,
                format!("{none} of {total} endpoints send RTP unencrypted (media_encryption=no)"),
            )
        } else if sdes > 0 {
            (
                Status::Partial,
                format!("SDES-SRTP on {sdes} endpoints: media keys travel inside SIP, so they're only as safe as every SIP-TLS hop{}", if dtls > 0 { format!("; DTLS-SRTP on {dtls} (classical)") } else { String::new() }),
            )
        } else {
            (
                Status::Partial,
                format!("DTLS-SRTP on {dtls} endpoints: classical key exchange (no PQ DTLS in common stacks yet)"),
            )
        };
        out.push(
            Finding::new("Asterisk media (SRTP)", status, detail).with_check("asterisk-media"),
        );
    }
    out
}

/// `name="..." value="..."` pairs and `data="k=v"` pre-process sets from
/// FreeSWITCH XML.
fn freeswitch_settings(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let attr = |tag: &str, a: &str| -> Option<String> {
        let i = tag.find(&format!("{a}=\""))? + a.len() + 2;
        Some(tag[i..].split('"').next()?.to_string())
    };
    for tag in text.split('<').skip(1) {
        let tag = tag.split('>').next().unwrap_or("");
        if tag.starts_with("param") {
            if let (Some(n), Some(v)) = (attr(tag, "name"), attr(tag, "value")) {
                out.insert(n.to_ascii_lowercase(), v);
            }
        } else if tag.starts_with("X-PRE-PROCESS") {
            if let Some(d) = attr(tag, "data") {
                if let Some((k, v)) = d.split_once('=') {
                    out.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                }
            }
        }
    }
    out
}

pub fn freeswitch(dir: &Path, openssl_pq: Option<bool>) -> Vec<Finding> {
    let mut text = read(&dir.join("vars.xml")).unwrap_or_default();
    if let Ok(rd) = std::fs::read_dir(dir.join("sip_profiles")) {
        let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        files.sort();
        for p in files
            .iter()
            .filter(|p| p.extension().is_some_and(|e| e == "xml"))
        {
            if let Some(t) = read(p) {
                text.push_str(&t);
            }
        }
    }
    if text.is_empty() {
        return unreadable_row("FreeSWITCH config", &dir.join("vars.xml"), "freeswitch-sip");
    }
    let s = freeswitch_settings(&text);
    let tls_on = s.get("tls").is_some_and(|v| v == "true")
        || s.get("internal_ssl_enable").is_some_and(|v| v == "true")
        || s.get("external_ssl_enable").is_some_and(|v| v == "true");
    let version = s
        .get("tls-version")
        .filter(|v| !v.starts_with("$$"))
        .or_else(|| s.get("sip_tls_version"))
        .cloned();
    let mut out = Vec::new();
    let (status, detail) = if !tls_on {
        (
            Status::NotPq,
            "SIP TLS is off (tls / internal_ssl_enable): SIP is plaintext".to_string(),
        )
    } else if version
        .as_deref()
        .is_some_and(|v| !v.to_ascii_lowercase().contains("tlsv1.3"))
    {
        (
            Status::NotPq,
            format!(
                "TLS limited to {}: no PQ is possible below TLS 1.3",
                version.unwrap_or_default()
            ),
        )
    } else {
        let (st, what) = tls_verdict(openssl_pq);
        (st, what.to_string())
    };
    out.push(
        Finding::new("FreeSWITCH SIP signalling", status, detail).with_check("freeswitch-sip"),
    );

    let media = s.get("rtp_secure_media").cloned().unwrap_or_default();
    let (status, detail) = if media.is_empty() || media == "false" {
        (
            Status::NotPq,
            "rtp_secure_media not set: RTP is unencrypted unless a call asks for SRTP".to_string(),
        )
    } else {
        (
            Status::Partial,
            format!("SRTP ({media}): SDES keys travel inside SIP, so they're only as safe as every SIP-TLS hop"),
        )
    };
    out.push(
        Finding::new("FreeSWITCH media (SRTP)", status, detail).with_check("freeswitch-media"),
    );
    out
}

pub fn kamailio(dir: &Path, openssl_pq: Option<bool>) -> Vec<Finding> {
    let cfg = read(&dir.join("kamailio.cfg")).unwrap_or_default();
    let tls_cfg = read(&dir.join("tls.cfg"));
    if cfg.is_empty() && tls_cfg.is_none() {
        return unreadable_row("Kamailio config", &dir.join("kamailio.cfg"), "kamailio-sip");
    }
    let tls_enabled = cfg.contains("#!define WITH_TLS")
        || cfg
            .lines()
            .any(|l| l.trim_start().starts_with("enable_tls") && l.contains("yes"))
        || cfg
            .lines()
            .any(|l| l.trim_start().starts_with("listen") && l.contains("tls:"));
    let methods: Vec<String> = tls_cfg
        .as_deref()
        .unwrap_or("")
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter_map(|l| l.strip_prefix("method"))
        .filter_map(|r| r.split_once('=').map(|(_, v)| v.trim().to_string()))
        .collect();
    let blocked: Vec<&String> = methods
        .iter()
        .filter(|m| {
            let m = m.to_ascii_uppercase();
            !m.contains("TLSV1.3") && !m.ends_with('+') && m != "ANY" && m != "SSLV23"
        })
        .collect();
    let (status, detail) = if !tls_enabled {
        (
            Status::NotPq,
            "TLS not enabled (no WITH_TLS / enable_tls / tls: listener): SIP is plaintext"
                .to_string(),
        )
    } else if !blocked.is_empty() {
        (
            Status::NotPq,
            format!(
                "tls.cfg pins method = {}: no PQ is possible below TLS 1.3",
                blocked
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
    } else {
        let (st, what) = tls_verdict(openssl_pq);
        (st, what.to_string())
    };
    vec![Finding::new("Kamailio SIP TLS", status, detail).with_check("kamailio-sip")]
}

/// Every telephony check, reading configs under `root` (normally `/`).
pub fn audit(root: &Path, openssl_pq: Option<bool>) -> Vec<Finding> {
    let mut out = asterisk(&root.join("etc/asterisk"), openssl_pq);
    out.extend(freeswitch(&root.join("etc/freeswitch"), openssl_pq));
    out.extend(kamailio(&root.join("etc/kamailio"), openssl_pq));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(files: &[(&str, &str)]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pqd-tel-{}-{}",
            std::process::id(),
            files.len() * 1000 + files.iter().map(|f| f.1.len()).sum::<usize>()
        ));
        for (p, c) in files {
            let path = dir.join(p);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, c).unwrap();
        }
        dir
    }

    #[test]
    fn conf_parser() {
        let s = parse_conf(
            "[t](tmpl)\ntype=transport ; comment\nprotocol => tls\n[e]\ntype=endpoint\n",
        );
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].name, "t");
        assert_eq!(s[0].keys["protocol"], "tls");
    }

    #[test]
    fn asterisk_plaintext_and_pinned_and_good() {
        let plain = tree(&[(
            "etc/asterisk/pjsip.conf",
            "[udp]\ntype=transport\nprotocol=udp\n[100]\ntype=endpoint\n",
        )]);
        let f = audit(&plain, Some(true));
        assert_eq!(f[0].status, Status::NotPq);
        assert!(f[0].detail.contains("plaintext"));
        assert_eq!(f[1].status, Status::NotPq);
        assert!(f[1]
            .detail
            .contains("1 of 1 endpoints send RTP unencrypted"));

        let pinned = tree(&[(
            "etc/asterisk/pjsip.conf",
            "[tls]\ntype=transport\nprotocol=tls\nmethod=tlsv1_2\n#include \"pjsip_endpoints.conf\"\n",
        ), ("etc/asterisk/pjsip_endpoints.conf", "[200]\ntype=endpoint\nmedia_encryption=sdes\n")]);
        let f = audit(&pinned, Some(true));
        assert_eq!(f[0].status, Status::NotPq);
        assert!(f[0].detail.contains("method=tlsv1_2"));
        assert_eq!(f[1].status, Status::Partial, "includes are read");

        let good = tree(&[(
            "etc/asterisk/pjsip.conf",
            "[tls]\ntype=transport\nprotocol=tls\nmethod=tlsv1_3\n",
        )]);
        assert_eq!(audit(&good, Some(true))[0].status, Status::Pq);
        assert_eq!(audit(&good, Some(false))[0].status, Status::NotPq);
    }

    #[test]
    fn freeswitch_versions() {
        let fs = tree(&[(
            "etc/freeswitch/vars.xml",
            r#"<X-PRE-PROCESS cmd="set" data="internal_ssl_enable=true"/><X-PRE-PROCESS cmd="set" data="sip_tls_version=tlsv1,tlsv1.1,tlsv1.2"/>"#,
        )]);
        let f = audit(&fs, Some(true));
        assert_eq!(f[0].status, Status::NotPq);
        assert!(f[0].detail.contains("tlsv1.2"));
        assert_eq!(f[1].status, Status::NotPq, "no rtp_secure_media");
    }

    #[test]
    fn kamailio_methods() {
        let k = tree(&[
            ("etc/kamailio/kamailio.cfg", "#!define WITH_TLS\n"),
            (
                "etc/kamailio/tls.cfg",
                "[server:default]\nmethod = TLSv1.2\n",
            ),
        ]);
        assert_eq!(audit(&k, Some(true))[0].status, Status::NotPq);
        let k2 = tree(&[
            ("etc/kamailio/kamailio.cfg", "#!define WITH_TLS\n"),
            (
                "etc/kamailio/tls.cfg",
                "[server:default]\nmethod = TLSv1.2+\n",
            ),
        ]);
        assert_eq!(audit(&k2, Some(true))[0].status, Status::Pq);
    }

    #[test]
    fn nothing_installed_means_no_rows() {
        assert!(audit(Path::new("/nonexistent-pqd"), Some(true)).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_pbx_config_is_an_info_row_that_says_sudo() {
        use std::os::unix::fs::PermissionsExt;
        if crate::privs::is_root() {
            return; // root reads anything
        }
        let d = std::env::temp_dir().join(format!("pq-tel-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("pjsip.conf");
        std::fs::write(&f, "[t]\ntype=transport\n").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o000)).unwrap();
        let rows = asterisk(&d, Some(true));
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].status, Status::Info);
        assert!(rows[0].detail.contains("sudo pq-doctor scan"));
        // A missing config is no row at all.
        assert!(asterisk(Path::new("/nonexistent-pq"), Some(true)).is_empty());
    }
}
