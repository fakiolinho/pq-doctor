//! Apache httpd (mod_ssl) configuration: groups pinned with
//! `SSLOpenSSLConfCmd Curves|Groups`, protocols that leave out TLS 1.3, and
//! whether TLS is on at all. Reads the config files (following `Include` and
//! `IncludeOptional`) under the config root, so tests can use a fake tree.

use std::path::{Path, PathBuf};

use crate::report::{Finding, Status};
use crate::tls::is_pq_group;
use crate::version::{self, TlsLib};

const LAYER: &str = "Apache config";

/// Where each install keeps its main config, and its default ServerRoot.
/// The second field says whether it's a Homebrew build (links Homebrew's
/// OpenSSL instead of the system one).
const LAYOUTS: &[(&str, &str, bool)] = &[
    // Debian / Ubuntu
    ("etc/apache2/apache2.conf", "/etc/apache2", false),
    // RHEL family, Fedora
    ("etc/httpd/conf/httpd.conf", "/etc/httpd", false),
    // Homebrew (Apple silicon, Intel)
    (
        "opt/homebrew/etc/httpd/httpd.conf",
        "/opt/homebrew/opt/httpd",
        true,
    ),
    (
        "usr/local/etc/httpd/httpd.conf",
        "/usr/local/opt/httpd",
        true,
    ),
    // Source builds and the official httpd image
    (
        "usr/local/apache2/conf/httpd.conf",
        "/usr/local/apache2",
        false,
    ),
    // macOS's built-in Apache
    ("etc/apache2/httpd.conf", "/usr", false),
];

/// The main config files looked for, relative to the config root.
pub fn config_paths() -> impl Iterator<Item = &'static str> {
    LAYOUTS.iter().map(|l| l.0)
}

/// The config as read from disk.
#[derive(Debug, Default)]
pub struct Config {
    /// The main config file (as the host sees it, e.g. /etc/apache2/apache2.conf).
    pub main: String,
    pub homebrew: bool,
    /// Every line of the main file and its includes, in order.
    pub text: String,
    /// Included files that exist but couldn't be read.
    pub unreadable: Vec<String>,
}

pub enum Read {
    NotFound,
    /// The main file exists but can't be read (not root).
    Unreadable(String),
    Ok(Config),
}

/// Find and read the Apache config under `root` (normally `/`).
pub fn read_config(root: &Path) -> Read {
    for (main, server_root, homebrew) in LAYOUTS {
        let path = root.join(main);
        if !path.is_file() {
            continue;
        }
        let shown = format!("/{main}");
        if std::fs::read_to_string(&path).is_err() {
            return Read::Unreadable(shown);
        }
        let mut cfg = Config {
            main: shown,
            homebrew: *homebrew,
            ..Default::default()
        };
        let mut server_root = server_root.to_string();
        let mut seen = Vec::new();
        read_file(root, &path, &mut server_root, &mut cfg, &mut seen, 0);
        return Read::Ok(cfg);
    }
    Read::NotFound
}

fn read_file(
    root: &Path,
    path: &Path,
    server_root: &mut String,
    cfg: &mut Config,
    seen: &mut Vec<PathBuf>,
    depth: usize,
) {
    if depth > 16 || seen.iter().any(|p| p == path) {
        return;
    }
    seen.push(path.to_path_buf());
    let canon_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let canon_path = match std::fs::canonicalize(path) {
        Ok(p) if p.starts_with(&canon_root) => p,
        _ => return,
    };
    let text = match std::fs::File::open(&canon_path) {
        Ok(f) => {
            if !f
                .metadata()
                .map(|m| m.is_file() && m.len() <= 2 << 20)
                .unwrap_or(false)
            {
                let shown = path.strip_prefix(root).unwrap_or(path);
                cfg.unreadable.push(format!("/{}", shown.display()));
                return;
            }
            use std::io::Read as _;
            let mut s = String::new();
            match f.take((2 << 20) + 1).read_to_string(&mut s) {
                Ok(_) if s.len() <= 2 << 20 => s,
                _ => {
                    let shown = path.strip_prefix(root).unwrap_or(path);
                    cfg.unreadable.push(format!("/{}", shown.display()));
                    return;
                }
            }
        }
        Err(_) => {
            let shown = path.strip_prefix(root).unwrap_or(path);
            cfg.unreadable.push(format!("/{}", shown.display()));
            return;
        }
    };
    for (name, args) in directives(&text) {
        match name.as_str() {
            "serverroot" => *server_root = unquote(&args).to_string(),
            "include" | "includeoptional" => {
                let pattern = unquote(&args);
                // Paths built from variables (${APACHE_CONFDIR}) can't be resolved here.
                if pattern.contains("${") {
                    continue;
                }
                let full = if pattern.starts_with('/') {
                    root.join(pattern.trim_start_matches('/'))
                } else {
                    root.join(server_root.trim_start_matches('/')).join(pattern)
                };
                for file in expand(&full) {
                    read_file(root, &file, server_root, cfg, seen, depth + 1);
                }
            }
            _ => {
                cfg.text.push_str(&name);
                cfg.text.push(' ');
                cfg.text.push_str(&args);
                cfg.text.push('\n');
            }
        }
    }
}

/// Expand `*` and `?` in any path component; a directory means every file in it.
fn expand(path: &Path) -> Vec<PathBuf> {
    let mut paths = vec![PathBuf::new()];
    for comp in path.components() {
        let c = comp.as_os_str().to_string_lossy();
        if c.contains(['*', '?']) {
            let mut next = Vec::new();
            for p in &paths {
                let mut names: Vec<String> = std::fs::read_dir(p)
                    .into_iter()
                    .flatten()
                    .flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| wildcard(&c, n))
                    .collect();
                names.sort();
                next.extend(names.into_iter().map(|n| p.join(n)));
            }
            paths = next;
        } else {
            for p in &mut paths {
                p.push(comp.as_os_str());
            }
        }
    }
    let mut out = Vec::new();
    for p in paths {
        if p.is_dir() {
            let mut files: Vec<PathBuf> = std::fs::read_dir(&p)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .filter(|f| f.is_file())
                .collect();
            files.sort();
            out.extend(files);
        } else if p.is_file() {
            out.push(p);
        }
    }
    out
}

fn wildcard(pattern: &str, name: &str) -> bool {
    fn go(p: &[char], n: &[char]) -> bool {
        match (p.first(), n.first()) {
            (None, None) => true,
            (Some('*'), _) => go(&p[1..], n) || (!n.is_empty() && go(p, &n[1..])),
            (Some('?'), Some(_)) => go(&p[1..], &n[1..]),
            (Some(a), Some(b)) => a == b && go(&p[1..], &n[1..]),
            _ => false,
        }
    }
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    go(&p, &n)
}

fn unquote(s: &str) -> &str {
    s.trim().trim_matches('"').trim_matches('\'').trim()
}

/// `(lowercase directive name, arguments)` for every directive, skipping
/// comments and section tags (`<VirtualHost>`, `<IfModule>`). Lines ending
/// in `\` continue on the next line. Apache comments start a line with `#`.
pub fn directives(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut joined = String::new();
    for raw in text.lines() {
        let line = raw.trim_end();
        if let Some(head) = line.strip_suffix('\\') {
            joined.push_str(head);
            joined.push(' ');
            continue;
        }
        joined.push_str(line);
        let stmt = std::mem::take(&mut joined);
        let stmt = stmt.trim();
        if stmt.is_empty() || stmt.starts_with('#') || stmt.starts_with('<') {
            continue;
        }
        let (name, args) = stmt.split_once(char::is_whitespace).unwrap_or((stmt, ""));
        out.push((name.to_ascii_lowercase(), args.trim().to_string()));
    }
    out
}

/// What the TLS directives say.
#[derive(Debug, Default, PartialEq)]
pub struct Tls {
    /// Some `SSLEngine on`.
    pub engine_on: bool,
    /// `(command as written, group list)` from `SSLOpenSSLConfCmd Curves|Groups`.
    pub groups: Vec<(String, String)>,
    /// Directives that leave TLS 1.3 out, as written.
    pub no_tls13: Vec<String>,
}

pub fn parse(text: &str) -> Tls {
    let mut t = Tls::default();
    for (name, args) in directives(text) {
        match name.as_str() {
            "sslengine" => {
                if unquote(&args).eq_ignore_ascii_case("on") {
                    t.engine_on = true;
                }
            }
            "sslprotocol" => {
                if !sslprotocol_allows_tls13(&args) {
                    t.no_tls13.push(format!("SSLProtocol {args}"));
                }
            }
            "sslopensslconfcmd" => {
                let (cmd, value) = args.split_once(char::is_whitespace).unwrap_or((&args, ""));
                let value = unquote(value);
                match cmd.to_ascii_lowercase().as_str() {
                    "curves" | "groups" => t.groups.push((cmd.to_string(), value.to_string())),
                    "maxprotocol"
                        if !value.eq_ignore_ascii_case("TLSv1.3")
                            && !value.eq_ignore_ascii_case("None") =>
                    {
                        t.no_tls13.push(format!("SSLOpenSSLConfCmd {cmd} {value}"));
                    }
                    "protocol" if !openssl_protocol_allows_tls13(value) => {
                        t.no_tls13.push(format!("SSLOpenSSLConfCmd {cmd} {value}"));
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    t
}

/// mod_ssl's `SSLProtocol`: each directive starts from nothing; `+x` adds,
/// `-x` removes, and a bare keyword replaces the set. `all` includes TLSv1.3.
pub fn sslprotocol_allows_tls13(args: &str) -> bool {
    let mut on = false;
    for w in args.split_whitespace() {
        let (action, name) = match w.chars().next() {
            Some(c @ ('+' | '-')) => (Some(c), &w[1..]),
            _ => (None, w),
        };
        let is13 = name.eq_ignore_ascii_case("TLSv1.3") || name.eq_ignore_ascii_case("all");
        match action {
            Some('+') if is13 => on = true,
            Some('-') if is13 => on = false,
            None => on = is13,
            _ => {}
        }
    }
    on
}

/// OpenSSL's `Protocol` command: comma-separated, starting from everything
/// enabled; `-x` disables, `x` or `+x` enables, `ALL` means every version.
fn openssl_protocol_allows_tls13(value: &str) -> bool {
    let mut on = true;
    for w in value.split(',').map(str::trim).filter(|w| !w.is_empty()) {
        let (off, name) = match w.strip_prefix('-') {
            Some(n) => (true, n),
            None => (false, w.trim_start_matches('+')),
        };
        if name.eq_ignore_ascii_case("TLSv1.3") || name.eq_ignore_ascii_case("ALL") {
            on = !off;
        }
    }
    on
}

/// The groups a list offers: OpenSSL's `:`-separated list, including the
/// 3.5 syntax (`*` keyshare, `?` ignore-if-unknown, `/` tuples, `-` remove).
pub fn offered_groups(list: &str) -> Vec<String> {
    list.split([':', '/'])
        .map(str::trim)
        .filter(|g| !g.is_empty() && !g.starts_with('-'))
        .map(|g| g.trim_start_matches(['*', '?']).to_string())
        .collect()
}

/// Whether a group list includes a PQ group (or OpenSSL's `DEFAULT`, which
/// starts with X25519MLKEM768 from 3.5).
pub fn list_has_pq(list: &str) -> bool {
    offered_groups(list)
        .iter()
        .any(|g| is_pq_group(g) || g.eq_ignore_ascii_case("DEFAULT"))
}

/// The row. `cfg` is the config text, `None` when it couldn't be read
/// (`why` says why). `lib_line` is the `openssl version` of the library
/// mod_ssl links; `lib_src` names it ("system", "Homebrew").
pub fn finding(
    cfg: Result<&str, &str>,
    lib_line: Option<&str>,
    lib_src: &str,
    policy: Option<&(String, bool)>,
) -> Finding {
    let lib = lib_line.and_then(version::tls_lib);
    let lib_desc = match &lib {
        Some(l) => format!("mod_ssl uses the {lib_src} {}", l.describe()),
        None => format!("mod_ssl uses the {lib_src} OpenSSL (version unknown)"),
    };
    let tls = match cfg {
        Ok(text) => parse(text),
        Err(_) => Tls::default(),
    };

    if cfg.is_ok() && !tls.engine_on {
        return Finding::new(
            LAYER,
            Status::Info,
            "no `SSLEngine on`: Apache serves no TLS here",
        );
    }
    if let Some(d) = tls.no_tls13.first() {
        return Finding::new(
            LAYER,
            Status::NotPq,
            format!("{d} excludes TLSv1.3, and ML-KEM needs TLS 1.3"),
        );
    }
    if let Some((cmd, list)) = tls.groups.iter().find(|(_, l)| !list_has_pq(l)) {
        return Finding::new(
            LAYER,
            Status::NotPq,
            format!(
                "SSLOpenSSLConfCmd {cmd} pins classical groups ({}); add X25519MLKEM768",
                offered_groups(list).join(":")
            ),
        );
    }
    let cfg_note = match cfg {
        Ok(_) if tls.groups.is_empty() => "no SSLOpenSSLConfCmd Curves/Groups override".to_string(),
        Ok(_) => "SSLOpenSSLConfCmd groups include a PQ group".to_string(),
        Err(why) => why.to_string(),
    };
    if let (Some((name, false)), true) = (policy, tls.groups.is_empty()) {
        return Finding::new(
            LAYER,
            Status::NotPq,
            format!("{lib_desc}; the crypto policy {name} removes ML-KEM and Apache sets no groups of its own"),
        )
        .with_check("crypto-policy");
    }
    match lib.as_ref().and_then(TlsLib::pq_by_default) {
        Some(true) => Finding::new(LAYER, Status::Pq, format!("{lib_desc}; {cfg_note}")),
        Some(false) => Finding::new(
            LAYER,
            Status::NotPq,
            format!("{lib_desc}, which has no ML-KEM; {cfg_note}"),
        ),
        None => Finding::new(LAYER, Status::Unknown, format!("{lib_desc}; {cfg_note}")),
    }
}

/// The Apache row, if Apache is installed (a binary answers) or its config
/// exists under `root`. `system_lib` / `brew_lib` are `openssl version` lines.
pub fn audit(
    root: &Path,
    installed: bool,
    system_lib: Option<&str>,
    brew_lib: Option<&str>,
    policy: Option<&(String, bool)>,
) -> Option<Finding> {
    match read_config(root) {
        Read::NotFound if !installed => None,
        Read::NotFound => Some(finding(
            Err("config not found in the usual places"),
            system_lib,
            "system",
            policy,
        )),
        Read::Unreadable(main) => {
            crate::privs::limited(
                crate::privs::Need::Config,
                format!("Apache config ({main})"),
            );
            Some(finding(
                Err(&format!(
                    "{main} not readable as this user (SSLOpenSSLConfCmd and SSLProtocol not checked; `sudo pq-doctor scan` reads it and may show more)"
                )),
                system_lib,
                "system",
                policy,
            ))
        }
        Read::Ok(cfg) => {
            let (lib, src) = match (cfg.homebrew, brew_lib) {
                (true, Some(b)) => (Some(b), "Homebrew"),
                _ => (system_lib, "system"),
            };
            let mut row = finding(Ok(&cfg.text), lib, src, policy);
            // No TLS at all (macOS ships Apache like this): nothing about
            // key exchange to report, so no row.
            if row.status == Status::Info {
                return None;
            }
            if !cfg.unreadable.is_empty() && row.status != Status::NotPq {
                crate::privs::limited(
                    crate::privs::Need::Config,
                    format!("files included from {}", cfg.main),
                );
                row.detail.push_str(&format!(
                    " ({} file(s) included from {} not readable as this user; `sudo pq-doctor scan` reads them and may show more)",
                    cfg.unreadable.len(),
                    cfg.main
                ));
            }
            Some(row)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SSL_ON: &str = "<VirtualHost *:443>\nSSLEngine on\n";
    const OSSL35: Option<&str> = Some("OpenSSL 3.5.1 1 Jul 2025");
    const OSSL30: Option<&str> = Some("OpenSSL 3.0.13 30 Jan 2024");

    fn row(cfg: &str, lib: Option<&str>) -> Finding {
        finding(Ok(cfg), lib, "system", None)
    }

    #[test]
    fn classical_pin_is_not_pq() {
        let f = row(
            &format!("{SSL_ON}SSLOpenSSLConfCmd Curves prime256v1:secp384r1\n"),
            OSSL35,
        );
        assert_eq!(f.status, Status::NotPq);
        assert_eq!(f.check, "apache");
        assert!(
            f.detail
                .contains("SSLOpenSSLConfCmd Curves pins classical groups (prime256v1:secp384r1)"),
            "{}",
            f.detail
        );
    }

    #[test]
    fn mixed_list_with_hybrid_first() {
        let cfg = format!("{SSL_ON}SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1\n");
        assert_eq!(row(&cfg, OSSL35).status, Status::Pq);
        assert!(row(&cfg, OSSL35).detail.contains("include a PQ group"));
        // OpenSSL 3.0 doesn't know the group.
        assert_eq!(row(&cfg, OSSL30).status, Status::NotPq);
        // 3.5 list syntax.
        assert!(list_has_pq("*X25519MLKEM768/*X25519:?secp256r1"));
        assert!(list_has_pq("DEFAULT:-X25519"));
        assert!(!list_has_pq("-X25519MLKEM768:X25519"));
    }

    #[test]
    fn no_override_follows_the_library() {
        let f = row(SSL_ON, OSSL35);
        assert_eq!(f.status, Status::Pq);
        assert!(f.detail.contains("mod_ssl uses the system OpenSSL 3.5.1"));
        assert!(f.detail.contains("no SSLOpenSSLConfCmd"));
        assert_eq!(row(SSL_ON, OSSL30).status, Status::NotPq);
        assert_eq!(row(SSL_ON, None).status, Status::Unknown);
        let rocky = finding(
            Ok(SSL_ON),
            OSSL35,
            "system",
            Some(&("DEFAULT".into(), false)),
        );
        assert_eq!(rocky.status, Status::NotPq);
        assert_eq!(rocky.check, "crypto-policy");
    }

    #[test]
    fn protocols_without_tls13() {
        for p in [
            "SSLProtocol TLSv1.2",
            "SSLProtocol -all +TLSv1.2",
            "SSLProtocol all -TLSv1.3",
            "SSLProtocol TLSv1.3 TLSv1.2", // a bare keyword replaces the set
            "SSLOpenSSLConfCmd MaxProtocol TLSv1.2",
            "SSLOpenSSLConfCmd Protocol \"-ALL, TLSv1.2\"",
        ] {
            let f = row(&format!("{SSL_ON}{p}\n"), OSSL35);
            assert_eq!(f.status, Status::NotPq, "{p}");
            assert!(f.detail.contains("excludes TLSv1.3"), "{p}");
        }
        for p in [
            "SSLProtocol all -SSLv3",
            "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1",
            "SSLProtocol -all +TLSv1.2 +TLSv1.3",
            "SSLProtocol TLSv1.3",
            "SSLOpenSSLConfCmd Protocol \"-ALL, TLSv1.2, TLSv1.3\"",
        ] {
            assert_eq!(
                row(&format!("{SSL_ON}{p}\n"), OSSL35).status,
                Status::Pq,
                "{p}"
            );
        }
    }

    #[test]
    fn comments_and_case() {
        let cfg = "<VirtualHost *:443>\n  sslengine On\n  # SSLOpenSSLConfCmd Curves prime256v1\n  #SSLProtocol TLSv1.2\n";
        assert_eq!(row(cfg, OSSL35).status, Status::Pq);
        let cfg = "SSLENGINE on\nsslopensslconfcmd curves \"P-256\"\n";
        let f = row(cfg, OSSL35);
        assert_eq!(f.status, Status::NotPq);
        assert!(f.detail.contains("curves pins classical groups (P-256)"));
        let cont = "SSLEngine on\nSSLProtocol all \\\n  -TLSv1.3\n";
        assert_eq!(row(cont, OSSL35).status, Status::NotPq);
    }

    #[test]
    fn no_tls_and_unreadable() {
        assert_eq!(row("Listen 80\n", OSSL35).status, Status::Info);
        let f = finding(Err("not readable as this user"), OSSL30, "system", None);
        assert_eq!(f.status, Status::NotPq);
        assert!(f.detail.contains("not readable as this user"));
    }

    fn tree(name: &str, files: &[(&str, &str)]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pqd-apache-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for (p, c) in files {
            let path = dir.join(p);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, c).unwrap();
        }
        dir
    }

    #[test]
    fn debian_layout_follows_enabled_includes_only() {
        let root = tree(
            "debian",
            &[
                (
                    "etc/apache2/apache2.conf",
                    "IncludeOptional mods-enabled/*.conf\nInclude ports.conf\nIncludeOptional sites-enabled/*.conf\n",
                ),
                ("etc/apache2/ports.conf", "Listen 80\n"),
                ("etc/apache2/mods-enabled/ssl.conf", "SSLProtocol all -SSLv3\n"),
                (
                    "etc/apache2/sites-available/old.conf",
                    "SSLEngine on\nSSLOpenSSLConfCmd Curves secp384r1\n",
                ),
                (
                    "etc/apache2/sites-enabled/default-ssl.conf",
                    "<VirtualHost *:443>\nSSLEngine on\nSSLOpenSSLConfCmd Curves prime256v1\n</VirtualHost>\n",
                ),
            ],
        );
        let f = audit(&root, false, OSSL35, None, None).unwrap();
        assert_eq!(f.status, Status::NotPq);
        assert!(f.detail.contains("(prime256v1)"), "{}", f.detail);

        std::fs::remove_file(root.join("etc/apache2/sites-enabled/default-ssl.conf")).unwrap();
        // Only sites-available has TLS, and it isn't read: no TLS, so no row.
        assert!(audit(&root, false, OSSL35, None, None).is_none());
        assert!(audit(Path::new("/nonexistent-pqd"), false, OSSL35, None, None).is_none());
        assert_eq!(
            audit(Path::new("/nonexistent-pqd"), true, OSSL35, None, None)
                .unwrap()
                .status,
            Status::Pq
        );
    }

    #[test]
    fn rhel_and_homebrew_layouts() {
        let root = tree(
            "rhel",
            &[
                (
                    "etc/httpd/conf/httpd.conf",
                    "ServerRoot \"/etc/httpd\"\nInclude conf.modules.d/*.conf\nIncludeOptional conf.d/*.conf\n",
                ),
                ("etc/httpd/conf.d/ssl.conf", "SSLEngine on\nSSLProtocol all -SSLv3\n"),
            ],
        );
        assert_eq!(
            audit(&root, true, OSSL35, None, None).unwrap().status,
            Status::Pq
        );

        let brew = tree(
            "brew",
            &[
                (
                    "opt/homebrew/etc/httpd/httpd.conf",
                    "ServerRoot \"/opt/homebrew/opt/httpd\"\nInclude /opt/homebrew/etc/httpd/extra/httpd-ssl.conf\n",
                ),
                ("opt/homebrew/etc/httpd/extra/httpd-ssl.conf", "SSLEngine on\n"),
            ],
        );
        let f = audit(&brew, true, Some("LibreSSL 3.3.6"), OSSL35, None).unwrap();
        assert_eq!(f.status, Status::Pq);
        assert!(f.detail.contains("Homebrew OpenSSL 3.5.1"));
    }
}
