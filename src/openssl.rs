//! OpenSSL configuration that can remove ML-KEM.
//!
//! OpenSSL 3.5 offers `X25519MLKEM768` by default, but a `Groups` line in
//! `openssl.cnf` (or a service's `OPENSSL_CONF`) can leave it out, and a
//! `MaxProtocol` below TLS 1.3 can turn the protocol off. This reads
//! the system-default section (following `openssl_conf`/`ssl_conf` and
//! `system_default` when present) and its includes; a file it cannot read
//! makes the row unknown, never post-quantum.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::report::{Finding, Status};

const MAX_INCLUDE_DEPTH: usize = 8;

/// One `key = value` from a config file, in the section it appeared in.
struct Entry {
    section: String,
    key: String,
    value: String,
}

/// Whether a path is there, even when it cannot be read. A permission error
/// is not absence: the file may hold a restrictive config.
fn present(p: &Path) -> bool {
    match std::fs::symlink_metadata(p) {
        Ok(_) => true,
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

/// Whether a library is the distro's own, whose config lives in `/etc/ssl`
/// (or the platform equivalent), rather than a bundled OpenSSL with its own
/// `OPENSSLDIR`.
/// The files in an include directory, as paths in the caller's namespace.
fn read_dir_files(path: &Path) -> Option<Vec<PathBuf>> {
    if !std::fs::metadata(path).ok()?.is_dir() {
        return None;
    }
    let mut files: Vec<PathBuf> = std::fs::read_dir(path)
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .collect();
    files.sort();
    Some(files)
}

#[cfg(test)]
fn no_dirs(_: &Path) -> Option<Vec<PathBuf>> {
    None
}

fn is_system_lib(lib: &str) -> bool {
    let p = Path::new(lib);
    ["/lib", "/lib64", "/usr/lib", "/usr/lib64"]
        .iter()
        .any(|d| p.starts_with(d))
}

/// Join OpenSSL's backslash continuations: a value can span lines, e.g. the
/// Wolfi `Groups` list. Leading whitespace on the next line is not part of it.
fn logical_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut continuing = false;
    for raw in text.lines() {
        let line = raw.trim_end();
        let (body, more) = match line.strip_suffix('\\') {
            Some(b) => (b, true),
            None => (line, false),
        };
        if continuing {
            cur.push_str(body.trim_start());
        } else {
            cur.push_str(body);
        }
        if more {
            continuing = true;
        } else {
            out.push(std::mem::take(&mut cur));
            continuing = false;
        }
    }
    if continuing || !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// The parts of an OpenSSL config that decide whether ML-KEM survives.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Config {
    pub path: Option<String>,
    pub groups: Option<String>,
    pub max_protocol: Option<String>,
    pub min_protocol: Option<String>,
    /// A file that exists but could not be read (or a broken include).
    pub problem: Option<String>,
}

impl Config {
    /// The config an `openssl` binary would load, from `OPENSSL_CONF` or its
    /// `OPENSSLDIR`, plus `OPENSSL_CONF_INCLUDE`.
    pub fn system(bin: &str) -> Self {
        let conf = std::env::var("OPENSSL_CONF").ok().filter(|s| !s.is_empty());
        let include_prefix = std::env::var("OPENSSL_CONF_INCLUDE")
            .ok()
            .filter(|s| !s.is_empty());
        let mut paths = Vec::new();
        if let Some(c) = &conf {
            paths.push(PathBuf::from(c));
        } else if let Some(dir) = openssldir(bin) {
            paths.push(dir.join("openssl.cnf"));
        } else {
            for p in [
                "/etc/ssl/openssl.cnf",
                "/usr/lib/ssl/openssl.cnf",
                "/usr/local/etc/openssl@3/openssl.cnf",
            ] {
                paths.push(PathBuf::from(p));
            }
        }
        for (i, p) in paths.iter().enumerate() {
            if let Ok(cfg) = Self::load(
                p,
                include_prefix.as_deref(),
                &crate::java::read_text,
                &read_dir_files,
            ) {
                return cfg;
            }
            // An explicit file, or a default file that exists but cannot be
            // read, must not fall back to the post-quantum default.
            if (i == 0 && conf.is_some()) || present(p) {
                return Self {
                    path: Some(p.display().to_string()),
                    problem: Some(format!("{} could not be read", p.display())),
                    ..Default::default()
                };
            }
        }
        Self::default()
    }

    /// The config a listening process would load, read through its mount
    /// namespace. `present` says whether a path exists even if unreadable.
    /// `lib` is its loaded OpenSSL library, so a custom `OPENSSLDIR` next to
    /// it can be found.
    pub fn service(
        conf: Option<&str>,
        include_prefix: Option<&str>,
        lib: Option<&str>,
        read: impl Fn(&Path) -> Option<String>,
        present: impl Fn(&Path) -> bool,
        list_dir: impl Fn(&Path) -> Option<Vec<PathBuf>>,
    ) -> Self {
        let mut paths = Vec::new();
        if let Some(c) = conf.filter(|c| !c.is_empty()) {
            paths.push(PathBuf::from(c));
        } else {
            // A bundled OpenSSL keeps its config next to its library; try
            // that before the distro paths.
            if let Some(lib) = lib {
                if let Some(dir) = Path::new(lib).parent() {
                    paths.push(dir.join("../ssl/openssl.cnf"));
                    paths.push(dir.join("../etc/openssl/openssl.cnf"));
                    paths.push(dir.join("../etc/ssl/openssl.cnf"));
                    paths.push(dir.join("../../../etc/openssl@3/openssl.cnf"));
                    paths.push(dir.join("openssl.cnf"));
                    paths.push(dir.join("../openssl.cnf"));
                }
            }
            // Only a distro library reads the distro config. A bundled
            // OpenSSL may use an OPENSSLDIR we cannot guess; never judge it
            // by a permissive system file.
            if lib.map(is_system_lib).unwrap_or(false) {
                for p in [
                    "/etc/ssl/openssl.cnf",
                    "/usr/lib/ssl/openssl.cnf",
                    "/etc/pki/tls/openssl.cnf",
                    "/usr/local/etc/openssl@3/openssl.cnf",
                ] {
                    paths.push(PathBuf::from(p));
                }
            }
        }
        for (i, p) in paths.iter().enumerate() {
            if let Ok(cfg) = Self::load(p, include_prefix, &read, &list_dir) {
                return cfg;
            }
            if (i == 0 && conf.is_some()) || present(p) {
                return Self {
                    path: Some(p.display().to_string()),
                    problem: Some(format!("{} could not be read", p.display())),
                    ..Default::default()
                };
            }
        }
        // A linked library with no config we could find may load one from a
        // custom OPENSSLDIR we don't know, and a static build has no library
        // path to look next to. Neither is the post-quantum default.
        let problem = match lib {
            Some(lib) => format!("no OpenSSL config found for {lib}"),
            None => "the OpenSSL library is statically linked, so its config was not found".into(),
        };
        Self {
            problem: Some(problem),
            ..Default::default()
        }
    }

    fn load(
        path: &Path,
        include_prefix: Option<&str>,
        read: &impl Fn(&Path) -> Option<String>,
        list_dir: &impl Fn(&Path) -> Option<Vec<PathBuf>>,
    ) -> Result<Self, String> {
        let text = read(path).ok_or_else(|| format!("{} could not be read", path.display()))?;
        let mut cfg = Self {
            path: Some(path.display().to_string()),
            ..Default::default()
        };
        let mut seen = vec![path.to_string_lossy().to_string()];
        let mut entries = Vec::new();
        let mut include_prefix = include_prefix.map(str::to_string);
        if let Err(e) = cfg.read_into(
            path,
            &text,
            0,
            &mut seen,
            &mut include_prefix,
            read,
            list_dir,
            &mut entries,
        ) {
            cfg.problem = Some(e);
        } else {
            cfg.resolve(&entries);
        }
        Ok(cfg)
    }

    #[allow(clippy::too_many_arguments)]
    fn read_into(
        &mut self,
        path: &Path,
        text: &str,
        depth: usize,
        seen: &mut Vec<String>,
        include_prefix: &mut Option<String>,
        read: &impl Fn(&Path) -> Option<String>,
        list_dir: &impl Fn(&Path) -> Option<Vec<PathBuf>>,
        entries: &mut Vec<Entry>,
    ) -> Result<(), String> {
        if depth > MAX_INCLUDE_DEPTH {
            return Err(format!("includes nest too deeply at {}", path.display()));
        }
        let mut section = String::new();
        for line in logical_lines(text) {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() || line.starts_with(';') {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.split(']').next()) {
                section = name.trim().to_string();
                continue;
            }
            // OpenSSL directives start with a dot and have no `=`.
            if let Some(rest) = line
                .strip_prefix(".pragma")
                .filter(|r| r.starts_with(|c: char| c.is_whitespace()))
            {
                if let Some(dir) = rest.trim_start().strip_prefix("includedir:") {
                    *include_prefix = Some(dir.trim().trim_matches('"').to_string());
                }
                continue;
            }
            if let Some(rest) = line
                .strip_prefix(".include")
                .filter(|r| r.starts_with(|c: char| c.is_whitespace()))
            {
                // `.include file` (standard) and `.include = file`.
                let file = rest.trim_start().trim_start_matches('=').trim();
                self.include(
                    Path::new(file),
                    depth,
                    seen,
                    include_prefix,
                    read,
                    list_dir,
                    entries,
                )?;
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim().trim_start_matches('.');
            let key = key.to_ascii_lowercase();
            // `TLS.MaxProtocol` is the protocol-specific spelling; `DTLS.*`
            // must not be mistaken for it.
            let key = key.strip_prefix("tls.").unwrap_or(&key).to_string();
            entries.push(Entry {
                section: section.clone(),
                key,
                value: value.trim().trim_matches('"').to_string(),
            });
        }
        Ok(())
    }

    /// OpenSSL names its system-default section indirectly:
    /// `openssl_conf` -> `[openssl_init]` -> `ssl_conf` -> `[ssl_sect]` ->
    /// `system_default` -> the section with `Groups`/`MaxProtocol`. A config
    /// that skips the indirection still works by its conventional name.
    fn resolve(&mut self, entries: &[Entry]) {
        let last = |section: &str, key: &str| {
            entries
                .iter()
                .rev()
                .find(|e| e.section.eq_ignore_ascii_case(section) && e.key == key)
                .map(|e| e.value.as_str())
        };
        let explicit_init = entries
            .iter()
            .any(|e| e.section.is_empty() && e.key == "openssl_conf");
        let init = last("", "openssl_conf").unwrap_or("openssl_init");
        let ssl = last(init, "ssl_conf");
        let explicit = explicit_init || ssl.is_some();
        let default = ssl.and_then(|s| last(s, "system_default"));
        let candidates: Vec<&str> = match default {
            Some(name) => vec![name],
            // The config selects SSL settings but names no default section.
            None if explicit => Vec::new(),
            None => vec!["system_default_sect", "system_default"],
        };
        for e in entries {
            if !candidates.iter().any(|c| e.section.eq_ignore_ascii_case(c)) {
                continue;
            }
            match e.key.as_str() {
                "groups" => self.groups = Some(e.value.clone()),
                "maxprotocol" => self.max_protocol = Some(e.value.clone()),
                "minprotocol" => self.min_protocol = Some(e.value.clone()),
                _ => {}
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn include(
        &mut self,
        inc: &Path,
        depth: usize,
        seen: &mut Vec<String>,
        include_prefix: &mut Option<String>,
        read: &impl Fn(&Path) -> Option<String>,
        list_dir: &impl Fn(&Path) -> Option<Vec<PathBuf>>,
        entries: &mut Vec<Entry>,
    ) -> Result<(), String> {
        if depth >= MAX_INCLUDE_DEPTH {
            return Err(format!("include {} nests too deeply", inc.display()));
        }
        let resolved = if inc.is_absolute() {
            inc.to_path_buf()
        } else if let Some(prefix) = include_prefix.as_deref().filter(|p| !p.is_empty()) {
            Path::new(prefix).join(inc)
        } else {
            // OpenSSL resolves a relative .include against the process cwd
            // (the include prefix defaults to cwd), not the including file.
            inc.to_path_buf()
        };
        let key = resolved.to_string_lossy().to_string();
        if seen.contains(&key) {
            return Err(format!("include cycle at {key}"));
        }
        if let Some(files) = list_dir(&resolved) {
            seen.push(key);
            for file in files {
                self.include(&file, depth, seen, include_prefix, read, list_dir, entries)?;
            }
            seen.pop();
            return Ok(());
        }
        let text = read(&resolved).ok_or_else(|| format!("{key} could not be read"))?;
        seen.push(key);
        self.read_into(
            &resolved,
            &text,
            depth + 1,
            seen,
            include_prefix,
            read,
            list_dir,
            entries,
        )?;
        seen.pop();
        Ok(())
    }
}

/// Whether the config removes ML-KEM, and why. `None`: nothing here restricts it.
pub fn judge(cfg: &Config) -> Option<(Status, String)> {
    let at = cfg
        .path
        .as_deref()
        .map(|p| format!(" ({p})"))
        .unwrap_or_default();
    if let Some(p) = &cfg.problem {
        return Some((
            Status::Unknown,
            format!("{p}; pq-doctor can't tell its OpenSSL groups"),
        ));
    }
    if let Some(groups) = &cfg.groups {
        let has_pq = groups.split([':', ',', ' ', '\t']).any(|t| {
            let n = t.to_ascii_uppercase();
            n.contains("MLKEM") || n.contains("ML-KEM") || n.contains("KYBER")
        });
        if !has_pq {
            return Some((
                Status::NotPq,
                format!("openssl.cnf Groups = {groups} leaves out ML-KEM{at}"),
            ));
        }
    }
    if let Some(protocol) = &cfg.max_protocol {
        let has_tls13 = protocol
            .split([':', ',', ' ', '\t'])
            .any(|t| t.trim().eq_ignore_ascii_case("TLSv1.3"));
        if !has_tls13 {
            return Some((
                Status::NotPq,
                format!("openssl.cnf MaxProtocol = {protocol} disables TLS 1.3{at}"),
            ));
        }
    }
    None
}

/// Apply the config verdict to an OpenSSL row, without ever upgrading a
/// `not_pq` row or a known restriction to post-quantum.
pub fn apply(mut f: Finding, cfg: &Config) -> Finding {
    if f.status == Status::NotPq {
        return f;
    }
    if let Some((status, detail)) = judge(cfg) {
        match status {
            Status::NotPq => {
                f.status = status;
                f.detail = format!("{}; {detail}", f.detail);
            }
            Status::Unknown if matches!(f.status, Status::Pq | Status::Partial) => {
                f.status = status;
                f.detail = format!("{}; {detail}", f.detail);
            }
            _ => {}
        }
    }
    f
}

fn openssldir(bin: &str) -> Option<PathBuf> {
    let out = Command::new(bin).args(["version", "-d"]).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text
        .lines()
        .find(|l| l.trim_start().starts_with("OPENSSLDIR:"))?;
    let dir = line.split_once('"')?.1.split('"').next()?;
    Some(PathBuf::from(dir))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn tmp(name: &str) -> PathBuf {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!(
            "pq-doctor-openssl-{}-{n}-{name}",
            std::process::id()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn load(name: &str, text: &str) -> Config {
        let d = tmp(name);
        let p = d.join("openssl.cnf");
        fs::write(&p, text).unwrap();
        let cfg = Config::load(&p, None, &crate::java::read_text, &no_dirs).unwrap();
        fs::remove_dir_all(d).ok();
        cfg
    }

    #[test]
    fn groups_that_leave_out_mlkem_are_not_pq() {
        let cfg = load("groups", "[system_default_sect]\nGroups = X25519:P-256\n");
        let (status, detail) = judge(&cfg).unwrap();
        assert_eq!(status, Status::NotPq);
        assert!(detail.contains("Groups = X25519"));
    }

    #[test]
    fn groups_with_a_hybrid_are_fine() {
        let cfg = load(
            "groups-ok",
            "[system_default_sect]\nGroups = X25519MLKEM768:X25519:P-256\n",
        );
        assert!(judge(&cfg).is_none());
    }

    #[test]
    fn max_protocol_below_tls13_is_not_pq() {
        let cfg = load("max", "[system_default_sect]\nMaxProtocol = TLSv1.2\n");
        let (status, detail) = judge(&cfg).unwrap();
        assert_eq!(status, Status::NotPq);
        assert!(detail.contains("MaxProtocol"));
    }

    #[test]
    fn min_protocol_does_not_remove_tls13() {
        let cfg = load("min", "[system_default_sect]\nMinProtocol = TLSv1.2\n");
        assert!(judge(&cfg).is_none());
    }

    #[test]
    fn the_default_section_follows_the_ssl_conf_indirection() {
        let cfg = load(
            "indirect",
            "openssl_conf = my_init\n\
             [my_init]\nssl_conf = my_ssl\n\
             [my_ssl]\nsystem_default = my_defaults\n\
             [my_defaults]\nGroups = X25519:P-256\n",
        );
        let (status, detail) = judge(&cfg).unwrap();
        assert_eq!(status, Status::NotPq);
        assert!(detail.contains("Groups"));
    }

    #[test]
    fn an_explicit_ssl_conf_without_a_default_section_has_no_defaults() {
        let cfg = load(
            "no-default",
            "openssl_conf = openssl_init\n\
             [openssl_init]\nssl_conf = ssl_sect\n\
             [ssl_sect]\n\
             [system_default_sect]\nGroups = X25519\n",
        );
        // OpenSSL never reads that unreferenced section, so it cannot remove
        // ML-KEM.
        assert!(judge(&cfg).is_none());
    }

    #[test]
    fn a_bundled_library_is_not_judged_by_the_distro_config() {
        let d = tmp("bundled-distro");
        let lib = d.join("opt/openssl/lib/libssl.so.3");
        fs::create_dir_all(lib.parent().unwrap()).unwrap();
        let read = |p: &Path| {
            (p == Path::new("/etc/ssl/openssl.cnf"))
                .then(|| "[system_default_sect]\nGroups = X25519MLKEM768:X25519\n".to_string())
        };
        let cfg = Config::service(
            None,
            None,
            Some(&lib.to_string_lossy()),
            read,
            |_| false,
            |_| None,
        );
        let (status, detail) = judge(&cfg).unwrap();
        assert_eq!(status, Status::Unknown);
        assert!(detail.contains("no OpenSSL config found"));
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn a_static_library_with_no_config_is_unknown() {
        let cfg = Config::service(None, None, None, |_| None, |_| false, |_| None);
        let (status, detail) = judge(&cfg).unwrap();
        assert_eq!(status, Status::Unknown);
        assert!(detail.contains("statically linked"));
    }

    #[test]
    fn continued_values_are_joined() {
        let cfg = load(
            "continued",
            "[system_default_sect]\nGroups = \\\n    X25519MLKEM768:SecP256r1MLKEM768 / \\\n    x448:secp384r1\n",
        );
        assert!(judge(&cfg).is_none());
    }

    #[test]
    fn a_tls_prefixed_max_protocol_is_read() {
        let cfg = load(
            "tls-prefixed",
            "[system_default_sect]\nTLS.MaxProtocol = TLSv1.2\n",
        );
        let (status, detail) = judge(&cfg).unwrap();
        assert_eq!(status, Status::NotPq);
        assert!(detail.contains("MaxProtocol"));
    }

    #[test]
    fn a_directory_include_reads_each_file_in_order() {
        let d = tmp("dir-include");
        let main = d.join("main.cnf");
        let inc = d.join("openssl.d");
        fs::create_dir_all(&inc).unwrap();
        fs::write(
            &main,
            format!("[system_default_sect]\n.include {}\n", inc.display()),
        )
        .unwrap();
        fs::write(
            inc.join("10-a.cnf"),
            "[system_default_sect]\nGroups = X25519MLKEM768\n",
        )
        .unwrap();
        fs::write(
            inc.join("20-b.cnf"),
            "[system_default_sect]\nGroups = X25519\n",
        )
        .unwrap();
        let cfg = Config::load(&main, None, &crate::java::read_text, &read_dir_files).unwrap();
        assert_eq!(judge(&cfg).unwrap().0, Status::NotPq);
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn an_empty_directory_include_is_not_an_error() {
        let d = tmp("dir-empty");
        let main = d.join("main.cnf");
        let inc = d.join("openssl.d");
        fs::create_dir_all(&inc).unwrap();
        fs::write(
            &main,
            format!("[system_default_sect]\n.include {}\n", inc.display()),
        )
        .unwrap();
        let cfg = Config::load(&main, None, &crate::java::read_text, &read_dir_files).unwrap();
        assert!(judge(&cfg).is_none());
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn includes_are_followed_and_last_wins() {
        let d = tmp("include");
        let config_dir = d.join("config");
        let cwd = d.join("cwd");
        fs::create_dir_all(&config_dir).unwrap();
        fs::create_dir_all(&cwd).unwrap();
        let main = config_dir.join("openssl.cnf");
        fs::write(
            &main,
            "[system_default_sect]\nGroups = X25519MLKEM768:X25519\n.include = extra.cnf\n",
        )
        .unwrap();
        // A relative include is resolved against the process cwd, not the
        // including file's directory.
        fs::write(
            config_dir.join("extra.cnf"),
            "[system_default_sect]\nGroups = X25519MLKEM768\n",
        )
        .unwrap();
        fs::write(
            cwd.join("extra.cnf"),
            "[system_default_sect]\nGroups = X25519\n",
        )
        .unwrap();
        let read = |p: &Path| {
            let p = if p.is_absolute() {
                p.to_path_buf()
            } else {
                cwd.join(p)
            };
            crate::java::read_text(&p)
        };
        let cfg = Config::load(&main, None, &read, &read_dir_files).unwrap();
        assert_eq!(judge(&cfg).unwrap().0, Status::NotPq);
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn a_standard_include_without_equals_is_followed() {
        let d = tmp("standard-include");
        let main = d.join("main.cnf");
        fs::write(&main, "[system_default_sect]\n.include extra.cnf\n").unwrap();
        let inc = d.join("include-dir");
        fs::create_dir_all(&inc).unwrap();
        fs::write(
            inc.join("extra.cnf"),
            "[system_default_sect]\nGroups = X25519\n",
        )
        .unwrap();
        let cfg = Config::load(
            &main,
            Some(&inc.to_string_lossy()),
            &crate::java::read_text,
            &no_dirs,
        )
        .unwrap();
        assert_eq!(judge(&cfg).unwrap().0, Status::NotPq);
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn the_includedir_pragma_sets_the_include_path() {
        let d = tmp("pragma-include");
        let config_dir = d.join("etc/ssl");
        fs::create_dir_all(&config_dir).unwrap();
        let main = config_dir.join("openssl.cnf");
        fs::write(
            &main,
            ".pragma includedir:etc/ssl\n[system_default_sect]\n.include extra.cnf\n",
        )
        .unwrap();
        fs::write(
            config_dir.join("extra.cnf"),
            "[system_default_sect]\nGroups = X25519\n",
        )
        .unwrap();
        // The pragma is relative to the process cwd here.
        let read = |p: &Path| {
            let p = if p.is_absolute() {
                p.to_path_buf()
            } else {
                d.join(p)
            };
            crate::java::read_text(&p)
        };
        let cfg = Config::load(&main, None, &read, &read_dir_files).unwrap();
        assert_eq!(judge(&cfg).unwrap().0, Status::NotPq);
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn include_prefix_is_prepended_to_relative_includes() {
        let d = tmp("prefix");
        let main = d.join("main.cnf");
        fs::write(&main, "[system_default_sect]\n.include = extra.cnf\n").unwrap();
        let inc = d.join("include-dir");
        fs::create_dir_all(&inc).unwrap();
        fs::write(
            inc.join("extra.cnf"),
            "[system_default_sect]\nGroups = X25519\n",
        )
        .unwrap();
        let cfg = Config::load(
            &main,
            Some(&inc.to_string_lossy()),
            &crate::java::read_text,
            &no_dirs,
        )
        .unwrap();
        assert_eq!(judge(&cfg).unwrap().0, Status::NotPq);
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn a_service_finds_a_config_next_to_its_library() {
        let d = tmp("lib-config");
        let lib = d.join("opt/openssl/lib/libssl.so.3");
        fs::create_dir_all(lib.parent().unwrap()).unwrap();
        let config = d.join("opt/openssl/ssl/openssl.cnf");
        fs::create_dir_all(config.parent().unwrap()).unwrap();
        fs::write(&config, "[system_default_sect]\nGroups = X25519\n").unwrap();
        let cfg = Config::service(
            None,
            None,
            Some(&lib.to_string_lossy()),
            crate::java::read_text,
            |p| p.exists(),
            |_| None,
        );
        assert_eq!(judge(&cfg).unwrap().0, Status::NotPq);
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn a_service_finds_a_homebrew_config_above_its_library() {
        let d = tmp("homebrew-config");
        let lib = d.join("opt/homebrew/opt/openssl@3/lib/libssl.3.dylib");
        fs::create_dir_all(lib.parent().unwrap()).unwrap();
        let config = d.join("opt/homebrew/etc/openssl@3/openssl.cnf");
        fs::create_dir_all(config.parent().unwrap()).unwrap();
        fs::write(&config, "[system_default_sect]\nGroups = X25519\n").unwrap();
        let cfg = Config::service(
            None,
            None,
            Some(&lib.to_string_lossy()),
            crate::java::read_text,
            |p| p.exists(),
            |_| None,
        );
        assert_eq!(judge(&cfg).unwrap().0, Status::NotPq);
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn a_service_with_no_config_for_its_library_is_unknown() {
        let d = tmp("lib-no-config");
        let lib = d.join("opt/openssl/lib/libssl.so.3");
        fs::create_dir_all(lib.parent().unwrap()).unwrap();
        let cfg = Config::service(
            None,
            None,
            Some(&lib.to_string_lossy()),
            |_| None,
            |_| false,
            |_| None,
        );
        let (status, detail) = judge(&cfg).unwrap();
        assert_eq!(status, Status::Unknown);
        assert!(detail.contains("no OpenSSL config found"));
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn a_service_config_that_cannot_be_read_is_unknown() {
        let cfg = Config::service(
            None,
            None,
            Some("/usr/lib/libssl.so.3"),
            |_| None,
            |_| true,
            |_| None,
        );
        let (status, detail) = judge(&cfg).unwrap();
        assert_eq!(status, Status::Unknown);
        assert!(detail.contains("could not be read"));
    }

    #[test]
    fn a_missing_include_is_unknown() {
        let cfg = load(
            "include-missing",
            "[system_default_sect]\n.include = gone.cnf\n",
        );
        let (status, detail) = judge(&cfg).unwrap();
        assert_eq!(status, Status::Unknown);
        assert!(detail.contains("could not be read"));
    }

    #[test]
    fn a_config_that_cannot_be_read_is_unknown() {
        let d = tmp("unreadable");
        let p = d.join("openssl.cnf");
        fs::create_dir_all(&p).unwrap();
        let cfg = Config::load(&p, None, &crate::java::read_text, &no_dirs).unwrap_err();
        assert!(cfg.contains("could not be read"));
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn config_never_upgrades_a_not_pq_row() {
        let cfg = load("apply", "[system_default_sect]\nGroups = X25519MLKEM768\n");
        let f = Finding::new("System OpenSSL", Status::NotPq, "OpenSSL 3.0.13");
        assert_eq!(apply(f, &cfg).status, Status::NotPq);
    }
}
