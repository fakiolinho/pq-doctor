//! Java runtimes and the TLS settings that decide whether they can use
//! ML-KEM.
//!
//! Two places are checked:
//! - every runtime on disk (system JDKs, `JAVA_HOME`s, bundled `jre`/`jbr`
//!   directories under `/opt`, `/usr/share`, package managers), from its
//!   `release` file;
//! - each listening JVM process, from the runtime it actually ran
//!   (`/proc/<pid>/exe`), plus the `-D` overrides on its command line.
//!
//! JDK 27 turns `X25519MLKEM768` on by default (JEP 527). A
//! `jdk.tls.namedGroups` line that leaves ML-KEM out turns it off again, and a
//! third-party provider ahead of SunJSSE can change the answer in a way
//! pq-doctor can't infer; those rows say unknown.

use std::path::{Path, PathBuf};

use crate::report::Status;

/// A Java runtime whose TLS settings pq-doctor can read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Runtime {
    pub home: PathBuf,
    /// Full `JAVA_VERSION`, e.g. `21.0.5` or `1.8.0_402`.
    pub version: String,
    pub major: Option<u32>,
    pub implementor: Option<String>,
    /// `jdk.tls.namedGroups` from the runtime or the process command line.
    pub named_groups: Option<String>,
    /// A third-party TLS provider ahead of SunJSSE, or one on the classpath
    /// whose position is unknown.
    pub provider: Option<String>,
}

fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|line| {
        let (k, v) = line.split_once('=')?;
        (k.trim() == key).then(|| v.trim().trim_matches('"'))
    })
}

/// `JAVA_VERSION` from a JDK `release` file.
pub fn parse_release(text: &str) -> Option<(String, Option<String>)> {
    let version = field(text, "JAVA_VERSION")?.to_string();
    let implementor = field(text, "IMPLEMENTOR").map(str::to_string);
    Some((version, implementor))
}

/// Major version from `21.0.5`, `1.8.0_402`, `27`, `21-ea`.
pub fn major(version: &str) -> Option<u32> {
    version
        .trim_start_matches("1.")
        .split(['.', '-', '+', '_'])
        .next()?
        .parse()
        .ok()
}

fn read(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

fn is_home(dir: &Path) -> bool {
    dir.join("release").is_file() && dir.join("bin").join("java").is_file()
}

impl Runtime {
    /// A runtime from a `bin/java` path (or a home directory).
    pub fn at_bin(bin: &Path) -> Option<Self> {
        let home = if bin.file_name().is_some_and(|n| n == "java")
            && bin
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|n| n == "bin")
        {
            bin.parent()?.parent()?
        } else {
            bin
        };
        Self::at_home(home)
    }

    /// A runtime home with a `release` file. `None` when this isn't one.
    pub fn at_home(home: &Path) -> Option<Self> {
        let text = read(&home.join("release"))?;
        let (version, implementor) = parse_release(&text)?;
        let (named_groups, provider) = security_settings(home);
        Some(Runtime {
            home: home.to_path_buf(),
            major: major(&version),
            version,
            implementor,
            named_groups,
            provider,
        })
    }

    /// Apply `-D` overrides and a provider on the classpath from a process's
    /// command line (Linux `/proc/<pid>/cmdline`).
    pub fn apply_process(&mut self, args: &[String]) {
        let mut i = 0;
        while i < args.len() {
            let arg = &args[i];
            if let Some(v) = arg.strip_prefix("-Djdk.tls.namedGroups=") {
                self.named_groups = Some(v.to_string());
            } else if let Some(v) = arg.strip_prefix("-Djava.class.path=") {
                self.note_classpath(v);
            } else if arg == "-cp" || arg == "-classpath" {
                if let Some(v) = args.get(i + 1) {
                    self.note_classpath(v);
                }
                i += 1;
            } else if let Some(v) = arg.strip_prefix("-Djava.security.properties=") {
                // `==file` replaces the runtime's properties, `=file` appends.
                let path = v.trim_start_matches('=');
                if let Some(text) = read(Path::new(path)) {
                    if let Some(groups) = named_groups_line(&text) {
                        self.named_groups = Some(groups);
                    }
                    if self.provider.is_none() {
                        self.provider = provider_ahead(&text);
                    }
                }
            }
            i += 1;
        }
    }

    fn note_classpath(&mut self, classpath: &str) {
        for (needle, name) in [
            ("bctls", "Bouncy Castle bctls"),
            ("bcprov", "Bouncy Castle"),
            ("conscrypt", "Conscrypt"),
            ("wolfssl", "wolfJSSE"),
            ("openjsse", "OpenJSSE"),
        ] {
            if classpath.to_ascii_lowercase().contains(needle) {
                self.provider = Some(format!(
                    "{name} on the classpath; whether it is ahead of SunJSSE is unknown"
                ));
                return;
            }
        }
    }

    /// The JDK label for a detail line.
    pub fn label(&self) -> String {
        let version = if self.version.is_empty() {
            "version unknown".into()
        } else {
            format!("JDK {}", self.version)
        };
        match &self.implementor {
            Some(i) if !i.is_empty() => format!("{version} ({i})"),
            _ => version,
        }
    }

    /// One line of settings that change the default, for item details.
    pub fn note(&self) -> String {
        let mut parts = Vec::new();
        if let Some(i) = &self.implementor {
            if !i.is_empty() {
                parts.push(i.clone());
            }
        }
        if let Some(g) = &self.named_groups {
            parts.push(format!("jdk.tls.namedGroups = {g}"));
        }
        if let Some(p) = &self.provider {
            parts.push(p.clone());
        }
        parts.join("; ")
    }

    /// The verdict and its explanation.
    pub fn judge(&self) -> (Status, String) {
        let label = self.label();
        let at = format!(" at {}", self.home.display());
        if let Some(groups) = &self.named_groups {
            let has_pq = groups
                .split(|c: char| c == ',' || c == ':' || c.is_whitespace())
                .any(crate::tls::is_pq_group);
            if !has_pq {
                return (
                    Status::NotPq,
                    format!("{label}: jdk.tls.namedGroups = {groups}, which leaves out ML-KEM{at}"),
                );
            }
            if self.provider.is_some() {
                return (
                    Status::Unknown,
                    format!(
                        "{label}: jdk.tls.namedGroups = {groups}, but a third-party provider is ahead of SunJSSE; pq-doctor can't tell what it offers{at}"
                    ),
                );
            }
            return match self.major {
                Some(m) if m >= 27 => (
                    Status::Pq,
                    format!("{label}: jdk.tls.namedGroups = {groups} includes X25519MLKEM768{at}"),
                ),
                Some(_) => (
                    Status::Unknown,
                    format!(
                        "{label}: jdk.tls.namedGroups = {groups}, but this JDK is older than 27; whether it supports the group is unknown{at}"
                    ),
                ),
                None => (
                    Status::Unknown,
                    format!("{label}: jdk.tls.namedGroups = {groups}; JDK version unknown{at}"),
                ),
            };
        }
        if let Some(p) = &self.provider {
            return (
                Status::Unknown,
                format!("{label}: {p}; pq-doctor can't tell what it offers{at}"),
            );
        }
        match self.major {
            Some(m) if m >= 27 => (
                Status::Pq,
                format!("{label}: X25519MLKEM768 on by default (JEP 527){at}"),
            ),
            Some(_) => (
                Status::NotPq,
                format!("{label}: no ML-KEM in JSSE before JDK 27{at}"),
            ),
            None => (
                Status::Unknown,
                format!("{label}: no version in its release file{at}"),
            ),
        }
    }
}

/// `jdk.tls.namedGroups` from a `java.security`-style file.
fn named_groups_line(text: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with('!') {
            return None;
        }
        let (k, v) = line.split_once('=')?;
        (k.trim() == "jdk.tls.namedGroups")
            .then(|| v.trim().to_string())
            .filter(|v| !v.is_empty())
    })
}

/// The runtime's `jdk.tls.namedGroups` and a third-party TLS provider ahead
/// of SunJSSE, from `conf/security/java.security`.
fn security_settings(home: &Path) -> (Option<String>, Option<String>) {
    let Some(text) = read(&home.join("conf/security/java.security")) else {
        return (None, None);
    };
    (named_groups_line(&text), provider_ahead(&text))
}

/// A third-party TLS provider registered before SunJSSE. Sun's non-TLS
/// providers (SunEC, SunRsaSign, ...) don't count.
fn provider_ahead(text: &str) -> Option<String> {
    let mut entries: Vec<(u32, String)> = text
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.starts_with('#') {
                return None;
            }
            let (key, value) = line.split_once('=')?;
            let n = key
                .trim()
                .strip_prefix("security.provider.")?
                .parse()
                .ok()?;
            Some((n, value.split_whitespace().next()?.to_string()))
        })
        .collect();
    entries.sort();
    let sun = entries
        .iter()
        .position(|(_, name)| name == "SunJSSE")
        .unwrap_or(entries.len());
    entries.iter().take(sun).find_map(|(_, name)| {
        let n = name.to_ascii_lowercase();
        if n.contains("bouncy") || n == "bc" || n == "bctls" {
            Some("Bouncy Castle".into())
        } else if n.contains("conscrypt") {
            Some("Conscrypt".into())
        } else if n.contains("wolf") {
            Some("wolfJSSE".into())
        } else if n.contains("openjsse") {
            Some("OpenJSSE".into())
        } else if n.contains("sun") || n.contains("jdk") || n.contains("sunjce") {
            None
        } else {
            Some(format!("{name} (unknown TLS provider)"))
        }
    })
}

fn subdirs(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|r| {
            r.flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

fn push_home(out: &mut Vec<PathBuf>, dir: &Path) {
    if is_home(dir) {
        out.push(dir.to_path_buf());
    }
}

/// JDK homes in the places applications bundle one, outside the developer
/// version managers (which the workstation rows already cover).
pub fn bundled_homes() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for root in ["/opt", "/usr/share", "/usr/local"] {
        for app in subdirs(Path::new(root)) {
            push_home(&mut out, &app);
            for child in subdirs(&app) {
                push_home(&mut out, &child);
            }
        }
    }
    for root in ["/usr/lib/jvm", "/usr/java"] {
        for child in subdirs(Path::new(root)) {
            push_home(&mut out, &child);
        }
    }
    for child in subdirs(Path::new("/Library/Java/JavaVirtualMachines")) {
        push_home(&mut out, &child.join("Contents/Home"));
    }
    // A second JDK under an application's own `jre`/`jbr` directory.
    for root in ["/opt", "/usr/share"] {
        for app in subdirs(Path::new(root)) {
            for bundled in ["jre", "jbr", "jdk"] {
                push_home(&mut out, &app.join(bundled));
            }
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    out.retain(|p| seen.insert(std::fs::canonicalize(p).unwrap_or_else(|_| p.clone())));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn tmp(name: &str) -> PathBuf {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let d =
            std::env::temp_dir().join(format!("pq-doctor-java-{}-{n}-{name}", std::process::id()));
        fs::create_dir_all(d.join("bin")).unwrap();
        fs::write(d.join("bin/java"), "#!/bin/sh\n").unwrap();
        d
    }

    fn home(name: &str, release: &str, security: Option<&str>) -> PathBuf {
        let d = tmp(name);
        fs::write(d.join("release"), release).unwrap();
        if let Some(s) = security {
            let p = d.join("conf/security");
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("java.security"), s).unwrap();
        }
        d
    }

    #[test]
    fn release_and_major() {
        assert_eq!(
            parse_release("IMPLEMENTOR=\"Eclipse Adoptium\"\nJAVA_VERSION=\"21.0.5\"\n"),
            Some(("21.0.5".into(), Some("Eclipse Adoptium".into())))
        );
        assert_eq!(major("1.8.0_402"), Some(8));
        assert_eq!(major("21.0.5+11"), Some(21));
        assert_eq!(major("27-ea"), Some(27));
    }

    #[test]
    fn overrides_change_the_answer() {
        let d = home(
            "override",
            "JAVA_VERSION=\"21.0.5\"\nIMPLEMENTOR=\"Eclipse Adoptium\"\n",
            Some("jdk.tls.namedGroups = X25519MLKEM768,X25519\n"),
        );
        let mut r = Runtime::at_home(&d).unwrap();
        assert_eq!(r.judge().0, Status::Unknown);
        r.apply_process(&["-Djdk.tls.namedGroups=X25519,secp256r1".into()]);
        assert_eq!(r.judge().0, Status::NotPq);
        assert!(r.judge().1.contains("leaves out ML-KEM"));

        let d = home(
            "pq",
            "JAVA_VERSION=\"27\"\n",
            Some("jdk.tls.namedGroups = X25519MLKEM768,X25519\n"),
        );
        let r = Runtime::at_home(&d).unwrap();
        assert_eq!(r.judge().0, Status::Pq);
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn providers_and_defaults() {
        let d = home(
            "bc",
            "JAVA_VERSION=\"21.0.5\"\n",
            Some("security.provider.1=BC\nsecurity.provider.2=SunJSSE\n"),
        );
        let r = Runtime::at_home(&d).unwrap();
        assert_eq!(r.judge().0, Status::Unknown);
        assert!(r.judge().1.contains("Bouncy Castle"));
        fs::remove_dir_all(d).ok();

        let d = home("27", "JAVA_VERSION=\"27\"\n", None);
        let r = Runtime::at_home(&d).unwrap();
        assert_eq!(r.judge().0, Status::Pq);
        fs::remove_dir_all(d).ok();
    }
}
