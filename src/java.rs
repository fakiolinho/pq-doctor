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

use std::io::Read as _;
use std::path::{Path, PathBuf};

use crate::report::Status;

/// At most this much of a `release` or `java.security` file. A process can
/// point pq-doctor at a file of its choosing, so cap it and refuse anything
/// that isn't a regular file.
const MAX_TEXT: u64 = 1 << 20;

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
    /// A setting pq-doctor was pointed at but could not read, so it can't
    /// judge the runtime.
    pub unresolved: Option<String>,
    /// `jdk.tls.namedGroups` from a `-D` system property. It beats
    /// `java.security` whatever the order.
    pub sys_groups: Option<String>,
    /// The process's environment could not be read, so whether it restricts
    /// ML-KEM through `JAVA_TOOL_OPTIONS` or friends is unknown.
    pub env_unknown: bool,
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

/// Read a small regular file. Refuses devices, FIFOs, directories and
/// files over `MAX_TEXT`, so a process can't point pq-doctor at `/dev/zero`
/// or a huge file.
pub fn read_text(path: &Path) -> Option<String> {
    // Check before opening: opening a FIFO blocks until a writer appears.
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_TEXT {
        return None;
    }
    let f = std::fs::File::open(path).ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_TEXT {
        return None;
    }
    let mut s = String::new();
    f.take(MAX_TEXT).read_to_string(&mut s).ok()?;
    Some(s)
}

/// Split a JVM option list (an `@argfile`, `JAVA_TOOL_OPTIONS`) using Java's
/// rules: quotes, backslash escapes, and `#` comments at the start of a token.
pub fn split_args(text: &str) -> Vec<String> {
    split(text, true)
}

/// Split an already-tokenised command line (`ps` output) on whitespace,
/// keeping quoted strings and backslashes as they are.
pub fn split_plain(text: &str) -> Vec<String> {
    split(text, false)
}

fn split(text: &str, java: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut has = false;
    let mut quote: Option<char> = None;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => cur.push(c),
            None => match c {
                '"' | '\'' => {
                    quote = Some(c);
                    has = true;
                }
                '#' if java && !has => {
                    for n in chars.by_ref() {
                        if n == '\n' {
                            break;
                        }
                    }
                }
                c if c.is_whitespace() => {
                    if has {
                        out.push(std::mem::take(&mut cur));
                        has = false;
                    }
                }
                '\\' if java => {
                    if let Some(n) = chars.next() {
                        cur.push(n);
                        has = true;
                    }
                }
                _ => {
                    cur.push(c);
                    has = true;
                }
            },
        }
    }
    if has && !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Options whose value is the next argument (JEP 293 long form or short).
fn takes_value(arg: &str) -> bool {
    matches!(
        arg,
        "--upgrade-module-path"
            | "--add-modules"
            | "--limit-modules"
            | "--add-reads"
            | "--add-exports"
            | "--add-opens"
            | "--patch-module"
            | "--source"
            | "--describe-module"
    )
}

fn is_home(dir: &Path) -> bool {
    dir.join("release").is_file() && dir.join("bin").join("java").is_file()
}

impl Runtime {
    /// A runtime from a `bin/java` path (or a home directory). Symlinks are
    /// followed, so `/usr/bin/java` finds the JDK it points at.
    pub fn at_bin(bin: &Path) -> Option<Self> {
        let real = std::fs::canonicalize(bin).unwrap_or_else(|_| bin.to_path_buf());
        let bin = real.as_path();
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
        let text = read_text(&home.join("release"))?;
        let (version, implementor) = parse_release(&text)?;
        let (named_groups, provider, unresolved) = security_settings(home);
        Some(Runtime {
            home: home.to_path_buf(),
            major: major(&version),
            version,
            implementor,
            named_groups,
            provider,
            unresolved,
            sys_groups: None,
            env_unknown: false,
        })
    }

    /// Apply one option list (a test convenience; services passes the three
    /// sources separately).
    #[cfg(test)]
    pub fn apply_process_with(&mut self, args: &[String], read: impl Fn(&Path) -> Option<String>) {
        self.apply_segments(&[], args, &[], read);
    }

    /// Apply the three sources in the JVM's order: `before` (the launcher's
    /// environment options), the command line `args`, and `after` (the
    /// JVM's `_JAVA_OPTIONS`). Only `args` stops at the main class.
    pub fn apply_segments(
        &mut self,
        before: &[String],
        args: &[String],
        after: &[String],
        read: impl Fn(&Path) -> Option<String>,
    ) {
        self.apply_options(before, &read, false, 0);
        self.apply_options(args, &read, true, 0);
        self.apply_options(after, &read, false, 0);
    }

    /// Returns true when a main class or `-jar`/`-m` target was reached.
    fn apply_options(
        &mut self,
        args: &[String],
        read: &impl Fn(&Path) -> Option<String>,
        stop_at_main: bool,
        depth: usize,
    ) -> bool {
        let mut i = 0;
        while i < args.len() {
            let arg = &args[i];
            if let Some(v) = arg.strip_prefix('@').filter(|v| !v.is_empty()) {
                // JVM `@argfile`: more options, possibly nested.
                if depth >= 3 {
                    self.unresolved
                        .get_or_insert_with(|| format!("@argfile {v} nests too deeply"));
                } else if let Some(text) = read(Path::new(v)) {
                    let nested = split_args(&text);
                    if self.apply_options(&nested, read, stop_at_main, depth + 1) {
                        return true;
                    }
                } else {
                    self.unresolved
                        .get_or_insert_with(|| format!("@argfile {v} could not be read"));
                }
            } else if let Some(v) = arg.strip_prefix("-Djdk.tls.namedGroups=") {
                self.sys_groups = Some(v.to_string());
            } else if let Some(v) = arg.strip_prefix("-Djava.class.path=") {
                self.note_classpath(v);
            } else if let Some(v) = arg
                .strip_prefix("--module-path=")
                .or_else(|| arg.strip_prefix("--class-path="))
            {
                self.note_classpath(v);
            } else if arg == "-cp"
                || arg == "-classpath"
                || arg == "--class-path"
                || arg == "-p"
                || arg == "--module-path"
            {
                if let Some(v) = args.get(i + 1) {
                    self.note_classpath(v);
                }
                i += 1;
            } else if takes_value(arg) {
                i += 1;
            } else if stop_at_main && arg == "-jar" {
                // A provider bundled in the jar (or its manifest Class-Path)
                // can't be seen without opening it; don't guess.
                self.unresolved.get_or_insert_with(|| {
                    "a -jar application may bundle its own TLS provider and pq-doctor does not open the jar"
                        .into()
                });
                return true;
            } else if stop_at_main && (arg == "-m" || arg == "--module") {
                // Everything after the target is the application's.
                return true;
            } else if stop_at_main && !arg.starts_with('-') {
                // The main class: VM options end here.
                return true;
            } else if let Some(v) = arg.strip_prefix("-Djava.security.properties=") {
                // `==file` replaces the runtime's properties, `=file` appends.
                let replace = v.starts_with('=');
                let path = v.trim_start_matches('=');
                if replace {
                    // The runtime's own java.security is not read at all.
                    self.named_groups = None;
                    self.provider = None;
                    if self
                        .unresolved
                        .as_deref()
                        .is_some_and(|u| u.contains("java.security"))
                    {
                        self.unresolved = None;
                    }
                }
                if let Some(text) = read(Path::new(path)) {
                    if let Some(groups) = named_groups_line(&text) {
                        self.named_groups = Some(groups);
                    }
                    if self.provider.is_none() {
                        self.provider = provider_ahead(&text);
                    }
                } else {
                    self.unresolved.get_or_insert_with(|| {
                        format!("-Djava.security.properties={path} could not be read")
                    });
                }
            }
            i += 1;
        }
        false
    }

    fn note_classpath(&mut self, classpath: &str) {
        if self
            .provider
            .as_deref()
            .is_some_and(|p| p.contains("on the classpath"))
        {
            self.provider = None;
        }
        if self
            .unresolved
            .as_deref()
            .is_some_and(|u| u.contains("classpath wildcard"))
        {
            self.unresolved = None;
        }
        if classpath
            .split([':', ';'])
            .any(|e| e.trim_end().ends_with('*'))
        {
            self.unresolved.get_or_insert_with(|| {
                "a classpath wildcard may load an uninspected TLS provider".into()
            });
        }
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
        if let Some(g) = self.sys_groups.as_ref().or(self.named_groups.as_ref()) {
            if g.trim().is_empty() {
                parts.push("jdk.tls.namedGroups is empty".into());
            } else {
                parts.push(format!("jdk.tls.namedGroups = {g}"));
            }
        }
        if let Some(p) = &self.provider {
            parts.push(p.clone());
        }
        if let Some(u) = &self.unresolved {
            parts.push(u.clone());
        }
        if self.env_unknown {
            parts.push("environment not read; overrides unknown".into());
        }
        parts.join("; ")
    }

    /// The verdict and its explanation.
    pub fn judge(&self) -> (Status, String) {
        let label = self.label();
        let at = format!(" at {}", self.home.display());
        if let Some(groups) = self.sys_groups.as_ref().or(self.named_groups.as_ref()) {
            let shown = if groups.trim().is_empty() {
                "jdk.tls.namedGroups is empty".to_string()
            } else {
                format!("jdk.tls.namedGroups = {groups}")
            };
            let has_pq = groups
                .split(|c: char| c == ',' || c == ':' || c.is_whitespace())
                .any(crate::tls::is_pq_group);
            if !has_pq {
                return (
                    Status::NotPq,
                    format!("{label}: {shown}, which leaves out ML-KEM{at}"),
                );
            }
            if let Some(u) = &self.unresolved {
                return (
                    Status::Unknown,
                    format!("{label}: {u}; pq-doctor can't tell its TLS settings{at}"),
                );
            }
            if self.provider.is_some() {
                return (
                    Status::Unknown,
                    format!(
                        "{label}: {shown}, but a third-party provider is ahead of SunJSSE; pq-doctor can't tell what it offers{at}"
                    ),
                );
            }
            if self.env_unknown {
                return (
                    Status::Unknown,
                    format!(
                        "{label}: {shown}, but its environment (JAVA_TOOL_OPTIONS, _JAVA_OPTIONS, JDK_JAVA_OPTIONS) could not be read{at}"
                    ),
                );
            }
            return match self.major {
                Some(m) if m >= 27 => (
                    Status::Pq,
                    format!("{label}: {shown} includes X25519MLKEM768{at}"),
                ),
                Some(_) => (
                    Status::Unknown,
                    format!(
                        "{label}: {shown}, but this JDK is older than 27; whether it supports the group is unknown{at}"
                    ),
                ),
                None => (
                    Status::Unknown,
                    format!("{label}: {shown}; JDK version unknown{at}"),
                ),
            };
        }
        if let Some(u) = &self.unresolved {
            return (
                Status::Unknown,
                format!("{label}: {u}; pq-doctor can't tell its TLS settings{at}"),
            );
        }
        if let Some(p) = &self.provider {
            return (
                Status::Unknown,
                format!("{label}: {p}; pq-doctor can't tell what it offers{at}"),
            );
        }
        if self.env_unknown {
            return (
                Status::Unknown,
                format!(
                    "{label}: its environment (JAVA_TOOL_OPTIONS, _JAVA_OPTIONS, JDK_JAVA_OPTIONS) could not be read; whether it restricts ML-KEM is unknown{at}"
                ),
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

/// `key=value` pairs from a `java.security`-style Properties file: `=`, `:`
/// or whitespace separators, `#`/`!` comments, and backslash continuations.
fn properties(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut logical = String::new();
    for raw in text.lines() {
        let line = raw.trim_end_matches('\r');
        if logical.is_empty() {
            logical.push_str(line);
        } else {
            // A continuation: the next line's leading whitespace is ignored.
            logical.push_str(line.trim_start());
        }
        if logical.ends_with('\\') && !logical.ends_with("\\\\") {
            logical.pop();
            continue;
        }
        let l = std::mem::take(&mut logical);
        if let Some(pair) = property_line(&l) {
            out.push(pair);
        }
    }
    if !logical.is_empty() {
        if let Some(pair) = property_line(&logical) {
            out.push(pair);
        }
    }
    out
}

fn property_line(line: &str) -> Option<(String, String)> {
    let line = line.trim_start();
    if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
        return None;
    }
    let mut key = String::new();
    let mut idx = 0;
    while idx < line.len() {
        let c = line[idx..].chars().next()?;
        if c == '\\' {
            // Keep an escaped character in the key as-is.
            key.push(c);
            idx += 1;
            if let Some(n) = line[idx..].chars().next() {
                key.push(n);
                idx += n.len_utf8();
            }
            continue;
        }
        if c == '=' || c == ':' || c.is_whitespace() {
            break;
        }
        key.push(c);
        idx += c.len_utf8();
    }
    // Skip whitespace, an optional `=` or `:`, and whitespace.
    let rest = line[idx..].trim_start();
    let value = rest
        .strip_prefix('=')
        .or_else(|| rest.strip_prefix(':'))
        .unwrap_or(rest)
        .trim_start()
        .to_string();
    (!key.is_empty()).then_some((key, value))
}

/// `jdk.tls.namedGroups` from a `java.security`-style file, last one wins.
fn named_groups_line(text: &str) -> Option<String> {
    properties(text)
        .into_iter()
        .rev()
        .find(|(k, _)| k == "jdk.tls.namedGroups")
        .map(|(_, v)| v)
}

/// The runtime's `jdk.tls.namedGroups` and a third-party TLS provider ahead
/// of SunJSSE, from `conf/security/java.security` (or JDK 8's
/// `lib/security/java.security`). The third value says why a file that exists
/// could not be read.
fn security_settings(home: &Path) -> (Option<String>, Option<String>, Option<String>) {
    // JDK 9+ keeps it in conf/security; JDK 8 and bundled JREs in lib/security.
    for rel in ["conf/security/java.security", "lib/security/java.security"] {
        let path = home.join(rel);
        if let Some(text) = read_text(&path) {
            return (named_groups_line(&text), provider_ahead(&text), None);
        }
        // Missing is fine (the runtime just has no settings to read);
        // present but unreadable is not.
        match std::fs::symlink_metadata(&path) {
            Ok(_) => {
                return (
                    None,
                    None,
                    Some(format!("{} could not be read", path.display())),
                )
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return (
                    None,
                    None,
                    Some(format!("{} could not be read", path.display())),
                )
            }
        }
    }
    (None, None, None)
}

/// A third-party TLS provider registered before SunJSSE. Sun's non-TLS
/// providers (SunEC, SunRsaSign, ...) don't count.
fn provider_ahead(text: &str) -> Option<String> {
    // A later security.provider.<n> replaces an earlier one.
    let entries: std::collections::BTreeMap<u32, String> = properties(text)
        .into_iter()
        .filter_map(|(key, value)| {
            let n = key.strip_prefix("security.provider.")?.parse().ok()?;
            Some((n, value.split_whitespace().next()?.to_string()))
        })
        .collect();
    let sun = entries
        .values()
        .position(|name| name == "SunJSSE")
        .unwrap_or(entries.len());
    entries.values().take(sun).find_map(|name| {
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
        r.apply_process_with(
            &["-Djdk.tls.namedGroups=X25519,secp256r1".into()],
            read_text,
        );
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

    #[test]
    fn jdk8_layout_is_read() {
        let d = home("jdk8", "JAVA_VERSION=\"1.8.0_402\"\n", None);
        let p = d.join("lib/security");
        fs::create_dir_all(&p).unwrap();
        fs::write(
            p.join("java.security"),
            "security.provider.1=BC\nsecurity.provider.2=SunJSSE\n",
        )
        .unwrap();
        let r = Runtime::at_home(&d).unwrap();
        assert_eq!(r.major, Some(8));
        assert_eq!(r.judge().0, Status::Unknown);
        assert!(r.judge().1.contains("Bouncy Castle"));
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn argfiles_and_unreadable_settings() {
        let d = home("argfile", "JAVA_VERSION=\"27\"\n", None);
        let args = d.join("jvm.args");
        fs::write(&args, "# options\n-Djdk.tls.namedGroups=X25519,secp256r1\n").unwrap();
        let mut r = Runtime::at_home(&d).unwrap();
        r.apply_process_with(&[format!("@{}", args.display())], read_text);
        assert_eq!(r.judge().0, Status::NotPq);
        assert!(r.judge().1.contains("leaves out ML-KEM"));

        // A file it can't read is unknown, never a PQ default.
        let mut r = Runtime::at_home(&d).unwrap();
        r.apply_process_with(
            &["-Djava.security.properties=/nonexistent".into()],
            read_text,
        );
        assert_eq!(r.judge().0, Status::Unknown);
        assert!(r.judge().1.contains("could not be read"));
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn system_property_beats_security_properties() {
        let d = home(
            "sysprop",
            "JAVA_VERSION=\"27\"\n",
            Some("jdk.tls.namedGroups = X25519MLKEM768,X25519\n"),
        );
        let file = d.join("override.security");
        fs::write(&file, "jdk.tls.namedGroups = X25519MLKEM768,X25519\n").unwrap();
        let mut r = Runtime::at_home(&d).unwrap();
        r.apply_process_with(
            &[
                "-Djdk.tls.namedGroups=X25519".into(),
                format!("-Djava.security.properties={}", file.display()),
            ],
            read_text,
        );
        // The file comes later, but a system property always wins.
        assert_eq!(r.judge().0, Status::NotPq);
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn double_equals_replaces_runtime_settings() {
        let d = home(
            "replace",
            "JAVA_VERSION=\"27\"\n",
            Some("jdk.tls.namedGroups = X25519\n"),
        );
        let file = d.join("replacement.security");
        fs::write(&file, "security.provider.1=SunJSSE\n").unwrap();
        let mut r = Runtime::at_home(&d).unwrap();
        assert_eq!(r.judge().0, Status::NotPq);
        r.apply_process_with(
            &[format!("-Djava.security.properties=={}", file.display())],
            read_text,
        );
        // The restrictive runtime file is replaced: JDK 27's default stands.
        assert_eq!(r.judge().0, Status::Pq);
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn unreadable_security_file_is_unknown() {
        let d = home("unreadable", "JAVA_VERSION=\"27\"\n", None);
        // A directory where the file should be: present, but not a text file.
        fs::create_dir_all(d.join("conf/security/java.security")).unwrap();
        let r = Runtime::at_home(&d).unwrap();
        assert_eq!(r.judge().0, Status::Unknown);
        assert!(r.judge().1.contains("could not be read"));
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn last_definitions_win() {
        let d = home(
            "last-groups",
            "JAVA_VERSION=\"21.0.5\"\n",
            Some("jdk.tls.namedGroups = X25519MLKEM768,X25519\njdk.tls.namedGroups = X25519\n"),
        );
        let r = Runtime::at_home(&d).unwrap();
        assert_eq!(r.judge().0, Status::NotPq);
        fs::remove_dir_all(d).ok();

        let d = home(
            "last-provider",
            "JAVA_VERSION=\"21.0.5\"\n",
            Some("security.provider.1=BC\nsecurity.provider.1=SunRsaSign\nsecurity.provider.2=SunJSSE\n"),
        );
        let r = Runtime::at_home(&d).unwrap();
        // The later security.provider.1 replaces BC.
        assert_eq!(r.judge().0, Status::NotPq);
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn empty_last_definition_is_not_a_default() {
        let d = home(
            "empty-last",
            "JAVA_VERSION=\"27\"\n",
            Some("jdk.tls.namedGroups = X25519MLKEM768,X25519\njdk.tls.namedGroups =\n"),
        );
        let r = Runtime::at_home(&d).unwrap();
        assert_eq!(r.judge().0, Status::NotPq);
        assert!(r.judge().1.contains("empty"));
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn properties_separators_and_continuations() {
        let d = home(
            "props-colon",
            "JAVA_VERSION=\"27\"\n",
            Some("jdk.tls.namedGroups: X25519MLKEM768,X25519\n"),
        );
        assert_eq!(Runtime::at_home(&d).unwrap().judge().0, Status::Pq);
        fs::remove_dir_all(d).ok();

        let d = home(
            "props-cont",
            "JAVA_VERSION=\"27\"\n",
            Some("jdk.tls.namedGroups X25519MLKEM768,\\\n    X25519\n"),
        );
        let r = Runtime::at_home(&d).unwrap();
        assert_eq!(r.judge().0, Status::Pq);
        assert!(r.note().contains("X25519MLKEM768"));
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn options_after_the_main_class_do_not_count() {
        let d = home("main-class", "JAVA_VERSION=\"27\"\n", None);
        let mut r = Runtime::at_home(&d).unwrap();
        r.apply_process_with(
            &[
                "-Djdk.tls.namedGroups=X25519".into(),
                "com.example.Main".into(),
                "-Djdk.tls.namedGroups=X25519MLKEM768,X25519".into(),
            ],
            read_text,
        );
        // The trailing -D belongs to the application.
        assert_eq!(r.judge().0, Status::NotPq);
        fs::remove_dir_all(d).ok();

        let d = home("jar", "JAVA_VERSION=\"27\"\n", None);
        let mut r = Runtime::at_home(&d).unwrap();
        r.apply_process_with(
            &[
                "-jar".into(),
                "app.jar".into(),
                "-Djdk.tls.namedGroups=X25519".into(),
            ],
            read_text,
        );
        // A jar may bundle its own provider, so pq-doctor won't guess.
        assert_eq!(r.judge().0, Status::Unknown);
        assert!(r.judge().1.contains("jar"));
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn wildcard_classpaths_are_unknown() {
        let d = home("wildcard", "JAVA_VERSION=\"27\"\n", None);
        let mut r = Runtime::at_home(&d).unwrap();
        r.apply_process_with(&["-cp".into(), "lib/*".into()], read_text);
        assert_eq!(r.judge().0, Status::Unknown);
        assert!(r.judge().1.contains("wildcard"));

        // A later, explicit classpath replaces the wildcard caveat.
        r.apply_process_with(&["-cp".into(), "lib/app.jar".into()], read_text);
        assert_eq!(r.judge().0, Status::Pq);
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn unreadable_environment_is_unknown() {
        let d = home("env-unknown", "JAVA_VERSION=\"27\"\n", None);
        let mut r = Runtime::at_home(&d).unwrap();
        assert_eq!(r.judge().0, Status::Pq);
        r.env_unknown = true;
        assert_eq!(r.judge().0, Status::Unknown);
        assert!(r.judge().1.contains("environment"));
        fs::remove_dir_all(d).ok();
    }

    #[cfg(unix)]
    #[test]
    fn at_bin_follows_a_symlink() {
        let target = home(
            "symlink-target",
            "JAVA_VERSION=\"27\"\n",
            Some("jdk.tls.namedGroups = X25519\n"),
        );
        let link = tmp("symlink-bin");
        fs::remove_file(link.join("bin/java")).unwrap();
        std::os::unix::fs::symlink(target.join("bin/java"), link.join("bin/java")).unwrap();
        let r = Runtime::at_bin(&link.join("bin/java")).unwrap();
        assert_eq!(r.judge().0, Status::NotPq);
        fs::remove_dir_all(link).ok();
        fs::remove_dir_all(target).ok();
    }

    #[test]
    fn module_path_and_classpath_providers() {
        let d = home("modules", "JAVA_VERSION=\"27\"\n", None);
        let mut r = Runtime::at_home(&d).unwrap();
        r.apply_process_with(
            &["--module-path".into(), "/opt/conscrypt.jar".into()],
            read_text,
        );
        assert_eq!(r.judge().0, Status::Unknown);
        assert!(r.judge().1.contains("Conscrypt"));
        fs::remove_dir_all(d).ok();

        let d = home("classpath", "JAVA_VERSION=\"27\"\n", None);
        let mut r = Runtime::at_home(&d).unwrap();
        r.apply_process_with(&["-Djava.class.path=/a/bctls.jar".into()], read_text);
        assert_eq!(r.judge().0, Status::Unknown);
        assert!(r.judge().1.contains("bctls"));
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn split_args_handles_quotes_and_comments() {
        assert_eq!(
            split_args("  -Da=1  -Db=\"two words\" # trailing\n -Dc=3 "),
            vec!["-Da=1", "-Db=two words", "-Dc=3"]
        );
        assert!(split_args("").is_empty());
        assert_eq!(
            split_plain(r#"java -Dp=C:\temp\x -Dq="a b""#),
            vec![r"java", r"-Dp=C:\temp\x", "-Dq=a b"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn devices_and_fifos_are_never_read() {
        // A listening process can name /dev/zero or a FIFO; neither may
        // stall the scan or be read without a bound.
        assert!(read_text(Path::new("/dev/zero")).is_none());
        let d = tmp("fifo");
        let fifo = d.join("fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if made {
            assert!(read_text(&fifo).is_none());
        }
        fs::remove_dir_all(d).ok();
    }
}
