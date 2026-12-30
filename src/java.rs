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
//! The version verdicts come from `src/version_table.rs` (generated from the
//! Post-Quantum Index): JDK 25 is ready from 25.0.5, JDK 26 is not ready in
//! the measured index, and JDK 25.0.5+ or 27+ is ready by default. A `jdk.tls.namedGroups`
//! line that leaves ML-KEM out turns it off again, and a third-party provider
//! ahead of SunJSSE can change the answer in a way pq-doctor can't infer;
//! those rows say unknown.

use std::io::{Cursor, Read as _};
use std::path::{Path, PathBuf};

use crate::report::Status;

/// At most this much of a `release` or `java.security` file. A process can
/// point pq-doctor at a file of its choosing, so cap it and refuse anything
/// that isn't a regular file.
const MAX_TEXT: u64 = 1 << 20;
/// How deep `include` directives may nest.
const MAX_INCLUDES: usize = 8;

/// Settings that can disable ML-KEM even on a JDK that supports it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Limits {
    /// `jdk.tls.disabledAlgorithms`.
    pub disabled_algorithms: Option<String>,
    /// `jdk.tls.server.protocols`.
    pub server_protocols: Option<String>,
    /// `jdk.tls.client.protocols`.
    pub client_protocols: Option<String>,
}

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
    /// Limits from the runtime's `java.security` (and its includes).
    pub limits: Limits,
    /// Limits from `-D` system properties, which win per key.
    pub sys_limits: Limits,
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

/// Version-only verdict from the generated index table. Returns the status
/// and the reason clause; callers add the runtime label and path.
pub fn version_support(version: &str) -> (Status, String) {
    let Some(m) = major(version) else {
        return (Status::Unknown, "no version in its release file".into());
    };
    let line = m.to_string();
    let rule = crate::version_table::for_line("java", &line);
    let advice = crate::version_table::JAVA_ADVICE;
    if m >= 27 {
        return (
            Status::Pq,
            "X25519MLKEM768 on by default (JEP 527; index Java 27 line ready)".into(),
        );
    }
    if m == 25 {
        let first = rule.and_then(|r| r.first_ready_patch).unwrap_or("25.0.5");
        let patch = version
            .trim_start_matches("1.")
            .split(['.', '-', '+', '_'])
            .nth(2)
            .and_then(|p| p.parse::<u32>().ok());
        match patch {
            None => {
                return (
                    Status::Unknown,
                    format!("JDK {line} is ready from {first}; the patch level was not found"),
                )
            }
            Some(p) if p >= 5 => {
                return (
                    Status::Pq,
                    format!("X25519MLKEM768 available from JDK {first} (index Java {line} line ready; backport)"),
                )
            }
            Some(p) => {
                return (
                    Status::NotPq,
                    format!("JDK {line} is ready from {first}; this patch is {line}.0.{p} (index Java {line} line)"),
                )
            }
        }
    }
    if rule.is_some_and(|r| r.default_on) {
        return (
            Status::Pq,
            format!("X25519MLKEM768 on by default (index Java {line} line ready)"),
        );
    }
    let what = match m {
        26 => "JDK 26 is not ML-KEM ready in the index; ".to_string(),
        _ => format!("no ML-KEM in JSSE in JDK {m}; "),
    };
    (Status::NotPq, format!("{what}{advice} is ready"))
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
        // Only a genuine NotFound means "no settings file". A dangling
        // symlink, a permission error or an I/O error means present but
        // unreadable, which must stay unknown.
        Self::at_home_with(
            home,
            read_text,
            |path| {
                !matches!(
                    std::fs::symlink_metadata(path),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound
                )
            },
            |path| {
                std::fs::symlink_metadata(path)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false)
            },
            |path| std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()),
        )
    }

    /// As [`Runtime::at_home`], but reads the runtime's files through `read`
    /// and asks `exists` whether one is present. Image scans use this to
    /// judge a runtime from its filesystem without extracting it.
    pub fn at_home_with(
        home: &Path,
        read: impl Fn(&Path) -> Option<String>,
        present: impl Fn(&Path) -> bool,
        is_symlink: impl Fn(&Path) -> bool,
        real: impl Fn(&Path) -> PathBuf,
    ) -> Option<Self> {
        let text = read(&home.join("release"))?;
        let (version, implementor) = parse_release(&text)?;
        let settings = security_settings_with(home, &read, &present, &is_symlink, &real);
        Some(Runtime {
            home: home.to_path_buf(),
            major: major(&version),
            version,
            implementor,
            named_groups: settings.named_groups,
            provider: settings.provider,
            unresolved: settings.unresolved,
            sys_groups: None,
            limits: settings.limits,
            sys_limits: Limits::default(),
            env_unknown: false,
        })
    }

    /// Apply one option list (a test convenience; services passes the three
    /// sources separately).
    #[cfg(test)]
    pub fn apply_process_with(&mut self, args: &[String], read: impl Fn(&Path) -> Option<String>) {
        self.apply_segments(&[], args, &[], read);
    }

    #[cfg(test)]
    pub fn apply_process_with_jars(
        &mut self,
        args: &[String],
        read_bytes: impl Fn(&Path) -> Option<Vec<u8>>,
        list_dir: impl Fn(&Path) -> Option<Vec<PathBuf>>,
    ) {
        self.apply_segments_with(&[], args, &[], crate::java::read_text, read_bytes, list_dir);
    }

    /// Apply the three sources in the JVM's order: `before` (the launcher's
    /// environment options), the command line `args`, and `after` (the
    /// JVM's `_JAVA_OPTIONS`). Only `args` stops at the main class.
    #[cfg(test)]
    pub fn apply_segments(
        &mut self,
        before: &[String],
        args: &[String],
        after: &[String],
        read: impl Fn(&Path) -> Option<String>,
    ) {
        self.apply_segments_with(before, args, after, read, |_| None, |_| None);
    }

    /// Like `apply_segments`, with a reader for jars and a directory lister
    /// for wildcard classpaths. Both are bounded by the caller.
    pub fn apply_segments_with(
        &mut self,
        before: &[String],
        args: &[String],
        after: &[String],
        read: impl Fn(&Path) -> Option<String>,
        read_bytes: impl Fn(&Path) -> Option<Vec<u8>>,
        list_dir: impl Fn(&Path) -> Option<Vec<PathBuf>>,
    ) {
        self.apply_options(before, &read, &read_bytes, &list_dir, false, 0);
        self.apply_options(args, &read, &read_bytes, &list_dir, true, 0);
        self.apply_options(after, &read, &read_bytes, &list_dir, false, 0);
    }

    /// Returns true when a main class or `-jar`/`-m` target was reached.
    #[allow(clippy::too_many_arguments)]
    fn apply_options(
        &mut self,
        args: &[String],
        read: &impl Fn(&Path) -> Option<String>,
        read_bytes: &impl Fn(&Path) -> Option<Vec<u8>>,
        list_dir: &impl Fn(&Path) -> Option<Vec<PathBuf>>,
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
                    if self.apply_options(
                        &nested,
                        read,
                        read_bytes,
                        list_dir,
                        stop_at_main,
                        depth + 1,
                    ) {
                        return true;
                    }
                } else {
                    self.unresolved
                        .get_or_insert_with(|| format!("@argfile {v} could not be read"));
                }
            } else if let Some(v) = arg.strip_prefix("-Djdk.tls.namedGroups=") {
                self.sys_groups = Some(v.to_string());
            } else if let Some(v) = arg.strip_prefix("-Djdk.tls.disabledAlgorithms=") {
                self.sys_limits.disabled_algorithms = Some(v.to_string());
            } else if let Some(v) = arg.strip_prefix("-Djdk.tls.server.protocols=") {
                self.sys_limits.server_protocols = Some(v.to_string());
            } else if let Some(v) = arg.strip_prefix("-Djdk.tls.client.protocols=") {
                self.sys_limits.client_protocols = Some(v.to_string());
            } else if let Some(v) = arg.strip_prefix("-Djava.class.path=") {
                self.note_classpath(v, read_bytes, list_dir);
            } else if let Some(v) = arg
                .strip_prefix("--module-path=")
                .or_else(|| arg.strip_prefix("--class-path="))
            {
                self.note_classpath(v, read_bytes, list_dir);
            } else if arg == "-cp"
                || arg == "-classpath"
                || arg == "--class-path"
                || arg == "-p"
                || arg == "--module-path"
            {
                if let Some(v) = args.get(i + 1) {
                    self.note_classpath(v, read_bytes, list_dir);
                }
                i += 1;
            } else if takes_value(arg) {
                i += 1;
            } else if stop_at_main && arg == "-jar" {
                if let Some(jar) = args.get(i + 1) {
                    match inspect_jar(Path::new(jar), read_bytes, list_dir, 0, &mut Vec::new()) {
                        Ok(Some(provider)) => {
                            self.provider = Some(format!(
                                "{provider} in {jar}; whether it is ahead of SunJSSE is unknown"
                            ));
                        }
                        Ok(None) => {}
                        Err(e) => {
                            if let Some(name) = provider_name(jar) {
                                self.provider = Some(format!(
                                    "{name} in {jar}; whether it is ahead of SunJSSE is unknown"
                                ));
                            } else {
                                self.unresolved.get_or_insert(e);
                            }
                        }
                    }
                } else {
                    self.unresolved.get_or_insert_with(|| {
                        "a -jar application has no jar path next to -jar".into()
                    });
                }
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
                    self.limits = Limits::default();
                    self.provider = None;
                    if self
                        .unresolved
                        .as_deref()
                        .is_some_and(|u| u.contains("java.security"))
                    {
                        self.unresolved = None;
                    }
                }
                let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
                match load_properties(Path::new(path), read, &real, 0, &mut Vec::new()) {
                    Ok(entries) => {
                        self.apply_entries(&entries);
                    }
                    Err(e) => {
                        self.unresolved.get_or_insert(e);
                    }
                }
            }
            i += 1;
        }
        false
    }

    /// Apply one parsed properties file (and its includes). `java.security`
    /// appends: a key absent here keeps the earlier value.
    fn apply_entries(&mut self, entries: &[(String, String)]) {
        if let Some(g) = last_value(entries, "jdk.tls.namedGroups") {
            self.named_groups = Some(g);
        }
        let limits = limits_from_entries(entries);
        if limits.disabled_algorithms.is_some() {
            self.limits.disabled_algorithms = limits.disabled_algorithms;
        }
        if limits.server_protocols.is_some() {
            self.limits.server_protocols = limits.server_protocols;
        }
        if limits.client_protocols.is_some() {
            self.limits.client_protocols = limits.client_protocols;
        }
        if self.provider.is_none() {
            self.provider = provider_from_entries(entries);
        }
    }

    fn effective_limits(&self) -> Limits {
        Limits {
            disabled_algorithms: self
                .sys_limits
                .disabled_algorithms
                .clone()
                .or_else(|| self.limits.disabled_algorithms.clone()),
            server_protocols: self
                .sys_limits
                .server_protocols
                .clone()
                .or_else(|| self.limits.server_protocols.clone()),
            client_protocols: self
                .sys_limits
                .client_protocols
                .clone()
                .or_else(|| self.limits.client_protocols.clone()),
        }
    }

    /// Why the TLS limits remove ML-KEM, when they do.
    fn limits_reason(&self) -> Option<String> {
        let l = self.effective_limits();
        if let Some(v) = &l.disabled_algorithms {
            let tokens: Vec<&str> = v.split(',').map(str::trim).collect();
            if tokens.iter().any(|t| {
                let n = t.to_ascii_uppercase();
                n.contains("MLKEM") || n.contains("ML-KEM") || n.contains("KYBER")
            }) {
                return Some(format!("jdk.tls.disabledAlgorithms = {v} disables ML-KEM"));
            }
            if tokens
                .iter()
                .any(|t| t.trim_matches('"').eq_ignore_ascii_case("TLSv1.3"))
            {
                return Some(format!("jdk.tls.disabledAlgorithms = {v} disables TLS 1.3"));
            }
        }
        for (name, value) in [
            ("jdk.tls.server.protocols", &l.server_protocols),
            ("jdk.tls.client.protocols", &l.client_protocols),
        ] {
            if let Some(v) = value {
                if !v
                    .split(',')
                    .any(|t| t.trim().trim_matches('"').eq_ignore_ascii_case("TLSv1.3"))
                {
                    return Some(format!("{name} = {v} excludes TLS 1.3"));
                }
            }
        }
        None
    }

    fn note_classpath(
        &mut self,
        classpath: &str,
        read_bytes: &impl Fn(&Path) -> Option<Vec<u8>>,
        list_dir: &impl Fn(&Path) -> Option<Vec<PathBuf>>,
    ) {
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
        let separator = if cfg!(windows) { ';' } else { ':' };
        for entry in classpath
            .split(separator)
            .map(str::trim)
            .filter(|e| !e.is_empty())
        {
            if let Some(dir) = entry.strip_suffix('*') {
                // `lib/*`: inspect every jar in the directory instead of
                // assuming a provider is hidden there. Drop a trailing
                // separator so the path compares cleanly on Windows too.
                let dir = dir.trim_end_matches(['/', '\\']);
                match list_dir(Path::new(dir)) {
                    Some(files) => {
                        let mut found = None;
                        for file in files.iter().filter(|f| {
                            f.extension()
                                .and_then(|e| e.to_str())
                                .is_some_and(|e| e.eq_ignore_ascii_case("jar"))
                        }) {
                            match inspect_jar(file, read_bytes, list_dir, 0, &mut Vec::new()) {
                                Ok(Some(provider)) => {
                                    found = Some(provider);
                                    break;
                                }
                                Ok(None) => {}
                                Err(e) => {
                                    if let Some(name) = provider_name(&file.display().to_string()) {
                                        self.provider = Some(format!(
                                            "{name} on the classpath; whether it is ahead of SunJSSE is unknown"
                                        ));
                                    } else {
                                        self.unresolved.get_or_insert(e);
                                    }
                                    return;
                                }
                            }
                        }
                        if let Some(provider) = found {
                            self.provider = Some(format!(
                                "{provider} on the classpath; whether it is ahead of SunJSSE is unknown"
                            ));
                            return;
                        }
                    }
                    None => {
                        self.unresolved.get_or_insert_with(|| {
                            "a classpath wildcard directory could not be read".into()
                        });
                        return;
                    }
                }
            } else if entry.to_ascii_lowercase().ends_with(".jar") {
                match inspect_jar(Path::new(entry), read_bytes, list_dir, 0, &mut Vec::new()) {
                    Ok(Some(provider)) => {
                        self.provider = Some(format!(
                            "{provider} on the classpath; whether it is ahead of SunJSSE is unknown"
                        ));
                        return;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        if let Some(name) = provider_name(entry) {
                            self.provider = Some(format!(
                                "{name} on the classpath; whether it is ahead of SunJSSE is unknown"
                            ));
                        } else {
                            self.unresolved.get_or_insert(e);
                        }
                        return;
                    }
                }
            }
        }
        // A classpath directory (not a jar) or a module path we could not
        // open: keep the conservative name check.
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
        if let Some(reason) = self.limits_reason() {
            parts.push(reason);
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
            if let Some(reason) = self.limits_reason() {
                return (Status::NotPq, format!("{label}: {reason}{at}"));
            }
            let (support, why) = version_support(&self.version);
            return match support {
                Status::Pq => (
                    Status::Pq,
                    format!("{label}: {shown} includes X25519MLKEM768; {why}{at}"),
                ),
                Status::NotPq => (
                    Status::Unknown,
                    format!(
                        "{label}: {shown}, but this JDK's version support is not established ({why}); whether it supports the group is unknown{at}"
                    ),
                ),
                _ => (
                    Status::Unknown,
                    format!("{label}: {shown}, but {why}{at}"),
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
        if let Some(reason) = self.limits_reason() {
            return (Status::NotPq, format!("{label}: {reason}{at}"));
        }
        let (support, why) = version_support(&self.version);
        (support, format!("{label}: {why}{at}"))
    }
}

/// `key=value` pairs from a `java.security`-style Properties file: `=`, `:`
/// or whitespace separators, `#`/`!` comments, and backslash continuations.
fn property_entries(text: &str) -> Vec<(String, String)> {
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

/// The last value for `key` (Properties files are last-wins).
fn last_value(entries: &[(String, String)], key: &str) -> Option<String> {
    entries
        .iter()
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.clone())
}

fn limits_from_entries(entries: &[(String, String)]) -> Limits {
    Limits {
        disabled_algorithms: last_value(entries, "jdk.tls.disabledAlgorithms"),
        server_protocols: last_value(entries, "jdk.tls.server.protocols"),
        client_protocols: last_value(entries, "jdk.tls.client.protocols"),
    }
}

/// Load a Properties file and every file it `include`s, in order. A relative
/// include resolves against the file that names it.
fn load_properties(
    path: &Path,
    read: &impl Fn(&Path) -> Option<String>,
    real: &impl Fn(&Path) -> PathBuf,
    depth: usize,
    seen: &mut Vec<PathBuf>,
) -> Result<Vec<(String, String)>, String> {
    let key = path.to_string_lossy().to_string();
    if seen.iter().any(|p| p.to_string_lossy() == key) {
        return Err(format!("include cycle at {key}"));
    }
    if depth > MAX_INCLUDES {
        return Err(format!("includes nest too deeply at {key}"));
    }
    let Some(text) = read(path) else {
        return Err(format!("{key} could not be read"));
    };
    seen.push(path.to_path_buf());
    let mut out = Vec::new();
    for (key, value) in property_entries(&text) {
        if key == "include" {
            let inc = Path::new(value.trim());
            // Includes are relative to the real file, not the symlink that
            // points at it (distro JDKs link conf/security to /etc/java-*).
            let base = real(path);
            let resolved = if inc.is_absolute() {
                inc.to_path_buf()
            } else {
                base.parent().unwrap_or_else(|| Path::new(".")).join(inc)
            };
            out.extend(load_properties(&resolved, read, real, depth + 1, seen)?);
        } else {
            out.push((key, value));
        }
    }
    seen.pop();
    Ok(out)
}

#[derive(Default)]
struct SecuritySettings {
    named_groups: Option<String>,
    limits: Limits,
    provider: Option<String>,
    unresolved: Option<String>,
}

/// The runtime's TLS settings, from `conf/security/java.security` (or JDK 8's
/// `lib/security/java.security`) and every file it includes. `unresolved` says
/// why a file that exists could not be read.
fn security_settings_with(
    home: &Path,
    read: &impl Fn(&Path) -> Option<String>,
    present: &impl Fn(&Path) -> bool,
    is_symlink: &impl Fn(&Path) -> bool,
    real: &impl Fn(&Path) -> PathBuf,
) -> SecuritySettings {
    // JDK 9+ keeps it in conf/security; JDK 8 and bundled JREs in lib/security.
    for rel in ["conf/security/java.security", "lib/security/java.security"] {
        let path = home.join(rel);
        match load_properties(&path, read, real, 0, &mut Vec::new()) {
            Ok(entries) => {
                return SecuritySettings {
                    named_groups: last_value(&entries, "jdk.tls.namedGroups"),
                    limits: limits_from_entries(&entries),
                    provider: provider_from_entries(&entries),
                    unresolved: None,
                };
            }
            Err(e) => {
                // Missing is fine (the runtime just has no settings to read);
                // present but unreadable is not. A symlinked directory whose
                // target is gone is present-but-unreadable, not absent.
                let mut redirected = false;
                let mut prefix = home.to_path_buf();
                for part in rel.split('/') {
                    prefix.push(part);
                    if is_symlink(&prefix) {
                        redirected = true;
                        break;
                    }
                }
                if !redirected && !present(&path) {
                    continue;
                }
                return SecuritySettings {
                    unresolved: Some(e),
                    ..Default::default()
                };
            }
        }
    }
    SecuritySettings::default()
}

/// A third-party TLS provider registered before SunJSSE. Sun's non-TLS
/// providers (SunEC, SunRsaSign, ...) don't count.
fn provider_from_entries(entries: &[(String, String)]) -> Option<String> {
    // A later security.provider.<n> replaces an earlier one.
    let entries: std::collections::BTreeMap<u32, String> = entries
        .iter()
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

const MAX_JAR: usize = 64 << 20;
const MAX_MANIFEST: u64 = 1 << 20;
const MAX_NESTED_JAR: u64 = 32 << 20;

fn provider_name(text: &str) -> Option<&'static str> {
    let text = text.to_ascii_lowercase();
    if text.contains("bctls") {
        Some("Bouncy Castle bctls")
    } else if text.contains("bcprov") || text.contains("org/bouncycastle") {
        Some("Bouncy Castle")
    } else if text.contains("conscrypt") {
        Some("Conscrypt")
    } else if text.contains("wolfssl") {
        Some("wolfJSSE")
    } else if text.contains("openjsse") {
        Some("OpenJSSE")
    } else {
        None
    }
}

fn jar_provider(name: &str) -> Option<&'static str> {
    provider_name(name)
}

fn manifest_classpath(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_classpath = false;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Class-Path:") {
            in_classpath = true;
            out.extend(rest.split_whitespace().map(str::to_string));
        } else if in_classpath && line.starts_with(' ') {
            out.extend(line.split_whitespace().map(str::to_string));
        } else {
            in_classpath = false;
        }
    }
    out
}

fn inspect_jar(
    path: &Path,
    read_bytes: &impl Fn(&Path) -> Option<Vec<u8>>,
    list_dir: &impl Fn(&Path) -> Option<Vec<PathBuf>>,
    depth: usize,
    seen: &mut Vec<String>,
) -> Result<Option<&'static str>, String> {
    if depth > 3 {
        return Err(format!("{} nests jars too deeply", path.display()));
    }
    let key = std::fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .display()
        .to_string();
    if seen.contains(&key) {
        return Ok(None);
    }
    seen.push(key);
    let result = (|| {
        let bytes = read_bytes(path).ok_or_else(|| {
            format!(
                "{} could not be read; a jar or classpath may hide a provider",
                path.display()
            )
        })?;
        if bytes.len() > MAX_JAR {
            return Err(format!("{} is over the jar size limit", path.display()));
        }
        inspect_jar_bytes(&bytes, path, read_bytes, list_dir, depth, seen)
    })();
    seen.pop();
    result
}

fn inspect_jar_bytes(
    bytes: &[u8],
    path: &Path,
    read_bytes: &impl Fn(&Path) -> Option<Vec<u8>>,
    list_dir: &impl Fn(&Path) -> Option<Vec<PathBuf>>,
    depth: usize,
    seen: &mut Vec<String>,
) -> Result<Option<&'static str>, String> {
    let mut zip = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| format!("{} is not a readable jar: {e}", path.display()))?;
    let mut manifest = None;
    for i in 0..zip.len() {
        let mut file = zip
            .by_index(i)
            .map_err(|e| format!("{} has an unreadable entry: {e}", path.display()))?;
        let name = file
            .name()
            .map_err(|e| format!("{} has an unreadable entry name: {e}", path.display()))?
            .to_string();
        if let Some(provider) = jar_provider(&name) {
            return Ok(Some(provider));
        }
        if name.eq_ignore_ascii_case("META-INF/MANIFEST.MF") {
            if file.size() > MAX_MANIFEST {
                return Err(format!("{} has an oversized manifest", path.display()));
            }
            let mut text = String::new();
            file.read_to_string(&mut text)
                .map_err(|e| format!("{} has an unreadable manifest: {e}", path.display()))?;
            manifest = Some(text);
        } else if (name.starts_with("BOOT-INF/lib/") || name.starts_with("WEB-INF/lib/"))
            && name.ends_with(".jar")
        {
            if file.size() > MAX_NESTED_JAR {
                return Err(format!("{} has an oversized nested jar", path.display()));
            }
            let mut nested = Vec::new();
            file.read_to_end(&mut nested)
                .map_err(|e| format!("{} has an unreadable nested jar: {e}", path.display()))?;
            let nested_path = path.join(&name);
            let key = nested_path.display().to_string();
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            let found =
                inspect_jar_bytes(&nested, &nested_path, read_bytes, list_dir, depth + 1, seen);
            seen.pop();
            if let Some(provider) = found? {
                return Ok(Some(provider));
            }
        }
    }
    if let (Some(text), Some(parent)) = (manifest, path.parent()) {
        for entry in manifest_classpath(&text) {
            let rel = Path::new(&entry);
            if rel.is_absolute()
                || rel
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                continue;
            }
            let target = parent.join(rel);
            if let Some(provider) = inspect_jar(&target, read_bytes, list_dir, depth + 1, seen)? {
                return Ok(Some(provider));
            }
        }
    }
    Ok(None)
}

const MAX_SCAN: usize = 4096;

fn subdirs_capped(dir: &Path, cap: usize) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|r| {
            r.flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .take(cap)
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

fn subdirs(dir: &Path) -> Vec<PathBuf> {
    subdirs_capped(dir, MAX_SCAN)
}

/// Directory entries whose name contains one of the needles. Used for the
/// Nix store, where scanning every path would be unbounded.
fn subdirs_matching(dir: &Path, needles: &[&str], cap: usize) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|r| {
            r.flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .filter(|p| {
                    let name = p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    needles.iter().any(|needle| name.contains(needle))
                })
                .take(cap)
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

fn push_bundled(out: &mut Vec<PathBuf>, dir: &Path) {
    for name in ["jre", "jbr", "jdk"] {
        push_home(out, &dir.join(name));
    }
}

/// The layouts a server or desktop bundles a JDK into, relative to `root`.
/// `root` is `/` in production and a temporary directory in tests.
fn bundled_homes_at(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();

    // Application directories under /opt, /usr/share and /usr/local, plus
    // one level of nested app directories (e.g. /usr/local/foo/bar/jre).
    for base in ["opt", "usr/share", "usr/local"] {
        for app in subdirs(&root.join(base)) {
            push_home(&mut out, &app);
            push_bundled(&mut out, &app);
            for child in subdirs_capped(&app, 256) {
                push_home(&mut out, &child);
                push_bundled(&mut out, &child);
            }
        }
    }

    // Distro multi-arch JVM directories: /usr/lib/<triplet>/jvm.
    for child in subdirs(&root.join("usr/lib")) {
        push_home(&mut out, &child);
        push_bundled(&mut out, &child);
        push_home(&mut out, &child.join("jvm"));
        for jvm in subdirs_capped(&child.join("jvm"), 256) {
            push_home(&mut out, &jvm);
        }
    }

    // Distro-wide JVM directories.
    for base in ["usr/lib/jvm", "usr/java"] {
        for child in subdirs(&root.join(base)) {
            push_home(&mut out, &child);
        }
    }

    // Snap: /snap/<app>/current/{jre,jdk,jbr,usr/lib/jvm/*}.
    for app in subdirs(&root.join("snap")) {
        for path in ["current/jre", "current/jbr", "current/jdk"] {
            push_home(&mut out, &app.join(path));
        }
        for jvm in subdirs_capped(&app.join("current/usr/lib/jvm"), 64) {
            push_home(&mut out, &jvm);
        }
    }

    // Vendor state directories: /var/lib/<app>/{jre,jbr,jdk}.
    for app in subdirs(&root.join("var/lib")) {
        push_bundled(&mut out, &app);
    }

    // Flatpak app payloads.
    for app in subdirs(&root.join("var/lib/flatpak/app")) {
        for path in [
            "current/active/files/jre",
            "current/active/files/jbr",
            "current/active/files/jdk",
        ] {
            push_home(&mut out, &app.join(path));
        }
    }

    // Nix store: only entries whose name mentions a JDK. A JDK may be the
    // store path itself or its lib/openjdk subdirectory.
    for entry in subdirs_matching(
        &root.join("nix/store"),
        &["jdk", "openjdk", "jre"],
        MAX_SCAN,
    ) {
        push_home(&mut out, &entry);
        push_home(&mut out, &entry.join("lib/openjdk"));
    }

    // Homebrew kegs, including unlinked formula versions.
    for base in [
        "opt/homebrew/Cellar",
        "usr/local/Cellar",
        "home/linuxbrew/.linuxbrew/Cellar",
    ] {
        for formula in subdirs_capped(&root.join(base), 256) {
            for version in subdirs_capped(&formula, 64) {
                push_home(&mut out, &version.join("libexec/openjdk.jdk/Contents/Home"));
            }
        }
    }

    // macOS vendor layouts.
    for child in subdirs(&root.join("Library/Java/JavaVirtualMachines")) {
        push_home(&mut out, &child.join("Contents/Home"));
    }

    out
}

/// Extra homes from `PQ_DOCTOR_JAVA_HOMES` (colon- or semicolon-separated).
/// Each entry is a JDK home; a parent directory is scanned one level.
fn env_homes() -> Vec<PathBuf> {
    let Ok(value) = std::env::var("PQ_DOCTOR_JAVA_HOMES") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in value
        .split([':', ';'])
        .map(str::trim)
        .filter(|e| !e.is_empty())
    {
        let path = PathBuf::from(entry);
        if is_home(&path) {
            out.push(path);
        } else {
            for child in subdirs_capped(&path, 256) {
                push_home(&mut out, &child);
            }
        }
    }
    out
}

/// JDK homes in the places applications bundle one, outside the developer
/// version managers (which the workstation rows already cover).
pub fn bundled_homes() -> Vec<PathBuf> {
    let mut out = bundled_homes_at(Path::new("/"));
    out.extend(env_homes());
    let mut seen = std::collections::BTreeSet::new();
    out.retain(|p| seen.insert(std::fs::canonicalize(p).unwrap_or_else(|_| p.clone())));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    use std::io::Write as _;

    fn plain_jar(path: &Path) {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default();
        zip.start_file("META-INF/MANIFEST.MF", options).unwrap();
        zip.write_all(b"Manifest-Version: 1.0\n").unwrap();
        let bytes = zip.finish().unwrap().into_inner();
        fs::write(path, bytes).unwrap();
    }

    fn provider_jar_bytes() -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default();
        zip.start_file(
            "org/bouncycastle/jce/provider/BouncyCastleProvider.class",
            options,
        )
        .unwrap();
        zip.write_all(b"class").unwrap();
        zip.finish().unwrap().into_inner()
    }

    fn nested_provider_jar(path: &Path) {
        let inner = provider_jar_bytes();
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default();
        zip.start_file("BOOT-INF/lib/bctls.jar", options).unwrap();
        zip.write_all(&inner).unwrap();
        let bytes = zip.finish().unwrap().into_inner();
        fs::write(path, bytes).unwrap();
    }

    fn mk_home(path: &Path) {
        fs::create_dir_all(path.join("bin")).unwrap();
        fs::write(path.join("release"), "JAVA_VERSION=\"21\"\n").unwrap();
        fs::write(path.join("bin/java"), "#!/bin/sh\n").unwrap();
    }

    #[test]
    fn bundled_layouts_are_found() {
        let root = tmp("bundled-root");
        let layouts = [
            "opt/app/jre",
            "usr/lib/x86_64-linux-gnu/jvm/openjdk",
            "snap/app/current/jre",
            "var/lib/app/jre",
            "nix/store/abc-openjdk-21/lib/openjdk",
            "opt/homebrew/Cellar/openjdk/21.0.1/libexec/openjdk.jdk/Contents/Home",
            "Library/Java/JavaVirtualMachines/temurin/Contents/Home",
        ];
        for layout in layouts {
            mk_home(&root.join(layout));
        }
        let found: Vec<PathBuf> = bundled_homes_at(&root)
            .iter()
            .map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
            .collect();
        for layout in layouts {
            let expected = std::fs::canonicalize(root.join(layout)).unwrap();
            assert!(found.contains(&expected), "{layout} missing from {found:?}");
        }
        fs::remove_dir_all(root).ok();
    }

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
    fn version_table_matches_index_java_verdicts() {
        for (v, want) in [
            ("25.0.4", Status::NotPq),
            ("25.0.5", Status::Pq),
            ("25.0.5.1", Status::Pq),
            ("26.0.1", Status::NotPq),
            ("27", Status::Pq),
        ] {
            let d = home("table", &format!("JAVA_VERSION=\"{v}\"\n"), None);
            let got = Runtime::at_home(&d).unwrap().judge();
            assert_eq!(got.0, want, "{v}: {}", got.1);
            fs::remove_dir_all(d).ok();
        }
        let d = home("table-25", "JAVA_VERSION=\"25\"\n", None);
        let got = Runtime::at_home(&d).unwrap().judge();
        assert_eq!(got.0, Status::Unknown, "{}", got.1);
        assert!(
            got.1
                .contains("JDK 25 is ready from 25.0.5; the patch level was not found"),
            "{}",
            got.1
        );
        fs::remove_dir_all(d).ok();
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
    fn wildcard_classpaths_are_inspected() {
        let d = home("wildcard", "JAVA_VERSION=\"27\"\n", None);
        let lib = d.join("lib");
        fs::create_dir_all(&lib).unwrap();
        plain_jar(&lib.join("app.jar"));
        let mut r = Runtime::at_home(&d).unwrap();
        let args = ["-cp".to_string(), format!("{}/*", lib.display())];
        r.apply_process_with_jars(
            &args,
            |p| fs::read(p).ok(),
            |p| (p == lib).then(|| vec![lib.join("app.jar")]),
        );
        assert_eq!(r.judge().0, Status::Pq);

        // An unreadable wildcard still leaves the row unknown.
        let mut r = Runtime::at_home(&d).unwrap();
        r.apply_process_with(&["-cp".into(), "lib/*".into()], read_text);
        assert_eq!(r.judge().0, Status::Unknown);
        assert!(r.judge().1.contains("wildcard"));
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn jar_providers_are_inspected() {
        let d = home("jar-provider", "JAVA_VERSION=\"27\"\n", None);
        let plain = d.join("plain.jar");
        plain_jar(&plain);
        let mut r = Runtime::at_home(&d).unwrap();
        r.apply_process_with_jars(
            &["-jar".into(), plain.to_string_lossy().into()],
            |p| fs::read(p).ok(),
            |_| None,
        );
        assert_eq!(r.judge().0, Status::Pq);

        let nested = d.join("nested.jar");
        nested_provider_jar(&nested);
        let mut r = Runtime::at_home(&d).unwrap();
        r.apply_process_with_jars(
            &["-jar".into(), nested.to_string_lossy().into()],
            |p| fs::read(p).ok(),
            |_| None,
        );
        assert_eq!(r.judge().0, Status::Unknown);
        assert!(r.judge().1.contains("Bouncy Castle"), "{}", r.judge().1);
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
    fn tls_limits_turn_off_ml_kem() {
        let d = home(
            "limits-disabled",
            "JAVA_VERSION=\"27\"\n",
            Some("jdk.tls.disabledAlgorithms = X25519MLKEM768, X25519\n"),
        );
        let r = Runtime::at_home(&d).unwrap();
        assert_eq!(r.judge().0, Status::NotPq);
        assert!(r.judge().1.contains("disables ML-KEM"), "{}", r.judge().1);
        fs::remove_dir_all(d).ok();

        let d = home(
            "limits-tls13",
            "JAVA_VERSION=\"27\"\n",
            Some("jdk.tls.disabledAlgorithms = TLSv1.3, TLSv1.2\n"),
        );
        let r = Runtime::at_home(&d).unwrap();
        assert_eq!(r.judge().0, Status::NotPq);
        assert!(r.judge().1.contains("disables TLS 1.3"), "{}", r.judge().1);
        fs::remove_dir_all(d).ok();

        for (name, key) in [
            ("limits-server", "jdk.tls.server.protocols"),
            ("limits-client", "jdk.tls.client.protocols"),
        ] {
            let d = home(
                name,
                "JAVA_VERSION=\"27\"\n",
                Some(&format!("{key} = TLSv1.2\n")),
            );
            let r = Runtime::at_home(&d).unwrap();
            assert_eq!(r.judge().0, Status::NotPq, "{key}");
            assert!(r.judge().1.contains("excludes TLS 1.3"), "{}", r.judge().1);
            fs::remove_dir_all(d).ok();
        }

        // TLS 1.3 still allowed.
        let d = home(
            "limits-ok",
            "JAVA_VERSION=\"27\"\n",
            Some("jdk.tls.server.protocols = TLSv1.3,TLSv1.2\n"),
        );
        assert_eq!(Runtime::at_home(&d).unwrap().judge().0, Status::Pq);
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn system_property_limits_beat_the_file() {
        let d = home(
            "limits-sys",
            "JAVA_VERSION=\"27\"\n",
            Some("jdk.tls.disabledAlgorithms = X25519MLKEM768\n"),
        );
        let mut r = Runtime::at_home(&d).unwrap();
        assert_eq!(r.judge().0, Status::NotPq);
        r.apply_process_with(&["-Djdk.tls.disabledAlgorithms=X25519".into()], read_text);
        // The system property replaces the file's ML-KEM entry.
        assert_eq!(r.judge().0, Status::Pq);
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn provider_ahead_with_restrictive_limits_is_unknown() {
        let d = home(
            "limits-bc",
            "JAVA_VERSION=\"27\"\n",
            Some("security.provider.1=BC\nsecurity.provider.2=SunJSSE\njdk.tls.disabledAlgorithms = TLSv1.3\n"),
        );
        // A provider ahead may or may not honour the SunJSSE property.
        assert_eq!(Runtime::at_home(&d).unwrap().judge().0, Status::Unknown);
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn include_files_are_followed() {
        // A restrictive setting in an include counts.
        let d = home("include", "JAVA_VERSION=\"27\"\n", None);
        let sec = d.join("conf/security");
        fs::create_dir_all(&sec).unwrap();
        fs::write(sec.join("java.security"), "include extra.security\n").unwrap();
        fs::write(sec.join("extra.security"), "jdk.tls.namedGroups = X25519\n").unwrap();
        let r = Runtime::at_home(&d).unwrap();
        assert_eq!(r.judge().0, Status::NotPq);
        assert!(r.judge().1.contains("X25519"), "{}", r.judge().1);
        fs::remove_dir_all(d).ok();

        // A provider in an include is still a provider.
        let d = home("include-provider", "JAVA_VERSION=\"27\"\n", None);
        let sec = d.join("conf/security");
        fs::create_dir_all(&sec).unwrap();
        fs::write(sec.join("java.security"), "include extra.security\n").unwrap();
        fs::write(
            sec.join("extra.security"),
            "security.provider.1=BC\nsecurity.provider.2=SunJSSE\n",
        )
        .unwrap();
        let r = Runtime::at_home(&d).unwrap();
        assert_eq!(r.judge().0, Status::Unknown);
        assert!(r.judge().1.contains("Bouncy Castle"), "{}", r.judge().1);
        fs::remove_dir_all(d).ok();

        // Later definitions, including from an include, win.
        let d = home(
            "include-last",
            "JAVA_VERSION=\"27\"\n",
            Some("jdk.tls.namedGroups = X25519MLKEM768,X25519\ninclude extra.security\n"),
        );
        fs::write(
            d.join("conf/security/extra.security"),
            "jdk.tls.namedGroups = X25519\n",
        )
        .unwrap();
        let r = Runtime::at_home(&d).unwrap();
        assert_eq!(r.judge().0, Status::NotPq);
        fs::remove_dir_all(d).ok();
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_security_directory_is_unknown() {
        let d = home("dangling-security", "JAVA_VERSION=\"27\"\n", None);
        let conf = d.join("conf");
        fs::create_dir_all(&conf).unwrap();
        std::os::unix::fs::symlink(d.join("missing-security"), conf.join("security")).unwrap();
        let r = Runtime::at_home(&d).unwrap();
        assert_eq!(r.judge().0, Status::Unknown);
        assert!(r.judge().1.contains("could not be read"), "{}", r.judge().1);
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn include_cycles_and_unreadable_includes_are_unknown() {
        let d = home("include-cycle", "JAVA_VERSION=\"27\"\n", None);
        let sec = d.join("conf/security");
        fs::create_dir_all(&sec).unwrap();
        fs::write(sec.join("java.security"), "include a.security\n").unwrap();
        fs::write(sec.join("a.security"), "include java.security\n").unwrap();
        let r = Runtime::at_home(&d).unwrap();
        assert_eq!(r.judge().0, Status::Unknown);
        assert!(r.judge().1.contains("include cycle"), "{}", r.judge().1);
        fs::remove_dir_all(d).ok();

        let d = home(
            "include-missing",
            "JAVA_VERSION=\"27\"\n",
            Some("include missing.security\n"),
        );
        let r = Runtime::at_home(&d).unwrap();
        assert_eq!(r.judge().0, Status::Unknown);
        assert!(r.judge().1.contains("could not be read"), "{}", r.judge().1);
        fs::remove_dir_all(d).ok();
    }

    #[test]
    fn security_properties_file_can_include() {
        let d = home("dprops-include", "JAVA_VERSION=\"27\"\n", None);
        let file = d.join("override.security");
        fs::write(&file, "include extra.security\n").unwrap();
        fs::write(d.join("extra.security"), "jdk.tls.namedGroups = X25519\n").unwrap();
        let mut r = Runtime::at_home(&d).unwrap();
        r.apply_process_with(
            &[format!("-Djava.security.properties={}", file.display())],
            read_text,
        );
        assert_eq!(r.judge().0, Status::NotPq);
        fs::remove_dir_all(d).ok();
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
