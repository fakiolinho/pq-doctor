//! Workstation checks: what a developer machine has beyond a server's
//! services. These are every installed runtime version (not only the one on
//! PATH), Go-built CLIs, browsers, the OS's own TLS, VPN clients, SSH keys,
//! and running containers. Everything is read locally: versions, binaries,
//! app bundles, key files. Nothing is sent anywhere.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::report::{Finding, Item, Status};
use crate::version;

/// Home directories to look in: the invoking user's (also under sudo).
fn homes() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Ok(u) = std::env::var("SUDO_USER") {
        for base in ["/Users", "/home"] {
            let p = Path::new(base).join(&u);
            if p.is_dir() {
                v.push(p);
            }
        }
    }
    if let Some(h) = std::env::var_os("HOME") {
        let h = PathBuf::from(h);
        if !v.contains(&h) {
            v.push(h);
        }
    }
    v
}

fn subdirs(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

fn output(bin: &Path, args: &[&str]) -> Option<String> {
    let o = Command::new(bin).args(args).output().ok()?;
    let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&o.stderr));
    Some(s.trim().to_string())
}

/// A runtime family: where its versions live and how to ask one for its TLS library.
pub struct Family {
    name: &'static str,
    check: &'static str,
    args: &'static [&'static str],
}

const NODE: Family = Family {
    name: "Node.js",
    check: "versions-node",
    args: &[
        "-p",
        "'OpenSSL ' + process.versions.openssl + ' ' + process.version",
    ],
};
const PYTHON: Family = Family {
    name: "Python",
    check: "versions-python",
    args: &[
        "-c",
        "import ssl,platform;print(ssl.OPENSSL_VERSION, platform.python_version())",
    ],
};
const RUBY: Family = Family {
    name: "Ruby",
    check: "versions-ruby",
    args: &[
        "-ropenssl",
        "-e",
        "puts OpenSSL::OPENSSL_LIBRARY_VERSION + ' ' + RUBY_VERSION",
    ],
};
const JAVA: Family = Family {
    name: "Java",
    check: "versions-java",
    args: &["-version"],
};
const PHP: Family = Family {
    name: "PHP",
    check: "versions-php",
    args: &["-r", "echo OPENSSL_VERSION_TEXT, ' ', PHP_VERSION;"],
};

fn candidates(f: &Family) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = Vec::new();
    let brew = ["/opt/homebrew", "/usr/local", "/home/linuxbrew/.linuxbrew"];
    for h in homes() {
        match f.name {
            "Node.js" => {
                for d in subdirs(&h.join(".nvm/versions/node")) {
                    v.push(d.join("bin/node"));
                }
                for d in subdirs(&h.join(".local/share/fnm/node-versions")) {
                    v.push(d.join("installation/bin/node"));
                }
                for d in subdirs(&h.join(".asdf/installs/nodejs")) {
                    v.push(d.join("bin/node"));
                }
                for d in subdirs(&h.join(".volta/tools/image/node")) {
                    v.push(d.join("bin/node"));
                }
            }
            "Python" => {
                for d in subdirs(&h.join(".pyenv/versions")) {
                    v.push(d.join("bin/python3"));
                }
                for d in subdirs(&h.join(".local/share/uv/python")) {
                    v.push(d.join("bin/python3"));
                }
                for d in subdirs(&h.join(".asdf/installs/python")) {
                    v.push(d.join("bin/python3"));
                }
            }
            "Ruby" => {
                for base in [
                    ".rbenv/versions",
                    ".rubies",
                    ".asdf/installs/ruby",
                    ".rvm/rubies",
                ] {
                    for d in subdirs(&h.join(base)) {
                        v.push(d.join("bin/ruby"));
                    }
                }
            }
            "Java" => {
                for base in [".sdkman/candidates/java", ".asdf/installs/java", ".jdks"] {
                    for d in subdirs(&h.join(base)) {
                        v.push(d.join("bin/java"));
                    }
                }
                for d in subdirs(&h.join("Library/Java/JavaVirtualMachines")) {
                    v.push(d.join("Contents/Home/bin/java"));
                }
            }
            "PHP" => {
                let herd = h.join("Library/Application Support/Herd/bin");
                if let Ok(rd) = std::fs::read_dir(&herd) {
                    for e in rd.flatten() {
                        let n = e.file_name().to_string_lossy().to_string();
                        if n.starts_with("php") && !n.contains('.')
                            || n.starts_with("php8")
                            || n.starts_with("php7")
                        {
                            v.push(e.path());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    for b in brew {
        let opt = Path::new(b).join("opt");
        let prefix = match f.name {
            "Node.js" => "node",
            "Python" => "python@",
            "Ruby" => "ruby",
            "Java" => "openjdk",
            _ => "php",
        };
        if let Ok(rd) = std::fs::read_dir(&opt) {
            let mut es: Vec<PathBuf> = rd
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with(prefix))
                .map(|e| e.path())
                .collect();
            es.sort();
            for d in es {
                let exe = match f.name {
                    "Node.js" => "bin/node",
                    "Python" => "bin/python3",
                    "Ruby" => "bin/ruby",
                    "Java" => "bin/java",
                    _ => "bin/php",
                };
                v.push(d.join(exe));
            }
        }
    }
    let system = match f.name {
        "Node.js" => vec![],
        "Python" => vec!["/usr/bin/python3"],
        "Ruby" => vec!["/usr/bin/ruby"],
        // Not /usr/bin/java: on macOS it's a stub that offers to install a JDK.
        "Java" => vec![],
        _ => vec!["/usr/bin/php"],
    };
    v.extend(system.into_iter().map(PathBuf::from));
    if f.name == "Java" {
        for d in subdirs(Path::new("/Library/Java/JavaVirtualMachines")) {
            v.push(d.join("Contents/Home/bin/java"));
        }
        for d in subdirs(Path::new("/usr/lib/jvm")) {
            v.push(d.join("bin/java"));
        }
        for h in crate::java::bundled_homes() {
            v.push(h.join("bin/java"));
        }
        // The launcher on PATH, when it isn't a symlink into one of the
        // above. On macOS it's a stub that offers to install a JDK, so never
        // run it.
        if !cfg!(target_os = "macos") {
            if let Some(p) = which("java") {
                v.push(p);
            }
        }
    }
    v.retain(|p| p.is_file());
    // The same binary can be reachable through several paths.
    let mut seen = BTreeSet::new();
    v.retain(|p| seen.insert(std::fs::canonicalize(p).unwrap_or_else(|_| p.clone())));
    v
}

/// One installed version: its runtime version and TLS library.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    pub runtime_version: String,
    pub lib: String,
    pub pq: Option<bool>,
    /// Where it is, and whether it's the one first on PATH.
    pub path: Option<PathBuf>,
    pub on_path: bool,
    /// Java: settings that change its verdict (named groups, provider).
    pub detail: Option<String>,
}

/// Parse "OpenSSL 3.5.4 v22.22.0" / "LibreSSL 2.8.3 3.9.6" style output:
/// the library first, the runtime version last.
pub fn parse_installed(out: &str) -> Option<Installed> {
    let line = out.lines().last()?.trim();
    let runtime_version = line
        .split_whitespace()
        .last()?
        .trim_start_matches('v')
        .to_string();
    let lib = version::tls_lib(line)?;
    Some(Installed {
        runtime_version,
        lib: lib.describe(),
        pq: lib.pq_by_default(),
        path: None,
        on_path: false,
        detail: None,
    })
}

/// Parse `java -version` output ('openjdk version "21.0.2" 2024-01-16').
/// JSSE has ML-KEM on by default from JDK 27 (JEP 527).
pub fn parse_java(out: &str) -> Option<Installed> {
    let full = out
        .split("version \"")
        .nth(1)?
        .split('"')
        .next()?
        .to_string();
    let major: u32 = full
        .trim_start_matches("1.")
        .split(['.', '-', '+'])
        .next()?
        .parse()
        .ok()?;
    Some(Installed {
        runtime_version: full,
        lib: "JSSE".into(),
        pq: Some(major >= 27),
        path: None,
        on_path: false,
        detail: None,
    })
}

/// Which version manager (or package manager) a runtime came from, by path.
pub fn manager(path: &Path) -> &'static str {
    let p = path.to_string_lossy();
    const BY_PATH: &[(&str, &str)] = &[
        ("/.nvm/", "nvm"),
        ("/fnm/", "fnm"),
        ("/.volta/", "Volta"),
        ("/.asdf/", "asdf"),
        ("/.pyenv/", "pyenv"),
        ("/uv/python/", "uv"),
        ("/.rbenv/", "rbenv"),
        ("/.rubies/", "chruby"),
        ("/.rvm/", "rvm"),
        ("/.sdkman/", "SDKMAN!"),
        ("/.jdks/", "IntelliJ"),
        ("/Herd/", "Herd"),
        ("/homebrew/", "Homebrew"),
        ("/usr/local/opt/", "Homebrew"),
        ("/linuxbrew/", "Homebrew"),
        ("JavaVirtualMachines", "JDK installer"),
        ("/usr/lib/jvm/", "system"),
        ("/usr/bin/", "system"),
        ("/opt/", "bundled"),
        ("/usr/share/", "bundled"),
        ("/usr/local/", "bundled"),
    ];
    BY_PATH
        .iter()
        .find(|(k, _)| p.contains(k))
        .map(|(_, m)| *m)
        .unwrap_or("other")
}

/// `/Users/me/.nvm/...` as `~/.nvm/...`.
fn tilde(path: &Path) -> String {
    let p = path.to_string_lossy().to_string();
    match std::env::var("HOME") {
        Ok(h) if !h.is_empty() && p.starts_with(&h) => format!("~{}", &p[h.len()..]),
        _ => p,
    }
}

/// "22.13.0" / "21.0.2+13" as numbers, for sorting newest first.
fn version_key(v: &str) -> Vec<u64> {
    v.split(|c: char| !c.is_ascii_digit())
        .filter_map(|p| p.parse().ok())
        .collect()
}

fn version_items(found: &[Installed]) -> Vec<Item> {
    let mut found: Vec<&Installed> = found.iter().collect();
    found.sort_by_key(|i| std::cmp::Reverse(version_key(&i.runtime_version)));
    found
        .into_iter()
        .map(|i| {
            let mut detail = i.lib.clone();
            if let Some(p) = &i.path {
                detail.push_str(&format!(" · {} · {}", manager(p), tilde(p)));
            }
            if let Some(d) = &i.detail {
                if !d.is_empty() {
                    detail.push_str(" · ");
                    detail.push_str(d);
                }
            }
            if i.on_path {
                detail.push_str(" · first on PATH");
            }
            Item {
                name: i.runtime_version.clone(),
                status: Some(match i.pq {
                    Some(true) => Status::Pq,
                    Some(false) => Status::NotPq,
                    None => Status::Unknown,
                }),
                detail,
            }
        })
        .collect()
}

/// One row summarising every installed version of a runtime, when there is
/// more than one (a single version is covered by the outbound row).
pub fn summarize(f: &Family, found: &[Installed]) -> Option<Finding> {
    // One Java runtime still matters (it may be the one a server runs);
    // a single Node/Python/Ruby/PHP version is already the outbound row.
    if found.is_empty() || (found.len() < 2 && f.name != "Java") {
        return None;
    }
    let pq: Vec<&Installed> = found.iter().filter(|i| i.pq == Some(true)).collect();
    let classical: Vec<&Installed> = found.iter().filter(|i| i.pq == Some(false)).collect();
    let unknown = found.len() - pq.len() - classical.len();
    let list = |v: &[&Installed]| {
        v.iter()
            .map(|i| format!("{} ({})", i.runtime_version, i.lib))
            .collect::<Vec<_>>()
            .join(", ")
    };
    // Partial only when some versions really are PQ.
    let status = if classical.is_empty() && unknown == 0 {
        Status::Pq
    } else if pq.is_empty() && classical.is_empty() {
        Status::Unknown
    } else if pq.is_empty() {
        Status::NotPq
    } else {
        Status::Partial
    };
    let unit = if f.name == "Java" {
        "runtimes"
    } else {
        "installed versions"
    };
    let mut detail = format!("{} of {} {unit} PQ", pq.len(), found.len());
    if !classical.is_empty() {
        detail.push_str(&format!("; classical: {}", list(&classical)));
    }
    if unknown > 0 {
        let why = if f.name == "Java" {
            ""
        } else {
            " (BoringSSL or LibreSSL 4+: varies by build)"
        };
        detail.push_str(&format!("; {unknown} unknown{why}"));
    }
    let layer = if f.name == "Java" {
        "Java runtimes installed".to_string()
    } else {
        format!("{} versions installed", f.name)
    };
    Some(
        Finding::new(layer, status, detail)
            .with_check(f.check)
            .with_items(version_items(found)),
    )
}

fn runtimes() -> Vec<Finding> {
    // Every runtime, and every installed version of each, at the same time:
    // each version is a child process (`node -p ...`).
    crate::par::map(&[NODE, PYTHON, RUBY, PHP, JAVA], |f| {
        crate::progress::step(format!("Listing installed {} versions", f.name));
        let exe = match f.name {
            "Node.js" => "node",
            "Python" => "python3",
            "Ruby" => "ruby",
            "Java" => "java",
            _ => "php",
        };
        let first = which(exe).and_then(|p| std::fs::canonicalize(p).ok());
        let found: Vec<Installed> = crate::par::map(&candidates(f), |p| {
            let mut i = if f.name == "Java" {
                match crate::java::Runtime::at_bin(p) {
                    Some(r) => {
                        let (status, _) = r.judge();
                        let pq = match status {
                            Status::Pq => Some(true),
                            Status::NotPq => Some(false),
                            _ => None,
                        };
                        Installed {
                            runtime_version: r.version.clone(),
                            lib: "JSSE".into(),
                            pq,
                            path: None,
                            on_path: false,
                            detail: Some(r.note()),
                        }
                    }
                    None => {
                        // Without the release file, java -version alone
                        // can't tell us the runtime's TLS settings.
                        let out = output(p, f.args)?;
                        let mut i = parse_java(&out)?;
                        i.pq = None;
                        i.detail = Some(
                            "no release file; jdk.tls.namedGroups and providers not read".into(),
                        );
                        i
                    }
                }
            } else {
                let out = output(p, f.args)?;
                parse_installed(&out)?
            };
            i.on_path = first.is_some() && std::fs::canonicalize(p).ok() == first;
            i.path = Some(p.clone());
            Some(i)
        })
        .into_iter()
        .flatten()
        .collect();
        summarize(f, &found)
    })
    .into_iter()
    .flatten()
    .collect()
}

/// The Go toolchain version a binary was built with, from its build info
/// (`\xff Go buildinf:`), e.g. (1, 27).
pub fn go_version(bytes: &[u8]) -> Option<(u32, u32)> {
    let magic = b"\xff Go buildinf:";
    let start = bytes.windows(magic.len()).position(|w| w == magic)?;
    let window = &bytes[start..bytes.len().min(start + 65_536)];
    let at = window.windows(4).position(|w| w == b"go1.")?;
    let digits: String = window[at + 4..]
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .map(|b| *b as char)
        .collect();
    Some((1, digits.parse().ok()?))
}

/// Command-line tools commonly built with Go: they carry their own TLS stack.
const GO_CLIS: &[&str] = &[
    "gh",
    "kubectl",
    "docker",
    "helm",
    "terraform",
    "tofu",
    "hugo",
    "minikube",
    "kind",
    "k9s",
    "flyctl",
    "doctl",
    "vault",
    "consul",
    "nomad",
    "packer",
    "caddy",
    "traefik",
    "etcd",
    "rclone",
    "restic",
    "syncthing",
    "glab",
    "argocd",
    "istioctl",
    "linkerd",
    "stern",
    "skaffold",
    "tilt",
    "pulumi",
    "goreleaser",
    "lazygit",
    "lazydocker",
    "ngrok",
    "act",
    "kubectx",
    "eksctl",
];

fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .flat_map(|d| {
            [
                d.join(name),
                d.join(format!("{name}{}", std::env::consts::EXE_SUFFIX)),
            ]
        })
        .find(|p| p.is_file())
}

/// `GODEBUG=tlsmlkem=0` turns ML-KEM off in every Go program started with it.
pub fn godebug_disables_mlkem(godebug: &str) -> bool {
    godebug
        .split(',')
        .any(|kv| kv.trim().eq_ignore_ascii_case("tlsmlkem=0"))
}

/// The hosts gh is logged in to, from its hosts.yml (top-level keys).
pub fn gh_hosts(hosts_yml: &str) -> Vec<String> {
    hosts_yml
        .lines()
        .filter(|l| !l.starts_with([' ', '\t', '#', '-']) && l.trim_end().ends_with(':'))
        .map(|l| {
            l.trim_end()
                .trim_end_matches(':')
                .trim_matches(['"', '\''])
                .to_string()
        })
        .filter(|h| !h.is_empty())
        .collect()
}

/// The host gh's API calls go to: github.com's API lives on api.github.com;
/// GitHub Enterprise Server serves it from the instance's own name.
pub fn gh_api_host(host: &str) -> String {
    if host.eq_ignore_ascii_case("github.com") {
        "api.github.com".into()
    } else {
        host.to_string()
    }
}

/// gh offers ML-KEM when built with Go 1.24+, but a connection is only PQ if
/// the server accepts it too: test the hosts gh actually talks to.
fn gh_finding(
    client_pq: bool,
    go: (u32, u32),
    offline: bool,
    timeout: std::time::Duration,
) -> Option<Finding> {
    if !client_pq || offline {
        return None;
    }
    let config = homes()
        .into_iter()
        .map(|h| h.join(".config/gh/hosts.yml"))
        .find_map(|p| std::fs::read_to_string(p).ok());
    let mut hosts = config.as_deref().map(gh_hosts).unwrap_or_default();
    if hosts.is_empty() {
        hosts.push("github.com".into());
    }
    let items: Vec<Item> = hosts
        .iter()
        .map(|h| {
            let api = gh_api_host(h);
            let _gh = crate::net::purpose(crate::net::Why::Gh);
            let r = crate::tls::probe(&api, 443, Some(&api), crate::tls::StartTls::None, timeout);
            match r {
                Ok(p) if p.pq_only.is_ok() => Item {
                    name: api.clone(),
                    status: Some(Status::Pq),
                    detail: format!(
                        "accepts {}",
                        p.pq_only
                            .as_ref()
                            .ok()
                            .map(String::as_str)
                            .unwrap_or("ML-KEM")
                    ),
                },
                Ok(p) => {
                    let outcome = p.pq_only.as_ref().err();
                    let closed = outcome.is_some_and(|o| {
                        matches!(
                            o,
                            crate::tls::HandshakeOutcome::ClosedBeforeReply
                                | crate::tls::HandshakeOutcome::ResetBeforeReply
                                | crate::tls::HandshakeOutcome::ClosedAfterBytes(_)
                                | crate::tls::HandshakeOutcome::ResetAfterBytes(_)
                        )
                    });
                    if closed && p.default_group.is_none() {
                        Item {
                            name: api.clone(),
                            status: Some(Status::Unknown),
                            detail: format!(
                                "PQ-only hello: {}; no classical handshake completed",
                                outcome.map(|o| o.message(13)).unwrap_or_default()
                            ),
                        }
                    } else {
                        Item {
                            name: api.clone(),
                            status: Some(Status::NotPq),
                            detail: format!(
                                "PQ-only hello did not complete ({}); negotiates {}",
                                outcome.map(|o| o.message(13)).unwrap_or_default(),
                                p.default_group.as_deref().unwrap_or("a classical group")
                            ),
                        }
                    }
                }
                Err(e) => Item {
                    name: api.clone(),
                    status: Some(Status::Unknown),
                    detail: format!("{e:#}"),
                },
            }
        })
        .collect();
    let refusing: Vec<&Item> = items
        .iter()
        .filter(|i| i.status == Some(Status::NotPq))
        .collect();
    let accepting = items
        .iter()
        .filter(|i| i.status == Some(Status::Pq))
        .count();
    let (maj, min) = go;
    let (status, detail) = if !refusing.is_empty() && accepting == 0 {
        (
            Status::NotPq,
            format!(
                "built with go{maj}.{min}, so gh offers X25519MLKEM768, but {} refuses PQ groups: gh's HTTPS calls are classical (tested)",
                refusing.iter().map(|i| i.name.as_str()).collect::<Vec<_>>().join(", ")
            ),
        )
    } else if !refusing.is_empty() {
        (
            Status::Partial,
            format!(
                "built with go{maj}.{min}; {accepting} of {} gh hosts accept PQ (tested)",
                items.len()
            ),
        )
    } else if accepting > 0 {
        (
            Status::Pq,
            format!("built with go{maj}.{min}, and every gh host accepts X25519MLKEM768 (tested)"),
        )
    } else {
        return None;
    };
    Some(
        Finding::new("gh (Go CLI)", status, detail)
            .with_check("go-cli")
            .with_items(items),
    )
}

fn go_clis(offline: bool, timeout: std::time::Duration) -> Vec<Finding> {
    let godebug = std::env::var("GODEBUG").unwrap_or_default();
    let mlkem_off = godebug_disables_mlkem(&godebug);
    GO_CLIS
        .iter()
        .filter_map(|name| {
            let p = which(name)?;
            let meta = std::fs::metadata(&p).ok()?;
            if !meta.is_file() || meta.len() > 256 << 20 {
                return None;
            }
            use std::io::Read as _;
            let mut bytes = Vec::new();
            std::fs::File::open(&p)
                .ok()?
                .take((256 << 20) + 1)
                .read_to_end(&mut bytes)
                .ok()?;
            if bytes.len() as u64 > 256 << 20 {
                return None;
            }
            let (maj, min) = go_version(&bytes)?;
            let layer = format!("{name} (Go CLI)");
            let go_ready = crate::version_table::evaluate_version("go", &format!("{maj}.{min}")).unwrap_or(false);
            if mlkem_off && go_ready {
                return Some(
                    Finding::new(
                        layer,
                        Status::NotPq,
                        format!("built with go{maj}.{min}, but GODEBUG=tlsmlkem=0 in this environment turns ML-KEM off"),
                    )
                    .with_check("go-cli"),
                );
            }
            if *name == "gh" {
                if let Some(row) = gh_finding(go_ready, (maj, min), offline, timeout) {
                    return Some(row);
                }
            }
            Some(go_finding(layer, (maj, min)))
        })
        .collect()
}

/// The row for a Go binary from its toolchain version: crypto/tls offers
/// X25519MLKEM768 by default from Go 1.24. Also `pq-doctor image`'s rows.
pub fn go_finding(layer: String, (maj, min): (u32, u32)) -> Finding {
    if crate::version_table::evaluate_version("go", &format!("{maj}.{min}")).unwrap_or(false) {
        Finding::new(
            layer,
            Status::Pq,
            format!("built with go{maj}.{min}: X25519MLKEM768 by default (inferred)"),
        )
    } else {
        Finding::new(
            layer,
            Status::NotPq,
            format!(
                "built with go{maj}.{min}: no ML-KEM before Go {}",
                crate::version_table::GO_MIN_LINE
            ),
        )
    }
    .with_check("go-cli")
}

fn plist_version(app: &Path) -> Option<String> {
    use std::io::Read as _;
    let path = app.join("Contents/Info.plist");
    let meta = std::fs::metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > 4 << 20 {
        return None;
    }
    let mut text = String::new();
    std::fs::File::open(&path)
        .ok()?
        .take((4 << 20) + 1)
        .read_to_string(&mut text)
        .ok()?;
    if text.len() > 4 << 20 {
        return None;
    }
    let i = text.find("<key>CFBundleShortVersionString</key>")?;
    let rest = &text[i..];
    let s = rest.find("<string>")? + 8;
    let e = rest[s..].find("</string>")?;
    Some(rest[s..s + e].trim().to_string())
}

fn major(v: &str) -> Option<u32> {
    v.split('.').next()?.trim().parse().ok()
}

/// Browsers and the minimum major version that offers X25519MLKEM768 by default.
pub fn browser_verdict(name: &str, ver: &str) -> Option<bool> {
    let m = major(ver)?;
    Some(match name {
        "Google Chrome" | "Brave Browser" | "Microsoft Edge" | "Chromium" | "Vivaldi" | "Opera" => {
            // Brave's major tracks Chromium's (1.x versions use the Chromium build number).
            m >= 131 || (name == "Brave Browser" && m == 1)
        }
        "Firefox" => m >= 132,
        // Safari uses the OS's TLS: see `safari_finding`.
        _ => return None,
    })
}

/// Safari's TLS is Apple's system networking, which offers X25519MLKEM768
/// from macOS 26 (iOS/iPadOS/visionOS 26 likewise). Safari 26 also runs on
/// macOS 15, so the verdict follows the OS, not Safari's own version.
pub fn safari_finding(safari: &str, macos: Option<&str>) -> Finding {
    let layer = "Safari (browser)";
    let os = macos.unwrap_or("?");
    match macos.and_then(major) {
        Some(m) if m >= 26 => Finding::new(
            layer,
            Status::Pq,
            format!("{safari} on macOS {os}: the system TLS offers X25519MLKEM768 by default"),
        ),
        Some(_) => Finding::new(
            layer,
            Status::NotPq,
            format!("{safari} on macOS {os}: Safari uses the system TLS, which has no ML-KEM before macOS 26"),
        ),
        None => Finding::new(layer, Status::Unknown, format!("{safari}: macOS version unknown")),
    }
    .with_check("browser")
}

fn browsers() -> Vec<Finding> {
    let mut out = Vec::new();
    if cfg!(target_os = "macos") {
        for name in [
            "Google Chrome",
            "Safari",
            "Firefox",
            "Brave Browser",
            "Microsoft Edge",
            "Chromium",
            "Vivaldi",
            "Opera",
        ] {
            let app = Path::new("/Applications").join(format!("{name}.app"));
            let app = if app.exists() {
                app
            } else if name == "Safari" {
                PathBuf::from(
                    "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app",
                )
            } else {
                continue;
            };
            let Some(ver) = plist_version(&app) else {
                continue;
            };
            if name == "Safari" {
                let macos = output(Path::new("/usr/bin/sw_vers"), &["-productVersion"]);
                out.push(safari_finding(&ver, macos.as_deref().map(str::trim)));
                continue;
            }
            let layer = format!("{name} (browser)");
            out.push(
                match browser_verdict(name, &ver) {
                    Some(true) => Finding::new(
                        layer,
                        Status::Pq,
                        format!("{ver}: X25519MLKEM768 by default"),
                    ),
                    Some(false) => Finding::new(
                        layer,
                        Status::NotPq,
                        format!("{ver}: too old for PQ by default; update"),
                    ),
                    None => Finding::new(layer, Status::Unknown, ver),
                }
                .with_check("browser"),
            );
        }
    } else {
        for (bin, name) in [
            ("google-chrome", "Google Chrome"),
            ("chromium", "Chromium"),
            ("firefox", "Firefox"),
            ("brave-browser", "Brave Browser"),
        ] {
            let Some(p) = which(bin) else { continue };
            let Some(o) = output(&p, &["--version"]) else {
                continue;
            };
            let ver: String = o
                .split_whitespace()
                .find(|t| t.chars().next().is_some_and(|c| c.is_ascii_digit()))
                .unwrap_or("")
                .to_string();
            let layer = format!("{name} (browser)");
            out.push(
                match browser_verdict(name, &ver) {
                    Some(true) => Finding::new(
                        layer,
                        Status::Pq,
                        format!("{ver}: X25519MLKEM768 by default"),
                    ),
                    Some(false) => Finding::new(
                        layer,
                        Status::NotPq,
                        format!("{ver}: too old for PQ by default; update"),
                    ),
                    None => Finding::new(layer, Status::Unknown, o),
                }
                .with_check("browser"),
            );
        }
    }
    out
}

fn macos_tls() -> Option<Finding> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let v = output(Path::new("/usr/bin/sw_vers"), &["-productVersion"])?;
    let m = major(&v)?;
    Some(
        if m >= 26 {
            Finding::new(
                "macOS system TLS",
                Status::Pq,
                format!("macOS {v}: apps using URLSession / Network.framework offer X25519MLKEM768 by default"),
            )
        } else {
            Finding::new(
                "macOS system TLS",
                Status::NotPq,
                format!("macOS {v}: system TLS has no ML-KEM before macOS 26"),
            )
        }
        .with_check("macos-tls"),
    )
}

fn vpn_apps() -> Vec<Finding> {
    let mut out = Vec::new();
    let apps: &[(&str, Status, &str)] = &[
        ("Cloudflare WARP", Status::Pq, "WARP uses post-quantum key agreement to Cloudflare by default"),
        ("WireGuard", Status::NotPq, "WireGuard has no PQ key exchange unless a pre-shared key is added (e.g. via Rosenpass)"),
        ("OpenVPN Connect", Status::Unknown, "depends on the server: OpenVPN with OpenSSL 3.5+ can use hybrid groups (tls-groups)"),
        ("Cisco Secure Client", Status::Unknown, "vendor-dependent: check Cisco's PQ status for your ASA/FTD"),
        ("FortiClient", Status::Unknown, "vendor-dependent: check Fortinet's PQ status for your FortiGate"),
        ("NordVPN", Status::Unknown, "vendor-dependent: check NordVPN's post-quantum setting"),
        ("ProtonVPN", Status::Unknown, "vendor-dependent: check Proton's post-quantum status"),
        ("Mullvad VPN", Status::Unknown, "Mullvad offers a quantum-resistant tunnel setting; check it's on"),
    ];
    if !cfg!(target_os = "macos") {
        return out;
    }
    for (name, status, detail) in apps {
        if Path::new("/Applications")
            .join(format!("{name}.app"))
            .exists()
        {
            out.push(Finding::new(format!("{name} (VPN)"), *status, *detail).with_check("vpn"));
        }
    }
    out
}

/// Key type and size from an OpenSSH public key line (or a bare base64 blob).
pub fn ssh_key_type(line: &str) -> Option<(String, Option<u32>)> {
    let mut parts = line.split_whitespace();
    let first = parts.next()?;
    let blob = if first.starts_with("AAAA") {
        first
    } else {
        parts.next()?
    };
    let raw = base64_decode(blob)?;
    let (kind, rest) = ssh_string(&raw)?;
    let kind = String::from_utf8_lossy(kind).to_string();
    let bits = if kind == "ssh-rsa" {
        let (_e, rest) = ssh_string(rest)?;
        let (n, _) = ssh_string(rest)?;
        let n = if n.first() == Some(&0) { &n[1..] } else { n };
        Some((n.len() * 8) as u32)
    } else {
        None
    };
    Some((kind, bits))
}

fn ssh_string(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let n = u32::from_be_bytes(b.get(..4)?.try_into().ok()?) as usize;
    let body = b.get(4..4 + n)?;
    Some((body, &b[4 + n..]))
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for c in s.bytes().take_while(|c| *c != b'=') {
        acc = (acc << 6) | val(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// One public key read from `~/.ssh`.
#[derive(Debug, Clone, PartialEq)]
pub struct SshKey {
    /// The file it came from (`id_ed25519.pub`).
    pub name: String,
    pub kind: String,
    /// RSA modulus size; None for other types.
    pub bits: Option<u32>,
    /// The comment after the key, often `user@host` or an email address.
    pub comment: String,
}

/// The first key in a `.pub` file's text, or None when it doesn't parse.
pub fn parse_ssh_pub(name: &str, text: &str) -> Option<SshKey> {
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))?;
    let (kind, bits) = ssh_key_type(line)?;
    let mut parts = line.split_whitespace();
    if !parts.next()?.starts_with("AAAA") {
        parts.next();
    }
    // Comments are free text: keep them on one line and free of escapes.
    let comment = parts
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    Some(SshKey {
        name: name.to_string(),
        kind,
        bits,
        comment,
    })
}

/// Why a key is weak even without a quantum computer, if it is.
fn ssh_key_weakness(k: &SshKey) -> Option<&'static str> {
    if k.kind.starts_with("ssh-dss") {
        Some("weak even today: DSA")
    } else if k.bits.is_some_and(|b| b < 2048) {
        Some("weak even today: RSA under 2048 bits")
    } else {
        None
    }
}

/// One item per key, weak keys first, then by file name.
pub fn ssh_key_items(keys: &[SshKey]) -> Vec<Item> {
    let mut keys: Vec<&SshKey> = keys.iter().collect();
    keys.sort_by(|a, b| {
        (ssh_key_weakness(a).is_none(), &a.name).cmp(&(ssh_key_weakness(b).is_none(), &b.name))
    });
    keys.into_iter()
        .map(|k| {
            let mut detail = match k.bits {
                Some(b) => format!("{} {b}", k.kind),
                None => k.kind.clone(),
            };
            if k.kind.starts_with("sk-") {
                detail.push_str(" · hardware security key");
            }
            if k.kind.contains("-cert-") {
                detail.push_str(" · certificate");
            }
            let weak = ssh_key_weakness(k);
            if let Some(why) = weak {
                detail.push_str(&format!(" · {why}"));
            }
            if !k.comment.is_empty() {
                detail.push_str(&format!(" · {}", k.comment));
            }
            Item {
                name: k.name.clone(),
                status: Some(if weak.is_some() {
                    Status::NotPq
                } else {
                    Status::Info
                }),
                detail,
            }
        })
        .collect()
}

fn ssh_keys() -> Option<Finding> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let mut keys: Vec<SshKey> = Vec::new();
    for h in homes() {
        let Ok(rd) = std::fs::read_dir(h.join(".ssh")) else {
            continue;
        };
        for e in rd.flatten() {
            let file = e.file_name().to_string_lossy().to_string();
            // Public keys only: private keys are never opened.
            if !file.ends_with(".pub") {
                continue;
            }
            use std::io::Read as _;
            let meta = match std::fs::metadata(e.path()) {
                Ok(m) if m.is_file() && m.len() <= 64 << 10 => m,
                _ => continue,
            };
            let _ = meta;
            let mut text = String::new();
            if std::fs::File::open(e.path())
                .and_then(|f| f.take((64 << 10) + 1).read_to_string(&mut text))
                .is_err()
                || text.len() > 64 << 10
            {
                continue;
            }
            // Keys from another home (under sudo) by their full path.
            let name = if home.as_deref() == Some(h.as_path()) {
                file
            } else {
                e.path().to_string_lossy().to_string()
            };
            keys.extend(parse_ssh_pub(&name, &text));
        }
    }
    if keys.is_empty() {
        return None;
    }
    let weak = keys.iter().any(|k| ssh_key_weakness(k).is_some());
    let mut kinds: Vec<String> = keys
        .iter()
        .map(|k| match k.bits {
            Some(b) => format!("{} {b}", k.kind),
            None => k.kind.clone(),
        })
        .collect();
    kinds.sort();
    let mut counted: Vec<String> = Vec::new();
    for k in kinds.iter().collect::<BTreeSet<_>>() {
        let n = kinds.iter().filter(|x| *x == k).count();
        counted.push(if n > 1 {
            format!("{k} ×{n}")
        } else {
            k.clone()
        });
    }
    let list = counted.join(", ");
    // With -v only the part before "; " is kept above the per-key rows, so
    // that part has to stand on its own.
    Some(
        if weak {
            Finding::new(
                "SSH keys (~/.ssh)",
                Status::NotPq,
                format!("{list}: weak even today (DSA or RSA under 2048 bits); replace with Ed25519"),
            )
        } else {
            Finding::new(
                "SSH keys (~/.ssh)",
                Status::Info,
                format!("{list}: for authentication, not key exchange; nothing to switch on for key exchange (OpenSSH 10.6+ supports ssh-mldsa44-ed25519)"),
            )
        }
        .with_check("ssh-keys")
        .with_items(ssh_key_items(&keys)),
    )
}

fn docker_hint() -> Option<Finding> {
    let docker = which("docker")?;
    // Air-gapped, a daemon on another machine is outside contact: skip it.
    if crate::net::gate().airgap.is_some() && crate::docker::remote_daemon_here().is_some() {
        return None;
    }
    let out = Command::new(docker)
        .args(["ps", "--format", "{{.Names}}\t{{.Image}}\t{{.Status}}"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let items = container_items(&String::from_utf8_lossy(&out.stdout));
    let n = items.len();
    if n == 0 {
        return None;
    }
    Some(
        Finding::new(
            "Docker containers",
            Status::Info,
            format!(
                "{n} running, each with its own TLS library: audit them with `pq-doctor docker` (or one: `pq-doctor docker <name>`)"
            ),
        )
        .with_check("docker-hint")
        .with_items(items),
    )
}

/// `docker ps --format '{{.Names}}\t{{.Image}}\t{{.Status}}'` lines as items.
pub fn container_items(out: &str) -> Vec<Item> {
    out.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let mut p = l.split('\t');
            let name = p.next().unwrap_or("").trim().to_string();
            let image = p.next().unwrap_or("?").trim();
            let state = p.next().unwrap_or("").trim();
            Item {
                detail: format!("image {image} · {state}"),
                name,
                status: None,
            }
        })
        .collect()
}

/// `brew config` lines like `Curl: 8.19.0 => /opt/homebrew/opt/curl/bin/curl`:
/// the path after `=>` for a key.
pub fn brew_config_path(config: &str, key: &str) -> Option<String> {
    config
        .lines()
        .find(|l| l.starts_with(&format!("{key}:")))
        .and_then(|l| l.split("=>").nth(1))
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
}

/// The curl binary that uses the same libcurl a program links: macOS's
/// /usr/lib/libcurl is /usr/bin/curl's; a Homebrew libcurl is Homebrew's curl.
pub fn curl_for_libcurl(lib: &str) -> Option<&'static str> {
    if lib.starts_with("/usr/lib/") || lib.starts_with("/lib/") {
        Some("/usr/bin/curl")
    } else if lib.contains("/opt/homebrew/") {
        Some("/opt/homebrew/opt/curl/bin/curl")
    } else if lib.contains("/usr/local/") {
        Some("/usr/local/opt/curl/bin/curl")
    } else {
        None
    }
}

/// A real request with a curl binary: (version line, trace output).
fn curl_trace(curl: &str) -> Option<(String, Option<String>)> {
    let v = output(Path::new(curl), &["-V"])?;
    let first = v.lines().next()?.to_string();
    let trace = crate::net::trace_request()
        .then(|| {
            output(
                Path::new(curl),
                &["-s", "--max-time", "8", &crate::net::trace_url()],
            )
        })
        .flatten();
    Some((first, trace))
}

fn item_from(name: &str, f: &Finding) -> Item {
    Item {
        name: name.to_string(),
        status: Some(f.status),
        detail: f.detail.clone(),
    }
}

/// Worst first: not PQ, unknown, partial, PQ.
fn worst(statuses: &[Status]) -> Status {
    for s in [Status::NotPq, Status::Unknown, Status::Partial] {
        if statuses.contains(&s) {
            return s;
        }
    }
    Status::Pq
}

/// Homebrew: bottles come down with Homebrew's curl; `brew` itself (API,
/// formulae JSON) runs on its portable Ruby. Both tested for real.
fn homebrew() -> Option<Finding> {
    let brew = which("brew")?;
    let config = output(&brew, &["config"])?;
    let mut items = Vec::new();
    if let Some(curl) = brew_config_path(&config, "Curl") {
        if let Some((v, trace)) = curl_trace(&curl) {
            let f = crate::host::outbound_finding("downloads", Some(&v), trace.as_deref());
            items.push(item_from(&format!("downloads (curl {curl})"), &f));
        }
    }
    if let Some(ruby) = brew_config_path(&config, "Homebrew Ruby") {
        let lib = output(
            Path::new(&ruby),
            &["-ropenssl", "-e", "puts OpenSSL::OPENSSL_LIBRARY_VERSION"],
        );
        let trace = crate::net::trace_request()
            .then(|| {
                output(
                    Path::new(&ruby),
                    &[
                        "-rnet/http",
                        "-e",
                        "puts Net::HTTP.get(URI(ARGV[0]))",
                        &crate::net::trace_url(),
                    ],
                )
            })
            .flatten();
        let f = crate::host::outbound_finding("api", lib.as_deref(), trace.as_deref());
        items.push(item_from("API and metadata (Homebrew's Ruby)", &f));
    }
    if items.is_empty() {
        return None;
    }
    let status = worst(&items.iter().filter_map(|i| i.status).collect::<Vec<_>>());
    let detail = match status {
        Status::Pq => "downloads and API calls negotiate ML-KEM".to_string(),
        _ => items
            .iter()
            .filter(|i| i.status != Some(Status::Pq))
            .map(|i| format!("{}: {}", i.name, i.detail))
            .collect::<Vec<_>>()
            .join("; "),
    };
    Some(
        Finding::new("Homebrew (brew)", status, detail)
            .with_check("outbound-brew")
            .with_items(items),
    )
}

/// git over HTTPS goes through the libcurl its `git-remote-https` links, so
/// test the curl that uses the same libcurl.
fn git_https() -> Option<Finding> {
    let git = which("git")?;
    let version = output(&git, &["--version"])?;
    let version = version.lines().next()?.trim().to_string();
    let exec = output(&git, &["--exec-path"])?;
    let helper = Path::new(exec.lines().next()?.trim()).join("git-remote-https");
    let linked = if cfg!(target_os = "macos") {
        output(Path::new("otool"), &["-L", &helper.to_string_lossy()])
    } else {
        output(Path::new("ldd"), &[&helper.to_string_lossy()])
    }?;
    let lib = linked
        .lines()
        .map(str::trim)
        .find(|l| l.contains("libcurl"))
        .map(|l| {
            // otool: "/usr/lib/libcurl.4.dylib (compat...)"; ldd: "libcurl.so.4 => /usr/lib/x86_64-linux-gnu/libcurl.so.4 (0x...)"
            l.split("=>")
                .last()
                .unwrap_or(l)
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_string()
        })?;
    let curl = curl_for_libcurl(&lib)?;
    let (v, trace) = curl_trace(curl)?;
    let f = crate::host::outbound_finding("git (HTTPS)", Some(&v), trace.as_deref());
    Some(
        Finding::new(
            "git over HTTPS",
            f.status,
            format!(
                "{version}, through {lib} (same library as {curl}): {}",
                f.detail
            ),
        )
        .with_check("outbound-curl"),
    )
}

/// wget uses OpenSSL or GnuTLS; a real request shows which group it gets.
fn wget() -> Option<Finding> {
    let w = which("wget")?;
    let v = output(&w, &["--version"])?;
    // BusyBox's wget (Alpine and other small images) has no --version; its
    // help names BusyBox, and it hands TLS to `ssl_client`.
    let first = if v.contains("BusyBox") || v.contains("unrecognized option") {
        output(&w, &["--help"])
            .and_then(|h| {
                h.lines()
                    .find(|l| l.contains("BusyBox"))
                    .map(|l| l.split(" (").next().unwrap_or(l).trim().to_string())
            })
            .map(|b| format!("{b} wget"))
            .unwrap_or_else(|| "BusyBox wget".to_string())
    } else {
        v.lines().next()?.trim().to_string()
    };
    let lib_line = v
        .lines()
        .find(|l| l.contains("OpenSSL") || l.contains("GnuTLS") || l.contains("LibreSSL"))
        .map(str::to_string);
    let trace = crate::net::trace_request()
        .then(|| output(&w, &["-qO-", "--timeout=8", &crate::net::trace_url()]))
        .flatten();
    let f = crate::host::outbound_finding("wget outbound", lib_line.as_deref(), trace.as_deref());
    Some(
        Finding::new("wget outbound", f.status, format!("{first}: {}", f.detail))
            .with_check("outbound-wget"),
    )
}

/// nvm is a shell function that downloads Node.js with curl (or wget): its
/// TLS is whichever comes first on PATH.
fn nvm() -> Option<Finding> {
    let dir = std::env::var_os("NVM_DIR").map(PathBuf::from).or_else(|| {
        homes()
            .into_iter()
            .map(|h| h.join(".nvm"))
            .find(|p| p.join("nvm.sh").is_file())
    })?;
    if !dir.join("nvm.sh").is_file() {
        return None;
    }
    let curl = which("curl")?;
    let (v, trace) = curl_trace(&curl.to_string_lossy())?;
    let f = crate::host::outbound_finding("nvm downloads", Some(&v), trace.as_deref());
    Some(
        Finding::new(
            "nvm downloads",
            f.status,
            format!(
                "nvm downloads Node.js with {} (first curl on PATH): {}",
                curl.display(),
                f.detail
            ),
        )
        .with_check("outbound-curl"),
    )
}

/// Every workstation check.
/// A check's rows, whether it returns one optional row or several.
fn rows<I: IntoIterator<Item = Finding>>(i: I) -> Vec<Finding> {
    i.into_iter().collect()
}

pub fn audit(offline: bool, timeout: std::time::Duration) -> Vec<Finding> {
    // Independent checks, run together; rows come back in this order.
    type Job<'a> = Box<dyn FnOnce() -> Vec<Finding> + Send + 'a>;
    let jobs: Vec<Job> = vec![
        Box::new(|| rows(runtimes())),
        Box::new(move || {
            crate::progress::step("Checking brew, git, wget and nvm downloads");
            rows(homebrew())
        }),
        Box::new(move || rows(git_https())),
        Box::new(move || rows(wget())),
        Box::new(move || rows(nvm())),
        Box::new(move || {
            crate::progress::step("Reading Go CLIs");
            rows(go_clis(offline, timeout))
        }),
        Box::new(|| {
            crate::progress::step("Checking browsers and system TLS");
            rows(macos_tls())
        }),
        Box::new(|| rows(browsers())),
        Box::new(|| rows(vpn_apps())),
        Box::new(|| {
            crate::progress::step("Reading SSH keys");
            rows(ssh_keys())
        }),
        Box::new(|| {
            crate::progress::step("Listing running containers");
            rows(docker_hint())
        }),
    ];
    crate::par::all(jobs).into_iter().flatten().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_buildinfo() {
        let mut b = vec![0u8; 100];
        b.extend_from_slice(b"\xff Go buildinf:\x08\x02");
        b.extend_from_slice(&[0u8; 16]);
        b.extend_from_slice(b"\x08go1.27.4");
        assert_eq!(go_version(&b), Some((1, 27)));
        assert_eq!(go_version(b"no build info here"), None);
    }

    #[test]
    fn installed_versions() {
        let n = parse_installed("OpenSSL 3.5.4 v22.22.0").unwrap();
        assert_eq!((n.runtime_version.as_str(), n.pq), ("22.22.0", Some(true)));
        let p = parse_installed("LibreSSL 2.8.3 3.9.6").unwrap();
        assert_eq!(p.pq, Some(false));
        let old = parse_installed("OpenSSL 1.1.1w v12.22.11").unwrap();
        assert_eq!(old.pq, Some(false));
    }

    #[test]
    fn summary_counts() {
        let i = |v: &str, pq| Installed {
            runtime_version: v.into(),
            lib: "OpenSSL".into(),
            pq,
            path: None,
            on_path: false,
            detail: None,
        };
        let f = summarize(
            &NODE,
            &[i("22.22.0", Some(true)), i("18.19.1", Some(false))],
        )
        .unwrap();
        assert_eq!(f.status, Status::Partial);
        assert!(f
            .detail
            .starts_with("1 of 2 installed versions PQ; classical: 18.19.1"));
        assert!(summarize(&NODE, &[i("22.22.0", Some(true))]).is_none());
        let java = summarize(
            &JAVA,
            &[Installed {
                runtime_version: "21.0.5".into(),
                lib: "JSSE".into(),
                pq: Some(false),
                path: None,
                on_path: false,
                detail: Some("jdk.tls.namedGroups = X25519".into()),
            }],
        )
        .unwrap();
        assert_eq!(java.layer, "Java runtimes installed");
        assert_eq!(java.detail, "0 of 1 runtimes PQ; classical: 21.0.5 (JSSE)");
        assert!(java.items[0].detail.contains("jdk.tls.namedGroups"));
        let all = summarize(&PHP, &[i("8.5.0", Some(true)), i("8.4.0", Some(true))]).unwrap();
        assert_eq!(all.status, Status::Pq);
        assert_eq!(all.items.len(), 2);
        let many = summarize(
            &PHP,
            &[
                i("8.1.34", Some(true)),
                i("8.10.0", Some(true)),
                i("8.3.30", Some(true)),
            ],
        )
        .unwrap();
        let names: Vec<&str> = many.items.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(names, ["8.10.0", "8.3.30", "8.1.34"]);
        // None PQ, one classical and one unknown: not PQ, not partial.
        let ruby = summarize(&RUBY, &[i("2.7.5", Some(false)), i("2.6.10", None)]).unwrap();
        assert_eq!(ruby.status, Status::NotPq);
        assert_eq!(ruby.items[1].status, Some(Status::Unknown));
        let unk = summarize(&RUBY, &[i("2.6.10", None), i("2.6.9", None)]).unwrap();
        assert_eq!(unk.status, Status::Unknown);
    }

    #[test]
    fn java_versions() {
        let j = parse_java("openjdk version \"21.0.2\" 2024-01-16\nOpenJDK Runtime Environment")
            .unwrap();
        assert_eq!((j.runtime_version.as_str(), j.pq), ("21.0.2", Some(false)));
        let j = parse_java("openjdk version \"27\" 2026-09-15").unwrap();
        assert_eq!(j.pq, Some(true));
        let j = parse_java("java version \"1.8.0_401\"").unwrap();
        assert_eq!(j.pq, Some(false));
    }

    #[test]
    fn managers_and_containers() {
        assert_eq!(
            manager(Path::new("/Users/me/.nvm/versions/node/v20.1.0/bin/node")),
            "nvm"
        );
        assert_eq!(
            manager(Path::new("/opt/homebrew/opt/ruby/bin/ruby")),
            "Homebrew"
        );
        assert_eq!(
            manager(Path::new(
                "/Users/me/.local/share/uv/python/cpython-3.14/bin/python3"
            )),
            "uv"
        );
        assert_eq!(manager(Path::new("/usr/bin/python3")), "system");
        let c = container_items("web\tnginx:1.27\tUp 2 hours\ndb\tpostgres:16\tUp 5 days\n");
        assert_eq!(c.len(), 2);
        assert_eq!(c[1].name, "db");
        assert!(c[1].detail.contains("postgres:16") && c[1].status.is_none());
    }

    #[test]
    fn brew_and_git_helpers() {
        let cfg = "HOMEBREW_VERSION: 5.1.0\nHomebrew Ruby: 4.0.10 => /opt/homebrew/Library/Homebrew/vendor/portable-ruby/4.0.10/bin/ruby\nGit: 2.54.0 => /usr/bin/git\nCurl: 8.19.0 => /opt/homebrew/opt/curl/bin/curl\n";
        assert_eq!(
            brew_config_path(cfg, "Curl").as_deref(),
            Some("/opt/homebrew/opt/curl/bin/curl")
        );
        assert!(brew_config_path(cfg, "Homebrew Ruby")
            .unwrap()
            .ends_with("/bin/ruby"));
        assert_eq!(brew_config_path(cfg, "Nope"), None);
        assert_eq!(
            curl_for_libcurl("/usr/lib/libcurl.4.dylib"),
            Some("/usr/bin/curl")
        );
        assert_eq!(
            curl_for_libcurl("/opt/homebrew/opt/curl/lib/libcurl.4.dylib"),
            Some("/opt/homebrew/opt/curl/bin/curl")
        );
        assert_eq!(curl_for_libcurl("/nix/store/x/libcurl.so"), None);
        assert_eq!(worst(&[Status::Pq, Status::NotPq]), Status::NotPq);
        assert_eq!(worst(&[Status::Pq, Status::Pq]), Status::Pq);
    }

    #[test]
    fn gh_hosts_and_godebug() {
        let yml = "github.com:\n    users:\n        me:\n    git_protocol: ssh\n    user: me\nghe.corp.example:\n    user: me\n";
        assert_eq!(gh_hosts(yml), ["github.com", "ghe.corp.example"]);
        assert_eq!(gh_api_host("github.com"), "api.github.com");
        assert_eq!(gh_api_host("ghe.corp.example"), "ghe.corp.example");
        assert!(gh_hosts("").is_empty());
        assert!(godebug_disables_mlkem("http2debug=1,tlsmlkem=0"));
        assert!(!godebug_disables_mlkem("tlsmlkem=1"));
        assert!(!godebug_disables_mlkem(""));
    }

    #[test]
    fn browsers_by_version() {
        assert_eq!(
            browser_verdict("Google Chrome", "158.0.8127.108"),
            Some(true)
        );
        assert_eq!(browser_verdict("Google Chrome", "120.0"), Some(false));
        assert_eq!(browser_verdict("Firefox", "131.0"), Some(false));
        // Safari 26 on macOS 15 is classical: the OS decides.
        assert_eq!(safari_finding("26.1", Some("15.7")).status, Status::NotPq);
        assert_eq!(safari_finding("26.1", Some("26.0")).status, Status::Pq);
        assert_eq!(safari_finding("27.2", Some("27.2.1")).status, Status::Pq);
        assert_eq!(safari_finding("26.1", None).status, Status::Unknown);
        assert_eq!(browser_verdict("Safari", "27.2"), None);
        assert_eq!(browser_verdict("Brave Browser", "1.100.59"), Some(true));
    }

    #[test]
    fn ssh_key_types() {
        // ssh-ed25519 public key blob (type + 32-byte key).
        let mut blob = Vec::new();
        blob.extend(11u32.to_be_bytes());
        blob.extend(b"ssh-ed25519");
        blob.extend(32u32.to_be_bytes());
        blob.extend([7u8; 32]);
        let b64 = |b: &[u8]| {
            const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut s = String::new();
            for c in b.chunks(3) {
                let n = (c[0] as u32) << 16
                    | (*c.get(1).unwrap_or(&0) as u32) << 8
                    | *c.get(2).unwrap_or(&0) as u32;
                for i in 0..4 {
                    if i <= c.len() {
                        s.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
                    } else {
                        s.push('=');
                    }
                }
            }
            s
        };
        let line = format!("ssh-ed25519 {} me@host", b64(&blob));
        assert_eq!(ssh_key_type(&line), Some(("ssh-ed25519".into(), None)));
        // A bare blob without the type prefix (seen in the wild).
        assert_eq!(
            ssh_key_type(&b64(&blob)),
            Some(("ssh-ed25519".into(), None))
        );
        // RSA with a 2048-bit modulus.
        let mut rsa = Vec::new();
        rsa.extend(7u32.to_be_bytes());
        rsa.extend(b"ssh-rsa");
        rsa.extend(3u32.to_be_bytes());
        rsa.extend([1, 0, 1]);
        rsa.extend(257u32.to_be_bytes());
        rsa.push(0);
        rsa.extend([0xab; 256]);
        assert_eq!(
            ssh_key_type(&b64(&rsa)),
            Some(("ssh-rsa".into(), Some(2048)))
        );
    }

    /// Base64 with padding, for synthetic key blobs.
    fn b64(b: &[u8]) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for c in b.chunks(3) {
            let n = (c[0] as u32) << 16
                | (*c.get(1).unwrap_or(&0) as u32) << 8
                | *c.get(2).unwrap_or(&0) as u32;
            for i in 0..4 {
                if i <= c.len() {
                    s.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
                } else {
                    s.push('=');
                }
            }
        }
        s
    }

    /// A synthetic public key line: the type, then SSH strings of filler.
    fn pub_line(kind: &str, fields: &[Vec<u8>], comment: &str) -> String {
        let mut blob = Vec::new();
        for f in std::iter::once(kind.as_bytes().to_vec()).chain(fields.iter().cloned()) {
            blob.extend((f.len() as u32).to_be_bytes());
            blob.extend(f);
        }
        format!("{kind} {} {comment}", b64(&blob))
            .trim_end()
            .to_string()
    }

    fn rsa_fields(bits: usize) -> Vec<Vec<u8>> {
        let mut n = vec![0u8];
        n.extend(vec![0xab; bits / 8]);
        vec![vec![1, 0, 1], n]
    }

    #[test]
    fn ssh_key_drilldown() {
        let files = [
            (
                "id_ed25519.pub",
                pub_line("ssh-ed25519", &[vec![7; 32]], "work laptop"),
            ),
            (
                "id_rsa.pub",
                pub_line("ssh-rsa", &rsa_fields(2048), "me@laptop"),
            ),
            ("old_rsa.pub", pub_line("ssh-rsa", &rsa_fields(1024), "")),
            (
                "id_dsa.pub",
                pub_line("ssh-dss", &[vec![1; 128], vec![2; 20]], "ancient"),
            ),
            (
                "id_ed25519_sk.pub",
                pub_line(
                    "sk-ssh-ed25519@openssh.com",
                    &[vec![7; 32], b"ssh:".to_vec()],
                    "yubikey",
                ),
            ),
            (
                "ecdsa.pub",
                pub_line(
                    "ecdsa-sha2-nistp256",
                    &[b"nistp256".to_vec(), vec![4; 65]],
                    "",
                ),
            ),
            ("broken.pub", "ssh-ed25519 !!!not-base64 x".to_string()),
            ("empty.pub", String::new()),
            ("short.pub", format!("ssh-rsa {}", b64(&[0, 0, 0, 99, 1]))),
        ];
        let keys: Vec<SshKey> = files
            .iter()
            .filter_map(|(n, t)| parse_ssh_pub(n, t))
            .collect();
        // The malformed ones are skipped.
        assert_eq!(keys.len(), 6);
        let items = ssh_key_items(&keys);
        let got: Vec<(&str, Option<Status>, &str)> = items
            .iter()
            .map(|i| (i.name.as_str(), i.status, i.detail.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![
                (
                    "id_dsa.pub",
                    Some(Status::NotPq),
                    "ssh-dss · weak even today: DSA · ancient"
                ),
                (
                    "old_rsa.pub",
                    Some(Status::NotPq),
                    "ssh-rsa 1024 · weak even today: RSA under 2048 bits"
                ),
                ("ecdsa.pub", Some(Status::Info), "ecdsa-sha2-nistp256"),
                (
                    "id_ed25519.pub",
                    Some(Status::Info),
                    "ssh-ed25519 · work laptop"
                ),
                (
                    "id_ed25519_sk.pub",
                    Some(Status::Info),
                    "sk-ssh-ed25519@openssh.com · hardware security key · yubikey"
                ),
                ("id_rsa.pub", Some(Status::Info), "ssh-rsa 2048 · me@laptop"),
            ]
        );
        // Control characters in a comment are dropped (no terminal escapes).
        let line = format!(
            "{} \u{1b}[31mred",
            pub_line("ssh-ed25519", &[vec![7; 32]], "")
        );
        assert_eq!(parse_ssh_pub("x.pub", &line).unwrap().comment, "[31mred");
        // Leading comment lines in the file are skipped.
        let text = format!(
            "# mine\n\n{}\n",
            pub_line("ssh-ed25519", &[vec![7; 32]], "a b")
        );
        assert_eq!(parse_ssh_pub("y.pub", &text).unwrap().comment, "a b");
    }
}
