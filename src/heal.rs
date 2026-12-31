//! `heal`: a fix plan for every row that isn't post-quantum.
//!
//! pq-doctor never changes anything. Remedies are instructions: what to
//! change, the exact command or config line, and how to confirm it worked.
//! They depend on which check produced the row, what its detail says (an old
//! library, a pinned config, a policy), and, for the host audit, the OS.

use serde::{Deserialize, Serialize};

use crate::report::{Finding, Status};
use crate::ui::Style;
use crate::version::{self, TlsLib};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Step {
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Remedy {
    pub summary: String,
    pub steps: Vec<Step>,
    /// How to confirm the fix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify: Option<String>,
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

/// The operating system of the machine being healed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Os {
    Ubuntu(u32, u32),
    Debian(u32),
    /// RHEL, AlmaLinux, Rocky, CentOS Stream, Oracle Linux.
    RhelLike(u32),
    Fedora(u32),
    Alpine(u32, u32),
    /// Amazon Linux 2 or 2023 (os-release ID `amzn`).
    AmazonLinux(u32),
    /// SUSE Linux Enterprise Server (major, service pack or minor).
    Sles(u32, u32),
    /// openSUSE Leap.
    Leap(u32, u32),
    /// openSUSE Tumbleweed (rolling).
    Tumbleweed,
    /// Arch Linux and Arch-based distros (rolling).
    Arch,
    /// Wolfi and Chainguard images (rolling, rebuilt often).
    Wolfi,
    /// An immutable OS built to run containers (Bottlerocket, Flatcar,
    /// Talos): no package manager, and TLS terminates in the workloads.
    ContainerHost(String),
    FreeBsd(u32, u32),
    OpenBsd(u32, u32),
    Mac,
    Windows,
    Other(String),
    /// A remote target: its OS isn't known.
    Remote,
    /// Running inside a container with this OS: fix the image, not the box.
    Container(Box<Os>),
}

impl Os {
    pub fn detect() -> Os {
        if cfg!(target_os = "macos") {
            return Os::Mac;
        }
        if cfg!(windows) {
            return Os::Windows;
        }
        // FreeBSD 13+ generates /etc/os-release at boot; OpenBSD has none.
        let os = match std::fs::read_to_string("/etc/os-release")
            .or_else(|_| std::fs::read_to_string("/usr/lib/os-release"))
        {
            Ok(s) => Os::from_os_release(&s),
            Err(_) => {
                let release = std::process::Command::new("uname")
                    .arg("-r")
                    .output()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .unwrap_or_default();
                Os::from_uname(std::env::consts::OS, &release)
            }
        };
        if crate::docker::in_container() {
            Os::Container(Box::new(os))
        } else {
            os
        }
    }

    /// The OS from `uname -s` (as Rust names it) and `uname -r`, for systems
    /// without os-release: OpenBSD, and FreeBSD jails or images missing it.
    pub fn from_uname(sys: &str, release: &str) -> Os {
        let (a, b) = major_minor(release);
        match sys {
            "freebsd" => Os::FreeBsd(a, b),
            "openbsd" => Os::OpenBsd(a, b),
            _ => Os::Other(sys.to_string()),
        }
    }

    pub fn from_os_release(s: &str) -> Os {
        let get = |k: &str| {
            s.lines()
                .find_map(|l| l.trim().strip_prefix(&format!("{k}=")))
                .map(|v| v.trim_matches(|c| c == '"' || c == '\'').to_string())
                .unwrap_or_default()
        };
        let id = get("ID");
        let like = get("ID_LIKE");
        let ver = get("VERSION_ID");
        let (a, b) = major_minor(&ver);
        let name = || {
            let n = get("NAME");
            if n.is_empty() {
                id.clone()
            } else {
                n
            }
        };
        match id.as_str() {
            "ubuntu" => Os::Ubuntu(a, b),
            "debian" => Os::Debian(a),
            "fedora" => Os::Fedora(a),
            "alpine" => Os::Alpine(a, b),
            "amzn" => Os::AmazonLinux(a),
            "sles" | "sled" | "sle-micro" => Os::Sles(a, b),
            "opensuse-leap" | "opensuse-leap-micro" => Os::Leap(a, b),
            "opensuse-tumbleweed" | "opensuse-slowroll" | "opensuse-microos" => Os::Tumbleweed,
            "arch" | "archarm" | "manjaro" | "endeavouros" | "cachyos" => Os::Arch,
            "wolfi" | "chainguard" => Os::Wolfi,
            "bottlerocket" | "flatcar" | "talos" => Os::ContainerHost(name()),
            "freebsd" => Os::FreeBsd(a, b),
            "rhel" | "almalinux" | "rocky" | "centos" | "ol" => Os::RhelLike(a),
            _ if like.contains("rhel") => Os::RhelLike(a),
            _ if like.split_whitespace().any(|l| l == "arch") => Os::Arch,
            _ if like.contains("ubuntu") => Os::Other(format!("{id} {ver} (Ubuntu-based)")),
            _ if like.contains("debian") => Os::Other(format!("{id} {ver} (Debian-based)")),
            _ => Os::Other(format!("{id} {ver}")),
        }
    }

    /// The step that gets this OS a system OpenSSL 3.5+.
    ///
    /// What each distro ships (checked December 2026; the e2e images in
    /// e2e/ confirm the ones CI builds):
    /// - Amazon Linux 2: OpenSSL 1.0.2k, plus `openssl11` 1.1.1; OpenSSH 7.4.
    ///   End of support 2026-06-30 (https://aws.amazon.com/amazon-linux-2/faqs/).
    /// - Amazon Linux 2023: OpenSSL rebased to 3.5 in 2023.10.20260330
    ///   (https://docs.aws.amazon.com/linux/al2023/release-notes/relnotes-2023.10.20260330.html);
    ///   OpenSSH 9.9p1. Its DEFAULT crypto policy leaves ML-KEM out, like EL9.
    /// - RHEL 9.7+ (and Alma, Rocky, Oracle 9.7+): OpenSSL rebased to 3.5
    ///   (https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/9.7_release_notes/new-features);
    ///   EL8 stays on 1.1.1.
    /// - SLES 15 / Leap 15.6: openssl-3 3.1; SLES 16.0 / Leap 16.0: 3.5.0 and
    ///   OpenSSH 10.0, DEFAULT policy with ML-KEM (SUSE-RU-2026:21183-1).
    ///   Leap 15.6 → 16.0: opensuse-migration-tool (https://en.opensuse.org/SDB:System_upgrade).
    /// - FreeBSD 14: base OpenSSL 3.0; FreeBSD 15.0: base OpenSSL 3.5 and
    ///   OpenSSH 10.0 (https://www.freebsd.org/releases/15.0R/relnotes/).
    /// - OpenBSD: LibreSSL 4.3.0 added the X25519MLKEM768 key share and libssl
    ///   offers it first by default (libressl-4.3.0-relnotes.txt; OpenBSD
    ///   src lib/libssl/t1_lib.c, 2025-12-04); OpenBSD 8.0 ships LibreSSL 4.4.
    fn openssl_upgrade(&self) -> Step {
        match self {
            Os::Container(inner) => {
                let (base, from) = match inner.as_ref() {
                    Os::Ubuntu(..) => ("ubuntu:26.04", "FROM ubuntu:26.04   # or the debian:trixie variant of your runtime image"),
                    Os::Debian(_) => ("debian:trixie (13), or php:*-trixie / node:*-trixie / python:*-trixie", "FROM debian:trixie   # or the trixie variant of your runtime image"),
                    Os::Alpine(..) => ("an alpine release whose openssl package is 3.5+", "FROM alpine:latest"),
                    Os::RhelLike(_) | Os::Fedora(_) => ("an EL10 base (e.g. registry.access.redhat.com/ubi10, almalinux:10, rockylinux:10)", "FROM registry.access.redhat.com/ubi10/ubi"),
                    Os::AmazonLinux(_) => ("amazonlinux:2023 (a current tag: OpenSSL 3.5 since 2023.10)", "FROM amazonlinux:2023"),
                    Os::Sles(..) | Os::Leap(..) | Os::Tumbleweed => ("a 16.x base (registry.suse.com/bci/bci-base:16.0, opensuse/leap:16.0) or opensuse/tumbleweed", "FROM opensuse/leap:16.0"),
                    Os::Arch => ("a current archlinux:latest (rolling)", "FROM archlinux:latest"),
                    Os::Wolfi => ("the latest tag of the same image: Wolfi and Chainguard packages are rebuilt continuously, so pulling and rebuilding picks up the current OpenSSL", "FROM cgr.dev/chainguard/wolfi-base:latest   # or pull the latest digest of your Chainguard image"),
                    _ => ("a base with OpenSSL 3.5+ (ubuntu:26.04, debian:trixie)", "FROM ubuntu:26.04   # or the debian:trixie variant of your runtime image"),
                };
                code(
                    format!(
                        "Rebuild the image on a newer base: {base}. This is a container: don't upgrade packages inside it; rebuild, then redeploy."
                    ),
                    format!("# in the Dockerfile\n{from}"),
                )
            }
            Os::Ubuntu(maj, min) if (*maj, *min) < (26, 4) => code(
                format!(
                    "Upgrade Ubuntu {maj}.{min:02} to 26.04 LTS. Ubuntu doesn't backport OpenSSL 3.5 to older releases, so the upgrade is the supported route."
                ),
                "sudo do-release-upgrade",
            ),
            Os::Debian(v) if *v < 13 => step(format!(
                "Upgrade Debian {v} to Debian 13 (trixie), which ships OpenSSL 3.5. Follow the release notes: https://www.debian.org/releases/trixie/releasenotes"
            )),
            Os::RhelLike(9) => code(
                "Update to EL 9.7 or newer (RHEL, AlmaLinux, Rocky, Oracle Linux), which rebased OpenSSL to 3.5. EL9's DEFAULT crypto policy still leaves ML-KEM out: add the PQ module afterwards (or move to EL10, where DEFAULT includes it).",
                "sudo dnf upgrade --refresh\nopenssl version   # 3.5.0 or newer\nsudo update-crypto-policies --set DEFAULT:PQ",
            ),
            Os::RhelLike(v) if *v < 9 => step(format!(
                "EL{v} ships OpenSSL 1.1.1 and will never get ML-KEM. Move to EL10 (RHEL, AlmaLinux, Rocky or Oracle Linux 10), which ships OpenSSL 3.5 with ML-KEM in the DEFAULT crypto policy: reinstall, or upgrade in place one major release at a time with Leapp (RHEL, Oracle Linux) or ELevate (AlmaLinux, Rocky)."
            )),
            Os::Alpine(..) => code(
                "Upgrade to an Alpine release whose openssl package is 3.5 or newer, then rebuild images that use it.",
                "apk update && apk policy openssl",
            ),
            Os::AmazonLinux(v) if *v < 2023 => step(
                "Amazon Linux 2 ships OpenSSL 1.0.2 (and openssl11, 1.1.1) and OpenSSH 7.4, none with ML-KEM, and it reached end of support on 2026-06-30. There is no in-place upgrade: move the workload to a new Amazon Linux 2023 instance (OpenSSL 3.5, OpenSSH 9.9) or another current distro.",
            ),
            Os::AmazonLinux(_) => code(
                "Update to the latest Amazon Linux 2023 release: OpenSSL 3.5 arrived in 2023.10.20260330. AL2023 pins its repositories to a release, so name the latest one. Its DEFAULT crypto policy leaves ML-KEM out: add the PQ module afterwards.",
                "sudo dnf upgrade --releasever=latest\nopenssl version   # 3.5.0 or newer\nsudo update-crypto-policies --set DEFAULT:PQ",
            ),
            Os::Sles(v, _) if *v < 16 => step(format!(
                "SLES {v} ships OpenSSL 3.1 at most (openssl-3), with no ML-KEM. Migrate to SLES 16.0, which ships OpenSSL 3.5 and OpenSSH 10 with ML-KEM in the DEFAULT crypto policy, using SUSE's migration tooling (see the SLES 16 upgrade guide)."
            )),
            Os::Leap(v, _) if *v < 16 => code(
                format!("openSUSE Leap {v} ships OpenSSL 3.1 at most, with no ML-KEM. Upgrade to Leap 16.0 (OpenSSL 3.5, OpenSSH 10) with openSUSE's migration tool; third-party repositories must be switched by hand."),
                "sudo zypper refresh && sudo zypper dup\nsudo zypper in opensuse-migration-tool\nsudo opensuse-migration-tool   # choose Leap 16.0, then reboot",
            ),
            Os::Sles(..) | Os::Leap(..) => code(
                "Install the current updates (16.x ships OpenSSL 3.5):",
                "sudo zypper refresh && sudo zypper update\nopenssl version   # 3.5.0 or newer",
            ),
            Os::Tumbleweed => code(
                "Tumbleweed is rolling and already ships OpenSSL 3.5+: bring the system up to date.",
                "sudo zypper refresh && sudo zypper dup\nopenssl version   # 3.5.0 or newer",
            ),
            Os::Arch => code(
                "Arch is rolling and ships current OpenSSL: bring the system up to date.",
                "sudo pacman -Syu\nopenssl version   # 3.5.0 or newer",
            ),
            Os::Wolfi => code(
                "Wolfi packages are rebuilt continuously and ship current OpenSSL: update, or better, pull the latest image and rebuild.",
                "apk update && apk upgrade\nopenssl version   # 3.5.0 or newer",
            ),
            Os::ContainerHost(name) => container_host_step(name),
            Os::FreeBsd(v, _) if *v < 15 => code(
                format!("FreeBSD {v}'s base OpenSSL is 3.0, with no ML-KEM; FreeBSD 15 moved the base system to OpenSSL 3.5. Upgrade (check the release's upgrade notes first). Packages from the official repository link the base OpenSSL, so `pkg install openssl` (3.5 from ports) alone doesn't change nginx or curl."),
                "sudo freebsd-update -r 15.1-RELEASE upgrade   # or the newest 15.x release\nsudo freebsd-update install   # reboot, then run it again\nsudo pkg upgrade",
            ),
            Os::FreeBsd(..) => code(
                "Install the latest patches and packages (FreeBSD 15's base OpenSSL is 3.5):",
                "sudo freebsd-update fetch install\nsudo pkg upgrade\nopenssl version   # 3.5.0 or newer",
            ),
            Os::OpenBsd(..) => code(
                "OpenBSD's LibreSSL offers X25519MLKEM768 by default from LibreSSL 4.3 (OpenBSD 8.0 ships 4.4). Upgrade to the latest release, then check:",
                "doas sysupgrade\nopenssl version   # LibreSSL 4.3.0 or newer",
            ),
            // Homebrew's servers and runtimes link Homebrew's OpenSSL, not
            // macOS's LibreSSL: upgrading it is the "system" upgrade here.
            Os::Mac => homebrew_upgrade(),
            Os::Windows => step(
                "Windows has no system OpenSSL: each program ships its own. Update the program to a release built with OpenSSL 3.5+ (Windows' own TLS, Schannel, has a row of its own).",
            ),
            Os::Remote => step(format!(
                "Upgrade the server's TLS library: OpenSSL 3.5+ (e.g. Ubuntu 26.04, Debian 13, RHEL 10), {}, JDK 25.0.5+ or 27+, or rustls with aws-lc-rs.",
                crate::version_table::GO_ADVICE
            )),
            other => step(format!(
                "Upgrade {} to a release that ships OpenSSL 3.5 or newer. Check what it has with `openssl version`.",
                match other {
                    Os::Other(name) => name.clone(),
                    _ => "this system".into(),
                }
            )),
        }
    }
}

/// "14.3-RELEASE-p2" → (14, 3); "2023" → (2023, 0); "" → (0, 0).
fn major_minor(v: &str) -> (u32, u32) {
    let mut parts = v.split('.').map(|p| {
        p.chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse::<u32>()
            .unwrap_or(0)
    });
    (parts.next().unwrap_or(0), parts.next().unwrap_or(0))
}

/// Bottlerocket, Flatcar, Talos: an immutable OS for running containers.
/// No package manager to suggest, and the host isn't where TLS terminates.
fn container_host_step(name: &str) -> Step {
    code(
        format!("{name} is a container OS: it has no package manager, and the host isn't where TLS terminates. The workloads are: scan them. Keep {name} itself current with its own updater (it replaces the whole OS image)."),
        "pq-doctor docker --fix   # the containers on this node\npq-doctor k8s --fix      # or the whole cluster, from where kubectl works",
    )
}

/// EL9 and Amazon Linux 2023: OpenSSL 3.5 (and OpenSSH 9.9) with a DEFAULT
/// crypto policy that leaves ML-KEM out of TLS and SSH alike.
fn policy_drops_mlkem(os: &Os) -> bool {
    match os {
        Os::RhelLike(9) => true,
        Os::AmazonLinux(v) => *v >= 2023,
        Os::Container(inner) => policy_drops_mlkem(inner),
        _ => false,
    }
}

/// Adding the PQ module fixes the OpenSSL groups and sshd's KexAlgorithms at
/// once (checked on Amazon Linux 2023 in e2e). The same step in every remedy
/// it fixes, so those rows become one action.
fn pq_module_step() -> Step {
    code(
        "Add the PQ module to the system crypto policy (EL9 and Amazon Linux 2023 ship it; minimal installs need the crypto-policies-scripts package for the command):",
        "sudo update-crypto-policies --set DEFAULT:PQ",
    )
}

/// The command that re-checks this row.
pub fn probe_cmd(f: &Finding) -> String {
    let l = f.layer.as_str();
    // `svc ns/name:port` (Kubernetes) → name.ns.svc:port, from inside the cluster.
    if let Some(rest) = l.strip_prefix("svc ") {
        if let Some((ns, name_port)) = rest.split_once('/') {
            if let Some((name, port)) = name_port.rsplit_once(':') {
                return format!(
                    "pq-doctor probe {name}.{ns}.svc:{port}   # from inside the cluster"
                );
            }
        }
    }
    if let Some(rest) = l.strip_prefix("ingress ") {
        if let Some(host) = rest.split_whitespace().nth(1) {
            return format!("pq-doctor probe {host}");
        }
    }
    // `<kind> host:port` from `probe`: give the scheme back so the check
    // runs the same protocol (needed for ports the number alone can't tell).
    if let Some((kind, rest)) = l.split_once(' ') {
        if kind == "tls" {
            return format!("pq-doctor probe {rest}");
        }
        if !rest.contains(' ') && crate::target::scheme_kind(kind).is_some() {
            return format!("pq-doctor probe {kind}://{rest}");
        }
    }
    if l.contains(' ') && l.contains(':') && !l.contains('(') {
        if let Some(target) = l.split_whitespace().nth(1) {
            return format!("pq-doctor probe {target}");
        }
    }
    "pq-doctor scan".into()
}

fn lib_in(detail: &str) -> Option<TlsLib> {
    version::tls_lib(detail)
}

fn lib_is_modern(detail: &str) -> bool {
    lib_in(detail).and_then(|l| l.pq_by_default()) == Some(true)
}

const PQ_GROUPS: &str = "X25519MLKEM768:X25519:prime256v1:secp384r1";

// Steps that several remedies share. Being the same `Step`, they print once
// in the plan, and rows whose fix starts with one become a single action.

/// macOS: Homebrew's OpenSSL and the formulae that link it.
fn homebrew_upgrade() -> Step {
    code(
        "Upgrade Homebrew's OpenSSL and the formulae that link it (Homebrew's curl, nginx, httpd, PostgreSQL, PHP, Ruby and Python use it, not macOS's LibreSSL):",
        "brew update && brew upgrade openssl curl php ruby python",
    )
}

/// macOS: Homebrew's OpenSSL, curl and git first on PATH. Fixes the system
/// openssl, curl, git over HTTPS and nvm downloads rows at once.
fn mac_homebrew_tools() -> Step {
    code(
        "Install Homebrew's OpenSSL, curl and git (macOS's own use LibreSSL, which has no ML-KEM):",
        "brew install openssl curl git\necho 'export PATH=\"$(brew --prefix openssl)/bin:$(brew --prefix curl)/bin:$(brew --prefix)/bin:$PATH\"' >> ~/.zshrc\nexec zsh   # or open a new terminal",
    )
}

fn node_lts_step() -> Step {
    code(
        format!(
            "Install a current Node.js LTS ({} bundles OpenSSL 3.5; with nvm, or from nodejs.org or NodeSource) and make it the default:",
            crate::version_table::NODE_ADVICE
        ),
        format!(
            "nvm install {} && nvm alias default {}",
            crate::version_table::NODE_MIN_LINE,
            crate::version_table::NODE_MIN_LINE
        ),
    )
}

fn python_install_step(os: &Os) -> Step {
    code(
        if is_mac(os) {
            "Use a Python that bundles OpenSSL 3.5 (python.org builds 3.14.6+, or uv; not macOS's /usr/bin/python3, which uses LibreSSL):"
        } else {
            "Use a Python that bundles OpenSSL 3.5 (python.org builds 3.14.6+, or uv):"
        },
        "uv python install 3.14",
    )
}

fn python_venv_step() -> Step {
    step("Remove old interpreters you don't need (pyenv uninstall, uv python uninstall) and recreate virtualenvs on the new one.")
}

fn ruby_build_step() -> Step {
    code(
        "Build a current Ruby against a current OpenSSL:",
        "brew install openssl\nRUBY_CONFIGURE_OPTS=\"--with-openssl-dir=$(brew --prefix openssl)\" rbenv install 3.4.7\nrbenv global 3.4.7",
    )
}

/// macOS gets `brew services` and Homebrew paths. Everything else that isn't
/// Windows gets the Linux commands: remote targets are usually Linux too.
fn is_mac(os: &Os) -> bool {
    matches!(os, Os::Mac)
}

/// Restart or reload a service the way this OS runs it: `brew services` on
/// macOS, the Windows service on Windows, rc on the BSDs, systemd elsewhere.
fn service_cmd(os: &Os, verb: &str, unit: &str, formula: &str, windows: &str) -> String {
    match os {
        Os::Mac => format!("brew services restart {formula}"),
        Os::Windows if !windows.is_empty() => windows.to_string(),
        Os::FreeBsd(..) => format!("sudo service {formula} {verb}"),
        Os::OpenBsd(..) => format!("doas rcctl {verb} {formula}"),
        _ => format!("sudo systemctl {verb} {unit}"),
    }
}

/// Where Homebrew (Apple silicon) or Linux keep config files, for literal
/// paths inside config files, where `$(brew --prefix)` isn't expanded.
fn etc_dir(os: &Os) -> &'static str {
    if is_mac(os) {
        "/opt/homebrew/etc"
    } else {
        "/etc"
    }
}

/// On macOS, a note for paths under /opt/homebrew.
fn intel_note(os: &Os) -> &'static str {
    if is_mac(os) {
        " (Intel Macs: /usr/local/etc instead of /opt/homebrew/etc)"
    } else {
        ""
    }
}

/// `sudo ` where config and services belong to root (not Homebrew's, not
/// Windows'); `doas ` on OpenBSD, which has no sudo in base.
fn sudo(os: &Os) -> &'static str {
    match os {
        Os::Mac | Os::Windows => "",
        Os::OpenBsd(..) => "doas ",
        _ => "sudo ",
    }
}

fn nginx_bin(os: &Os) -> &'static str {
    match os {
        Os::Mac | Os::Windows => "nginx",
        Os::OpenBsd(..) => "doas nginx",
        _ => "sudo nginx",
    }
}

/// Test nginx's config, then reload it, the way this OS runs it.
fn nginx_reload(os: &Os) -> &'static str {
    match os {
        Os::Mac => "nginx -t && brew services restart nginx",
        Os::Windows => "nginx -t && nginx -s reload",
        Os::FreeBsd(..) => "sudo nginx -t && sudo service nginx reload",
        Os::OpenBsd(..) => "doas nginx -t && doas rcctl reload nginx",
        _ => "sudo nginx -t && sudo systemctl reload nginx",
    }
}

fn apache_dirs(os: &Os) -> &'static str {
    match os {
        Os::Mac => "\"$(brew --prefix)/etc/httpd\"",
        Os::Windows => "\"C:/Apache24/conf\"",
        Os::FreeBsd(..) => "/usr/local/etc/apache24",
        _ => "/etc/apache2 /etc/httpd",
    }
}

/// Check Apache's config, then reload it, the way this OS runs it.
fn apache_reload(os: &Os) -> &'static str {
    match os {
        Os::Ubuntu(..) | Os::Debian(_) => {
            "sudo apache2ctl configtest && sudo systemctl reload apache2"
        }
        Os::RhelLike(_) | Os::Fedora(_) | Os::AmazonLinux(_) | Os::Arch => {
            "sudo apachectl configtest && sudo systemctl reload httpd"
        }
        Os::Sles(..) | Os::Leap(..) | Os::Tumbleweed => {
            "sudo apachectl configtest && sudo systemctl reload apache2"
        }
        Os::FreeBsd(..) => "sudo apachectl configtest && sudo service apache24 reload",
        Os::Mac => "apachectl configtest && brew services restart httpd",
        Os::Windows => "httpd -t && httpd -k restart",
        Os::Other(name) if name.contains("Debian") || name.contains("Ubuntu") => {
            "sudo apache2ctl configtest && sudo systemctl reload apache2"
        }
        _ => "sudo apachectl configtest && sudo apachectl graceful",
    }
}

/// The remedy for one finding, or `None` when it needs none.
pub fn remedy(f: &Finding, os: &Os) -> Option<Remedy> {
    if matches!(f.status, Status::Pq | Status::Info) {
        return None;
    }
    let d = f.detail.as_str();
    if unreachable(f) {
        let lower = d.to_ascii_lowercase();
        let fallback_reason = if lower.contains("resolving") || lower.contains("failed to lookup") {
            "dns"
        } else if lower.contains("connection refused") || lower.contains("actively refused") {
            "refused"
        } else if lower.contains("timed out") || lower.contains("no reply within") {
            "timeout"
        } else if lower.contains("not with tls") || lower.contains("no tls handshake") {
            "not_tls"
        } else if lower.contains("reset") {
            "reset"
        } else if lower.contains("closed") {
            "closed"
        } else if lower.contains("server sent ") || lower.contains("handshake_failure") {
            "tls_alert"
        } else {
            "other"
        };
        let reason = f.failure_reason.as_deref().unwrap_or(fallback_reason);
        let what = f.failure_text.as_deref().unwrap_or_else(|| match reason {
            "dns" => "DNS lookup failed",
            "refused" => "connection refused",
            "timeout" => "timed out",
            "not_tls" => "not a TLS service",
            "closed" => "connection closed before any TLS reply",
            "reset" => "connection reset before any TLS reply",
            _ => f.display_detail(),
        });
        let cmd = probe_cmd(f);
        return Some(match reason {
            "dns" => Remedy {
                summary: format!("{what}: there's no verdict yet."),
                steps: vec![
                    step("Check the hostname: fix the spelling or DNS record, then probe it again."),
                    step("Run pq-doctor from somewhere that resolves the name (split-horizon DNS and private zones often differ)."),
                ],
                verify: Some(cmd),
            },
            "refused" => Remedy {
                summary: format!("{what}: there's no verdict yet."),
                steps: vec![
                    step("Check the port is open: the host answered TCP with a refusal, so nothing is listening there (or a firewall rejected it)."),
                    step("Run pq-doctor from somewhere that can reach it (firewalls, security groups and Kubernetes NetworkPolicies often block the probe)."),
                ],
                verify: Some(cmd),
            },
            "timeout" => Remedy {
                summary: format!("{what}: there's no verdict yet."),
                steps: vec![
                    step("Check firewalls, security groups and Kubernetes NetworkPolicies; test from the network where the real clients run."),
                    step("Raise --timeout if the service is slow (for example `--timeout 15`), then run pq-doctor again."),
                ],
                verify: Some(format!("{cmd} --timeout 15")),
            },
            "not_tls" => Remedy {
                summary: "The port answered, but not with TLS, so there's no verdict yet.".into(),
                steps: vec![
                    step("Check the port, or use the right scheme (for example STARTTLS services need their own probe)."),
                    step("Confirm the service is configured to terminate TLS on this port, then probe it again."),
                ],
                verify: Some(cmd),
            },
            "closed" | "reset" => Remedy {
                summary: format!("{what}: there's no verdict yet."),
                steps: vec![
                    step("Check the host and port, and whether a proxy, load balancer or firewall closes the TLS handshake."),
                    step("Run pq-doctor from somewhere that can reach a TLS endpoint on this port."),
                ],
                verify: Some(cmd),
            },
            "tls_alert" => Remedy {
                summary: format!("{what}: there's no verdict yet."),
                steps: vec![
                    step("Check the endpoint's TLS configuration and protocol versions; a TLS alert is evidence the peer answered TLS, but not a PQ verdict."),
                    step("Run pq-doctor again after fixing the endpoint's TLS setup."),
                ],
                verify: Some(cmd),
            },
            _ => Remedy {
                summary: format!("{what}: there's no verdict yet."),
                steps: vec![
                    step("Check the host and port are right and that the service accepts TLS connections."),
                    step("Run pq-doctor from somewhere that can reach it (firewalls, security groups and Kubernetes NetworkPolicies often block the probe)."),
                ],
                verify: Some(cmd),
            },
        });
    }

    // Orchestrator rows keep their remedies next to their checks.
    if let Some(r) = crate::ecs::remedy(f)
        .or_else(|| crate::mesh::remedy(f))
        .or_else(|| crate::cloud::remedy(f))
        .or_else(|| crate::vpn::remedy(f))
    {
        return Some(r);
    }

    let check = f.check.as_str();
    let r = match check {
        "tls-signature" => {
            let endpoint = f
                .evidence
                .as_ref()
                .and_then(|e| e.endpoint.as_deref())
                .map(str::to_string)
                .unwrap_or_else(|| f.layer.clone());
            Remedy {
                summary: "This endpoint presents a classical certificate key, certificate signature or TLS handshake signature.".into(),
                steps: vec![
                    step("Issue certificates with ML-DSA/SLH-DSA keys and have the CA sign them with a PQ signature algorithm; a PQ leaf key signed classically is only partly ready."),
                    step("Enable PQ signature schemes in the TLS stack (for example OpenSSL 3.5+ with ML-DSA, rustls with the aws-lc-rs ML-DSA provider, or a PQ-capable TLS library) while keeping classical schemes for clients that cannot verify them yet."),
                    step("Confirm the live handshake again; certificate chains and trust validation are not checked by this command."),
                ],
                verify: Some(format!("pq-doctor signatures {endpoint}")),
            }
        }
        "ssh-host-key" => {
            let endpoint = f
                .evidence
                .as_ref()
                .and_then(|e| e.endpoint.as_deref())
                .map(str::to_string)
                .unwrap_or_else(|| f.layer.clone());
            Remedy {
                summary: "This SSH server offers classical host-key algorithms only, or mixes them with post-quantum ones.".into(),
                steps: vec![
                    step("Generate a post-quantum SSH host key with an algorithm supported by both the server and its clients (for example ssh-mldsa* or xmss* when available), configure HostKey and HostKeyAlgorithms, and reload sshd."),
                    step("During migration, keep a classical host key only for clients that cannot verify PQ host keys; a server offering both is partly ready because the client's preference decides."),
                    step("Re-run `pq-doctor signatures` on the SSH endpoint; key exchange is graded separately by `pq-doctor probe`."),
                ],
                verify: Some(format!("pq-doctor signatures {endpoint}")),
            }
        }
        "blockchain-key" => Remedy {
            summary: "This blockchain public key uses a classical signature algorithm.".into(),
            steps: vec![
                step("Use a product or wallet that supports a post-quantum transaction signature scheme (for example ML-DSA, SLH-DSA, XMSS, Falcon or SPHINCS+); a classical key cannot be upgraded in place."),
                step("Plan the address, script and wallet migration before switching keys; consensus and client support decide when transactions signed with the new scheme are accepted."),
            ],
            verify: Some("pq-doctor blockchain .".into()),
        },
        "blockchain-signature" => Remedy {
            summary: "This blockchain key or signature uses a classical signature algorithm.".into(),
            steps: vec![
                step("Replace secp256k1/ECDSA or Ed25519 signing keys with a post-quantum signature scheme only where the chain, wallets and verifiers already support it."),
                step("Keep classical signatures where consensus still requires them and track the product's or chain's PQ roadmap; do not assume a held asset is protected by a PQ signature before migration is supported."),
            ],
            verify: Some("pq-doctor blockchain .".into()),
        },
        "x509-cert" => Remedy {
            summary: "This certificate file uses a classical public key or certificate signature.".into(),
            steps: vec![
                step("Reissue the certificate with an ML-DSA/SLH-DSA public key and a CA that signs with a PQ signature algorithm; both the key and the certificate signature count."),
                step("Replace the file in its trust store or service configuration and confirm with `pq-doctor keys`."),
            ],
            verify: Some("pq-doctor keys .".into()),
        },
        "ssh-key" => Remedy {
            summary: "This SSH public key is a classical key type.".into(),
            steps: vec![
                step("Replace it with a post-quantum SSH key type where your client and server support one (for example ssh-mldsa* or slh-dsa*); OpenSSH classical keys such as ssh-ed25519 and rsa-sha2 remain classical."),
                step("Update authorized_keys/known_hosts or the deployment configuration and re-run `pq-doctor keys`."),
            ],
            verify: Some("pq-doctor keys .".into()),
        },
        "schannel" | "rdp" => Remedy {
            summary: if check == "rdp" {
                "Remote Desktop's TLS is Windows Schannel, which keeps ML-KEM off by default.".into()
            } else {
                "Windows' own TLS (Schannel: IIS, RDP, .NET, PowerShell, curl.exe) keeps ML-KEM off by default.".into()
            },
            steps: if d.contains("needs an update") {
                vec![
                    step("Install the update that adds it: Windows 11 24H2/25H2 KB5089573 or later (build 26100.8514+), Windows Server 2025 KB5099536 or later. Microsoft still calls it a preview feature."),
                    step("Then run pq-doctor again: it will say how to enable it on this machine."),
                ]
            } else if d.contains("Group Policy") {
                vec![
                    step("A Group Policy sets this machine's curve list, so Enable-TlsEccCurve has no effect. Change the policy: Computer Configuration > Administrative Templates > Network > SSL Configuration Settings > ECC Curve Order, with x25519_mlkem768 first (domain-joined machines: in the GPO that applies)."),
                    code(
                        "On a standalone machine you can set the policy value directly, from an elevated prompt (takes effect for new connections; no reboot needed):",
                        "reg add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Cryptography\\Configuration\\SSL\\00010002\" /v EccCurves /t REG_MULTI_SZ /d \"x25519_mlkem768\\0curve25519\\0NistP256\\0NistP384\" /f",
                    ),
                    step("Restart services that use TLS (IIS: `iisreset`)."),
                ]
            } else {
                vec![
                    code(
                        "Enable it, first in the list, from an elevated PowerShell:",
                        "Enable-TlsEccCurve -Name \"X25519_MLKEM768\" -Position 0",
                    ),
                    step("If Get-TlsEccCurve doesn't show it afterwards, a Group Policy (ECC Curve Order) is overriding it: change the policy instead."),
                    step("Restart services that use TLS (IIS: `iisreset`)."),
                ]
            },
            verify: Some("Get-TlsEccCurve\npq-doctor".into()),
        },

        "inside-outside" => Remedy {
            summary: "Clients don't reach this box directly: something in front re-terminates TLS, and that leg has to be PQ too.".into(),
            steps: vec![
                step("Find what's in front: `dig +short <domain>` and the response headers (`curl -sI https://<domain>`) usually show the CDN or load balancer."),
                step("Cloudflare: PQ to visitors and to origins is on by default; check the zone isn't on a legacy TLS setting. AWS ALB/NLB/CloudFront: choose a TLS security policy with ML-KEM. Nginx/HAProxy/Envoy as a reverse proxy: run `pq-doctor` on that machine too."),
                step("If the edge is PQ but this box isn't, the edge-to-origin leg is classical: fix this box (see its HTTPS row)."),
            ],
            verify: Some("pq-doctor scan --domain <domain>".into()),
        },

        "crypto-policy" => Remedy {
            summary: "The system crypto policy removes ML-KEM from the groups every OpenSSL program offers, so the box is classical even with OpenSSL 3.5.".into(),
            steps: vec![
                code("See the policy and its modules:", "update-crypto-policies --show\nls /usr/share/crypto-policies/policies/modules/"),
                pq_module_step(),
                step("If the policy has NO-PQ in it (e.g. DEFAULT:NO-PQ), set it back without that module. On EL10 and SLES/openSUSE Leap 16, DEFAULT already includes ML-KEM."),
                code("Restart services so they reload the policy (or reboot):", "sudo systemctl restart nginx php-fpm sshd"),
            ],
            verify: Some("update-crypto-policies --show\npq-doctor".into()),
        },

        "versions-node" | "versions-python" | "versions-ruby" | "versions-php" | "versions-java" => {
            let (what, steps) = match check {
                "versions-node" => ("Node.js", vec![
                    node_lts_step(),
                    code("Remove versions you no longer need (each one listed as classical):", "nvm ls\nnvm uninstall <version>"),
                    step("Projects pinned to an old Node in .nvmrc or engines stay classical until they move up."),
                ]),
                "versions-python" => ("Python", vec![
                    python_install_step(os),
                    python_venv_step(),
                ]),
                "versions-ruby" => ("Ruby", vec![
                    ruby_build_step(),
                    step("Rubies built against OpenSSL 1.1.1 (e.g. 2.7) are end-of-life twice over: remove them (`rbenv uninstall <version>`)."),
                ]),
                "versions-java" => {
                    // The row's own detail only counts runtimes; the settings
                    // (named groups, providers) are on its items.
                    let items = f
                        .items
                        .iter()
                        .map(|i| i.detail.as_str())
                        .collect::<Vec<_>>()
                        .join("; ");
                    let text = format!("{d}; {items}");
                    let mut steps = Vec::new();
                    if text.contains("could not be read") || text.contains("environment not read") {
                        steps.push(step("A runtime's settings could not be read. Run the scan with sudo, or fix the file's permissions, then look again: pq-doctor reports it as unknown rather than guessing."));
                    }
                    if text.contains("jdk.tls.namedGroups") {
                        steps.push(code(
                            "A jdk.tls.namedGroups setting leaves ML-KEM out. In a runtime's conf/security/java.security, put the hybrid first:",
                            "jdk.tls.namedGroups = X25519MLKEM768, X25519, secp256r1, secp384r1",
                        ));
                        steps.push(step("For a running service, the setting may instead be on its command line: remove `-Djdk.tls.namedGroups=...`, or include X25519MLKEM768 first. A `-Djava.security.properties` file can override it too."));
                    }
                    if text.contains("disabledAlgorithms") || text.contains("excludes TLS 1.3") {
                        steps.push(code(
                            "A JDK setting disables ML-KEM or TLS 1.3. Remove X25519MLKEM768/TLSv1.3 from the disabled list, or allow TLS 1.3 in the protocol lists:",
                            "jdk.tls.disabledAlgorithms = ...   # without X25519MLKEM768 or TLSv1.3\njdk.tls.server.protocols = TLSv1.3,TLSv1.2",
                        ));
                        steps.push(step("The same keys can be -D system properties, @argfiles or JVM environment variables; a -D wins over java.security."));
                    }
                    steps.push(code(format!("Install {} (ML-KEM on by default from those versions in the index table) and make it the default:", crate::version_table::JAVA_ADVICE), "sdk install java 25-tem   # or: brew install openjdk"));
                    steps.push(step(format!("Before {}, JSSE has no ML-KEM in the index table. Bouncy Castle's JSSE provider adds it if you can't move up yet.", crate::version_table::JAVA_ADVICE)));
                    if provider_unknown(&text) {
                        steps.push(step("A third-party provider is ahead of SunJSSE (or on the classpath). pq-doctor can't tell what it offers: check its version and ML-KEM support, or move SunJSSE back to the front."));
                    }
                    steps.push(step("Remove JDKs you no longer need; build tools (Gradle toolchains, Maven toolchains.xml) may still point at them."));
                    ("Java", steps)
                }
                _ => ("PHP", vec![
                    code("Upgrade, and remove PHP versions you no longer use:", "brew upgrade php\nbrew uninstall php@<old>"),
                ]),
            };
            Remedy {
                summary: format!("Some installed {what} versions use a TLS library without ML-KEM. Any project or script that runs on them makes classical connections."),
                steps,
                verify: Some("pq-doctor scan   # the versions row".into()),
            }
        }

        "go-cli" if f.detail.contains("GODEBUG=tlsmlkem=0") => Remedy {
            summary: "GODEBUG=tlsmlkem=0 turns off ML-KEM in every Go program started from this environment.".into(),
            steps: vec![
                code("Find where it's set and remove `tlsmlkem=0`:", "echo \"$GODEBUG\"\ngrep -rn tlsmlkem ~/.zshrc ~/.bashrc ~/.profile /etc/environment 2>/dev/null"),
            ],
            verify: Some("pq-doctor scan   # the Go CLI rows".into()),
        },

        "go-cli" if f.detail.contains("refuses PQ groups") => Remedy {
            summary: "gh offers ML-KEM, but the server it talks to doesn't accept it yet, so there's nothing to change on this machine.".into(),
            steps: vec![
                step("github.com's HTTPS (api.github.com) doesn't negotiate PQ groups yet; GitHub has to enable it. Git over SSH to github.com is already post-quantum (mlkem768x25519-sha256), so prefer SSH remotes for git traffic."),
                step("For GitHub Enterprise Server, the instance's TLS decides: ask its administrators to upgrade, or check it with `pq-doctor probe <your-ghes-host>`."),
            ],
            verify: Some("pq-doctor probe api.github.com".into()),
        },

        "go-cli" => {
            let tool = f.layer.split_whitespace().next().unwrap_or("the tool");
            Remedy {
                summary: format!("{tool} was built with a Go release before {}, which has no ML-KEM.", crate::version_table::GO_MIN_LINE),
                steps: vec![
                    code("Update it (whichever way you installed it):", format!("brew upgrade {tool}   # or your package manager, or the latest release binary")),
                    step(format!("Any release built with {} offers X25519MLKEM768 by default.", crate::version_table::GO_ADVICE)),
                ],
                verify: Some("pq-doctor scan   # the Go CLI rows".into()),
            }
        }

        "browser" if f.layer.starts_with("Safari") => Remedy {
            summary: "Safari uses Apple's system TLS, which offers X25519MLKEM768 only from macOS 26 (iOS, iPadOS and visionOS 26 likewise). Updating Safari alone doesn't change it.".into(),
            steps: vec![step("Update macOS to 26 or newer: System Settings → General → Software Update.")],
            verify: Some("pq-doctor scan   # the Safari row".into()),
        },

        "browser" => Remedy {
            summary: "This browser version doesn't offer post-quantum key exchange by default.".into(),
            steps: vec![step("Update it: Chrome, Edge, Brave and other Chromium browsers 131+ and Firefox 132+ use X25519MLKEM768 by default (Firefox over HTTP/3 from 135). Managed browsers: check the policy doesn't disable it (Chrome's PostQuantumKeyAgreementEnabled).")],
            verify: Some("pq-doctor scan".into()),
        },

        "macos-tls" => Remedy {
            summary: "Before macOS 26, Apple's system TLS (URLSession, Network.framework, Safari) has no ML-KEM.".into(),
            steps: vec![step("Update to macOS 26 or newer: System Settings → General → Software Update.")],
            verify: Some("sw_vers -productVersion".into()),
        },

        "ssh-keys" => Remedy {
            summary: "SSH keys are authentication, not key exchange. Your sessions are already protected by the post-quantum key exchange, and OpenSSH has no post-quantum keys yet. NIST deprecates RSA and elliptic curves after 2030.".into(),
            steps: vec![
                code("Replace RSA keys with Ed25519 (smaller and faster; still classical, so this isn't a PQ fix):", "ssh-keygen -t ed25519 -C \"$(whoami)@$(hostname)\""),
                step("Watch for post-quantum signature keys in OpenSSH (ML-DSA) and switch when they ship."),
            ],
            verify: None,
        },

        "vpn" => Remedy {
            summary: "VPN tunnels protect everything inside them, so their key exchange matters as much as TLS.".into(),
            steps: vec![
                step("WireGuard: add a pre-shared key distributed over a PQ channel (e.g. Rosenpass), or use a VPN with PQ key exchange."),
                step("Commercial VPN clients: check the vendor's post-quantum setting and turn it on (Mullvad: quantum-resistant tunnel; Cloudflare WARP: on by default)."),
            ],
            verify: None,
        },

        "docker-hint" => Remedy {
            summary: "Each container has its own TLS library, often older than the host's.".into(),
            steps: vec![code("Audit them from the host:", "pq-doctor docker --fix")],
            verify: None,
        },

        "homebrew-openssl" => {
            let config_problem = openssl_config_problem(f.detail.as_str());
            let unreadable = f.detail.contains("could not be read");
            let mut steps = Vec::new();
            if unreadable {
                steps.push(step("pq-doctor could not read Homebrew's OpenSSL config. Run the scan with the permissions it needs (sudo), or fix the file's permissions, then look again."));
            }
            if config_problem {
                steps.push(openssl_config_step());
            }
            if !unreadable || config_problem {
                steps.push(homebrew_upgrade());
            }
            Remedy {
                summary: if config_problem {
                    "Homebrew's OpenSSL config removes ML-KEM, so Homebrew builds of curl, PHP, Ruby and Python stay classical even on 3.5.".into()
                } else if unreadable {
                    "pq-doctor could not read Homebrew's OpenSSL config, so it can't confirm ML-KEM support.".into()
                } else {
                    "Homebrew's OpenSSL is older than 3.5, so Homebrew builds of curl, PHP, Ruby and Python stay classical.".into()
                },
                steps,
                verify: Some("$(brew --prefix openssl)/bin/openssl version   # 3.5.0 or newer".into()),
            }
        },

        "system-openssl" if f.status == Status::Partial => Remedy {
            summary: "This OpenSSL knows ML-KEM but doesn't offer it unless configured (versions before 3.5, or a provider like oqsprovider).".into(),
            steps: vec![
                os.openssl_upgrade(),
                code(
                    "Or, until you can upgrade, offer it in openssl.cnf (system_default section):",
                    "[system_default_sect]\nGroups = X25519MLKEM768:X25519:P-256:P-384",
                ),
            ],
            verify: Some("openssl version   # 3.5.0 or newer\npq-doctor".into()),
        },

        "system-openssl" if matches!(os, Os::Mac) && f.detail.contains("LibreSSL") => Remedy {
            summary: "macOS's built-in openssl is LibreSSL without ML-KEM. Your servers matter more than this Mac, but local tools that use it (system curl, Python, Ruby) are classical.".into(),
            steps: vec![
                mac_homebrew_tools(),
                step("Leave /usr/bin/openssl alone: macOS needs it, and it can't be upgraded."),
            ],
            verify: Some("openssl version   # should now say OpenSSL 3.5+\npq-doctor".into()),
        },

        "system-openssl" => {
            let config_problem = openssl_config_problem(f.detail.as_str());
            let unreadable = f.detail.contains("could not be read");
            let missing = f.detail.contains("no OpenSSL config found")
                || f.detail.contains("statically linked, so its config");
            let mut steps = Vec::new();
            if unreadable {
                steps.push(step("pq-doctor could not read the OpenSSL config. Run the scan with the permissions it needs (sudo), or fix the file's permissions, then look again."));
            }
            if missing {
                steps.push(step("pq-doctor could not find the config for this library. Set OPENSSL_CONF for the service, or point the scan at the library's OPENSSLDIR, then look again."));
            }
            if config_problem {
                steps.push(openssl_config_step());
                steps.push(step("For one service, change its OPENSSL_CONF/OPENSSL_CONF_INCLUDE instead, then restart it."));
            }
            if !missing && (!unreadable || config_problem) {
                steps.push(os.openssl_upgrade());
                steps.push(step(
                    "Restart services after the upgrade so they load the new library.",
                ));
            }
            Remedy {
                summary: if config_problem {
                    "An OpenSSL config line removes ML-KEM, so everything that links the system library (nginx, curl, PHP, Postfix, ...) is classical even on 3.5.".into()
                } else if f.status == Status::Unknown {
                    if unreadable {
                        "pq-doctor could not read the OpenSSL config, so it can't confirm ML-KEM support for everything that links this library (nginx, curl, PHP, Postfix, ...).".into()
                    } else if missing {
                        "pq-doctor could not find this OpenSSL library's config, so it can't confirm ML-KEM support for the services that load it.".into()
                    } else {
                        "pq-doctor can't confirm ML-KEM support from this library's version, and everything that links it (nginx, curl, PHP, Postfix, ...) depends on it.".into()
                    }
                } else {
                    "The system TLS library has no ML-KEM, so everything that links it (nginx, curl, PHP, Postfix, ...) is classical.".into()
                },
                steps,
                verify: Some("openssl version   # 3.5.0 or newer\nopenssl list -kem-algorithms | grep -i mlkem".into()),
            }
        },

        "nginx" if d.contains("pins classical") => Remedy {
            summary: "An `ssl_ecdh_curve` line restricts nginx to classical groups.".into(),
            steps: vec![
                code("Find the line(s):", format!("{} -T 2>/dev/null | grep -n ssl_ecdh_curve", nginx_bin(os))),
                code(
                    "Put a PQ hybrid first, keeping classical groups for old clients (or delete the line to use OpenSSL's defaults):",
                    format!("ssl_ecdh_curve {PQ_GROUPS};"),
                ),
                code("Test and reload:", nginx_reload(os)),
            ],
            verify: Some("pq-doctor scan   # nginx config and HTTPS rows".into()),
        },
        "nginx" => Remedy {
            summary: "nginx is linked against a TLS library without ML-KEM.".into(),
            steps: vec![
                os.openssl_upgrade(),
                step("nginx links the system OpenSSL dynamically. After the OS upgrade, `nginx -V` should say OpenSSL 3.5+. If you use a vendor or custom build (OpenResty, nginx Plus, a static build), rebuild or update it against OpenSSL 3.5."),
                code(
                    "Restart nginx so it loads the new library:",
                    service_cmd(os, "restart", "nginx", "nginx", "nginx -s stop; start nginx"),
                ),
            ],
            verify: Some("nginx -V 2>&1 | grep -i openssl".into()),
        },

        "apache" => {
            let reload = apache_reload(os);
            if d.contains("pins classical") {
                Remedy {
                    summary: "An `SSLOpenSSLConfCmd Curves` (or `Groups`) line restricts Apache to classical groups.".into(),
                    steps: vec![
                        code("Find the line(s):", format!("{}grep -rin 'SSLOpenSSLConfCmd *\\(Curves\\|Groups\\)' {} 2>/dev/null", sudo(os), apache_dirs(os))),
                        code(
                            "Put a PQ hybrid first, keeping classical groups for old clients (or delete the line to use OpenSSL's defaults):",
                            format!("SSLOpenSSLConfCmd Curves {PQ_GROUPS}"),
                        ),
                        code("Test and reload:", reload),
                    ],
                    verify: Some("pq-doctor scan   # Apache config and HTTPS rows".into()),
                }
            } else if d.contains("excludes TLSv1.3") {
                Remedy {
                    summary: "Apache's protocol settings leave out TLS 1.3, and ML-KEM only exists in TLS 1.3.".into(),
                    steps: vec![
                        code("Find the line(s):", format!("{}grep -rin 'SSLProtocol\\|MaxProtocol\\|SSLOpenSSLConfCmd *Protocol' {} 2>/dev/null", sudo(os), apache_dirs(os))),
                        code("Allow TLS 1.3 (and keep TLS 1.2 for older clients):", "SSLProtocol -all +TLSv1.2 +TLSv1.3"),
                        step("Remove any `SSLOpenSSLConfCmd MaxProtocol TLSv1.2` or `SSLOpenSSLConfCmd Protocol` line that disables TLSv1.3."),
                        code("Test and reload:", reload),
                    ],
                    verify: Some("pq-doctor scan   # Apache config and HTTPS rows".into()),
                }
            } else {
                Remedy {
                    summary: "Apache's mod_ssl is linked against a TLS library without ML-KEM.".into(),
                    steps: vec![
                        os.openssl_upgrade(),
                        step("mod_ssl links the system OpenSSL dynamically (Homebrew's httpd links Homebrew's openssl@3). After the upgrade, Apache's error log shows the OpenSSL it loaded at startup; it should be 3.5+."),
                        code("Restart Apache so it loads the new library:", reload),
                    ],
                    verify: Some("openssl version   # 3.5.0 or newer\npq-doctor".into()),
                }
            }
        }

        "https-local" | "tls" | "ingress" => tls_remedy(f, os, check),

        "pcap" => pcap_remedy(f, os),

        "app" => app_remedy(f),

        "ssh-server" | "ssh" => {
            let version = version::triple_after(d, "OpenSSH_");
            let mut steps = Vec::new();
            match version {
                Some((maj, min, _)) if (maj, min) < (9, 9) => {
                    if f.check == "ssh-server" {
                        steps.push(os.openssl_upgrade());
                    }
                    steps.push(step(format!(
                        "OpenSSH {maj}.{min} is too old for ML-KEM. Upgrade the server to OpenSSH 9.9 or newer (10.x makes mlkem768x25519-sha256 the default)."
                    )));
                }
                Some(_) if f.check == "ssh-server" && policy_drops_mlkem(os) => {
                    steps.push(pq_module_step());
                    steps.push(step(
                        "On this OS the crypto policy writes sshd's `KexAlgorithms` (/etc/crypto-policies/back-ends/opensshserver.config); the PQ module adds mlkem768x25519-sha256. Restart sshd afterwards.",
                    ));
                }
                Some(_) => steps.push(code(
                    "This OpenSSH supports ML-KEM, so a `KexAlgorithms` line is excluding it. Check:",
                    format!(
                        "{s}sshd -T | grep -i kexalgorithms\n{s}grep -rn KexAlgorithms /etc/ssh/",
                        // sshd is the system's on macOS too, so sudo there.
                        s = if matches!(os, Os::OpenBsd(..)) { "doas " } else { "sudo " }
                    ),
                )),
                None => steps.push(step(
                    "This isn't OpenSSH (network gear, Dropbear, a Git host, ...). Check the vendor's release notes for mlkem768x25519-sha256 or sntrup761x25519-sha512.",
                )),
            }
            steps.push(code(
                "Make sure any `KexAlgorithms` line puts the PQ hybrids first, or remove it to use the defaults:",
                "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
            ));
            steps.push(code(
                "Test the config and reload (keep your current session open while you test a new login):",
                match os {
                    Os::Mac => "sudo sshd -t && sudo launchctl kickstart -k system/com.openssh.sshd",
                    Os::FreeBsd(..) => "sudo sshd -t && sudo service sshd reload",
                    Os::OpenBsd(..) => "doas sshd -t && doas rcctl reload sshd",
                    _ => "sudo sshd -t && sudo systemctl reload ssh || sudo systemctl reload sshd",
                },
            ));
            Remedy {
                summary: "The SSH server offers no post-quantum key exchange.".into(),
                steps,
                verify: Some(probe_cmd(f)),
            }
        }

        "ssh-client" => Remedy {
            summary: "This SSH client has no post-quantum key exchange.".into(),
            steps: vec![
                match os {
                    Os::Mac => code("Install a current OpenSSH:", "brew install openssh"),
                    _ => os.openssl_upgrade(),
                },
                step("Check ~/.ssh/config and /etc/ssh/ssh_config for `KexAlgorithms` lines that exclude mlkem768x25519-sha256."),
            ],
            verify: Some("ssh -V   # OpenSSH_9.9 or newer".into()),
        },

        "outbound-curl" if f.layer == "git over HTTPS" => Remedy {
            summary: "git's HTTPS goes through the libcurl it was built with; changing PATH for curl doesn't change it.".into(),
            steps: vec![
                match os {
                    Os::Mac => mac_homebrew_tools(),
                    _ => os.openssl_upgrade(),
                },
            ]
            .into_iter()
            .chain(is_mac(os).then(|| code(
                "Apple's git uses macOS's libcurl whatever curl is on PATH; Homebrew's git links Homebrew's curl. Make sure the shell finds Homebrew's:",
                "which git   # should be $(brew --prefix)/bin/git",
            )))
            .chain([step("Or use SSH remotes (git@host:org/repo.git): OpenSSH 10 negotiates mlkem768x25519-sha256 by default.")])
            .collect(),
            verify: Some("pq-doctor scan --online   # the git over HTTPS row".into()),
        },
        "outbound-curl" if f.layer == "nvm downloads" => Remedy {
            summary: "nvm downloads Node.js with the first curl on PATH, which here has no ML-KEM.".into(),
            steps: vec![match os {
                Os::Mac => mac_homebrew_tools(),
                _ => os.openssl_upgrade(),
            }],
            verify: Some("pq-doctor scan --online   # the nvm downloads row".into()),
        },
        c if c.starts_with("outbound-") => outbound_remedy(f, os, &c["outbound-".len()..]),

        "services" => services_remedy(f, os),

        "java" => Remedy {
            summary: "This JDK doesn't offer ML-KEM in TLS by default.".into(),
            steps: vec![
                step(format!("Upgrade to {}: X25519MLKEM768 is ready from the index table (JEP 527 backport). If you must stay on an older LTS, Bouncy Castle's JSSE provider adds ML-KEM.", crate::version_table::JAVA_ADVICE)),
                step("Check that nothing overrides the groups: the `jdk.tls.namedGroups` system property, `SSLParameters.setNamedGroups`, or a framework's TLS settings (Spring Boot `server.ssl`, Netty `SslContextBuilder`)."),
                step("Netty with netty-tcnative uses BoringSSL/OpenSSL instead of JSSE: update netty-tcnative too."),
            ],
            verify: Some("java -version && pq-doctor".into()),
        },

        "cloudflared" => Remedy {
            summary: "This cloudflared is too old to use PQ by default.".into(),
            steps: vec![
                code("Update cloudflared:", "sudo cloudflared update || sudo apt-get install --only-upgrade cloudflared"),
                step("To refuse any non-PQ connection to Cloudflare, run the tunnel with `--post-quantum`."),
            ],
            verify: Some("cloudflared --version".into()),
        },

        "tailscale" => Remedy {
            summary: "Tailscale's WireGuard tunnels aren't post-quantum yet. Nothing on your side turns it on.".into(),
            steps: vec![
                step("Keep Tailscale up to date: Tailscale has said PQ pre-shared keys are planned."),
                step("Until then, for traffic that must stay secret for years, use a PQ protocol inside the tunnel: TLS 1.3 with X25519MLKEM768, or SSH with mlkem768x25519-sha256."),
                step("For plain WireGuard, Rosenpass adds a PQ pre-shared key."),
            ],
            verify: None,
        },

        "postgres" => postgres_remedy(f, os),

        "mysql" => mysql_remedy(f, os),

        "mssql" => mssql_remedy(f, os),

        "nats" => nats_remedy(f),
        "ldap" | "ldaps" => tls_remedy(f, os, "ldap"),

        "cockroachdb" => cockroach_remedy(f),

        "yugabytedb" => yugabyte_remedy(f, os),

        "redis" => maybe_tls_remedy(f, os, "redis"),
        c if c.starts_with("maybe-tls:") => maybe_tls_remedy(f, os, &c["maybe-tls:".len()..]),

        "asterisk-sip" => {
            let mut steps = Vec::new();
            if d.contains("plaintext") {
                steps.push(code(
                    "Add a TLS transport in pjsip.conf (keep the UDP one only for trunks that can't do TLS yet):",
                    "[transport-tls]\ntype=transport\nprotocol=tls\nbind=0.0.0.0:5061\ncert_file=/etc/asterisk/keys/asterisk.crt\npriv_key_file=/etc/asterisk/keys/asterisk.key\nmethod=tlsv1_3",
                ));
                steps.push(step("Point endpoints at it (`transport=transport-tls`) and register phones with `;transport=tls`. Ask each SIP trunk provider for SIP-TLS on 5061."));
            }
            if d.contains("method=") || d.contains("pinned") {
                steps.push(code(
                    "Let TLS reach 1.3: in each TLS transport, set the method to TLS 1.3 (or remove the line to negotiate the highest):",
                    "method=tlsv1_3",
                ));
            }
            if d.contains("no ML-KEM") || d.contains("OpenSSL version unknown") {
                steps.push(os.openssl_upgrade());
                steps.push(step("Asterisk uses the system OpenSSL: after the upgrade, restart Asterisk so it loads the new library."));
            }
            steps.push(code(
                "Apply and check:",
                "asterisk -rx 'module reload res_pjsip.so'\nasterisk -rx 'pjsip show transports'",
            ));
            Remedy {
                summary: "SIP signalling carries call setup, and with SDES-SRTP the media keys too, so it has to be TLS 1.3 with ML-KEM.".into(),
                steps,
                verify: Some("pq-doctor\npq-doctor probe sips://<pbx>:5061".into()),
            }
        }

        "asterisk-media" => Remedy {
            summary: if d.contains("unencrypted") {
                "RTP without SRTP: anyone on the path can record the audio, today.".into()
            } else {
                "SRTP is on, but its keys are only as safe as the way they're agreed.".into()
            },
            steps: vec![
                code(
                    "Encrypt media on every endpoint. For phones and trunks over SIP-TLS:",
                    "media_encryption=sdes\nmedia_encryption_optimistic=no",
                ),
                step("SDES puts the SRTP keys inside the SIP message, so the media is exactly as post-quantum as SIP: fix the 'Asterisk SIP signalling' row first, on every hop (phones, SBC, trunk)."),
                step("For WebRTC endpoints use `media_encryption=dtls` (with `webrtc=yes`). DTLS-SRTP is classical in today's browsers and Asterisk; nothing to switch on yet, but it beats plaintext."),
                code("Reload:", "asterisk -rx 'module reload res_pjsip.so'"),
            ],
            verify: Some("pq-doctor scan".into()),
        },

        "freeswitch-sip" => Remedy {
            summary: "FreeSWITCH SIP needs TLS, allowed up to 1.3, on an OpenSSL with ML-KEM.".into(),
            steps: vec![
                code(
                    "In vars.xml, enable TLS and allow TLS 1.3:",
                    "<X-PRE-PROCESS cmd=\"set\" data=\"internal_ssl_enable=true\"/>\n<X-PRE-PROCESS cmd=\"set\" data=\"external_ssl_enable=true\"/>\n<X-PRE-PROCESS cmd=\"set\" data=\"sip_tls_version=tlsv1.2,tlsv1.3\"/>",
                ),
                os.openssl_upgrade(),
                code("Restart the profiles:", "fs_cli -x 'sofia profile internal restart'\nfs_cli -x 'sofia profile external restart'"),
            ],
            verify: Some("pq-doctor\npq-doctor probe sips://<pbx>:5061".into()),
        },

        "freeswitch-media" => Remedy {
            summary: "Without rtp_secure_media, calls fall back to plaintext RTP.".into(),
            steps: vec![
                code(
                    "Require SRTP on the profiles or dialplan (vars.xml or the profile):",
                    "<X-PRE-PROCESS cmd=\"set\" data=\"rtp_secure_media=mandatory:AES_CM_128_HMAC_SHA1_80\"/>",
                ),
                step("These SDES keys travel inside SIP: they're post-quantum only if every SIP hop is TLS 1.3 with ML-KEM (see 'FreeSWITCH SIP signalling')."),
            ],
            verify: Some("pq-doctor scan".into()),
        },

        "kamailio-sip" => Remedy {
            summary: "Kamailio's TLS must be on and allowed to reach 1.3, on an OpenSSL with ML-KEM.".into(),
            steps: vec![
                code(
                    "kamailio.cfg: enable TLS and listen on 5061:",
                    "#!define WITH_TLS\nenable_tls=yes\nlisten=tls:0.0.0.0:5061",
                ),
                code("tls.cfg: allow TLS 1.3 (TLSv1.2+ negotiates the highest):", "[server:default]\nmethod = TLSv1.2+"),
                os.openssl_upgrade(),
                code("Reload:", "kamcmd tls.reload"),
            ],
            verify: Some("pq-doctor\npq-doctor probe sips://<proxy>:5061".into()),
        },

        "smtp" => Remedy {
            summary: "The mail server's STARTTLS doesn't offer ML-KEM.".into(),
            steps: vec![
                os.openssl_upgrade(),
                code(
                    "Postfix: make sure the group list doesn't exclude PQ (main.cf), then reload:",
                    "tls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1 secp384r1\nsudo postfix reload",
                ),
                step("Exim: check `tls_eccurve`. Other MTAs: their TLS group or curve setting."),
                step("Remember that SMTP between servers is opportunistic: the other side needs PQ too."),
            ],
            verify: Some(probe_cmd(f)),
        },

        _ => tls_remedy(f, os, "tls"),
    };
    Some(r)
}

fn tls_remedy(f: &Finding, os: &Os, check: &str) -> Remedy {
    let d = f.detail.as_str();
    if f.status == Status::Partial {
        return Remedy {
            summary: "The server supports ML-KEM but picks a classical group when the client offers both.".into(),
            steps: vec![
                code(
                    "Put the hybrid first in the server's group list. nginx:",
                    format!("ssl_ecdh_curve {PQ_GROUPS};"),
                ),
                step("Apache: `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1`. HAProxy: `curves X25519MLKEM768:X25519:P-256` on the bind line. Envoy/Istio: `ecdh_curves` / `meshConfig.tlsDefaults.ecdhCurves`."),
            ],
            verify: Some(probe_cmd(f)),
        };
    }
    let mut steps = Vec::new();
    if check == "ingress" {
        steps.push(code(
            "ingress-nginx: set the groups in the controller ConfigMap (and use a controller image built on OpenSSL 3.5+):",
            format!("data:\n  ssl-ecdh-curve: \"{PQ_GROUPS}\""),
        ));
        steps.push(step(format!("Other controllers: Traefik is Go (PQ with {} builds). Envoy Gateway and Istio gateways: `ecdhCurves`. Cloud load balancers: pick a TLS policy with ML-KEM (e.g. AWS ELB PQ policies).", crate::version_table::GO_ADVICE)));
    } else if check == "https-local" {
        let who = match os {
            Os::Mac => "sudo lsof -nP -iTCP:443 -sTCP:LISTEN",
            Os::Windows => {
                "Get-NetTCPConnection -LocalPort 443 -State Listen | Select-Object OwningProcess"
            }
            _ => "sudo ss -ltnp 'sport = :443'",
        };
        steps.push(code(
            "Find what serves port 443 and whether it pins groups:",
            format!(
                "{who}\n{} -T 2>/dev/null | grep -n ssl_ecdh_curve",
                nginx_bin(os)
            ),
        ));
        if policy_drops_mlkem(os) {
            // OpenSSL itself is 3.5 on current EL9 and AL2023; an older one
            // gets its upgrade from the System OpenSSL row.
            steps.push(pq_module_step());
        } else {
            steps.push(os.openssl_upgrade());
        }
        steps.push(code(
            "If it's nginx, make sure the groups include a PQ hybrid:",
            format!("ssl_ecdh_curve {PQ_GROUPS};"),
        ));
    } else {
        steps.push(step(format!(
            "Use a TLS stack that offers ML-KEM: {}, {}, {}, rustls with aws-lc-rs, or a current BoringSSL/AWS-LC build.",
            crate::version_table::OPENSSL_ADVICE,
            crate::version_table::GO_ADVICE,
            crate::version_table::JAVA_ADVICE
        )));
        steps.push(step(format!(
            "Then remove pinned group lists (nginx `ssl_ecdh_curve`, Apache `SSLOpenSSLConfCmd Groups`, HAProxy `curves`, Java `jdk.tls.namedGroups`) or put {} first.",
            "X25519MLKEM768"
        )));
        if d.contains("does not speak TLS 1.3") {
            steps.insert(0, step("This server doesn't speak TLS 1.3, which every PQ group requires. Enable TLS 1.3 first."));
        }
        steps.push(step("If it's a service you don't run (a SaaS API, a payment gateway, a SIP trunk), ask the provider for their PQ TLS timeline."));
    }
    Remedy {
        summary: "This TLS endpoint only negotiates classical key exchange.".into(),
        steps,
        verify: Some(probe_cmd(f)),
    }
}

/// A row from a packet capture. Who has to change depends on which side
/// wasn't ready: the server (it chose classical although the client offered
/// ML-KEM) or the client (it offered only classical groups). A row can hold
/// both kinds of connection.
fn pcap_remedy(f: &Finding, os: &Os) -> Remedy {
    let ssh = f.layer.starts_with("ssh ");
    if f.status == Status::Unknown {
        return Remedy {
            summary: "The capture doesn't show this connection's handshake, so there's no verdict.".into(),
            steps: vec![
                step("Start the capture before the device connects: start tcpdump, then restart the app, toggle Wi-Fi or reboot the device so it opens new connections."),
                step("Capture both directions: on the hotspot or router the device uses, or on a mirror (SPAN) port, not where only one side of the traffic passes."),
            ],
            verify: Some("pq-doctor pcap <new capture>".into()),
        };
    }
    let bad: Vec<&str> = if f.items.is_empty() {
        vec![f.detail.as_str()]
    } else {
        f.items
            .iter()
            .filter(|i| i.status == Some(Status::NotPq))
            .map(|i| i.detail.as_str())
            .collect()
    };
    let client_side = bad.iter().any(|d| d.contains("offered only classical"));
    let server_side = bad.iter().any(|d| !d.contains("offered only classical"));
    let mut steps = Vec::new();
    let mut verify = Vec::new();
    if server_side {
        let server = if ssh {
            remedy(
                &Finding {
                    check: "ssh".into(),
                    items: Vec::new(),
                    ..f.clone()
                },
                os,
            )
        } else {
            Some(tls_remedy(f, os, "tls"))
        };
        steps.push(step(
            "The server side: it chose a classical key exchange although the client offered a post-quantum one. Fix the server (or ask whoever runs it):",
        ));
        steps.extend(server.map(|r| r.steps).unwrap_or_default());
        verify.push(probe_cmd(f));
    }
    if client_side {
        if ssh {
            steps.push(step("The client side: it offered only classical key exchanges. Upgrade the SSH client (OpenSSH 9.9+ offers mlkem768x25519-sha256 by default; client prefers sntrup761 from 9.0; servers offer it from 8.9) and remove any `KexAlgorithms` line in its config that leaves them out."));
        } else {
            steps.push(step("The client side: the device offered only classical groups, so no server could have made this connection post-quantum. Update the device's OS and the app that made the connection. Chrome, Edge and other Chromium browsers 131+, Firefox 132+, and Apple's system networking (Safari and most iOS/macOS apps) from iOS/macOS 26 offer X25519MLKEM768; older OS versions and apps that bring their own TLS library often don't."));
            steps.push(step("Smart TVs, IoT devices, consoles and payment terminals: install the latest firmware, capture again, and if it still offers only classical groups, ask the vendor for their post-quantum TLS timeline."));
            steps.push(step(format!("If the client is your own software: upgrade its TLS stack (OpenSSL 3.5+, {}, JDK 25.0.5+ or 27+, rustls with aws-lc-rs, or a current BoringSSL/AWS-LC) and remove pinned group lists.", crate::version_table::GO_ADVICE)));
        }
        verify.push("sudo tcpdump -i <interface> -w after.pcap 'tcp port 443 or tcp port 22 or udp port 443'\npq-doctor pcap after.pcap".into());
    }
    Remedy {
        summary: match (server_side, client_side) {
            (true, true) => "Some clients offered ML-KEM and the server still chose classical; other clients offered only classical key exchange.".into(),
            (false, true) => "The clients offered only classical key exchange, so the fix is on the device, not the server.".into(),
            _ => "The client offered ML-KEM, but the server chose a classical key exchange.".into(),
        },
        steps,
        verify: Some(verify.join("\n")),
    }
}

/// Rows from `pq-doctor app`: the fix depends on the TLS stack in the row.
fn app_remedy(f: &Finding) -> Remedy {
    let l = f.layer.as_str();
    let verify = Some("pq-doctor app <rebuilt package>\npq-doctor pcap <capture of the app connecting>   # what devices actually negotiate".to_string());
    let (summary, steps): (String, Vec<Step>) = if l.starts_with("Flutter engine") {
        (
            "dart:io (Flutter's HttpClient) offers X25519MLKEM768 only with the BoringSSL in Dart 3.13.7 / 3.14 and newer.".into(),
            vec![
                code("Move the app to Flutter 3.47.8+ or 3.50+ (Dart 3.13.7 / 3.14+) and rebuild:", "flutter upgrade\nflutter build apk   # or: flutter build ipa"),
                step("Nothing else to change: dart:io uses BoringSSL's default groups. Plugins that use the platform's HTTP stack instead (cupertino_http, cronet_http, OkHttp-based plugins) follow their own rows."),
            ],
        )
    } else if l.starts_with("Cronet") {
        if l.contains("Google Play services") {
            (
                "The Cronet implementation comes from Google Play services on each device, so its version isn't in the package.".into(),
                vec![
                    step("Devices with a current Google Play services get a current Cronet: M133+ offers X25519MLKEM768 by default."),
                    step("To control the version, bundle Cronet (org.chromium.net:cronet-embedded) at 133 or newer."),
                ],
            )
        } else {
            (
                "Chromium's network stack (Cronet) offers X25519MLKEM768 by default on Android and iOS from M133.".into(),
                vec![step("Update the bundled Cronet to 133 or newer (e.g. org.chromium.net:cronet-embedded) and rebuild.")],
            )
        }
    } else if l.starts_with("bundled Conscrypt") {
        (
            "conscrypt-android offers X25519MLKEM768 by default from 2.7.0.".into(),
            vec![code(
                "Update the dependency and rebuild:",
                "implementation(\"org.conscrypt:conscrypt-android:2.7.0\")   // or newer",
            )],
        )
    } else if l.contains("platform TLS") {
        (
            "Android's platform TLS (Conscrypt) gets its X25519MLKEM768 default through a flag in its Google Play system update module, so whether a connection is post-quantum depends on the device.".into(),
            vec![
                step("Usually nothing to change in the app: OkHttp and HttpsURLConnection pick up the platform's default when the device has it. Check real devices with `pq-doctor pcap`."),
                code(
                    "To offer it on every device you support now, bundle conscrypt-android 2.7.0+ and install it as the first security provider at startup; OkHttp and HttpsURLConnection then use it (SSLContext.getInstance(\"TLS\")):",
                    "implementation(\"org.conscrypt:conscrypt-android:2.7.0\")\n// Application.onCreate():\nSecurity.insertProviderAt(Conscrypt.newProvider(), 1)",
                ),
                step("Devices on Android 9 and older can't get Conscrypt updates: a bundled Conscrypt is the only way to reach them."),
            ],
        )
    } else if l.starts_with("bundled OpenSSL") {
        (
            "The app bundles an OpenSSL without ML-KEM by default.".into(),
            vec![step("Rebuild the native library (or update the SDK that ships it) against OpenSSL 3.5 or newer, which offers X25519MLKEM768 by default. Remove any SSL_CTX_set1_groups list that leaves it out.")],
        )
    } else if l.starts_with("Go ") {
        (
            format!("This Go code was built with a Go release before {}, which has no ML-KEM.", crate::version_table::GO_MIN_LINE),
            vec![code(
                format!("Rebuild with {}:", crate::version_table::GO_ADVICE),
                format!("go install golang.org/x/mobile/cmd/gomobile@latest\ngomobile bind -target=android ./...   # with {} on PATH", crate::version_table::GO_ADVICE)
            )],
        )
    } else if l.contains("system TLS") {
        (
            "Apple's system TLS (URLSession, Network.framework) offers X25519MLKEM768 by default from iOS, iPadOS, macOS and visionOS 26; devices on older versions connect classically.".into(),
            vec![
                step("Nothing to change in code if the app uses URLSession or Network.framework: devices that update to 26 become post-quantum."),
                step("When you can drop older OS versions, raise the deployment target (MinimumOSVersion / LSMinimumSystemVersion) to 26."),
            ],
        )
    } else if l.starts_with("Secure Transport") {
        (
            "Secure Transport is Apple's legacy TLS API; Apple says it won't support quantum-secure TLS.".into(),
            vec![step("Move the code (or the library) that calls SSLHandshake to URLSession or Network.framework, which offer X25519MLKEM768 by default from iOS/macOS 26.")],
        )
    } else if l.starts_with("App Transport Security") {
        (
            "App Transport Security exceptions let the app use plain HTTP, which has no key exchange at all.".into(),
            vec![
                step("Remove NSAllowsArbitraryLoads and the per-domain NSExceptionAllowsInsecureHTTPLoads keys from Info.plist once those servers serve HTTPS."),
                step("Remove NSExceptionMinimumTLSVersion overrides once the servers support TLS 1.3, and check them with `pq-doctor probe <host>`."),
            ],
        )
    } else if l.starts_with("Cleartext HTTP") {
        (
            "The app is allowed to send plain HTTP, which has no key exchange at all.".into(),
            vec![step("Set android:usesCleartextTraffic=\"false\" in the manifest and remove cleartextTrafficPermitted=\"true\" from the network security config once those servers serve HTTPS.")],
        )
    } else {
        (
            "pq-doctor can't tell from the package whether this TLS stack offers ML-KEM.".into(),
            vec![
                step("Capture the app's traffic from a device and read it with `pq-doctor pcap`: the ClientHello shows whether it offers X25519MLKEM768."),
                step("Check the library's release notes for ML-KEM (X25519MLKEM768) support, and update it."),
            ],
        )
    };
    Remedy {
        summary,
        steps,
        verify,
    }
}

fn outbound_remedy(f: &Finding, os: &Os, runtime: &str) -> Remedy {
    let d = f.detail.as_str();
    // A modern library that still negotiated classical means something pins
    // the groups: a crypto policy or the application.
    if lib_is_modern(d) && d.contains("negotiated") {
        let pin = match runtime {
            "php" => "PHP: `CURLOPT_SSL_EC_CURVES` in curl options (Guzzle `'curl' => [...]`), or `stream_context` `ssl` options.",
            "node" => "Node.js: `ecdhCurve` in `tls`/`https` options, or `--tls-cipher-list`-style flags in NODE_OPTIONS.",
            "python" => "Python: `SSLContext.set_ecdh_curve()` or a custom `ssl` context in requests/httpx/urllib3.",
            "ruby" => "Ruby: `OpenSSL::SSL::SSLContext#ecdh_curves=` in your HTTP client setup.",
            "httpie" => "HTTPie: a `--ssl` or custom adapter setting in ~/.config/httpie/config.json, or an `SSLContext` in a plugin.",
            _ => "curl: `--curves` in scripts or ~/.curlrc.",
        };
        return Remedy {
            summary: "The library supports ML-KEM, but something removed it from this client's groups.".into(),
            steps: vec![
                code(
                    "On RHEL/Fedora, check the system crypto policy (it can drop ML-KEM):",
                    "update-crypto-policies --show",
                ),
                code("Check for an OpenSSL config that sets `Groups`:", "openssl version -d   # then look at openssl.cnf\ngrep -rn -i groups \"$(openssl version -d | cut -d'\"' -f2)\"/openssl.cnf"),
                step(pin),
            ],
            verify: Some("pq-doctor scan --online   # the outbound rows".into()),
        };
    }
    let steps = match runtime {
        "php" => vec![
            os.openssl_upgrade(),
            step("PHP's curl and openssl extensions use the system OpenSSL. After upgrading, reinstall or restart PHP-FPM so it loads the new library. PPAs that ship newer PHP on an old OS (e.g. ondrej/php on 24.04) still link the old OpenSSL, so the OS upgrade is what fixes it."),
            code(
                "Restart PHP-FPM (adjust the version):",
                service_cmd(
                    os,
                    "restart",
                    "php8.4-fpm",
                    "php",
                    "iisreset   # or restart the web server that runs PHP",
                ),
            ),
        ],
        "node" => vec![
            node_lts_step(),
            step("Node.js 24.x bundles OpenSSL 3.5 too. Distro packages built with `--shared-openssl` follow the system library instead."),
            code("Check which OpenSSL Node uses:", "node -p process.versions.openssl"),
        ],
        "npm" | "yarn" | "pnpm" => vec![
            node_lts_step(),
            step("npm, Yarn and pnpm run on Node.js, so the Node.js runtime on PATH decides their TLS groups. Upgrade Node.js and the package manager together."),
            code("Check which Node and OpenSSL the package manager uses:", "node -p process.version + ' ' + process.versions.openssl"),
        ],
        "bun" => vec![
            step("Bun ships its own BoringSSL TLS stack. Upgrade Bun with the method you installed it with (`bun upgrade`, `brew upgrade bun`, or your version manager)."),
            code("Check which Bun version is on PATH:", "bun --version"),
        ],
        "deno" => vec![
            step("Deno ships its own Rust TLS stack. Upgrade Deno with `deno upgrade` or `brew upgrade deno`."),
            code("Check which Deno version is on PATH:", "deno --version"),
        ],
        "python" => {
            // Python's `ssl` uses the OpenSSL it was built against.
            let mut steps = vec![python_install_step(os)];
            if !is_mac(os) {
                steps.push(step("Or keep the distro Python and upgrade the system OpenSSL under it:"));
                steps.push(os.openssl_upgrade());
            }
            steps.push(python_venv_step());
            steps
        }
        "ruby" => vec![
            match os {
                // macOS's system Ruby uses LibreSSL.
                Os::Mac => ruby_build_step(),
                _ => os.openssl_upgrade(),
            },
            step("Rebuild Ruby (rbenv/ruby-build/asdf) after upgrading OpenSSL, then reinstall gems with native extensions (`bundle pristine`). Puma, Net::HTTP, Faraday and ActionMailer all inherit Ruby's OpenSSL."),
            code("Check which library Ruby uses:", "ruby -ropenssl -e 'puts OpenSSL::OPENSSL_LIBRARY_VERSION'"),
        ],
        "brew" => vec![
            code("Homebrew downloads with its own curl and talks to its API with its portable Ruby; updating Homebrew updates both:", "brew update && brew upgrade curl"),
            step("If `brew config` shows Curl => /usr/bin/curl, Homebrew is using macOS's curl (LibreSSL): set HOMEBREW_FORCE_BREWED_CURL=1 in your shell profile so it uses Homebrew's own."),
        ],
        "wget" => vec![
            step("wget uses OpenSSL or GnuTLS, whichever it was built with (`wget --version` shows +ssl/openssl or +ssl/gnutls). Upgrade wget together with that library:"),
            code("macOS (Homebrew) / Debian-Ubuntu / RHEL-Fedora:", "brew upgrade wget\nsudo apt upgrade wget\nsudo dnf upgrade wget"),
            os.openssl_upgrade(),
        ],
        "httpie" => vec![
            step("HTTPie runs on its own Python, and that Python's `ssl` module decides the groups. Reinstall HTTPie on a Python built against OpenSSL 3.5+:"),
            code(
                "Homebrew, pipx or uv (whichever you used):",
                "brew upgrade httpie        # Homebrew's Python uses its own OpenSSL\npipx reinstall httpie --python python3.14\nuv tool install --force --python 3.14 httpie",
            ),
            code("Check which library HTTPie's Python uses:", "head -1 \"$(command -v http)\"   # the Python it runs on\n<that python> -c 'import ssl; print(ssl.OPENSSL_VERSION)'"),
        ],
        _ => vec![
            match os {
                Os::Mac => mac_homebrew_tools(),
                _ => os.openssl_upgrade(),
            },
        ],
    };
    Remedy {
        summary: format!(
            "Outbound {} calls use a TLS library without ML-KEM.",
            runtime_name(runtime)
        ),
        steps,
        verify: Some(
            "pq-doctor scan --online   # the outbound rows should say negotiated X25519MLKEM768"
                .into(),
        ),
    }
}

fn runtime_name(r: &str) -> &str {
    match r {
        "php" => "PHP",
        "node" => "Node.js",
        "python" => "Python",
        "ruby" => "Ruby",
        "curl" => "curl",
        "httpie" => "HTTPie",
        "brew" => "Homebrew",
        "wget" => "wget",
        "npm" => "npm",
        "yarn" => "Yarn",
        "pnpm" => "pnpm",
        "bun" => "Bun",
        "deno" => "Deno",
        other => other,
    }
}

/// Listening services: one step per kind of TLS stack among the services
/// that aren't PQ, naming them.
fn services_remedy(f: &Finding, os: &Os) -> Remedy {
    // A promoted row is one service; the summary row has items.
    let todo: Vec<(String, &str)> = if f.items.is_empty() {
        vec![(f.layer.clone(), f.detail.as_str())]
    } else {
        f.items
            .iter()
            .filter(|i| {
                matches!(
                    i.status,
                    Some(Status::NotPq | Status::Partial | Status::Unknown)
                )
            })
            // Exposed, classical services have their own row and fix.
            .filter(|i| i.status != Some(Status::NotPq) || i.detail.contains("loopback only"))
            .map(|i| (i.name.clone(), i.detail.as_str()))
            .collect()
    };
    let mut steps = Vec::new();
    // A JVM's fix depends on its own detail (a setting, a provider, an
    // unreadable runtime), not just its version.
    for (name, d) in &todo {
        if d.starts_with("JVM:") {
            steps.push(jvm_step(name, d));
        } else if openssl_config_problem(d) {
            steps.push(step(format!(
                "{name}: an OpenSSL config line removes ML-KEM. Remove the Groups/MaxProtocol override from its OPENSSL_CONF (or the system openssl.cnf), or include X25519MLKEM768 and TLS 1.3, then restart it."
            )));
        } else if d.contains("pq-doctor can't tell its OpenSSL groups") {
            steps.push(step(format!(
                "{name}: pq-doctor could not read its OpenSSL config. Run the scan with the permissions it needs (sudo), or fix the file's permissions, then look again."
            )));
        }
    }
    let mut groups: Vec<(&'static str, Vec<String>)> = Vec::new();
    for (name, d) in &todo {
        if d.starts_with("JVM:") {
            continue;
        }
        let kind = if d.starts_with("Go:") && d.contains("GODEBUG") {
            "go-godebug"
        } else if d.starts_with("Go:") {
            "go"
        } else if d.starts_with("rustls") && d.contains("with ring") {
            "rustls-ring"
        } else if d.starts_with("rustls") {
            "rustls"
        } else if d.starts_with("OpenSSL") || d.starts_with("LibreSSL") {
            if d.contains("statically linked") {
                "static-openssl"
            } else {
                "openssl"
            }
        } else {
            "probe"
        };
        match groups.iter_mut().find(|g| g.0 == kind) {
            Some(g) => g.1.push(name.clone()),
            None => groups.push((kind, vec![name.clone()])),
        }
    }
    for (kind, names) in &groups {
        let who = names.join(", ");
        match *kind {
            "go-godebug" => steps.push(code(
                format!("{who}: a GODEBUG setting turns ML-KEM off. Remove `tlsmlkem=0` from the service's environment (systemd unit, container env), or, if it comes from the build (go.mod says an older line), raise the `go` line to {} or add `//go:debug tlsmlkem=1` to the main package, and rebuild:", crate::version_table::GO_MIN_LINE),
                "go version -m <binary> | grep -i godebug",
            )),
            "go" => steps.push(code(
                format!("{who}: built with a Go release before {}, which has no ML-KEM. Upgrade to a release built with {} (or rebuild your own service with {}), then restart it. Check a binary with:", crate::version_table::GO_MIN_LINE, crate::version_table::GO_ADVICE, crate::version_table::GO_ADVICE),
                "go version <binary>",
            )),
            "rustls-ring" => steps.push(code(
                format!("{who}: rustls with the ring provider, which has no ML-KEM. Switch to aws-lc-rs (rustls's default provider since 0.23) and rebuild; for software you don't build, ask the vendor:"),
                "# Cargo.toml\nrustls = { version = \"0.23\", default-features = false, features = [\"aws_lc_rs\", \"std\", \"tls12\", \"logging\"] }",
            )),
            "rustls" => steps.push(step(format!(
                "{who}: upgrade rustls to 0.23.27 or newer with aws-lc-rs, which prefers X25519MLKEM768 by default, and rebuild."
            ))),
            "openssl" => {
                steps.push(os.openssl_upgrade());
                steps.push(step(format!(
                    "{who}: links the system OpenSSL: restart it after the upgrade so it loads the new library."
                )));
            }
            "static-openssl" => steps.push(step(format!(
                "{who}: carries its own copy of OpenSSL, so an OS upgrade won't change it. Upgrade to a release built with OpenSSL 3.5+."
            ))),
            _ => steps.push(code(
                format!("{who}: pq-doctor can't tell from the binary. Probe the port for a definite answer:"),
                "pq-doctor probe localhost:<port>",
            )),
        }
    }
    if steps.is_empty() {
        steps.push(step(
            "Each service that isn't PQ has its own row in this plan, with its fix.",
        ));
    }
    Remedy {
        summary: if f.items.is_empty() {
            "This service's TLS stack has no ML-KEM by default.".into()
        } else {
            "Some services listening on this machine use a TLS stack without ML-KEM by default."
                .into()
        },
        steps,
        verify: Some("pq-doctor scan -v   # the Listening services row".into()),
    }
}

fn openssl_config_problem(detail: &str) -> bool {
    detail.contains("Groups =") || detail.contains("MaxProtocol =")
}

fn openssl_config_step() -> Step {
    code(
        "A line in openssl.cnf removes ML-KEM. In [system_default_sect], put the hybrid first and keep TLS 1.3:",
        "[system_default_sect]\nGroups = X25519MLKEM768:X25519:P-256:P-384\nMaxProtocol = TLSv1.3",
    )
}

fn provider_unknown(text: &str) -> bool {
    [
        "Bouncy Castle",
        "Conscrypt",
        "wolfJSSE",
        "OpenJSSE",
        "can't tell",
        "on the classpath",
        "unknown TLS provider",
    ]
    .iter()
    .any(|n| text.contains(n))
}

/// A listening JVM's step, from what its detail says actually went wrong.
fn jvm_step(who: &str, d: &str) -> Step {
    if d.contains("could not be read") || d.contains("can't tell its TLS settings") {
        step(format!(
            "{who}: pq-doctor could not read its runtime settings (release, java.security or an @argfile), or the runtime may bundle an uninspected provider. Run it where those files are readable (sudo), or check the runtime's jdk.tls.namedGroups and its provider by hand."
        ))
    } else if d.contains("jdk.tls.namedGroups") {
        step(format!(
            "{who}: a jdk.tls.namedGroups setting leaves ML-KEM out. Put X25519MLKEM768 first in that runtime's java.security, or remove the -Djdk.tls.namedGroups on the service's command line. Check JAVA_TOOL_OPTIONS, _JAVA_OPTIONS and JDK_JAVA_OPTIONS too."
        ))
    } else if d.contains("jdk.tls.disabledAlgorithms") || d.contains("excludes TLS 1.3") {
        step(format!(
            "{who}: a JDK setting disables ML-KEM or TLS 1.3. Remove the ML-KEM/TLSv1.3 entries from jdk.tls.disabledAlgorithms, or allow TLSv1.3 in jdk.tls.server.protocols/client.protocols; check the -D system properties, @argfiles and JVM environment too."
        ))
    } else if provider_unknown(d) {
        step(format!(
            "{who}: a third-party TLS provider (Bouncy Castle, Conscrypt, wolfJSSE) is ahead of SunJSSE or on the classpath. Check its version's ML-KEM support, or move SunJSSE back in front."
        ))
    } else if d.contains("environment") {
        step(format!(
            "{who}: pq-doctor could not read its environment, so an environment override may restrict ML-KEM. Run with sudo where possible and check JAVA_TOOL_OPTIONS, _JAVA_OPTIONS and JDK_JAVA_OPTIONS."
        ))
    } else {
        step(format!(
            "{who}: runs on a JDK without ML-KEM readiness. Move it to JDK 25.0.5+ or 27+ (JEP 527), or add Bouncy Castle's JSSE provider if it must stay on an LTS. Apps that bundle their own runtime (Elasticsearch, IDEs) get it from a release that ships JDK 27."
        ))
    }
}

/// Reload PostgreSQL the way this OS runs it.
fn postgres_reload(os: &Os) -> String {
    service_cmd(
        os,
        "reload",
        "postgresql",
        "postgresql@18   # the name `brew services list` shows",
        "Restart-Service postgresql-x64-18   # the name Get-Service postgresql* shows",
    )
}

fn postgres_remedy(f: &Finding, os: &Os) -> Remedy {
    let d = f.detail.as_str();
    // `ssl_groups` exists from 18 only: check before suggesting it.
    let version = code(
        "Check the version first (`ssl_groups`, which can offer the hybrid, needs PostgreSQL 18+) and where the config file is:",
        "psql -c 'SHOW server_version;'\npsql -c 'SHOW config_file;'",
    );
    if d.contains("SSL turned off") {
        let cert = match os {
            // Relative paths are in the data directory, wherever that is.
            Os::Mac | Os::Windows => "ssl = on\nssl_cert_file = 'server.crt'   # relative to the data directory\nssl_key_file = 'server.key'",
            _ => "ssl = on\nssl_cert_file = '/etc/ssl/certs/server.crt'\nssl_key_file = '/etc/ssl/private/server.key'",
        };
        return Remedy {
            summary: "PostgreSQL has TLS turned off, so connections are plaintext.".into(),
            steps: vec![
                version,
                code("Turn TLS on in postgresql.conf, with your certificate:", cert),
                code(
                    "PostgreSQL 18+ only: also offer the hybrid first (17 and older reject this line; upgrade to 18 for PQ):",
                    "ssl_groups = 'X25519MLKEM768:X25519:prime256v1'",
                ),
                step("Require it for remote clients: use `hostssl` instead of `host` lines in pg_hba.conf."),
                code("Reload:", postgres_reload(os)),
            ],
            verify: Some(probe_cmd(f)),
        };
    }
    Remedy {
        summary: "PostgreSQL negotiates only classical groups. Before version 18 it can't use PQ groups at all, even on OpenSSL 3.5.".into(),
        steps: vec![
            version,
            step("PostgreSQL 17 or older: upgrade to 18 (pg_upgrade or a dump/restore). Before 18, `ssl_ecdh_curve` takes a single classical curve. Some distros backport multi-group support (e.g. AlmaLinux's PostgreSQL 16)."),
            code(
                "PostgreSQL 18+: list the hybrid first in postgresql.conf (the default doesn't include it):",
                "ssl_groups = 'X25519MLKEM768:X25519:prime256v1'",
            ),
            code("Reload:", postgres_reload(os)),
            if matches!(os, Os::Remote) {
                step("The server also needs OpenSSL 3.5+. Managed databases (RDS, Cloud SQL, ...): set `ssl_groups` in the parameter group if the engine version allows it (RDS PostgreSQL 18 does).")
            } else {
                os.openssl_upgrade()
            },
            step("Clients need OpenSSL 3.5+ too: libpq, PHP's pdo_pgsql, psycopg, node-postgres, and the JDBC driver on JDK 25.0.5+ or 27+."),
        ],
        verify: Some(probe_cmd(f)),
    }
}

fn mysql_remedy(f: &Finding, os: &Os) -> Remedy {
    let d = f.detail.as_str();
    let verify = Some(probe_cmd(f));
    if d.contains("SSL turned off") {
        return Remedy {
            summary: "MySQL/MariaDB has TLS turned off, so connections are plaintext.".into(),
            steps: vec![
                step("MySQL 8.0+ and MariaDB 11.4+ turn TLS on by default with a self-signed certificate. If it's off, something disabled it: look for `skip_ssl`, `ssl=0` or `--skip-ssl` in my.cnf and the service's command line."),
                code(
                    format!(
                        "Turn TLS on in the [mysqld] (or [mariadbd]) section of my.cnf{}, with your certificate, and refuse plaintext:",
                        if is_mac(os) { " ($(brew --prefix)/etc/my.cnf)" } else { "" }
                    ),
                    format!(
                        "[mysqld]\nssl_cert = {etc}/mysql/tls/server-cert.pem\nssl_key = {etc}/mysql/tls/server-key.pem\nrequire_secure_transport = ON",
                        etc = etc_dir(os)
                    ),
                ),
                code(
                    "Restart:",
                    service_cmd(
                        os,
                        "restart",
                        "mysql   # or mariadb",
                        "mysql   # or mariadb",
                        "Restart-Service MySQL84   # the name Get-Service *mysql*,*maria* shows",
                    ),
                ),
                step("Then run pq-doctor again: with TLS on, the next question is whether the key exchange is PQ."),
            ],
            verify,
        };
    }
    if d.contains("refused the connection") {
        return Remedy {
            summary: "The MySQL/MariaDB server refused pq-doctor's connection before TLS started, so its TLS couldn't be checked.".into(),
            steps: vec![
                step("\"Host ... is not allowed to connect\" means no account matches this client's address. Run the probe from a host the server accepts (an app server, or the database host itself)."),
                step("\"Too many connections\" or a blocked host: retry later, or `FLUSH HOSTS` if the server blocked this address after errors."),
            ],
            verify,
        };
    }
    Remedy {
        summary: "MySQL/MariaDB negotiates only classical groups.".into(),
        steps: vec![
            code(
                "Check the server version and its TLS library:",
                "mysql -e \"SELECT VERSION(); SHOW GLOBAL STATUS LIKE 'Tls_library_version'; SHOW GLOBAL VARIABLES LIKE 'version_ssl_library';\"",
            ),
            step("MariaDB: needs OpenSSL 3.5+ (MariaDB 10.5.17, 10.6.9, 10.8.1 or newer). It then negotiates X25519MLKEM768 for TLS 1.3 by itself; there is no group setting. The official Docker images (Ubuntu 24.04) and older distro packages use OpenSSL 3.0; the OS packages on Ubuntu 26.04 or Debian 13 use 3.5."),
            step("MySQL before 26.7 has no setting for key-exchange groups, and 8.4 picks a classical group even on OpenSSL 3.5. Upgrade to MySQL 26.7+ built with OpenSSL 3.5+: it prefers PQ groups by default, and `tls_kex` lists the groups if you need to."),
            code(
                "MySQL 26.7+: require TLS 1.3, and once every client supports PQ, refuse classical sessions:",
                "SET PERSIST tls_version = 'TLSv1.3';\nSET PERSIST force_pqc = ON;\nALTER INSTANCE RELOAD TLS;",
            ),
            if matches!(os, Os::Remote) {
                step("Managed databases (RDS, Cloud SQL, Azure): the provider picks the engine build; check its engine versions for MySQL 26.7+ or a MariaDB on OpenSSL 3.5.")
            } else {
                os.openssl_upgrade()
            },
            step("Clients need OpenSSL 3.5+ too: PHP's mysqlnd, the Python and Node drivers and the mysql CLI all inherit their library."),
        ],
        verify,
    }
}

fn maybe_tls_remedy(f: &Finding, os: &Os, name: &str) -> Remedy {
    if !f.detail.contains("no TLS handshake") && !f.detail.contains("plaintext") {
        // It speaks TLS, but classical.
        let mut r = tls_remedy(f, os, "tls");
        r.summary = format!("{name} has TLS, but only classical key exchange.");
        if f.status == Status::NotPq {
            if let Some(s) = service_stack(name) {
                // What decides this product's key exchange replaces the
                // generic "upgrade your TLS stack" advice.
                r.steps = vec![s];
            }
        }
        return r;
    }
    let redis_how = format!(
        "Turn on TLS in Redis/Valkey, with a build that has it (`BUILD_TLS=yes`; distro and Homebrew packages do) linked to OpenSSL 3.5+. In redis.conf{}:",
        if is_mac(os) {
            " ($(brew --prefix)/etc/redis.conf)"
        } else {
            ""
        }
    );
    let redis_cfg = format!(
        "tls-port 6380\nport 0\ntls-cert-file {etc}/redis/tls/redis.crt\ntls-key-file {etc}/redis/tls/redis.key\ntls-ca-cert-file {etc}/redis/tls/ca.crt\ntls-protocols \"TLSv1.3\"",
        etc = etc_dir(os)
    );
    let kibana_how = format!(
        "Kibana: in kibana.yml ({} makes it PQ by default):",
        crate::version_table::NODE_ADVICE
    );
    let grafana_how = format!(
        "Grafana: in grafana.ini ({} builds are PQ by default):",
        crate::version_table::GO_ADVICE
    );
    let otlp_how = format!(
        "OpenTelemetry Collector: add TLS to the OTLP receiver ({} builds are PQ by default):",
        crate::version_table::GO_ADVICE
    );
    let etcd_how = format!(
        "etcd: serve clients over TLS ({} builds are PQ by default):",
        crate::version_table::GO_ADVICE
    );
    let consul_how = format!(
        "Consul: turn on the HTTPS port (it's off by default) with TLS for the HTTPS interface ({} builds are PQ by default):",
        crate::version_table::GO_ADVICE
    );
    let weaviate_how = format!(
        "Weaviate: put a TLS reverse proxy with OpenSSL 3.5+ (or a {} proxy) in front of the REST port. For gRPC, Weaviate's own TLS (`GRPC_CERT_FILE`, `GRPC_KEY_FILE`) uses Go's defaults, which are PQ in {} builds.",
        crate::version_table::GO_ADVICE,
        crate::version_table::GO_ADVICE
    );
    let milvus_how = format!(
        "Milvus: enable TLS in milvus.yaml ({} builds are PQ by default):",
        crate::version_table::GO_ADVICE
    );
    let (how, cfg) = match name {
        "redis" => (redis_how.as_str(), redis_cfg.as_str()),
        "mongodb" => (
            "MongoDB: in mongod.conf:",
            "net:\n  tls:\n    mode: requireTLS\n    certificateKeyFile: /etc/mongodb/tls/mongod.pem",
        ),
        "elasticsearch" => (
            "Elasticsearch: in elasticsearch.yml (and run it on a JDK 25.0.5+ or 27+ for PQ by default):",
            "xpack.security.http.ssl.enabled: true\nxpack.security.http.ssl.keystore.path: certs/http.p12",
        ),
        "kibana" => (
            kibana_how.as_str(),
            "server.ssl.enabled: true\nserver.ssl.certificate: /etc/kibana/tls/kibana.crt\nserver.ssl.key: /etc/kibana/tls/kibana.key",
        ),
        "grafana" => (
            grafana_how.as_str(),
            "[server]\nprotocol = https\ncert_file = /etc/grafana/tls/grafana.crt\ncert_key = /etc/grafana/tls/grafana.key",
        ),
        "otlp" => (
            otlp_how.as_str(),
            "receivers:\n  otlp:\n    protocols:\n      grpc:\n        tls:\n          cert_file: /etc/otel/tls/server.crt\n          key_file: /etc/otel/tls/server.key",
        ),
        "kafka" => (
            "Kafka: add an SSL listener (brokers on JDK 25.0.5+ or 27+ are PQ by default):",
            "listeners=SSL://:9093\nssl.keystore.location=/etc/kafka/tls/broker.p12\nssl.enabled.protocols=TLSv1.3",
        ),
        "meilisearch" => (
            "Meilisearch: serve it behind a TLS reverse proxy (nginx with OpenSSL 3.5+). Its built-in TLS (`--ssl-cert-path`) uses rustls with the ring provider, which has no ML-KEM.",
            "",
        ),
        "oracle" => (
            "Oracle: add a TCPS endpoint to the listener (listener.ora), with a wallet holding the server certificate, and point clients at it. Native network encryption on 1521 is not TLS: its Diffie-Hellman key negotiation is classical.",
            "LISTENER =\n  (DESCRIPTION_LIST =\n    (DESCRIPTION = (ADDRESS = (PROTOCOL = TCPS)(HOST = db.example.com)(PORT = 2484))))",
        ),
        "cassandra" => (
            "Cassandra/ScyllaDB: turn on client_encryption_options in cassandra.yaml / scylla.yaml (Cassandra on JDK 25.0.5+ or 27+ is PQ by default):",
            "client_encryption_options:\n  enabled: true\n  keystore: /etc/cassandra/tls/server.p12",
        ),
        "clickhouse" => (
            "ClickHouse: enable the secure ports in config.xml. Its TLS sets a single ECDH curve (prime256v1 unless `ecdhCurve` says otherwise), so it will be classical even on OpenSSL 3.5: for PQ, terminate TLS in a proxy on OpenSSL 3.5+ instead.",
            "<tcp_port_secure>9440</tcp_port_secure>\n<https_port>8443</https_port>",
        ),
        "neo4j" => (
            "Neo4j: require TLS on Bolt in neo4j.conf (on JDK 25.0.5+ or 27+, PQ by default):",
            "server.bolt.tls_level=REQUIRED\ndbms.ssl.policy.bolt.enabled=true",
        ),
        "couchdb" => (
            "CouchDB: enable the HTTPS listener in local.ini (Erlang/OTP 29+ prefers X25519MLKEM768 by default):",
            "[ssl]\nenable = true\nport = 6984\ncert_file = /etc/couchdb/tls/couchdb.pem\nkey_file = /etc/couchdb/tls/privkey.pem",
        ),
        "rabbitmq" => (
            "RabbitMQ: add a TLS listener in rabbitmq.conf (Erlang/OTP 29+ prefers X25519MLKEM768 by default):",
            "listeners.ssl.default = 5671\nssl_options.certfile = /etc/rabbitmq/tls/server.pem\nssl_options.keyfile = /etc/rabbitmq/tls/server.key\nssl_options.versions.1 = tlsv1.3",
        ),
        "mqtt" => (
            "Mosquitto: add a TLS listener in mosquitto.conf (on OpenSSL 3.5+):",
            "listener 8883\ncertfile /etc/mosquitto/tls/server.crt\nkeyfile /etc/mosquitto/tls/server.key\ntls_version tlsv1.3",
        ),
        "etcd" => (
            etcd_how.as_str(),
            "etcd --listen-client-urls https://0.0.0.0:2379 --advertise-client-urls https://etcd.example.com:2379 \\\n  --cert-file /etc/etcd/tls/server.crt --key-file /etc/etcd/tls/server.key",
        ),
        "consul" => (
            consul_how.as_str(),
            "ports { https = 8501 }\ntls {\n  https {\n    cert_file = \"/etc/consul.d/tls/server.pem\"\n    key_file  = \"/etc/consul.d/tls/server-key.pem\"\n  }\n}",
        ),
        "vault" => (
            "Vault: turn TLS on in the tcp listener (Vault 1.19.4+/1.20+ uses X25519MLKEM768 for TLS 1.3 when the client offers it):",
            "listener \"tcp\" {\n  address       = \"0.0.0.0:8200\"\n  tls_cert_file = \"/etc/vault/tls/vault.crt\"\n  tls_key_file  = \"/etc/vault/tls/vault.key\"\n}",
        ),
        "memcached" => (
            "Memcached: build it with TLS (`--enable-tls`) against OpenSSL 3.5+ and start it with TLS on:",
            "memcached -Z -o ssl_chain_cert=/etc/memcached/tls/server.crt,ssl_key=/etc/memcached/tls/server.key",
        ),
        "qdrant" => (
            "Qdrant: put a TLS reverse proxy with OpenSSL 3.5+ in front. Its built-in TLS (`service.enable_tls`) uses rustls with the ring provider, which has no ML-KEM.",
            "",
        ),
        "weaviate" => (weaviate_how.as_str(), ""),
        "milvus" => (
            milvus_how.as_str(),
            "common:\n  security:\n    tlsMode: 1\ntls:\n  serverPemPath: /milvus/tls/server.pem\n  serverKeyPath: /milvus/tls/server.key",
        ),
        "chroma" => (
            "Chroma has no built-in TLS: put a TLS reverse proxy with OpenSSL 3.5+ in front of it.",
            "",
        ),
        "typesense" => (
            "Typesense: put a TLS reverse proxy with OpenSSL 3.5+ in front. Its built-in TLS (`--ssl-certificate`) uses the OpenSSL it bundles, which was 3.0 in recent releases: no ML-KEM.",
            "",
        ),
        _ => (
            "Enable TLS 1.3 on this service, using a library that offers ML-KEM:",
            "",
        ),
    };
    let mut steps = vec![if cfg.is_empty() {
        step(how)
    } else {
        code(how, cfg)
    }];
    steps.push(step(
        "If the port never leaves the host (bound to 127.0.0.1 or a Unix socket), plaintext may be acceptable: decide, and document it. On a network, including inside a Kubernetes cluster, encrypt it.",
    ));
    steps.push(step("Point clients at the TLS port and give them the CA."));
    if name == "redis" && !matches!(os, Os::Remote | Os::Container(_) | Os::Windows) {
        steps.push(code(
            format!("Restart it{}:", intel_note(os)),
            service_cmd(
                os,
                "restart",
                "redis-server   # redis on RHEL/Fedora, valkey for Valkey",
                "redis   # or valkey",
                "",
            ),
        ));
    }
    Remedy {
        summary: format!("{name} accepts plaintext connections, with no encryption at all."),
        steps,
        verify: Some(format!(
            "{}   # once TLS is on, probe the TLS port",
            probe_cmd(f)
        )),
    }
}

/// For a service whose TLS works but is classical: what decides its key
/// exchange. Only facts checked in each project's docs or source.
fn service_stack(name: &str) -> Option<Step> {
    let go = format!("It's written in Go: builds with {} offer X25519MLKEM768 by default when nothing sets the curve list. Upgrade to a release built with {} (`<binary> version` usually prints the Go version).", crate::version_table::GO_ADVICE, crate::version_table::GO_ADVICE);
    let jvm = "Its TLS is Java's (JSSE): run it on JDK 25.0.5+ or 27+ (X25519MLKEM768 on by default), and make sure `jdk.tls.namedGroups` doesn't override the list.";
    let otp = "Its TLS is Erlang/OTP `ssl`: OTP 28.3+ supports X25519MLKEM768 and OTP 29+ prefers it by default. Upgrade Erlang (and the product release that bundles it).";
    let ring = format!("Its built-in TLS uses rustls with the ring crypto provider, which has no ML-KEM, so no setting makes it PQ. Terminate TLS in a reverse proxy that is (nginx on OpenSSL 3.5+, or a {} proxy).", crate::version_table::GO_ADVICE);
    let consul = format!("Consul is Go: {} builds offer X25519MLKEM768 by default. Upgrade Consul, and remove any explicit curve list from its TLS settings (Consul only sets curves when configured to).", crate::version_table::GO_ADVICE);
    let weaviate = format!("Weaviate's gRPC TLS uses Go's defaults (PQ in {} builds). Its built-in REST TLS pins P-256, so put a PQ TLS proxy in front of the REST port.", crate::version_table::GO_ADVICE);
    Some(step(match name {
        "etcd" | "milvus" => go.as_str(),
        "consul" => consul.as_str(),
        "vault" => "Vault 1.19.4+ and 1.20+ use the hybrid X25519MLKEM768 for TLS 1.3 when the client offers it. Upgrade Vault.",
        "weaviate" => weaviate.as_str(),
        "kafka" => "Kafka brokers use Java's TLS (JSSE) unless configured otherwise: run them on JDK 25.0.5+ or 27+ (X25519MLKEM768 on by default), keep `ssl.enabled.protocols` including TLSv1.3, and check that `jdk.tls.namedGroups` isn't set. librdkafka clients need OpenSSL 3.5+.",
        "cassandra" | "neo4j" | "elasticsearch" => jvm,
        "rabbitmq" => "RabbitMQ's TLS is Erlang/OTP `ssl`: OTP 28.3+ supports X25519MLKEM768 and OTP 29+ prefers it by default. Upgrade Erlang, and if `ssl_options.supported_groups` is set (RabbitMQ 4.3.7+), include x25519mlkem768.",
        "couchdb" => otp,
        "mqtt" => "Mosquitto uses OpenSSL: run it on OpenSSL 3.5+. EMQX uses Erlang/OTP `ssl`: OTP 29+ prefers X25519MLKEM768 by default.",
        "memcached" => "Memcached's TLS uses OpenSSL and sets no groups of its own: run a build linked to OpenSSL 3.5+.",
        "oracle" => "Oracle's TLS comes with the database release, not the OS. Check Oracle's documentation for your release for ML-KEM in TLS, and ask Oracle support for its timeline.",
        "clickhouse" => "ClickHouse's TLS setup (Poco) sets a single ECDH curve, prime256v1 unless `ecdhCurve` says otherwise, which replaces OpenSSL's group list: it stays classical even on OpenSSL 3.5. Terminate TLS in a PQ proxy for now.",
        "qdrant" | "meilisearch" => ring.as_str(),
        "typesense" => "Typesense's built-in TLS uses the OpenSSL it bundles (3.0 in recent releases, with no ML-KEM). Terminate TLS in a PQ proxy.",
        _ => return None,
    }))
}

fn mssql_remedy(f: &Finding, os: &Os) -> Remedy {
    let d = f.detail.as_str();
    let verify = Some(probe_cmd(f));
    if d.contains("SSL turned off") {
        return Remedy {
            summary: "SQL Server answered PRELOGIN with ENCRYPT_NOT_SUP: it can't encrypt connections at all.".into(),
            steps: vec![
                step("Give the instance a certificate (SQL Server Configuration Manager > SQL Server Network Configuration > Protocols > Certificate on Windows; `mssql-conf set network.tlscert` / `network.tlskey` on Linux) and set Force Encryption."),
                step("Then probe it again (below), or run `pq-doctor scan` on the database host: with TLS on, the next question is whether the key exchange is PQ."),
            ],
            verify,
        };
    }
    let mut steps = Vec::new();
    if d.contains("TDS 7.x") {
        steps.push(step("This server only took TDS 7.x encryption, where TLS runs inside PRELOGIN packets and stops at TLS 1.2. Every PQ group needs TLS 1.3, which SQL Server only does with TDS 8.0 strict encryption (SQL Server 2022+). Upgrade to SQL Server 2022 or newer."));
    }
    steps.push(step("Connect with strict encryption (`Encrypt=Strict` in drivers that support TDS 8.0; check your driver's docs), and once every client does, turn on Force Strict Encryption for the instance."));
    steps.push(match os {
        Os::Remote | Os::Container(_) => step("The key exchange comes from the OS TLS library. Windows: Schannel, which needs the ML-KEM update and the group enabled (see the Windows Schannel entry). Linux: the system OpenSSL, which needs 3.5+ (SQL Server can also load a specific build symlinked into /opt/mssql/lib). Azure SQL and RDS: the provider decides; ask for its plans."),
        _ => step("On Linux, SQL Server uses the system OpenSSL: it needs OpenSSL 3.5+ (or a 3.5 build symlinked into /opt/mssql/lib as libssl.so / libcrypto.so), and TLS 1.3 allowed (on by default from SQL Server 2025). On Windows it's Schannel: see the Windows Schannel entry."),
    });
    if !matches!(os, Os::Remote | Os::Container(_)) {
        steps.push(os.openssl_upgrade());
    }
    Remedy {
        summary: "SQL Server negotiates only classical key exchange.".into(),
        steps,
        verify,
    }
}

fn nats_remedy(f: &Finding) -> Remedy {
    let d = f.detail.as_str();
    let verify = Some(probe_cmd(f));
    if d.contains("SSL turned off") {
        return Remedy {
            summary: "This NATS server doesn't offer TLS: clients talk to it in plaintext.".into(),
            steps: vec![
                code(
                    "Add a tls block to the server config (nats-server 2.12+ is PQ by default):",
                    "tls {\n  cert_file: \"/etc/nats/tls/server.crt\"\n  key_file:  \"/etc/nats/tls/server.key\"\n}",
                ),
                step("Point clients at it with `tls://` URLs."),
            ],
            verify,
        };
    }
    Remedy {
        summary: "NATS negotiates only classical key exchange.".into(),
        steps: vec![
            step(format!("nats-server sets its own curve list. Up to 2.11 it is X25519, P-256, P-384, P-521 only, so even a {} build stays classical. From 2.12 the list starts with X25519MLKEM768. Upgrade to nats-server 2.12+.", crate::version_table::GO_ADVICE)),
            step("If the tls block sets `curve_preferences`, add X25519MLKEM768 or remove the line."),
            step(format!("Clients: Go clients built with {} offer it; other clients follow their runtime's TLS library.", crate::version_table::GO_ADVICE)),
        ],
        verify,
    }
}

fn cockroach_remedy(f: &Finding) -> Remedy {
    let d = f.detail.as_str();
    let verify = Some(probe_cmd(f));
    if d.contains("SSL turned off") {
        return Remedy {
            summary: "This CockroachDB node runs with --insecure: SQL connections are plaintext.".into(),
            steps: vec![
                code(
                    "Create certificates and restart without --insecure:",
                    "cockroach cert create-ca --certs-dir=certs --ca-key=ca.key\ncockroach cert create-node <host> --certs-dir=certs --ca-key=ca.key\ncockroach start --certs-dir=certs ...",
                ),
            ],
            verify,
        };
    }
    Remedy {
        summary: "CockroachDB negotiates only classical key exchange.".into(),
        steps: vec![
            step(format!("CockroachDB is Go and doesn't set a curve list, so Go's defaults apply: releases built with {} offer X25519MLKEM768. Upgrade CockroachDB (`cockroach version` shows the Go version it was built with).", crate::version_table::GO_ADVICE)),
            step(format!("Clients connect with PostgreSQL drivers: libpq-based ones need OpenSSL 3.5+, the pgx Go driver needs {}, JDBC needs JDK 25.0.5+ or 27+.", crate::version_table::GO_ADVICE)),
        ],
        verify,
    }
}

fn yugabyte_remedy(f: &Finding, os: &Os) -> Remedy {
    let d = f.detail.as_str();
    let verify = Some(probe_cmd(f));
    if d.contains("SSL turned off") {
        return Remedy {
            summary: "YugabyteDB's YSQL port has TLS turned off: connections are plaintext.".into(),
            steps: vec![
                step("Turn on client-to-server encryption on every yb-tserver (`--use_client_to_server_encryption=true` with `--certs_for_client_dir`), then require it for remote clients with `hostssl` rules in `--ysql_hba_conf_csv`."),
            ],
            verify,
        };
    }
    Remedy {
        summary: "YugabyteDB's YSQL negotiates only classical key exchange.".into(),
        steps: vec![
            step("YSQL is a PostgreSQL fork using OpenSSL. PostgreSQL before 18 can only set one curve (`ssl_ecdh_curve`), which can't name a hybrid group, so check which PostgreSQL version your YugabyteDB release is based on and its OpenSSL version (`SELECT version();`), and ask Yugabyte for its PQ plans."),
            if matches!(os, Os::Remote) {
                step("The server also needs OpenSSL 3.5+.")
            } else {
                os.openssl_upgrade()
            },
        ],
        verify,
    }
}

/// Fill in `fix` on every finding that needs one. Fixes already present
/// (computed inside a container by `pq-doctor docker`, or in a saved report)
/// are kept: they were made where the OS was known.
pub fn attach(findings: &mut [Finding], os: &Os) {
    for f in findings {
        if f.fix.is_none() {
            f.fix = remedy(f, os);
        }
    }
}

// ---------------------------------------------------------------------------
// The plan: rows → actions, ranked.
//
// Rows that share a fix become one action: the same first real step (one OS
// upgrade fixes nginx, curl and PHP; Homebrew's curl fixes curl, git and nvm
// on a Mac), or the same runtime (its outbound row and its installed
// versions row). Actions are then ranked by `priority` and numbered.

/// How soon an action matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Priority {
    /// Declared targets that could not be tested.
    CouldNotTest,
    /// Network-facing services, the system TLS library they link, and
    /// plaintext reachable from the network.
    First,
    /// Outbound clients, runtimes, tunnels, databases bound to loopback.
    Then,
    /// Developer tools, installed versions, browsers, local-only listeners,
    /// and notes with nothing to switch on yet.
    Optional,
}

impl Priority {
    fn desc(self) -> &'static str {
        match self {
            Priority::CouldNotTest => "targets that could not be tested",
            Priority::First => "servers and system settings",
            Priority::Then => "outbound clients, runtimes, local databases",
            Priority::Optional => "developer tools, installed versions, browsers, local-only",
        }
    }
}

/// Headings by order of appearance: the first non-optional group is always
/// "First", the next non-optional "Then", optional stays "Optional".
fn group_headings(actions: &[Action]) -> std::collections::HashMap<Priority, String> {
    let mut map = std::collections::HashMap::new();
    let mut non_optional = 0usize;
    for a in actions {
        if map.contains_key(&a.priority) {
            continue;
        }
        let label = if a.priority == Priority::Optional {
            "Optional".to_string()
        } else if non_optional == 0 {
            non_optional += 1;
            "First".to_string()
        } else {
            non_optional += 1;
            "Then".to_string()
        };
        map.insert(a.priority, format!("{label}: {}", a.priority.desc()));
    }
    map
}

fn action_span(nums: &[usize]) -> String {
    match nums {
        [] => String::new(),
        [one] => format!("Action {one}"),
        [first, .., last] if last - first + 1 == nums.len() => {
            format!("Actions {first} to {last}")
        }
        _ => format!(
            "Actions {}",
            nums.iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// pq-doctor couldn't test this row: no verdict yet.
fn unreachable(f: &Finding) -> bool {
    let d = f.detail.as_str();
    f.status == Status::Unknown
        && (f.failure_reason.is_some()
            || d.contains("connecting to")
            || d.contains("resolving")
            || d.contains("timed out")
            || d.contains("no reply within")
            || d.contains("closed before any TLS reply")
            || d.contains("not with TLS")
            || d.contains("reset before any TLS reply")
            || d.contains("server sent "))
}

/// The ranking, in one place: how soon a row's fix matters. `all` is the
/// whole report, so a local database can be looked up in the Listening
/// services row to see whether it listens beyond loopback.
pub fn priority(f: &Finding, all: &[Finding]) -> Priority {
    use Priority::*;
    if unreachable(f) {
        return CouldNotTest;
    }
    let c = f.check.as_str();
    let database = matches!(
        c,
        "postgres" | "mysql" | "mssql" | "nats" | "cockroachdb" | "yugabytedb" | "redis"
    ) || c.starts_with("maybe-tls");
    match c {
        // macOS's LibreSSL: no server links it, only local tools do.
        "system-openssl" if f.detail.contains("LibreSSL") => Then,
        "system-openssl" | "crypto-policy" | "https-local" | "nginx" | "apache" | "ssh-server"
        | "ssh" | "tls" | "tls-signature" | "ssh-host-key" | "ldap" | "ldaps" | "ingress"
        | "smtp" | "schannel" | "rdp" | "inside-outside" | "asterisk-sip" | "asterisk-media"
        | "freeswitch-sip" | "freeswitch-media" | "kamailio-sip" => First,
        // VPN gateways carry long-lived traffic for whole networks.
        "ike" | "strongswan" | "libreswan" | "wireguard" => First,
        _ if database => {
            if loopback_only(f, all) {
                Then
            } else {
                First
            }
        }
        // A service gets a row of its own when it listens beyond loopback.
        "services" if f.items.is_empty() && !f.detail.contains("loopback only") => First,
        "services" => Optional,
        _ if c.starts_with("versions-") => Optional,
        "browser"
        | "go-cli"
        | "ssh-keys"
        | "ssh-key"
        | "x509-cert"
        | "docker-hint"
        | "tailscale"
        | "blockchain-key"
        | "blockchain-signature" => Optional,
        // outbound-*, homebrew-openssl, ssh-client, java, cloudflared, vpn,
        // macos-tls, app, pcap.
        _ => Then,
    }
}

/// `PostgreSQL (:5432)` → `5432`.
fn local_port(layer: &str) -> Option<&str> {
    let (_, rest) = layer.split_once("(:")?;
    let port = rest.split(')').next()?;
    (!port.is_empty() && port.chars().all(|c| c.is_ascii_digit())).then_some(port)
}

/// Does the Listening services row say this local port is loopback only?
/// Unknown (no such row, or the process isn't visible) counts as reachable.
fn loopback_only(f: &Finding, all: &[Finding]) -> bool {
    let Some(port) = local_port(&f.layer) else {
        return false;
    };
    let token = format!(":{port}");
    all.iter()
        .filter(|x| x.check == "services")
        .flat_map(|x| {
            x.items
                .iter()
                .map(|i| (i.name.as_str(), i.detail.as_str()))
                .chain(std::iter::once((x.layer.as_str(), x.detail.as_str())))
        })
        .find(|(name, _)| {
            name.split(|c: char| c == ',' || c.is_whitespace())
                .any(|t| t == token)
        })
        .is_some_and(|(_, d)| d.contains("loopback only"))
}

/// One thing to do, and the rows it fixes.
#[derive(Debug, Clone, Serialize)]
pub struct Action {
    /// Its number in the plan, from 1.
    pub number: usize,
    pub priority: Priority,
    /// One line: what to do.
    pub title: String,
    /// The rows (layers) this action fixes, in scan order.
    pub fixes: Vec<String>,
    /// Every step of every row, each once.
    pub steps: Vec<Step>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify: Option<String>,
    /// Some command in it runs with sudo.
    pub sudo: bool,
    /// This action is a follow-up check for info rows, not a fix.
    #[serde(skip)]
    follow_up: bool,
    /// This action is about rows that could not be tested (unknown).
    #[serde(skip)]
    could_not_test: bool,
    /// Indices into the findings: the row the action is named after first.
    #[serde(skip)]
    rows: Vec<usize>,
    /// For each step, the finding it came from.
    #[serde(skip)]
    origin: Vec<usize>,
}

/// Steps that look before they change anything.
fn is_diagnostic(s: &Step) -> bool {
    ["Find ", "Check ", "See "]
        .iter()
        .any(|p| s.text.starts_with(p))
}

/// The step that does the work: the first one that isn't a look-up.
fn lead_step(r: &Remedy) -> Option<&Step> {
    r.steps
        .iter()
        .find(|s| !is_diagnostic(s))
        .or(r.steps.first())
}

/// A step's text as a one-line title: the first sentence, without
/// parentheses or a trailing colon, at most about 90 characters.
fn short(text: &str) -> String {
    // Outside parentheses: stop at the end of the first sentence (". " before
    // a capital or a backtick, or "; "), and leave the parentheses out.
    let mut out = String::new();
    let mut depth = 0usize;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '(' => {
                depth += 1;
                if depth == 1 {
                    out.truncate(out.trim_end().len());
                }
            }
            ')' => depth = depth.saturating_sub(1),
            _ if depth > 0 => {}
            '.' | ';' if chars.peek() == Some(&' ') => {
                let mut rest = chars.clone();
                rest.next();
                let next = rest.next().unwrap_or(' ');
                if c == ';' || next.is_uppercase() || next == '`' {
                    break;
                }
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    let mut out = out
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim_end_matches([':', '.', ',', ' '])
        .to_string();
    if out.chars().count() > 60 {
        let cut: String = out.chars().take(60).collect();
        let at = cut.rfind(' ').unwrap_or(cut.len());
        out = cut[..at].trim_end_matches([',', ':', ' ', ';']).to_string();
    }
    out
}

fn title_for(f: &Finding, lead: Option<&Step>) -> String {
    if f.check == "tls"
        && f.fix
            .as_ref()
            .and_then(|r| r.steps.first())
            .is_some_and(|s| s.text.starts_with("Use a TLS stack that offers ML-KEM"))
    {
        return "Upgrade the server's TLS stack to one with ML-KEM".into();
    }
    if f.status == Status::Unknown && f.failure_reason.is_some() {
        return match f.failure_reason.as_deref() {
            Some("dns") => "Check the hostname".into(),
            Some("refused") => "Check the port is open".into(),
            Some("timeout") => "Check firewalls or raise --timeout".into(),
            Some("not_tls") => "Check the port speaks TLS".into(),
            Some("closed") | Some("reset") => "Check the TLS handshake".into(),
            Some("tls_alert") => "Check the TLS alert".into(),
            _ => "Check the endpoint".into(),
        };
    }
    if f.check == "services" && !f.items.is_empty() {
        return "Update the TLS stack of each local listening service".into();
    }
    match lead {
        Some(s) => short(&s.text),
        None => f.layer.clone(),
    }
}

/// A re-run of pq-doctor itself (several rows' checks collapse into one).
fn is_rerun(line: &str) -> bool {
    let l = line.trim_start_matches("sudo ");
    l == "pq-doctor" || l.starts_with("pq-doctor scan") || l.starts_with("pq-doctor  ")
}

fn build(findings: &[Finding], rows: Vec<usize>) -> Action {
    let anchor = &findings[rows[0]];
    let mut steps: Vec<Step> = Vec::new();
    let mut origin = Vec::new();
    for &i in &rows {
        for s in &findings[i].fix.as_ref().expect("rows have fixes").steps {
            if !steps.contains(s) {
                steps.push(s.clone());
                origin.push(i);
            }
        }
    }
    let verify = if rows.len() == 1 {
        anchor.fix.as_ref().and_then(|r| r.verify.clone())
    } else {
        let mut lines: Vec<&str> = Vec::new();
        let mut reruns: Vec<&str> = Vec::new();
        for &i in &rows {
            if let Some(v) = findings[i].fix.as_ref().and_then(|r| r.verify.as_deref()) {
                for line in v.lines() {
                    let list = if is_rerun(line) {
                        &mut reruns
                    } else {
                        &mut lines
                    };
                    if !list.contains(&line) {
                        list.push(line);
                    }
                }
            }
        }
        let rerun = match reruns.as_slice() {
            [] => None,
            [one] => Some(one.to_string()),
            many => Some(format!(
                "{}pq-doctor scan{}",
                if many.iter().any(|l| l.starts_with("sudo ")) {
                    "sudo "
                } else {
                    ""
                },
                if many.iter().any(|l| l.contains(" -v")) {
                    " -v"
                } else {
                    ""
                }
            )),
        };
        let mut all: Vec<String> = lines.into_iter().map(String::from).collect();
        all.extend(rerun);
        (!all.is_empty()).then(|| all.join("\n"))
    };
    let mut fixes_rows = rows.clone();
    fixes_rows.sort_unstable();
    let could_not_test = rows.iter().all(|&i| findings[i].status == Status::Unknown);
    let priority = if could_not_test {
        Priority::CouldNotTest
    } else {
        rows.iter()
            .map(|&i| priority(&findings[i], findings))
            .min()
            .unwrap_or(Priority::Then)
    };
    Action {
        number: 0,
        priority,
        title: title_for(anchor, anchor.fix.as_ref().and_then(lead_step)),
        fixes: fixes_rows
            .iter()
            .map(|&i| findings[i].layer.clone())
            .collect(),
        sudo: steps
            .iter()
            .any(|s| s.code.as_deref().is_some_and(|c| c.contains("sudo "))),
        follow_up: rows.iter().all(|&i| findings[i].status == Status::Info),
        could_not_test,
        steps,
        verify,
        rows,
        origin,
    }
}

/// The plan: every row with a fix, grouped into actions, ranked and
/// numbered. No row is dropped: each is in exactly one action.
pub fn plan(findings: &[Finding]) -> Vec<Action> {
    #[derive(PartialEq)]
    enum Key {
        Runtime(String),
        Step(Step),
        Alone(usize),
    }
    let todo: Vec<usize> = (0..findings.len())
        .filter(|&i| findings[i].fix.is_some())
        .collect();
    let has = |check: &str| todo.iter().any(|&i| findings[i].check == check);
    let mut groups: Vec<(Key, Vec<usize>)> = Vec::new();
    for &i in &todo {
        let f = &findings[i];
        let runtime = f
            .check
            .strip_prefix("outbound-")
            .or_else(|| f.check.strip_prefix("versions-"));
        let key = match runtime {
            Some(rt) if has(&format!("outbound-{rt}")) && has(&format!("versions-{rt}")) => {
                Key::Runtime(rt.to_string())
            }
            _ => match f.fix.as_ref().and_then(lead_step) {
                Some(s) => Key::Step(s.clone()),
                None => Key::Alone(i),
            },
        };
        match groups.iter_mut().find(|g| g.0 == key) {
            Some(g) => g.1.push(i),
            None => groups.push((key, vec![i])),
        }
    }
    let mut actions: Vec<Action> = groups
        .into_iter()
        .map(|(key, mut rows)| {
            // A runtime's action is named after its versions row: installing a
            // current version is what fixes both.
            if matches!(key, Key::Runtime(_)) {
                if let Some(p) = rows
                    .iter()
                    .position(|&i| findings[i].check.starts_with("versions-"))
                {
                    let r = rows.remove(p);
                    rows.insert(0, r);
                }
            }
            build(findings, rows)
        })
        .collect();
    actions.sort_by_key(|a| {
        (
            !a.could_not_test,
            a.priority,
            std::cmp::Reverse(a.rows.len()),
            a.rows.iter().copied().min(),
        )
    });
    for (n, a) in actions.iter_mut().enumerate() {
        a.number = n + 1;
    }
    actions
}

/// `1-3` or `4`.
fn span(nums: &[usize]) -> String {
    match nums {
        [] => String::new(),
        [one] => one.to_string(),
        [first, .., last] if last - first + 1 == nums.len() => format!("{first}-{last}"),
        _ => nums
            .iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(", "),
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The lines above the plan: how many actions, how they're ranked, which
/// one fixes the most rows, what needs root.
pub fn summary(actions: &[Action], st: &Style) -> String {
    let fixes: Vec<&Action> = actions
        .iter()
        .filter(|a| !a.follow_up && !a.could_not_test)
        .collect();
    let unknowns: Vec<&Action> = actions.iter().filter(|a| a.could_not_test).collect();
    let checks: Vec<&Action> = actions.iter().filter(|a| a.follow_up).collect();
    let fixed_rows: usize = fixes.iter().map(|a| a.fixes.len()).sum();
    let unknown_rows: usize = unknowns.iter().map(|a| a.fixes.len()).sum();
    let mut head = if fixes.is_empty() {
        "Nothing to fix.".to_string()
    } else {
        format!(
            "{} {} {}.",
            plural(fixes.len(), "action", "actions"),
            if fixes.len() == 1 { "fixes" } else { "fix" },
            plural(fixed_rows, "row", "rows"),
        )
    };
    if unknown_rows > 0 {
        head.push_str(&format!(
            " {} row{} could not be tested.",
            unknown_rows,
            if unknown_rows == 1 { "" } else { "s" }
        ));
    }
    if !checks.is_empty() {
        let suggested = fixes.is_empty() && unknown_rows == 0;
        head.push_str(&format!(
            " {} follow-up check{}{}",
            checks.len(),
            if checks.len() == 1 { "" } else { "s" },
            if suggested { " suggested." } else { "." }
        ));
    }
    let mut out = format!(
        "{} {}\n",
        st.bold(&head),
        st.dim("pq-doctor changes nothing: run these yourself, then run pq-doctor again.")
    );
    let headings = group_headings(actions);
    let mut seen: Vec<Priority> = Vec::new();
    for a in actions {
        if seen.contains(&a.priority) {
            continue;
        }
        seen.push(a.priority);
    }
    // One group's heading appears once below; the summary only lists groups
    // when there is more than one.
    if seen.len() > 1 {
        for priority in &seen {
            let nums: Vec<usize> = actions
                .iter()
                .filter(|x| x.priority == *priority)
                .map(|x| x.number)
                .collect();
            let heading = headings
                .get(priority)
                .cloned()
                .unwrap_or_else(|| priority.desc().to_string());
            out.push_str(&format!("  {heading} · {}\n", action_span(&nums)));
        }
    }
    if let Some(top) = fixes
        .iter()
        .filter(|a| a.fixes.len() > 1)
        .max_by_key(|a| (a.fixes.len(), std::cmp::Reverse(a.number)))
    {
        out.push_str(&format!(
            "  Fixes the most: {}. {} ({})\n",
            top.number,
            top.title,
            plural(top.fixes.len(), "row", "rows")
        ));
    }
    let root: Vec<usize> = actions
        .iter()
        .filter(|a| a.sudo)
        .map(|a| a.number)
        .collect();
    if !root.is_empty() {
        out.push_str(&format!("  Needs root: {}\n", span(&root)));
    }
    out
}

/// A row name, with its status when that isn't plain "not PQ ready".
fn row_name(f: &Finding) -> String {
    if f.status == Status::NotPq {
        f.layer.clone()
    } else {
        format!("{} ({})", f.layer, f.status.word())
    }
}

/// One factual clause for the plan's "Found" line: what triggered it,
/// without repeating the whole row paragraph.
fn found_clause(f: &Finding) -> String {
    if f.check == "tls" {
        let d = f.display_detail();
        if let Some(pos) = d.find("classical only:") {
            let rest = &d[pos..];
            let mut out = rest.split(';').next().unwrap_or(rest).trim().to_string();
            if let Some(pq) = d.find("PQ-only hello:") {
                let pq_rest = &d[pq + "PQ-only hello:".len()..];
                let clause = pq_rest.split(';').next().unwrap_or(pq_rest).trim();
                let trigger = if clause.contains("handshake_failure") {
                    "handshake_failure".to_string()
                } else if clause.contains("illegal_parameter") {
                    "illegal_parameter".to_string()
                } else {
                    clause.to_string()
                };
                out.push_str("; PQ-only hello got ");
                out.push_str(&trigger);
            }
            return out;
        }
        if let Some(pos) = d.find("accepts ") {
            if d[pos..].contains("but chose ") {
                let rest = &d[pos..];
                return rest.split(';').next().unwrap_or(rest).trim().to_string();
            }
        }
    }
    if f.check == "code-node-runtime" {
        let stack = f.detail.split(';').next().unwrap_or("").trim();
        let blocked = format!("permits {}", crate::version_table::NODE_BLOCKED_RANGE);
        if f.detail.contains(&blocked) {
            return format!(
                "{stack} permits {}, which bundle OpenSSL without ML-KEM",
                crate::version_table::NODE_BLOCKED_RANGE
            );
        }
        if f.detail.contains("targets a PQ-ready line") {
            return format!("{stack} targets a PQ-ready line");
        }
        if f.detail.contains("below a PQ-ready line") {
            return format!("{stack} is below a PQ-ready line");
        }
        return stack.to_string();
    }
    let flat = f
        .display_detail()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let end = flat.find(". ").map(|i| i + 1).unwrap_or(flat.len());
    let out = flat[..end].trim().to_string();
    if out.chars().count() > 180 {
        if let Some(semi) = out.rfind(';') {
            return out[..semi].trim().to_string();
        }
        if let Some(comma) = out.rfind(", ") {
            return out[..comma].trim().to_string();
        }
    }
    out
}

/// The plan as text for a terminal. `brief`: one line per action.
pub fn render(findings: &[Finding], st: &Style, brief: bool) -> String {
    let actions = plan(findings);
    if actions.is_empty() {
        return format!(
            "Nothing to fix: every layer pq-doctor checked is {}.\n",
            st.status(Status::Pq)
        );
    }
    let mut out = summary(&actions, st);
    let w = st.width.saturating_sub(10);
    let headings = group_headings(&actions);
    // A step shared with an earlier action is printed once and pointed back to.
    let mut seen: std::collections::HashMap<&Step, String> = std::collections::HashMap::new();
    let mut group = None;
    for a in &actions {
        if group != Some(a.priority) {
            group = Some(a.priority);
            let heading = headings
                .get(&a.priority)
                .cloned()
                .unwrap_or_else(|| a.priority.desc().to_string());
            out.push_str(&format!("\n{}\n", st.bold(&heading)));
        }
        let names: Vec<String> = {
            let mut rows = a.rows.clone();
            rows.sort_unstable();
            rows.iter().map(|&i| row_name(&findings[i])).collect()
        };
        if brief {
            out.push_str(&format!(
                "  {} {}  {}\n",
                st.bold(&format!("{}.", a.number)),
                a.title,
                st.dim(&format!(
                    "→ {} {}",
                    if a.could_not_test {
                        "could not test"
                    } else if a.follow_up {
                        "checks"
                    } else {
                        "fixes"
                    },
                    names.join(", ")
                ))
            ));
            continue;
        }
        out.push_str(&format!(
            "\n{} {}{}\n",
            st.bold(&format!("{}.", a.number)),
            st.bold(&a.title),
            if a.sudo {
                format!("  {}", st.dim("(sudo)"))
            } else {
                String::new()
            }
        ));
        let label = |out: &mut String, name: &str, text: &str| {
            for (k, line) in crate::ui::wrap(text, w).iter().enumerate() {
                let l = if k == 0 { name } else { "     " };
                out.push_str(&format!("   {}  {}\n", st.dim(l), line));
            }
        };
        label(
            &mut out,
            if a.could_not_test {
                "Could not test"
            } else if a.follow_up {
                "Checks"
            } else {
                "Fixes"
            },
            &names.join(", "),
        );
        let multi = a.rows.len() > 1;
        let mut rows = a.rows.clone();
        rows.sort_unstable();
        for (k, &i) in rows.iter().enumerate() {
            let f = &findings[i];
            let fact = found_clause(f);
            let text = if multi {
                format!("{}: {fact}", f.layer)
            } else {
                fact
            };
            label(&mut out, if k == 0 { "Found" } else { "     " }, &text);
        }
        if let Some(r) = findings[a.rows[0]].fix.as_ref() {
            label(&mut out, "Why  ", &r.summary);
        }
        for (j, s) in a.steps.iter().enumerate() {
            let letter = (b'a' + (j as u8).min(25)) as char;
            if let Some(first) = seen.get(s) {
                out.push_str(&format!(
                    "   {letter}. {}\n",
                    st.dim(&format!("Same as step {first} above."))
                ));
                continue;
            }
            seen.insert(s, format!("{}{letter}", a.number));
            // A step only one of the rows needs says which.
            let text = if multi && a.origin[j] != a.rows[0] {
                format!("For {}: {}", findings[a.origin[j]].layer, s.text)
            } else {
                s.text.clone()
            };
            for (k, line) in crate::ui::wrap(&text, st.width.saturating_sub(6))
                .iter()
                .enumerate()
            {
                if k == 0 {
                    out.push_str(&format!("   {letter}. {line}\n"));
                } else {
                    out.push_str(&format!("      {line}\n"));
                }
            }
            if let Some(c) = &s.code {
                for line in c.lines() {
                    out.push_str(&format!("        {}\n", st.code(line)));
                }
            }
        }
        if let Some(v) = &a.verify {
            out.push_str(&format!("   {}\n", st.dim("Check")));
            for line in v.lines() {
                out.push_str(&format!("        {}\n", st.code(line)));
            }
        }
        let mut links: Vec<String> = Vec::new();
        for &i in &a.rows {
            let l = crate::report::glossary_link(&findings[i].check);
            if !links.contains(&l) {
                links.push(l);
            }
        }
        for (k, l) in links.iter().enumerate() {
            out.push_str(&format!(
                "   {}   {}\n",
                st.dim(if k == 0 { "More" } else { "    " }),
                st.dim(l)
            ));
        }
    }
    if brief {
        out.push_str(&format!(
            "\n{}\n",
            st.dim("The commands for each: the same command without --brief.")
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(layer: &str, status: Status, detail: &str) -> Finding {
        Finding::new(layer, status, detail)
    }

    #[test]
    fn os_release_parsing() {
        assert_eq!(
            Os::from_os_release("ID=ubuntu\nVERSION_ID=\"24.04\"\n"),
            Os::Ubuntu(24, 4)
        );
        assert_eq!(
            Os::from_os_release("ID=debian\nVERSION_ID=\"12\""),
            Os::Debian(12)
        );
        assert_eq!(
            Os::from_os_release("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.4\""),
            Os::RhelLike(9)
        );
        assert_eq!(
            Os::from_os_release("ID=alpine\nVERSION_ID=3.22.1"),
            Os::Alpine(3, 22)
        );
    }

    // os-release files as the distros ship them (trimmed to the fields that
    // matter; the Amazon, SUSE, Arch, Wolfi and Oracle ones are copied from
    // their official container images, December 2026).
    const AL2: &str = "NAME=\"Amazon Linux\"\nVERSION=\"2\"\nID=\"amzn\"\nID_LIKE=\"centos rhel fedora\"\nVERSION_ID=\"2\"\nPRETTY_NAME=\"Amazon Linux 2\"\n";
    const AL2023: &str = "NAME=\"Amazon Linux\"\nVERSION=\"2023\"\nID=\"amzn\"\nID_LIKE=\"fedora\"\nVERSION_ID=\"2023\"\nPLATFORM_ID=\"platform:al2023\"\nPRETTY_NAME=\"Amazon Linux 2023.12.20261127\"\n";
    const SLES15: &str = "NAME=\"SLES\"\nVERSION=\"15-SP7\"\nVERSION_ID=\"15.7\"\nPRETTY_NAME=\"SUSE Linux Enterprise Server 15 SP7\"\nID=\"sles\"\nID_LIKE=\"suse\"\n";
    const SLES16: &str = "NAME=\"SLES\"\nVERSION=\"16.0\"\nVERSION_ID=\"16.0\"\nPRETTY_NAME=\"SUSE Linux Enterprise Server 16.0\"\nID=\"sles\"\nID_LIKE=\"suse\"\n";
    const LEAP15: &str = "NAME=\"openSUSE Leap\"\nVERSION=\"15.6\"\nID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\nVERSION_ID=\"15.6\"\n";
    const LEAP16: &str = "NAME=\"openSUSE Leap\"\nVERSION=\"16.0\"\nID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\nVERSION_ID=\"16.0\"\n";
    const TUMBLEWEED: &str = "NAME=\"openSUSE Tumbleweed\"\nID=\"opensuse-tumbleweed\"\nID_LIKE=\"opensuse suse\"\nVERSION_ID=\"20261203\"\n";
    const ARCH: &str = "NAME=\"Arch Linux\"\nPRETTY_NAME=\"Arch Linux\"\nID=arch\nBUILD_ID=rolling\nVERSION_ID=20261129.0.632636\n";
    const MANJARO: &str =
        "NAME=\"Manjaro Linux\"\nID=\"manjaro\"\nID_LIKE=\"arch\"\nBUILD_ID=rolling\n";
    const WOLFI: &str = "ID=wolfi\nNAME=\"Wolfi\"\nPRETTY_NAME=\"Wolfi\"\nVERSION_ID=\"20230201\"\nHOME_URL=\"https://wolfi.dev\"\n";
    const OL8: &str = "NAME=\"Oracle Linux Server\"\nVERSION=\"8.10\"\nID=\"ol\"\nID_LIKE=\"fedora\"\nVERSION_ID=\"8.10\"\n";
    const OL9: &str = "NAME=\"Oracle Linux Server\"\nVERSION=\"9.9\"\nID=\"ol\"\nID_LIKE=\"fedora\"\nVERSION_ID=\"9.9\"\n";
    const OL10: &str = "NAME=\"Oracle Linux Server\"\nVERSION=\"10.3\"\nID=\"ol\"\nID_LIKE=\"fedora\"\nVERSION_ID=\"10.3\"\n";
    // From each project's source: bottlerocket-core-kit packages/release,
    // flatcar/scripts, siderolabs/talos pkg/machinery/version/os-release,
    // FreeBSD libexec/rc/rc.d/os-release.
    const BOTTLEROCKET: &str = "NAME=Bottlerocket\nID=bottlerocket\nVERSION=\"1.50.0 (aws-k8s-1.34)\"\nPRETTY_NAME=\"Bottlerocket OS 1.50.0 (aws-k8s-1.34)\"\nVARIANT_ID=aws-k8s-1.34\nVERSION_ID=1.50.0\n";
    const FLATCAR: &str = "NAME=\"Flatcar Container Linux by Kinvolk\"\nID=flatcar\nID_LIKE=coreos\nVERSION=4459.2.1\nVERSION_ID=4459.2.1\n";
    const TALOS: &str =
        "NAME=\"Talos\"\nID=talos\nVERSION_ID=v1.12.0\nPRETTY_NAME=\"Talos (v1.12.0)\"\n";
    const FREEBSD: &str = "NAME=FreeBSD\nVERSION=\"14.3-RELEASE-p5\"\nVERSION_ID=\"14.3\"\nID=freebsd\nANSI_COLOR=\"0;31\"\nPRETTY_NAME=\"FreeBSD 14.3-RELEASE-p5\"\n";

    #[test]
    fn os_release_parsing_more_distros() {
        let p = Os::from_os_release;
        assert_eq!(
            p(AL2),
            Os::AmazonLinux(2),
            "ID_LIKE has rhel, but it's not EL"
        );
        assert_eq!(p(AL2023), Os::AmazonLinux(2023));
        assert_eq!(p(SLES15), Os::Sles(15, 7));
        assert_eq!(p(SLES16), Os::Sles(16, 0));
        assert_eq!(p(LEAP15), Os::Leap(15, 6));
        assert_eq!(p(LEAP16), Os::Leap(16, 0));
        assert_eq!(p(TUMBLEWEED), Os::Tumbleweed);
        assert_eq!(p(ARCH), Os::Arch);
        assert_eq!(p(MANJARO), Os::Arch);
        assert_eq!(p(WOLFI), Os::Wolfi);
        assert_eq!(p(OL8), Os::RhelLike(8));
        assert_eq!(p(OL9), Os::RhelLike(9));
        assert_eq!(p(OL10), Os::RhelLike(10));
        assert_eq!(p(BOTTLEROCKET), Os::ContainerHost("Bottlerocket".into()));
        assert_eq!(
            p(FLATCAR),
            Os::ContainerHost("Flatcar Container Linux by Kinvolk".into())
        );
        assert_eq!(p(TALOS), Os::ContainerHost("Talos".into()));
        assert_eq!(p(FREEBSD), Os::FreeBsd(14, 3));
        assert_eq!(Os::from_uname("openbsd", "7.8"), Os::OpenBsd(7, 8));
        assert_eq!(
            Os::from_uname("freebsd", "15.0-RELEASE-p1"),
            Os::FreeBsd(15, 0)
        );
        assert_eq!(Os::from_uname("netbsd", "10.1"), Os::Other("netbsd".into()));
    }

    fn old_openssl() -> Finding {
        f(
            "System OpenSSL",
            Status::NotPq,
            "OpenSSL 3.0.13 has no ML-KEM; needs OpenSSL 3.5+",
        )
    }

    /// Every command in a remedy, joined.
    fn commands(r: &Remedy) -> String {
        r.steps
            .iter()
            .filter_map(|s| s.code.as_deref())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn all_text(r: &Remedy) -> String {
        r.steps
            .iter()
            .map(|s| format!("{} {}", s.text, s.code.as_deref().unwrap_or("")))
            .collect::<Vec<_>>()
            .join("\n")
    }

    const OTHER_PACKAGE_MANAGERS: [&str; 7] =
        ["apt", "dnf", "yum", "zypper", "pacman", "apk ", "pkg "];

    /// The OS's own package manager is used, and no other one.
    fn uses_only(r: &Remedy, own: &str) {
        let cmds = commands(r);
        assert!(cmds.contains(own), "{own} missing from:\n{cmds}");
        for pm in OTHER_PACKAGE_MANAGERS {
            // FreeBSD: freebsd-update for the base system, pkg for packages.
            let freebsd_pkg = pm == "pkg " && own.starts_with("freebsd-update");
            if !own.starts_with(pm.trim()) && !freebsd_pkg {
                assert!(!cmds.contains(pm), "{pm} in a {own} plan:\n{cmds}");
            }
        }
        assert!(!cmds.contains("do-release-upgrade"), "{cmds}");
    }

    #[test]
    fn heal_uses_each_distros_package_manager() {
        let fix = |os: &Os| remedy(&old_openssl(), os).unwrap();
        uses_only(
            &fix(&Os::AmazonLinux(2023)),
            "dnf upgrade --releasever=latest",
        );
        uses_only(&fix(&Os::RhelLike(9)), "dnf upgrade");
        uses_only(&fix(&Os::Leap(15, 6)), "zypper");
        assert!(commands(&fix(&Os::Leap(15, 6))).contains("opensuse-migration-tool"));
        uses_only(&fix(&Os::Leap(16, 0)), "zypper update");
        uses_only(&fix(&Os::Sles(16, 0)), "zypper update");
        uses_only(&fix(&Os::Tumbleweed), "zypper dup");
        uses_only(&fix(&Os::Arch), "pacman -Syu");
        uses_only(&fix(&Os::Wolfi), "apk upgrade");
        uses_only(&fix(&Os::FreeBsd(14, 3)), "freebsd-update -r 15");
        uses_only(&fix(&Os::FreeBsd(15, 0)), "freebsd-update fetch install");
        uses_only(&fix(&Os::OpenBsd(7, 8)), "sysupgrade");
        assert!(!commands(&fix(&Os::OpenBsd(7, 8))).contains("sudo"));
    }

    #[test]
    fn heal_says_where_a_release_has_no_path() {
        let fix = |os: &Os| remedy(&old_openssl(), os).unwrap();
        // Amazon Linux 2: no OpenSSL 3.5 ever, no in-place upgrade.
        let al2 = fix(&Os::AmazonLinux(2));
        assert!(all_text(&al2).contains("Amazon Linux 2023"));
        assert!(commands(&al2).is_empty(), "{}", commands(&al2));
        // SLES 15 and EL8: move to the next major release.
        assert!(all_text(&fix(&Os::Sles(15, 7))).contains("SLES 16"));
        assert!(all_text(&fix(&Os::RhelLike(8))).contains("EL10"));
        assert!(all_text(&fix(&Os::RhelLike(8))).contains("Leapp"));
        // Amazon Linux 2023 and EL9: the crypto policy is the second half.
        for os in [Os::AmazonLinux(2023), Os::RhelLike(9)] {
            assert!(commands(&fix(&os)).contains("update-crypto-policies --set DEFAULT:PQ"));
        }
    }

    #[test]
    fn container_os_gets_no_package_commands() {
        for name in [
            "Bottlerocket",
            "Flatcar Container Linux by Kinvolk",
            "Talos",
        ] {
            let os = Os::ContainerHost(name.into());
            for finding in [
                old_openssl(),
                f(
                    "SSH server (:22)",
                    Status::NotPq,
                    "SSH-2.0-OpenSSH_8.8p1: no PQ key exchange offered",
                ),
                f(
                    "nginx config",
                    Status::NotPq,
                    "nginx uses OpenSSL 3.0.13, which has no ML-KEM",
                ),
            ] {
                let r = remedy(&finding, &os).unwrap();
                let cmds = commands(&r);
                for pm in OTHER_PACKAGE_MANAGERS
                    .iter()
                    .chain(&["do-release-upgrade", "freebsd-update"])
                {
                    assert!(!cmds.contains(pm), "{name}: {pm} in\n{cmds}");
                }
            }
            let r = remedy(&old_openssl(), &os).unwrap();
            let cmds = commands(&r);
            assert!(
                cmds.contains("pq-doctor docker") && cmds.contains("pq-doctor k8s"),
                "{cmds}"
            );
            assert!(all_text(&r).contains(name));
        }
    }

    #[test]
    fn containers_rebuild_on_the_right_base() {
        let fix =
            |inner: Os| commands(&remedy(&old_openssl(), &Os::Container(Box::new(inner))).unwrap());
        assert!(fix(Os::AmazonLinux(2)).contains("FROM amazonlinux:2023"));
        assert!(fix(Os::Leap(15, 6)).contains("FROM opensuse/leap:16.0"));
        assert!(fix(Os::Arch).contains("FROM archlinux:latest"));
        assert!(fix(Os::Wolfi).contains("cgr.dev/chainguard"));
        for inner in [Os::AmazonLinux(2023), Os::Wolfi, Os::Arch, Os::Leap(15, 6)] {
            let c = fix(inner);
            assert!(
                !c.contains("dnf") && !c.contains("zypper") && !c.contains("pacman"),
                "{c}"
            );
        }
    }

    #[test]
    fn amazon_linux_2023_policy_fixes_tls_and_ssh_in_one_action() {
        let os = Os::AmazonLinux(2023);
        let policy = remedy(
            &f("System crypto policy", Status::NotPq, "DEFAULT: OpenSSL group list has no ML-KEM, so every program using the system policy stays classical")
                .with_check("crypto-policy"),
            &os,
        )
        .unwrap();
        let https = remedy(
            &f(
                "HTTPS on this box (:443)",
                Status::NotPq,
                "TLS 1.3, classical only: X25519",
            )
            .with_check("https-local"),
            &os,
        )
        .unwrap();
        let ssh = remedy(
            &f(
                "SSH server (:22)",
                Status::NotPq,
                "OpenSSH_9.9: only classical key exchange (curve25519-sha256, ...)",
            )
            .with_check("ssh-server"),
            &os,
        )
        .unwrap();
        let lead = lead_step(&policy).unwrap();
        assert_eq!(
            lead.code.as_deref(),
            Some("sudo update-crypto-policies --set DEFAULT:PQ")
        );
        assert_eq!(lead_step(&https), Some(lead));
        assert_eq!(lead_step(&ssh), Some(lead));
        // Elsewhere, a modern OpenSSH without ML-KEM points at a KexAlgorithms line.
        let deb = remedy(
            &f(
                "SSH server (:22)",
                Status::NotPq,
                "OpenSSH_10.0: only classical key exchange",
            )
            .with_check("ssh-server"),
            &Os::Debian(13),
        )
        .unwrap();
        assert!(!commands(&deb).contains("update-crypto-policies"));
    }

    #[test]
    fn bsd_services_use_rc() {
        let ssh = f(
            "SSH server (:22)",
            Status::NotPq,
            "SSH-2.0-OpenSSH_10.0: no PQ key exchange offered",
        );
        let fb = commands(&remedy(&ssh, &Os::FreeBsd(15, 0)).unwrap());
        assert!(
            fb.contains("sudo service sshd reload") && !fb.contains("systemctl"),
            "{fb}"
        );
        let ob = commands(&remedy(&ssh, &Os::OpenBsd(7, 8)).unwrap());
        assert!(
            ob.contains("doas rcctl reload sshd")
                && !ob.contains("systemctl")
                && !ob.contains("sudo"),
            "{ob}"
        );
        let pin = f(
            "nginx config",
            Status::NotPq,
            "ssl_ecdh_curve pins classical groups (prime256v1); add X25519MLKEM768",
        );
        let fb = commands(&remedy(&pin, &Os::FreeBsd(15, 0)).unwrap());
        assert!(fb.contains("sudo service nginx reload"), "{fb}");
    }

    #[test]
    fn pq_rows_need_nothing() {
        assert!(remedy(&f("SSH server (:22)", Status::Pq, "x"), &Os::Remote).is_none());
    }

    #[test]
    fn ubuntu_upgrade_is_os_aware() {
        let r = remedy(
            &f(
                "System OpenSSL",
                Status::NotPq,
                "OpenSSL 3.0.13 has no ML-KEM; needs OpenSSL 3.5+",
            ),
            &Os::Ubuntu(24, 4),
        )
        .unwrap();
        assert_eq!(r.steps[0].code.as_deref(), Some("sudo do-release-upgrade"));
        assert!(r.steps[0].text.contains("24.04"));
    }

    #[test]
    fn nginx_pin_gets_the_config_line() {
        let r = remedy(
            &f(
                "nginx config",
                Status::NotPq,
                "ssl_ecdh_curve pins classical groups (prime256v1); add X25519MLKEM768",
            ),
            &Os::Debian(13),
        )
        .unwrap();
        assert!(r.steps.iter().any(|s| s.code.as_deref()
            == Some("ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;")));
    }

    #[test]
    fn apache_remedies() {
        let pin = remedy(
            &f(
                "Apache config",
                Status::NotPq,
                "SSLOpenSSLConfCmd Curves pins classical groups (prime256v1); add X25519MLKEM768",
            ),
            &Os::Debian(13),
        )
        .unwrap();
        let codes: Vec<&str> = pin.steps.iter().filter_map(|s| s.code.as_deref()).collect();
        assert!(
            codes.contains(&"SSLOpenSSLConfCmd Curves X25519MLKEM768:X25519:prime256v1:secp384r1")
        );
        assert!(codes.contains(&"sudo apache2ctl configtest && sudo systemctl reload apache2"));

        let proto = remedy(
            &f(
                "Apache config",
                Status::NotPq,
                "SSLProtocol TLSv1.2 excludes TLSv1.3, and ML-KEM needs TLS 1.3",
            ),
            &Os::RhelLike(10),
        )
        .unwrap();
        let codes: Vec<&str> = proto
            .steps
            .iter()
            .filter_map(|s| s.code.as_deref())
            .collect();
        assert!(codes.contains(&"SSLProtocol -all +TLSv1.2 +TLSv1.3"));
        assert!(codes.contains(&"sudo apachectl configtest && sudo systemctl reload httpd"));

        let lib = remedy(
            &f(
                "Apache config",
                Status::NotPq,
                "mod_ssl uses the system OpenSSL 3.0.13, which has no ML-KEM; no SSLOpenSSLConfCmd Curves/Groups override",
            ),
            &Os::Ubuntu(24, 4),
        )
        .unwrap();
        assert_eq!(
            lib.steps[0].code.as_deref(),
            Some("sudo do-release-upgrade")
        );
        let mac = remedy(
            &f(
                "Apache config",
                Status::NotPq,
                "SSLProtocol TLSv1.2 excludes TLSv1.3",
            ),
            &Os::Mac,
        )
        .unwrap();
        assert!(mac
            .steps
            .iter()
            .any(|s| s.code.as_deref()
                == Some("apachectl configtest && brew services restart httpd")));
    }

    #[test]
    fn modern_lib_negotiating_classical_points_at_pins() {
        let r = remedy(
            &f(
                "PHP outbound (curl ext)",
                Status::NotPq,
                "negotiated X25519, classical (OpenSSL 3.5.1)",
            ),
            &Os::RhelLike(10),
        )
        .unwrap();
        assert!(r.summary.contains("removed it"));
        let old = remedy(
            &f(
                "PHP outbound (curl ext)",
                Status::NotPq,
                "negotiated X25519, classical (OpenSSL 3.0.13)",
            ),
            &Os::Ubuntu(24, 4),
        )
        .unwrap();
        assert!(old.steps[0].text.contains("26.04"));
    }

    #[test]
    fn postgres_and_plaintext_and_unreachable() {
        let pg = remedy(
            &f(
                "svc shop/db:5432",
                Status::NotPq,
                "TLS 1.3, only classical (secp256r1)",
            )
            .with_check("postgres"),
            &Os::Remote,
        )
        .unwrap();
        assert!(pg
            .steps
            .iter()
            .any(|s| s.code.as_deref().is_some_and(|c| c.contains("ssl_groups"))));

        let off = remedy(
            &f(
                "mysql db:3306",
                Status::NotPq,
                "SSL turned off: connections are plaintext (fine only if it never leaves the box)",
            )
            .with_check("mysql"),
            &Os::Remote,
        )
        .unwrap();
        assert!(off.summary.contains("plaintext"));
        assert!(off.steps.iter().any(|s| s
            .code
            .as_deref()
            .is_some_and(|c| c.contains("require_secure_transport"))));
        assert_eq!(
            off.verify.as_deref(),
            Some("pq-doctor probe mysql://db:3306")
        );
        let classical = remedy(
            &f(
                "mysql db:3306",
                Status::NotPq,
                "TLS 1.3, classical only: secp256r1; cert RSA-2048 (classical); server 8.4.13",
            )
            .with_check("mysql"),
            &Os::Remote,
        )
        .unwrap();
        assert!(classical
            .steps
            .iter()
            .any(|s| s.code.as_deref().is_some_and(|c| c.contains("force_pqc"))));

        let redis = remedy(
            &f(
                "redis cache:6379",
                Status::NotPq,
                "no TLS handshake on this port (plaintext redis?)",
            )
            .with_check("redis"),
            &Os::Remote,
        )
        .unwrap();
        assert!(redis.summary.contains("plaintext"));

        let gone = remedy(
            &f(
                "tls x:443",
                Status::Unknown,
                "connecting to x:443: timed out",
            ),
            &Os::Remote,
        )
        .unwrap();
        assert!(gone.summary.contains("no verdict yet"), "{}", gone.summary);
        assert_eq!(
            gone.verify.as_deref(),
            Some("pq-doctor probe x:443 --timeout 15")
        );
        assert_eq!(
            probe_cmd(&f("svc shop/db:5432", Status::NotPq, "")),
            "pq-doctor probe db.shop.svc:5432   # from inside the cluster"
        );
        assert_eq!(
            probe_cmd(&f("ssh git.example.com:22", Status::NotPq, "")),
            "pq-doctor probe ssh://git.example.com:22"
        );
        assert_eq!(
            probe_cmd(&f("PostgreSQL (:5432)", Status::NotPq, "")),
            "pq-doctor scan"
        );
    }

    #[test]
    fn service_remedies() {
        let mssql = remedy(
            &f(
                "mssql db:1433",
                Status::NotPq,
                "TLS 1.2, classical only: X25519 (TDS 7.x encryption stops at TLS 1.2; PQ needs TDS 8.0 strict); cert RSA-2048 (classical); server 16.0.4315 (TDS 7.x)",
            )
            .with_check("mssql"),
            &Os::Remote,
        )
        .unwrap();
        assert!(mssql.steps[0].text.contains("TDS 8.0 strict"));
        assert_eq!(
            mssql.verify.as_deref(),
            Some("pq-doctor probe mssql://db:1433")
        );

        let nats = remedy(
            &f(
                "nats mq:4222",
                Status::NotPq,
                "TLS 1.3, classical only: X25519; server nats-server 2.10.29",
            )
            .with_check("nats"),
            &Os::Remote,
        )
        .unwrap();
        assert!(nats.steps[0].text.contains("2.12"));
        let off = remedy(
            &f(
                "cockroachdb db:26257",
                Status::NotPq,
                "SSL turned off: connections are plaintext",
            )
            .with_check("cockroachdb"),
            &Os::Remote,
        )
        .unwrap();
        assert!(off.summary.contains("--insecure"));

        let qdrant = remedy(
            &f(
                "qdrant vec:6333",
                Status::NotPq,
                "TLS 1.3, classical only: X25519",
            )
            .with_check("maybe-tls:qdrant"),
            &Os::Remote,
        )
        .unwrap();
        assert_eq!(qdrant.steps.len(), 1);
        assert!(qdrant.steps[0].text.contains("ring"));
        assert_eq!(
            qdrant.verify.as_deref(),
            Some("pq-doctor probe qdrant://vec:6333")
        );

        let oracle = remedy(
            &f(
                "oracle db:1521",
                Status::NotPq,
                "no TLS handshake on this port: plain Oracle Net",
            )
            .with_check("maybe-tls:oracle"),
            &Os::Remote,
        )
        .unwrap();
        assert!(oracle.steps[0].text.contains("TCPS"));
        assert_eq!(
            crate::report::glossary_link("maybe-tls:oracle"),
            format!("{}#oracle", crate::report::GLOSSARY_URL)
        );
        assert_eq!(
            crate::report::glossary_link("maybe-tls:kafka"),
            format!("{}#maybe-tls", crate::report::GLOSSARY_URL)
        );
    }

    #[test]
    fn ssh_old_vs_overridden() {
        let old = remedy(
            &f(
                "ssh h:22",
                Status::NotPq,
                "SSH-2.0-OpenSSH_8.8p1: offers only classical kex",
            ),
            &Os::Remote,
        )
        .unwrap();
        assert!(old.steps[0].text.contains("8.8"));
        let pinned = remedy(
            &f(
                "ssh h:22",
                Status::NotPq,
                "SSH-2.0-OpenSSH_10.0p2: offers only classical kex",
            ),
            &Os::Remote,
        )
        .unwrap();
        assert!(pinned.steps[0].text.contains("KexAlgorithms"));
    }

    #[test]
    fn render_lists_every_fix() {
        let mut fs = vec![
            f("SSH server (:22)", Status::Pq, "ok"),
            f(
                "Tailscale",
                Status::Partial,
                "1.90: WireGuard data plane is not PQ",
            ),
        ];
        attach(&mut fs, &Os::Debian(13));
        let out = render(&fs, &Style::plain(100), false);
        assert!(out.starts_with("1 action fixes 1 row."), "{out}");
        assert!(out.contains("Tailscale") && !out.contains("SSH server"));
        // A shared step is printed once.
        let mut two = vec![
            f(
                "System OpenSSL",
                Status::NotPq,
                "OpenSSL 3.0.13 has no ML-KEM",
            ),
            f(
                "curl outbound",
                Status::NotPq,
                "negotiated X25519, classical (OpenSSL 3.0.13)",
            ),
        ];
        attach(&mut two, &Os::Ubuntu(24, 4));
        let out = render(&two, &Style::plain(100), false);
        assert_eq!(out.matches("do-release-upgrade").count(), 1, "{out}");
        assert!(
            out.contains("Fixes  System OpenSSL, curl outbound"),
            "{out}"
        );
        let none = render(&fs[..1], &Style::plain(100), false);
        assert!(none.starts_with("Nothing to fix: every layer pq-doctor checked is PQ ready."));
    }
    #[test]
    fn services_remedies_by_stack() {
        let os = Os::Ubuntu(24, 4);
        let row = f(
            "traefik :443 (Go)",
            Status::NotPq,
            "Go: built with go1.22, no ML-KEM before Go 1.24 · /usr/local/bin/traefik · pid 10",
        )
        .with_check("services");
        let r = remedy(&row, &os).unwrap();
        assert!(r.steps[0].text.contains("Go 1.24"));
        let summary = f("Listening services", Status::NotPq, "3 listening processes")
            .with_check("services")
            .with_items(vec![
                crate::report::Item {
                    name: "haproxy :443".into(),
                    status: Some(Status::NotPq),
                    detail:
                        "OpenSSL 3.0.13 (loads /usr/lib/x86_64-linux-gnu/libssl.so.3): no ML-KEM · loopback only"
                            .into(),
                },
                crate::report::Item {
                    name: "app :8443".into(),
                    status: Some(Status::NotPq),
                    detail: "rustls 0.21.12 with ring (inferred): ring has no ML-KEM · pid 4 · loopback only".into(),
                },
                crate::report::Item {
                    name: "caddy :443".into(),
                    status: Some(Status::Pq),
                    detail: "Go: built with go1.25".into(),
                },
            ]);
        let r = remedy(&summary, &os).unwrap();
        let text: Vec<&str> = r.steps.iter().map(|s| s.text.as_str()).collect();
        assert!(text.iter().any(|t| t.contains("26.04")), "{text:?}");
        assert!(text
            .iter()
            .any(|t| t.starts_with("haproxy :443: links the system OpenSSL")));
        assert!(text.iter().any(|t| t.contains("aws-lc-rs")));
        assert!(!text.iter().any(|t| t.contains("caddy")));
    }

    #[test]
    fn java_remedies_follow_the_setting() {
        let os = Os::Ubuntu(24, 4);
        // The summary row carries settings on its items, not in its detail.
        let row = f(
            "Java runtimes installed",
            Status::NotPq,
            "0 of 1 runtimes PQ; classical: 27 (JSSE)",
        )
        .with_check("versions-java")
        .with_items(vec![crate::report::Item {
            name: "27".into(),
            status: Some(Status::NotPq),
            detail: "JSSE · SDKMAN! · ~/.sdkman/candidates/java/27 · jdk.tls.namedGroups = X25519"
                .into(),
        }]);
        let text: Vec<String> = remedy(&row, &os)
            .unwrap()
            .steps
            .iter()
            .map(|s| s.text.clone())
            .collect();
        assert!(
            text.iter().any(|t| t.contains("jdk.tls.namedGroups")),
            "{text:?}"
        );

        // A per-service JVM row uses its own detail, not the version only.
        let row = f(
            "kafka :9092 (JVM)",
            Status::NotPq,
            "JVM: JDK 27: jdk.tls.namedGroups = X25519, which leaves out ML-KEM at /opt/jdk",
        )
        .with_check("services");
        let text: Vec<String> = remedy(&row, &os)
            .unwrap()
            .steps
            .iter()
            .map(|s| s.text.clone())
            .collect();
        assert!(
            text.iter().any(|t| t.contains("jdk.tls.namedGroups")),
            "{text:?}"
        );
        assert!(
            !text.iter().any(|t| t.contains("runs on a JDK before 27")),
            "{text:?}"
        );

        // A provider, or a runtime we couldn't read, is not an upgrade.
        let row = f(
            "app :8500 (JVM)",
            Status::NotPq,
            "JVM: JDK 27: Bouncy Castle ahead of SunJSSE; pq-doctor can't tell what it offers",
        )
        .with_check("services");
        assert!(remedy(&row, &os).unwrap().steps[0]
            .text
            .contains("Bouncy Castle"));

        let row = f(
            "kafka :9092 (JVM)",
            Status::NotPq,
            "JVM: JDK 27: jdk.tls.disabledAlgorithms = X25519MLKEM768 disables ML-KEM at /opt/jdk",
        )
        .with_check("services");
        assert!(remedy(&row, &os).unwrap().steps[0]
            .text
            .contains("disabledAlgorithms"));

        let row = f(
            "Java runtimes installed",
            Status::NotPq,
            "0 of 1 runtimes PQ; classical: 27 (JSSE)",
        )
        .with_check("versions-java")
        .with_items(vec![crate::report::Item {
            name: "27".into(),
            status: Some(Status::NotPq),
            detail: "JSSE · SDKMAN! · ~/.sdkman/candidates/java/27 · jdk.tls.server.protocols = TLSv1.2 excludes TLS 1.3"
                .into(),
        }]);
        assert!(remedy(&row, &os).unwrap().steps.iter().any(|s| {
            s.text.contains("protocol lists")
                || s.code
                    .as_deref()
                    .is_some_and(|c| c.contains("server.protocols"))
        }));

        let row = f(
            "app :8500 (JVM)",
            Status::Unknown,
            "JVM: JDK 27: a -jar application may bundle its own TLS provider and pq-doctor does not open the jar; pq-doctor can't tell its TLS settings",
        )
        .with_check("services");
        assert!(remedy(&row, &os).unwrap().steps[0]
            .text
            .contains("could not read its runtime settings"));
    }

    #[test]
    fn openssl_config_remedy() {
        let row = f(
            "System OpenSSL",
            Status::NotPq,
            "OpenSSL 3.5.4: openssl.cnf Groups = X25519 leaves out ML-KEM",
        )
        .with_check("system-openssl");
        let r = remedy(&row, &Os::Ubuntu(24, 4)).unwrap();
        assert!(r.summary.contains("config line removes ML-KEM"));
        assert!(r.steps.iter().any(|s| s
            .code
            .as_deref()
            .is_some_and(|c| c.contains("Groups = X25519MLKEM768"))));

        let unreadable = f(
            "System OpenSSL",
            Status::Unknown,
            "OpenSSL 3.5.4: /etc/ssl/openssl.cnf could not be read; pq-doctor can't tell its OpenSSL groups",
        )
        .with_check("system-openssl");
        let r = remedy(&unreadable, &Os::Ubuntu(24, 4)).unwrap();
        assert!(r.summary.contains("could not read"));
        assert!(r.steps.iter().any(|s| s.text.contains("permissions")));
        assert!(!r.steps.iter().any(|s| s
            .code
            .as_deref()
            .is_some_and(|c| c.contains("Groups = X25519MLKEM768"))));
    }

    fn ubuntu_server() -> Vec<Finding> {
        let mut fs = vec![
            f(
                "System OpenSSL",
                Status::NotPq,
                "OpenSSL 3.0.13: doesn't support X25519MLKEM768 (tested)",
            ),
            f(
                "HTTPS on this box (:443)",
                Status::NotPq,
                "TLS 1.3, classical only: X25519",
            ),
            f(
                "nginx config",
                Status::NotPq,
                "OpenSSL 3.0.13 has no ML-KEM; no ssl_ecdh_curve override",
            ),
            f("SSH server (:22)", Status::Pq, "OpenSSH_9.6p1"),
            f(
                "curl outbound",
                Status::NotPq,
                "negotiated X25519, classical (OpenSSL 3.0.13)",
            ),
            f(
                "PHP outbound (curl ext)",
                Status::NotPq,
                "negotiated X25519, classical (OpenSSL 3.0.13)",
            ),
            f(
                "PostgreSQL (:5432)",
                Status::NotPq,
                "TLS 1.3, classical only: secp256r1",
            ),
            f(
                "Google Chrome (browser)",
                Status::NotPq,
                "120.0: no ML-KEM by default",
            )
            .with_check("browser"),
        ];
        attach(&mut fs, &Os::Ubuntu(24, 4));
        fs
    }

    #[test]
    fn priority_ranking() {
        use Priority::*;
        let p = |row: Finding| priority(&row, std::slice::from_ref(&row));
        // Network-facing, and the system library servers link.
        assert_eq!(
            p(f("System OpenSSL", Status::NotPq, "OpenSSL 3.0.13")),
            First
        );
        assert_eq!(p(f("nginx config", Status::NotPq, "x")), First);
        assert_eq!(p(f("SSH server (:22)", Status::NotPq, "x")), First);
        assert_eq!(p(f("tls api.example.com:443", Status::NotPq, "x")), First);
        assert_eq!(p(f("postgres db:5432", Status::NotPq, "x")), First);
        assert_eq!(
            p(f("Asterisk media (SRTP)", Status::NotPq, "x").with_check("asterisk-media")),
            First
        );
        // macOS's LibreSSL: only local tools use it.
        assert_eq!(
            p(f("System OpenSSL", Status::NotPq, "LibreSSL 3.3.6")),
            Then
        );
        // Outbound clients and runtimes.
        assert_eq!(p(f("curl outbound", Status::NotPq, "x")), Then);
        assert_eq!(p(f("Java", Status::NotPq, "x")), Then);
        assert_eq!(p(f("Homebrew OpenSSL", Status::NotPq, "x")), Then);
        // No verdict yet.
        assert_eq!(
            p(f(
                "tls x:443",
                Status::Unknown,
                "connecting to x:443: timed out"
            )),
            CouldNotTest
        );
        // Developer tools, installed versions, browsers, notes.
        assert_eq!(
            p(f("Node.js versions installed", Status::Partial, "x").with_check("versions-node")),
            Optional
        );
        assert_eq!(
            p(f("gh (Go CLI)", Status::NotPq, "x").with_check("go-cli")),
            Optional
        );
        assert_eq!(
            p(f("Safari (browser)", Status::NotPq, "x").with_check("browser")),
            Optional
        );
        assert_eq!(p(f("Tailscale", Status::Partial, "x")), Optional);
        // Listening services: a row of its own means it listens beyond loopback.
        assert_eq!(
            p(
                f("phpstorm :9000 (JVM)", Status::NotPq, "JVM: JDK 25 · pid 1")
                    .with_check("services")
            ),
            First
        );
        let summary = f(
            "Listening services",
            Status::Partial,
            "3 listening processes",
        )
        .with_check("services")
        .with_items(vec![
            crate::report::Item {
                name: "postgres :5432,:5433".into(),
                status: None,
                detail: "covered above · pid 7 · loopback only".into(),
            },
            crate::report::Item {
                name: "redis-server :6379".into(),
                status: None,
                detail: "covered above · pid 8".into(),
            },
        ]);
        assert_eq!(p(summary.clone()), Optional);
        // A local database: loopback only per the services row → Then;
        // listening beyond it, or not known → First.
        let pg = f("PostgreSQL (:5432)", Status::NotPq, "SSL turned off");
        let redis = f("Redis (:6379)", Status::NotPq, "no TLS on this port");
        let mysql = f("MySQL/MariaDB (:3306)", Status::NotPq, "SSL turned off");
        let all = vec![pg.clone(), redis.clone(), mysql.clone(), summary];
        assert_eq!(priority(&pg, &all), Then);
        assert_eq!(priority(&redis, &all), First);
        assert_eq!(priority(&mysql, &all), First);
        assert_eq!(local_port("PostgreSQL (:5432)"), Some("5432"));
        assert_eq!(local_port("postgres db:5432"), None);
    }

    #[test]
    fn rows_sharing_a_fix_become_one_action() {
        let fs = ubuntu_server();
        let actions = plan(&fs);
        // Nothing disappears: every row with a fix is in exactly one action.
        let mut fixed: Vec<&str> = actions
            .iter()
            .flat_map(|a| a.fixes.iter().map(String::as_str))
            .collect();
        fixed.sort_unstable();
        let mut want: Vec<&str> = fs
            .iter()
            .filter(|x| x.fix.is_some())
            .map(|x| x.layer.as_str())
            .collect();
        want.sort_unstable();
        assert_eq!(fixed, want);
        // The OS upgrade fixes the library, nginx, HTTPS, curl and PHP.
        let os = &actions[0];
        assert_eq!(os.number, 1);
        assert_eq!(os.priority, Priority::First);
        assert_eq!(os.title, "Upgrade Ubuntu 24.04 to 26.04 LTS");
        assert_eq!(
            os.fixes,
            [
                "System OpenSSL",
                "HTTPS on this box (:443)",
                "nginx config",
                "curl outbound",
                "PHP outbound (curl ext)"
            ]
        );
        assert!(os.sudo);
        assert_eq!(
            os.steps
                .iter()
                .filter(|s| s.code.as_deref() == Some("sudo do-release-upgrade"))
                .count(),
            1
        );
        // One check: the reruns of pq-doctor collapse into one line.
        let v = os.verify.as_deref().unwrap();
        assert_eq!(
            v.lines().filter(|l| l.contains("pq-doctor")).count(),
            1,
            "{v}"
        );
        assert!(
            v.contains("openssl version") && v.contains("nginx -V"),
            "{v}"
        );
        // PostgreSQL needs more than the upgrade: its own action, pointing back.
        let pg = actions
            .iter()
            .find(|a| a.fixes == ["PostgreSQL (:5432)"])
            .unwrap();
        assert_eq!(pg.priority, Priority::First);
        assert!(
            pg.title
                .starts_with("PostgreSQL 17 or older: upgrade to 18"),
            "{}",
            pg.title
        );
        let out = render(&fs, &Style::plain(100), false);
        assert_eq!(out.matches("sudo do-release-upgrade").count(), 1, "{out}");
        assert!(out.contains("Same as step 1a above."), "{out}");
        assert!(out.contains("For nginx config: Restart nginx"), "{out}");
        // Ranked: the browser is optional and comes last.
        let last = actions.last().unwrap();
        assert_eq!(last.priority, Priority::Optional);
        assert_eq!(last.fixes, ["Google Chrome (browser)"]);
        let first = out.find("First: servers and system settings").unwrap();
        let optional = out.find("\nOptional:").unwrap();
        assert!(
            first < out.find("Upgrade Ubuntu").unwrap()
                && optional > out.find("PostgreSQL 17").unwrap()
        );
    }

    #[test]
    fn a_runtime_outbound_and_versions_rows_merge() {
        let mut fs = vec![
            f(
                "Node.js outbound",
                Status::NotPq,
                "OpenSSL 3.0.19 has no ML-KEM; needs OpenSSL 3.5+",
            ),
            f(
                "Python outbound",
                Status::NotPq,
                "LibreSSL 2.8.3 has no ML-KEM; needs OpenSSL 3.5+",
            ),
            f(
                "Node.js versions installed",
                Status::Partial,
                "3 of 12 installed versions PQ",
            )
            .with_check("versions-node"),
        ];
        attach(&mut fs, &Os::Mac);
        let actions = plan(&fs);
        assert_eq!(actions.len(), 2);
        let node = &actions[0];
        assert_eq!(
            node.fixes,
            ["Node.js outbound", "Node.js versions installed"]
        );
        // Named after the versions row: installing a current version fixes both.
        assert_eq!(
            node.title,
            "Install a current Node.js LTS and make it the default"
        );
        assert_eq!(
            node.steps
                .iter()
                .filter(|s| s.code.as_deref() == Some("nvm install 22 && nvm alias default 22"))
                .count(),
            1
        );
        assert_eq!(node.verify.as_deref(), Some("pq-doctor scan"));
        // No versions row for Python: its outbound row stands alone.
        assert_eq!(actions[1].fixes, ["Python outbound"]);
    }

    #[test]
    fn homebrew_curl_fixes_the_mac_rows_at_once() {
        let mut fs = vec![
            f(
                "System OpenSSL",
                Status::NotPq,
                "LibreSSL 3.3.6: doesn't support X25519MLKEM768 (tested)",
            ),
            f(
                "curl outbound",
                Status::NotPq,
                "LibreSSL 3.3.6 has no ML-KEM; needs OpenSSL 3.5+",
            ),
            f(
                "git over HTTPS",
                Status::NotPq,
                "git version 2.54.0 (Apple Git-157): LibreSSL 3.3.6 has no ML-KEM",
            )
            .with_check("outbound-curl"),
            f(
                "nvm downloads",
                Status::NotPq,
                "nvm downloads Node.js with /usr/bin/curl",
            )
            .with_check("outbound-curl"),
        ];
        attach(&mut fs, &Os::Mac);
        let actions = plan(&fs);
        assert_eq!(actions.len(), 1, "{actions:#?}");
        let a = &actions[0];
        assert_eq!(a.fixes.len(), 4);
        assert_eq!(a.priority, Priority::Then);
        assert_eq!(a.title, "Install Homebrew's OpenSSL, curl and git");
        assert!(a.title.chars().count() <= 60 && !a.title.ends_with('…'));
        assert!(!a.sudo);
        // git's own alternatives are still there, and say which row they're for.
        let out = render(&fs, &Style::plain(100), false);
        assert!(
            out.contains("For git over HTTPS: Or use SSH remotes"),
            "{out}"
        );
        assert_eq!(
            out.matches("brew install openssl curl git").count(),
            1,
            "{out}"
        );
    }

    #[test]
    fn summary_says_how_many_what_first_and_what_needs_root() {
        let fs = ubuntu_server();
        let actions = plan(&fs);
        let s = summary(&actions, &Style::plain(100));
        let lines: Vec<&str> = s.lines().collect();
        assert!((4..=6).contains(&lines.len()), "{s}");
        assert!(
            lines[0].starts_with(&format!("{} actions fix 7 rows.", actions.len())),
            "{s}"
        );
        assert!(
            lines[1].contains("First: servers and system settings · Actions 1 to")
                && s.contains(&format!(
                    "Optional: developer tools, installed versions, browsers, local-only · Action {}",
                    actions.len()
                )),
            "{s}"
        );
        assert!(
            s.contains("Fixes the most: 1. Upgrade Ubuntu 24.04 to 26.04 LTS (5 rows)"),
            "{s}"
        );
        assert!(s.contains("  Needs root: 1"), "{s}");
        assert_eq!(span(&[1, 2, 3]), "1-3");
        assert_eq!(span(&[2, 5]), "2, 5");
        assert_eq!(span(&[4]), "4");
        // Nothing needs root: omit the line.
        let mut mac = vec![f("Safari (browser)", Status::NotPq, "x").with_check("browser")];
        attach(&mut mac, &Os::Mac);
        let s = summary(&plan(&mac), &Style::plain(100));
        assert!(
            !s.contains("Needs root") && !s.contains("Fixes the most"),
            "{s}"
        );
    }

    #[test]
    fn brief_is_one_line_per_action() {
        let fs = ubuntu_server();
        let actions = plan(&fs);
        let out = render(&fs, &Style::plain(100), true);
        let items: Vec<&str> = out
            .lines()
            .filter(|l| {
                l.trim_start()
                    .split('.')
                    .next()
                    .is_some_and(|n| n.parse::<usize>().is_ok())
            })
            .collect();
        assert_eq!(items.len(), actions.len(), "{out}");
        assert!(
            items[0]
                .starts_with("  1. Upgrade Ubuntu 24.04 to 26.04 LTS  → fixes System OpenSSL, "),
            "{out}"
        );
        assert!(
            !out.contains("sudo do-release-upgrade") && !out.contains("Check"),
            "{out}"
        );
        assert!(
            out.contains("\nFirst: servers and system settings\n")
                && out.contains(
                    "\nOptional: developer tools, installed versions, browsers, local-only\n"
                ),
            "{out}"
        );
    }

    #[test]
    fn titles_are_one_short_line() {
        assert_eq!(
            short("Upgrade Ubuntu 24.04 to 26.04 LTS. Ubuntu doesn't backport OpenSSL 3.5 to older releases."),
            "Upgrade Ubuntu 24.04 to 26.04 LTS"
        );
        assert_eq!(
            short("Upgrade Debian 12 to Debian 13 (trixie), which ships OpenSSL 3.5. Follow the notes"),
            "Upgrade Debian 12 to Debian 13, which ships OpenSSL 3.5"
        );
        assert_eq!(
            short("phpstorm :9000 (JVM): runs on a JDK before 27. Move it"),
            "phpstorm :9000: runs on a JDK before 27"
        );
        // A `;` inside parentheses doesn't end the sentence.
        assert_eq!(short("Turn it on (`a`; b) now. More"), "Turn it on now");
        let long = short(&"word ".repeat(40));
        assert!(long.chars().count() <= 60 && !long.ends_with('…'), "{long}");
    }

    #[test]
    fn info_rows_are_follow_up_checks_not_fixes() {
        let mut row =
            f("Node runtime TLS", Status::Info, "Node >=22").with_check("code-node-runtime");
        row.fix = Some(Remedy {
            summary: "Measure the deployed Node runtime.".into(),
            steps: vec![step("Measure the deployed Node runtime")],
            verify: None,
        });
        let mut fs = vec![row];
        attach(&mut fs, &Os::Remote);
        let out = render(&fs, &Style::plain(100), false);
        assert!(
            out.starts_with("Nothing to fix. 1 follow-up check suggested."),
            "{out}"
        );
        assert!(out.contains("Checks  Node runtime TLS (info)"), "{out}");
        assert!(!out.contains("Fixes  Node runtime TLS"), "{out}");
        let mut both = fs.clone();
        both.push(f(
            "System OpenSSL",
            Status::NotPq,
            "OpenSSL 3.0.13 has no ML-KEM",
        ));
        attach(&mut both, &Os::Debian(13));
        let s = summary(&plan(&both), &Style::plain(100));
        assert!(
            s.contains("1 action fixes 1 row. 1 follow-up check."),
            "{s}"
        );
    }

    #[test]
    fn unknown_rows_are_could_not_test_actions_first() {
        let mut row = f(
            "tls no-such-host:443",
            Status::Unknown,
            "resolving no-such-host: failed",
        );
        row.fix = Some(Remedy {
            summary: "pq-doctor couldn't reach it.".into(),
            steps: vec![step("Run pq-doctor from somewhere that can reach it")],
            verify: None,
        });
        let mut info = f("Node runtime TLS", Status::Info, "Node >=22");
        info.fix = Some(Remedy {
            summary: "Measure the runtime.".into(),
            steps: vec![step("Measure the deployed Node runtime")],
            verify: None,
        });
        let mut fix = f(
            "System OpenSSL",
            Status::NotPq,
            "OpenSSL 3.0.13 has no ML-KEM",
        );
        fix.fix = Some(Remedy {
            summary: "Upgrade OpenSSL.".into(),
            steps: vec![step("Upgrade Debian")],
            verify: None,
        });
        let mut fs = vec![info, fix, row];
        attach(&mut fs, &Os::Debian(13));
        let actions = plan(&fs);
        assert!(actions[0].could_not_test, "{actions:#?}");
        let out = render(&fs, &Style::plain(120), false);
        assert!(
            out.contains("1 row could not be tested. 1 follow-up check."),
            "{out}"
        );
        assert!(
            out.contains("Could not test  tls no-such-host:443 (unknown)"),
            "{out}"
        );
        // A single action group is shown as Action N, not a range.
        let s = summary(&actions, &Style::plain(120));
        assert!(s.contains("Action ") || s.contains("Actions "), "{s}");
    }

    #[test]
    fn service_commands_follow_the_os() {
        let pg_off = f(
            "PostgreSQL (:5432)",
            Status::NotPq,
            "SSL turned off: connections are plaintext",
        );
        let pg = f(
            "PostgreSQL (:5432)",
            Status::NotPq,
            "TLS 1.3, classical only: secp256r1",
        );
        let redis = f(
            "Redis (:6379)",
            Status::NotPq,
            "no TLS on this port (plaintext)",
        );
        let mysql = f(
            "MySQL/MariaDB (:3306)",
            Status::NotPq,
            "SSL turned off: connections are plaintext",
        );
        let nginx_pin = f(
            "nginx config",
            Status::NotPq,
            "ssl_ecdh_curve pins classical groups (prime256v1)",
        );
        let nginx_lib = f(
            "nginx config",
            Status::NotPq,
            "OpenSSL 3.0.13 has no ML-KEM",
        );
        let apache_pin = f(
            "Apache config",
            Status::NotPq,
            "SSLOpenSSLConfCmd Curves pins classical groups",
        );
        let https = f(
            "HTTPS on this box (:443)",
            Status::NotPq,
            "TLS 1.3, classical only: X25519",
        );
        let php = f(
            "PHP outbound (curl ext)",
            Status::NotPq,
            "negotiated X25519, classical (OpenSSL 3.0.13)",
        );
        let rows = [
            &pg_off,
            &pg,
            &redis,
            &mysql,
            &nginx_pin,
            &nginx_lib,
            &apache_pin,
            &https,
            &php,
        ];
        let codes = |os: &Os| -> String {
            rows.iter()
                .flat_map(|r| remedy(r, os).unwrap().steps)
                .filter_map(|s| s.code)
                .collect::<Vec<_>>()
                .join("\n")
        };
        // macOS: Homebrew services and paths, no systemd, nothing under /etc.
        let mac = codes(&Os::Mac);
        assert!(
            !mac.contains("systemctl") && !mac.contains(" /etc/") && !mac.contains("'/etc/"),
            "{mac}"
        );
        for want in [
            "brew services restart postgresql@18",
            "brew services restart redis",
            "brew services restart mysql",
            "nginx -t && brew services restart nginx",
            "brew services restart nginx",
            "$(brew --prefix)/etc/httpd",
            "brew services restart php",
            "sudo lsof -nP -iTCP:443",
        ] {
            assert!(mac.contains(want), "missing {want} in {mac}");
        }
        // Linux keeps systemd.
        let linux = codes(&Os::Ubuntu(24, 4));
        for want in [
            "sudo systemctl reload postgresql",
            "sudo systemctl restart redis-server",
            "sudo systemctl restart mysql",
            "sudo nginx -t && sudo systemctl reload nginx",
            "sudo systemctl restart php8.4-fpm",
            "/etc/redis/tls/redis.crt",
        ] {
            assert!(linux.contains(want), "missing {want} in {linux}");
        }
        assert!(!linux.contains("brew services"), "{linux}");
        // Windows: its services.
        let win = codes(&Os::Windows);
        assert!(
            win.contains("Restart-Service postgresql-x64-18")
                && win.contains("Restart-Service MySQL84"),
            "{win}"
        );
        assert!(
            win.contains("nginx -t && nginx -s reload") && !win.contains("systemctl"),
            "{win}"
        );
        // ssl_groups needs PostgreSQL 18: the plan checks the version first.
        for row in [&pg_off, &pg] {
            let r = remedy(row, &Os::Mac).unwrap();
            let check = r
                .steps
                .iter()
                .position(|s| s.text.starts_with("Check the version first"))
                .unwrap();
            let groups = r
                .steps
                .iter()
                .position(|s| s.code.as_deref().is_some_and(|c| c.contains("ssl_groups")))
                .unwrap();
            assert!(check < groups);
        }
    }

    #[test]
    fn actions_in_json() {
        let actions = plan(&ubuntu_server());
        let v = serde_json::to_value(&actions[0]).unwrap();
        assert_eq!(v["number"], 1);
        assert_eq!(v["priority"], "first");
        assert_eq!(v["sudo"], true);
        assert!(v["fixes"].as_array().unwrap().len() == 5);
        assert!(v.get("rows").is_none() && v.get("origin").is_none());
    }
}

// ---------------------------------------------------------------------------
// `--profile cnsa2`: rows that don't meet CNSA 2.0 key establishment, or
// that pq-doctor can't tell about.

/// The server group list for a CNSA 2.0 TLS endpoint: pure ML-KEM-1024
/// first, which the server then selects whenever a client offers it, and
/// P-384 (CNSA 1.0) for clients that don't, as in AWS's CNSA2 ELB policies.
/// OpenSSL 3.5+ knows MLKEM1024 but its default list doesn't offer it
/// (`TLS_DEFAULT_GROUP_LIST`, ssl/t1_lib.c; SSL_CTX_set1_groups_list(3)).
pub const CNSA2_GROUPS: &str = "MLKEM1024:secp384r1";

fn cnsa2_verify(f: &Finding) -> String {
    let cmd = probe_cmd(f);
    match cmd.split_once("   #") {
        Some((c, rest)) => format!("{c} --profile cnsa2   #{rest}"),
        None => format!("{cmd} --profile cnsa2"),
    }
}

/// The remedy for a row `--profile cnsa2` judged not ready or unknown.
/// `None` for rows it left alone.
pub fn cnsa2_remedy(f: &Finding, os: &Os) -> Option<Remedy> {
    if !f.detail.contains("CNSA 2.0") {
        return None;
    }
    let guide = format!(
        "What CNSA 2.0 asks for, and what pq-doctor checks: {}",
        crate::profile::GUIDE_URL
    );
    let separate = step("This list drops ML-KEM-768 for clients that don't offer ML-KEM-1024 (most browsers and runtimes today): they get P-384 only. Serve CNSA 2.0 clients from their own listener or host, and keep X25519MLKEM768 on the general one.");
    let check = f.check.as_str();
    let tls_server_steps = || {
        vec![
            code(
                "nginx (built with OpenSSL 3.5+), on the listener for CNSA 2.0 clients: TLS 1.3 only, pure ML-KEM-1024 first:",
                format!("ssl_protocols TLSv1.3;\nssl_ecdh_curve {CNSA2_GROUPS};"),
            ),
            code(
                "Apache httpd (mod_ssl on OpenSSL 3.5+):",
                format!("SSLProtocol TLSv1.3\nSSLOpenSSLConfCmd Groups {CNSA2_GROUPS}"),
            ),
            code(
                "Anything else on OpenSSL 3.5+: the Groups setting in openssl.cnf (system_default section; see SSL_CONF_cmd(3)):",
                format!("[system_default_sect]\nMinProtocol = TLSv1.3\nGroups = {CNSA2_GROUPS}"),
            ),
            separate.clone(),
            step("AWS load balancers: the CNSA2 policies (ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07, …-TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07) offer pure MLKEM1024. The PQ-2025-09 ones offer only hybrids, which CNSA 2.0 doesn't accept. Go's crypto/tls: Go 1.26 adds the hybrid SecP384r1MLKEM1024, which doesn't count either; check that your Go release offers pure MLKEM1024 before relying on it."),
            step(guide.clone()),
        ]
    };
    if f.status == Status::Unknown {
        return Some(Remedy {
            summary: "pq-doctor can't tell from this row whether CNSA 2.0 key establishment (pure ML-KEM-1024) is used.".into(),
            steps: vec![
                step("Probe the endpoint with `--profile cnsa2`: two extra handshakes check that the server accepts pure MLKEM1024 and selects it when a client offers it first among other groups."),
                step("For a managed service, ask the provider whether it supports pure MLKEM1024 (TLS group 0x0202) and selects it when offered."),
                step(guide),
            ],
            verify: Some(cnsa2_verify(f)),
        });
    }
    let ssh = f.evidence.as_ref().is_some_and(|e| e.protocol == "ssh")
        || matches!(check, "ssh-server" | "ssh" | "ssh-client")
        || f.layer.starts_with("ssh ");
    let ike = check == "ike" || f.layer.starts_with("ike ");
    let r = if ssh {
        Remedy {
            summary: "CNSA 2.0 asks SSH servers for pure ML-KEM-1024 first; OpenSSH 10.6 lists ML-KEM-768 only.".into(),
            steps: vec![
                step("The CNSA 2.0 SSH profile (draft-becker-cnsa2-ssh-profile-08, section 5.2) requires pure ML-KEM-1024 as the first key exchange method; hybrids do not count. OpenSSH 10.6p1's own `ssh -Q kex` lists `mlkem768x25519-sha256` and `mlkem768nistp256-sha256` (ML-KEM-768), not pure ML-KEM-1024, so it cannot meet the profile yet; keep `mlkem768x25519-sha256` and check `ssh -Q kex` after an upgrade."),
                step("Advice must name only a method the target's own `ssh -Q kex` lists. When your OpenSSH or SSH product reports a pure ML-KEM-1024 method, put that listed method first in its `KexAlgorithms`."),
                step(guide),
            ],
            verify: Some(cnsa2_verify(f)),
        }
    } else if ike {
        Remedy {
            summary: "CNSA 2.0 asks IKEv2 for ECP-384 plus an ML-KEM-1024 additional key exchange (RFC 9370).".into(),
            steps: vec![
                code(
                    "strongSwan 6.0+ (swanctl.conf), in the connection's proposals:",
                    "proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem1024",
                ),
                step("Other gateways: set the IKE proposal to DH group 20 (ECP-384) with an additional key exchange of ML-KEM-1024 (IANA transform ID 37), if the vendor supports RFC 9370."),
                step(guide),
            ],
            verify: Some(cnsa2_verify(f)),
        }
    } else if check == "aws-elb-policy" {
        Remedy {
            summary: "The listener's TLS policy doesn't offer pure ML-KEM-1024.".into(),
            steps: vec![
                step("For listeners that serve CNSA 2.0 clients, use a CNSA2 policy: ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07 or ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07 (pure MLKEM1024). The PQ-2025-09 policies offer only hybrids, which CNSA 2.0 doesn't accept. Source: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html"),
                separate,
                step(guide),
            ],
            verify: None,
        }
    } else if check.starts_with("aws-")
        || check.starts_with("gcp-")
        || check.starts_with("azure-")
        || check.starts_with("mesh")
    {
        Remedy {
            summary: "The platform's documentation doesn't list pure ML-KEM-1024.".into(),
            steps: vec![
                step("There is no setting to change here: ask the provider (or the mesh project) for pure MLKEM1024 support, or terminate TLS for CNSA 2.0 clients on something that offers it."),
                step(guide),
            ],
            verify: None,
        }
    } else if f.inferred()
        || check.contains("openssl")
        || check == "crypto-policy"
        || check.starts_with("outbound-")
    {
        let mut steps = vec![code(
            "OpenSSL 3.5+ supports pure MLKEM1024 but doesn't offer it by default. For a process that talks only to CNSA 2.0 peers, set it in openssl.cnf (system_default section):",
            format!("[system_default_sect]\nMinProtocol = TLSv1.3\nGroups = {CNSA2_GROUPS}"),
        )];
        if matches!(os, Os::RhelLike(_) | Os::Fedora(_)) {
            steps.push(step("On RHEL-like systems the crypto policy writes the group list: add MLKEM1024 with a policy module (update-crypto-policies) rather than editing openssl.cnf."));
        }
        steps.push(separate);
        steps.push(step("Servers that set their own list (nginx `ssl_ecdh_curve`, Apache `SSLOpenSSLConfCmd Groups`) need it there too."));
        steps.push(step(guide));
        Remedy {
            summary:
                "Nothing here shows pure ML-KEM-1024, which CNSA 2.0 key establishment requires."
                    .into(),
            steps,
            verify: Some(cnsa2_verify(f)),
        }
    } else {
        Remedy {
            summary: "The server doesn't select pure ML-KEM-1024 for clients that offer it, which the CNSA 2.0 TLS profile requires.".into(),
            steps: tls_server_steps(),
            verify: Some(cnsa2_verify(f)),
        }
    };
    Some(r)
}

#[cfg(test)]
mod cnsa2_tests {
    use super::*;

    #[test]
    fn remedies_per_platform() {
        let mut nginx = Finding::new(
            "tls a:443",
            Status::NotPq,
            "x; negotiated X25519MLKEM768, not pure ML-KEM-1024 [CNSA 2.0]",
        );
        nginx.check = "tls".into();
        let r = cnsa2_remedy(&nginx, &Os::Remote).unwrap();
        let codes: Vec<&str> = r.steps.iter().filter_map(|s| s.code.as_deref()).collect();
        assert!(codes.contains(&"ssl_protocols TLSv1.3;\nssl_ecdh_curve MLKEM1024:secp384r1;"));
        assert!(codes
            .iter()
            .any(|c| c.contains("SSLOpenSSLConfCmd Groups MLKEM1024:secp384r1")));
        assert_eq!(
            r.verify.as_deref(),
            Some("pq-doctor probe a:443 --profile cnsa2")
        );

        let ssh = Finding::new(
            "ssh b:22",
            Status::NotPq,
            "doesn't offer mlkem1024-sha384 [CNSA 2.0]",
        );
        let r = cnsa2_remedy(&ssh, &Os::Remote).unwrap();
        assert!(r.steps[0].text.contains("mlkem768x25519-sha256"));
        assert!(!r.steps[0].text.contains("mlkem1024-sha384"));
        assert!(!r.steps[1].text.contains("mlkem1024-sha384"));

        let mut ike = Finding::new("ike vpn:500", Status::NotPq, "selected ecp256 [CNSA 2.0]");
        ike.check = "ike".into();
        let r = cnsa2_remedy(&ike, &Os::Remote).unwrap();
        assert!(r.steps[0]
            .code
            .as_deref()
            .unwrap()
            .contains("ecp384-ke1_mlkem1024"));

        let lib = Finding::new("System OpenSSL", Status::NotPq, "OpenSSL 3.5.1 offers X25519MLKEM768 by default (inferred); inferred from versions [CNSA 2.0]");
        let r = cnsa2_remedy(&lib, &Os::Remote).unwrap();
        assert!(r.steps[0]
            .code
            .as_deref()
            .unwrap()
            .contains("Groups = MLKEM1024:secp384r1"));

        // Rows the profile didn't touch get the usual remedy.
        assert!(
            cnsa2_remedy(&Finding::new("x", Status::NotPq, "classical"), &Os::Remote).is_none()
        );
    }

    #[test]
    fn ssh_cnsa2_fix_plan_only_names_methods_in_pinned_ssh_q_kex() {
        use std::collections::BTreeSet;

        const PINNED_KEX: &str = include_str!("../tests/fixtures/openssh-10.6p1-ssh-q-kex.txt");
        let pinned: BTreeSet<&str> = PINNED_KEX
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect();
        assert_eq!(pinned.len(), 16);
        assert!(!pinned.contains("mlkem1024-sha384"));
        assert!(!pinned.contains("mlkem1024nistp384-sha384"));

        let ssh = Finding::new(
            "ssh b:22",
            Status::NotPq,
            "doesn't offer mlkem1024-sha384 [CNSA 2.0]",
        );
        let r = cnsa2_remedy(&ssh, &Os::Remote).unwrap();
        let mut text = r.summary.clone();
        for s in &r.steps {
            text.push(' ');
            text.push_str(&s.text);
            if let Some(c) = &s.code {
                text.push(' ');
                text.push_str(c);
            }
        }
        let mut tokens = Vec::new();
        for raw in text.split(|c: char| {
            c.is_whitespace() || matches!(c, '`' | ',' | ';' | ':' | '(' | ')' | '[' | ']' | '"')
        }) {
            let token = raw
                .trim_matches(|c: char| {
                    !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '@' | '.' | '+' | '^'))
                })
                .trim_end_matches('.');
            let lower = token.to_ascii_lowercase();
            if lower.contains("mlkem")
                || lower.contains("sntrup")
                || lower.starts_with("ssh-")
                || lower.starts_with("diffie-hellman-")
                || lower.starts_with("ecdh-sha2-")
                || lower.starts_with("curve")
            {
                tokens.push(token.to_string());
            }
        }
        assert!(
            tokens.iter().any(|t| t == "mlkem768x25519-sha256"),
            "{tokens:?}"
        );
        for token in &tokens {
            assert!(
                pinned.contains(token.as_str()),
                "CNSA 2.0 SSH fix plan names {token}, not in pinned OpenSSH 10.6p1 ssh -Q kex"
            );
        }
        assert!(!text.contains("mlkem1024-sha384"));
        assert!(!text.contains("mlkem1024nistp384-sha384"));
    }
}
