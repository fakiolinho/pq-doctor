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
    Mac,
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
        let os = match std::fs::read_to_string("/etc/os-release") {
            Ok(s) => Os::from_os_release(&s),
            Err(_) => Os::Other(std::env::consts::OS.to_string()),
        };
        if crate::docker::in_container() {
            Os::Container(Box::new(os))
        } else {
            os
        }
    }

    pub fn from_os_release(s: &str) -> Os {
        let get = |k: &str| {
            s.lines()
                .find_map(|l| l.strip_prefix(&format!("{k}=")))
                .map(|v| v.trim_matches('"').to_string())
                .unwrap_or_default()
        };
        let id = get("ID");
        let like = get("ID_LIKE");
        let ver = get("VERSION_ID");
        let mut parts = ver.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
        let (a, b) = (parts.next().unwrap_or(0), parts.next().unwrap_or(0));
        match id.as_str() {
            "ubuntu" => Os::Ubuntu(a, b),
            "debian" => Os::Debian(a),
            "fedora" => Os::Fedora(a),
            "alpine" => Os::Alpine(a, b),
            "rhel" | "almalinux" | "rocky" | "centos" | "ol" => Os::RhelLike(a),
            _ if like.contains("rhel") => Os::RhelLike(a),
            _ if like.contains("ubuntu") => Os::Other(format!("{id} {ver} (Ubuntu-based)")),
            _ if like.contains("debian") => Os::Other(format!("{id} {ver} (Debian-based)")),
            _ => Os::Other(format!("{id} {ver}")),
        }
    }

    /// The step that gets this OS a system OpenSSL 3.5+.
    fn openssl_upgrade(&self) -> Step {
        match self {
            Os::Container(inner) => {
                let base = match inner.as_ref() {
                    Os::Ubuntu(..) => "ubuntu:26.04",
                    Os::Debian(_) => "debian:trixie (13), or php:*-trixie / node:*-trixie / python:*-trixie",
                    Os::Alpine(..) => "an alpine release whose openssl package is 3.5+",
                    Os::RhelLike(_) | Os::Fedora(_) => "an EL10 base (e.g. registry.access.redhat.com/ubi10, almalinux:10, rockylinux:10)",
                    _ => "a base with OpenSSL 3.5+ (ubuntu:26.04, debian:trixie)",
                };
                code(
                    format!(
                        "This is a container: don't upgrade packages inside it. Rebuild the image on a newer base: {base}. Then redeploy."
                    ),
                    "# in the Dockerfile\nFROM ubuntu:26.04   # or the debian:trixie variant of your runtime image",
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
            Os::RhelLike(v) if *v < 10 => step(format!(
                "Move from EL{v} to EL10 (RHEL, AlmaLinux or Rocky 10). It ships OpenSSL 3.5 and a crypto policy that enables ML-KEM. EL9 has no supported PQ TLS by default."
            )),
            Os::Alpine(..) => code(
                "Upgrade to an Alpine release whose openssl package is 3.5 or newer, then rebuild images that use it.",
                "apk update && apk policy openssl",
            ),
            Os::Mac => code(
                "macOS's own tools use LibreSSL. Install a current OpenSSL with Homebrew and use Homebrew builds of the tools that matter (curl, Ruby, Python).",
                "brew install openssl curl",
            ),
            Os::Remote => step(
                "Upgrade the server's TLS library: OpenSSL 3.5+ (e.g. Ubuntu 26.04, Debian 13, RHEL 10), Go 1.24+, JDK 27+, or rustls with aws-lc-rs.",
            ),
            other => step(format!(
                "Upgrade {} to a release that ships OpenSSL 3.5 or newer.",
                match other {
                    Os::Other(name) => name.clone(),
                    _ => "this system".into(),
                }
            )),
        }
    }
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
    "sudo pq-doctor scan".into()
}

fn lib_in(detail: &str) -> Option<TlsLib> {
    version::tls_lib(detail)
}

fn lib_is_modern(detail: &str) -> bool {
    lib_in(detail).and_then(|l| l.pq_by_default()) == Some(true)
}

const PQ_GROUPS: &str = "X25519MLKEM768:X25519:prime256v1:secp384r1";

/// Check Apache's config, then reload it, the way this OS runs it.
fn apache_reload(os: &Os) -> &'static str {
    match os {
        Os::Ubuntu(..) | Os::Debian(_) => {
            "sudo apache2ctl configtest && sudo systemctl reload apache2"
        }
        Os::RhelLike(_) | Os::Fedora(_) => {
            "sudo apachectl configtest && sudo systemctl reload httpd"
        }
        Os::Mac => "apachectl configtest && brew services restart httpd",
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
    if f.status == Status::Unknown
        && (d.contains("connecting to") || d.contains("resolving") || d.contains("timed out"))
    {
        return Some(Remedy {
            summary: "pq-doctor couldn't reach it, so there's no verdict yet.".into(),
            steps: vec![
                step("Check that the host and port are right and that it's listening."),
                step("Run pq-doctor from somewhere that can reach it: firewalls, security groups and Kubernetes NetworkPolicies often block the probe."),
            ],
            verify: Some(probe_cmd(f)),
        });
    }

    let check = f.check.as_str();
    let r = match check {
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
            verify: Some("sudo pq-doctor scan --domain <domain>".into()),
        },

        "crypto-policy" => Remedy {
            summary: "The system crypto policy removes ML-KEM from the groups every OpenSSL program offers, so the box is classical even with OpenSSL 3.5.".into(),
            steps: vec![
                code("See the policy and its modules:", "update-crypto-policies --show\nls /usr/share/crypto-policies/policies/modules/"),
                code(
                    "EL9 (Rocky, Alma, RHEL 9.x) ships a PQ module: add it to the policy:",
                    "sudo update-crypto-policies --set DEFAULT:PQ",
                ),
                step("If the policy has NO-PQ in it (e.g. DEFAULT:NO-PQ), set it back without that module. On EL10 DEFAULT already includes ML-KEM."),
                code("Restart services so they reload the policy (or reboot):", "sudo systemctl restart nginx php-fpm sshd"),
            ],
            verify: Some("update-crypto-policies --show\nsudo pq-doctor".into()),
        },

        "versions-node" | "versions-python" | "versions-ruby" | "versions-php" | "versions-java" => {
            let (what, steps) = match check {
                "versions-node" => ("Node.js", vec![
                    code("Install a current LTS (22.20+ bundles OpenSSL 3.5) and make it the default:", "nvm install 22 && nvm alias default 22"),
                    code("Remove versions you no longer need (each one listed as classical):", "nvm ls\nnvm uninstall <version>"),
                    step("Projects pinned to an old Node in .nvmrc or engines stay classical until they move up."),
                ]),
                "versions-python" => ("Python", vec![
                    code("Use a Python that bundles OpenSSL 3.5:", "uv python install 3.14"),
                    step("Remove old interpreters (pyenv uninstall, uv python uninstall) and recreate virtualenvs on the new one. macOS's /usr/bin/python3 uses LibreSSL: don't use it for anything that talks to the network."),
                ]),
                "versions-ruby" => ("Ruby", vec![
                    code(
                        "Build a current Ruby against a current OpenSSL:",
                        "brew install openssl\nRUBY_CONFIGURE_OPTS=\"--with-openssl-dir=$(brew --prefix openssl)\" rbenv install 3.4.7\nrbenv global 3.4.7",
                    ),
                    step("Rubies built against OpenSSL 1.1.1 (e.g. 2.7) are end-of-life twice over: remove them (`rbenv uninstall <version>`)."),
                ]),
                "versions-java" => ("Java", vec![
                    code("Install JDK 27 or newer (ML-KEM on by default in TLS, JEP 527) and make it the default:", "sdk install java 27-tem   # or: brew install openjdk"),
                    step("Before JDK 27, JSSE has no ML-KEM. Bouncy Castle's JSSE provider adds it if you can't move up yet."),
                    step("Remove JDKs you no longer need; build tools (Gradle toolchains, Maven toolchains.xml) may still point at them."),
                ]),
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
                summary: format!("{tool} was built with a Go release before 1.24, which has no ML-KEM."),
                steps: vec![
                    code("Update it (whichever way you installed it):", format!("brew upgrade {tool}   # or your package manager, or the latest release binary")),
                    step("Any release built with Go 1.24 or newer offers X25519MLKEM768 by default."),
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

        "homebrew-openssl" => Remedy {
            summary: "Homebrew's OpenSSL is older than 3.5, so Homebrew builds of curl, PHP, Ruby and Python stay classical.".into(),
            steps: vec![
                code("Upgrade it, then the tools that link it:", "brew update && brew upgrade openssl curl php ruby python"),
            ],
            verify: Some("$(brew --prefix openssl)/bin/openssl version   # 3.5.0 or newer".into()),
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
            verify: Some("openssl version   # 3.5.0 or newer\nsudo pq-doctor".into()),
        },

        "system-openssl" if cfg!(target_os = "macos") && f.detail.contains("LibreSSL") => Remedy {
            summary: "macOS's built-in openssl is LibreSSL without ML-KEM. Your servers matter more than this Mac, but local tools that use it (system curl, Python, Ruby) are classical.".into(),
            steps: vec![
                code(
                    "Use Homebrew's OpenSSL and tools instead of the system ones:",
                    "brew install openssl curl\nexport PATH=\"$(brew --prefix openssl)/bin:$(brew --prefix curl)/bin:$PATH\"   # add to ~/.zshrc",
                ),
                step("Leave /usr/bin/openssl alone: macOS needs it, and it can't be upgraded."),
            ],
            verify: Some("openssl version   # should now say OpenSSL 3.5+\npq-doctor".into()),
        },

        "system-openssl" => Remedy {
            summary: if f.status == Status::Unknown {
                "pq-doctor can't confirm ML-KEM support from this library's version, and everything that links it (nginx, curl, PHP, Postfix, ...) depends on it.".into()
            } else {
                "The system TLS library has no ML-KEM, so everything that links it (nginx, curl, PHP, Postfix, ...) is classical.".into()
            },
            steps: vec![
                os.openssl_upgrade(),
                step("Restart services after the upgrade so they load the new library."),
            ],
            verify: Some("openssl version   # 3.5.0 or newer\nopenssl list -kem-algorithms | grep -i mlkem".into()),
        },

        "nginx" if d.contains("pins classical") => Remedy {
            summary: "An `ssl_ecdh_curve` line restricts nginx to classical groups.".into(),
            steps: vec![
                code("Find the line(s):", "sudo nginx -T 2>/dev/null | grep -n ssl_ecdh_curve"),
                code(
                    "Put a PQ hybrid first, keeping classical groups for old clients (or delete the line to use OpenSSL's defaults):",
                    format!("ssl_ecdh_curve {PQ_GROUPS};"),
                ),
                code("Test and reload:", "sudo nginx -t && sudo systemctl reload nginx"),
            ],
            verify: Some("sudo pq-doctor scan   # nginx config and HTTPS rows".into()),
        },
        "nginx" => Remedy {
            summary: "nginx is linked against a TLS library without ML-KEM.".into(),
            steps: vec![
                os.openssl_upgrade(),
                step("nginx links the system OpenSSL dynamically. After the OS upgrade, `nginx -V` should say OpenSSL 3.5+. If you use a vendor or custom build (OpenResty, nginx Plus, a static build), rebuild or update it against OpenSSL 3.5."),
                code("Restart nginx so it loads the new library:", "sudo systemctl restart nginx"),
            ],
            verify: Some("nginx -V 2>&1 | grep -i openssl".into()),
        },

        "apache" => {
            let reload = apache_reload(os);
            if d.contains("pins classical") {
                Remedy {
                    summary: "An `SSLOpenSSLConfCmd Curves` (or `Groups`) line restricts Apache to classical groups.".into(),
                    steps: vec![
                        code("Find the line(s):", "sudo grep -rin 'SSLOpenSSLConfCmd *\\(Curves\\|Groups\\)' /etc/apache2 /etc/httpd 2>/dev/null"),
                        code(
                            "Put a PQ hybrid first, keeping classical groups for old clients (or delete the line to use OpenSSL's defaults):",
                            format!("SSLOpenSSLConfCmd Curves {PQ_GROUPS}"),
                        ),
                        code("Test and reload:", reload),
                    ],
                    verify: Some("sudo pq-doctor scan   # Apache config and HTTPS rows".into()),
                }
            } else if d.contains("excludes TLSv1.3") {
                Remedy {
                    summary: "Apache's protocol settings leave out TLS 1.3, and ML-KEM only exists in TLS 1.3.".into(),
                    steps: vec![
                        code("Find the line(s):", "sudo grep -rin 'SSLProtocol\\|MaxProtocol\\|SSLOpenSSLConfCmd *Protocol' /etc/apache2 /etc/httpd 2>/dev/null"),
                        code("Allow TLS 1.3 (and keep TLS 1.2 for older clients):", "SSLProtocol -all +TLSv1.2 +TLSv1.3"),
                        step("Remove any `SSLOpenSSLConfCmd MaxProtocol TLSv1.2` or `SSLOpenSSLConfCmd Protocol` line that disables TLSv1.3."),
                        code("Test and reload:", reload),
                    ],
                    verify: Some("sudo pq-doctor scan   # Apache config and HTTPS rows".into()),
                }
            } else {
                Remedy {
                    summary: "Apache's mod_ssl is linked against a TLS library without ML-KEM.".into(),
                    steps: vec![
                        os.openssl_upgrade(),
                        step("mod_ssl links the system OpenSSL dynamically (Homebrew's httpd links Homebrew's openssl@3). After the upgrade, Apache's error log shows the OpenSSL it loaded at startup; it should be 3.5+."),
                        code("Restart Apache so it loads the new library:", reload),
                    ],
                    verify: Some("openssl version   # 3.5.0 or newer\nsudo pq-doctor".into()),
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
                Some(_) => steps.push(code(
                    "This OpenSSH supports ML-KEM, so a `KexAlgorithms` line is excluding it. Check:",
                    "sudo sshd -T | grep -i kexalgorithms\nsudo grep -rn KexAlgorithms /etc/ssh/",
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
                "sudo sshd -t && sudo systemctl reload ssh || sudo systemctl reload sshd",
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
                    Os::Mac => code(
                        "Apple's git uses macOS's libcurl (LibreSSL). Use Homebrew's git, which links Homebrew's curl, and put it first on PATH:",
                        "brew install git\nwhich git   # should be $(brew --prefix)/bin/git",
                    ),
                    _ => os.openssl_upgrade(),
                },
                step("Or use SSH remotes (git@host:org/repo.git): OpenSSH 10 negotiates mlkem768x25519-sha256 by default."),
            ],
            verify: Some("pq-doctor scan   # the git over HTTPS row".into()),
        },
        "outbound-curl" if f.layer == "nvm downloads" => Remedy {
            summary: "nvm downloads Node.js with the first curl on PATH, which here has no ML-KEM.".into(),
            steps: vec![match os {
                Os::Mac => code(
                    "Put Homebrew's curl first on PATH (nvm picks it up in new shells):",
                    "brew install curl\necho 'export PATH=\"$(brew --prefix curl)/bin:$PATH\"' >> ~/.zshrc",
                ),
                _ => os.openssl_upgrade(),
            }],
            verify: Some("pq-doctor scan   # the nvm downloads row".into()),
        },
        c if c.starts_with("outbound-") => outbound_remedy(f, os, &c["outbound-".len()..]),

        "services" => services_remedy(f, os),

        "java" => Remedy {
            summary: "This JDK doesn't offer ML-KEM in TLS by default.".into(),
            steps: vec![
                step("Upgrade to JDK 27 or newer: X25519MLKEM768 is on by default (JEP 527). JDK 27 isn't an LTS; if you must stay on an LTS, Bouncy Castle's JSSE provider adds ML-KEM."),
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
                verify: Some("sudo pq-doctor\npq-doctor probe sips://<pbx>:5061".into()),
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
            verify: Some("sudo pq-doctor scan".into()),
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
            verify: Some("sudo pq-doctor\npq-doctor probe sips://<pbx>:5061".into()),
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
            verify: Some("sudo pq-doctor scan".into()),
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
            verify: Some("sudo pq-doctor\npq-doctor probe sips://<proxy>:5061".into()),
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
        steps.push(step("Other controllers: Traefik is Go (PQ with Go 1.24+ builds). Envoy Gateway and Istio gateways: `ecdhCurves`. Cloud load balancers: pick a TLS policy with ML-KEM (e.g. AWS ELB PQ policies)."));
    } else if check == "https-local" {
        steps.push(code(
            "Find what serves port 443 and whether it pins groups:",
            "sudo ss -ltnp 'sport = :443'\nsudo nginx -T 2>/dev/null | grep -n ssl_ecdh_curve",
        ));
        steps.push(os.openssl_upgrade());
        steps.push(code(
            "If it's nginx, make sure the groups include a PQ hybrid:",
            format!("ssl_ecdh_curve {PQ_GROUPS};"),
        ));
    } else {
        steps.push(step("The server's TLS stack decides. Upgrade it to one that offers ML-KEM: OpenSSL 3.5+, Go 1.24+, JDK 27+, rustls with aws-lc-rs, or a current BoringSSL/AWS-LC build."));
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
            steps.push(step("The client side: it offered only classical key exchanges. Upgrade the SSH client (OpenSSH 9.9+ offers mlkem768x25519-sha256 by default; 9.0+ offers sntrup761x25519-sha512) and remove any `KexAlgorithms` line in its config that leaves them out."));
        } else {
            steps.push(step("The client side: the device offered only classical groups, so no server could have made this connection post-quantum. Update the device's OS and the app that made the connection. Chrome, Edge and other Chromium browsers 131+, Firefox 132+, and Apple's system networking (Safari and most iOS/macOS apps) from iOS/macOS 26 offer X25519MLKEM768; older OS versions and apps that bring their own TLS library often don't."));
            steps.push(step("Smart TVs, IoT devices, consoles and payment terminals: install the latest firmware, capture again, and if it still offers only classical groups, ask the vendor for their post-quantum TLS timeline."));
            steps.push(step("If the client is your own software: upgrade its TLS stack (OpenSSL 3.5+, Go 1.24+, JDK 27+, rustls with aws-lc-rs, or a current BoringSSL/AWS-LC) and remove pinned group lists."));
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
            "This Go code was built with a Go release before 1.24, which has no ML-KEM.".into(),
            vec![code("Rebuild with Go 1.24 or newer:", "go install golang.org/x/mobile/cmd/gomobile@latest\ngomobile bind -target=android ./...   # with Go 1.24+ on PATH")],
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
            verify: Some("pq-doctor scan   # the outbound rows".into()),
        };
    }
    let steps = match runtime {
        "php" => vec![
            os.openssl_upgrade(),
            step("PHP's curl and openssl extensions use the system OpenSSL. After upgrading, reinstall or restart PHP-FPM so it loads the new library. PPAs that ship newer PHP on an old OS (e.g. ondrej/php on 24.04) still link the old OpenSSL, so the OS upgrade is what fixes it."),
            code("Restart PHP-FPM (adjust the version):", "sudo systemctl restart php8.4-fpm"),
        ],
        "node" => vec![
            step("Use Node.js 22.20+ (LTS) or 24.x from nodejs.org or NodeSource: they bundle OpenSSL 3.5. Distro packages built with `--shared-openssl` follow the system library instead."),
            code("Check which OpenSSL Node uses:", "node -p process.versions.openssl"),
        ],
        "python" => vec![
            step("Python's `ssl` uses the OpenSSL it was built against. Either upgrade the system OpenSSL and the distro Python with it, or install a Python build that bundles 3.5 (python.org builds 3.14.6+, or `uv python install`)."),
            if matches!(os, Os::Mac) {
                code("On macOS, don't use /usr/bin/python3 (LibreSSL):", "uv python install 3.14")
            } else {
                os.openssl_upgrade()
            },
            step("Then recreate virtualenvs so they use the new interpreter."),
        ],
        "ruby" => vec![
            match os {
                Os::Mac => code(
                    "macOS's system Ruby uses LibreSSL. Build Ruby against Homebrew's OpenSSL:",
                    "brew install openssl\nRUBY_CONFIGURE_OPTS=\"--with-openssl-dir=$(brew --prefix openssl)\" rbenv install 3.4.7",
                ),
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
                Os::Mac => code("macOS's curl uses LibreSSL. Use Homebrew's curl:", "brew install curl   # then put $(brew --prefix curl)/bin first in PATH"),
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
            "pq-doctor scan   # the outbound rows should say negotiated X25519MLKEM768".into(),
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
    let mut groups: Vec<(&'static str, Vec<String>)> = Vec::new();
    for (name, d) in &todo {
        let kind = if d.starts_with("Go:") && d.contains("GODEBUG") {
            "go-godebug"
        } else if d.starts_with("Go:") {
            "go"
        } else if d.starts_with("JVM:") {
            "jvm"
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
    let mut steps = Vec::new();
    for (kind, names) in &groups {
        let who = names.join(", ");
        match *kind {
            "go-godebug" => steps.push(code(
                format!("{who}: a GODEBUG setting turns ML-KEM off. Remove `tlsmlkem=0` from the service's environment (systemd unit, container env), or, if it comes from the build (go.mod says `go 1.23` or older), raise the `go` line to 1.24+ or add `//go:debug tlsmlkem=1` to the main package, and rebuild:"),
                "go version -m <binary> | grep -i godebug",
            )),
            "go" => steps.push(code(
                format!("{who}: built with a Go release before 1.24, which has no ML-KEM. Upgrade to a release built with Go 1.24+ (or rebuild your own service with Go 1.24+), then restart it. Check a binary with:"),
                "go version <binary>",
            )),
            "jvm" => steps.push(step(format!(
                "{who}: runs on a JDK before 27. Move it to JDK 27+ (X25519MLKEM768 on by default, JEP 527), or add Bouncy Castle's JSSE provider if it must stay on an LTS. Apps that bundle their own runtime (Elasticsearch, IDEs) get it from a release that ships JDK 27."
            ))),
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
        verify: Some("sudo pq-doctor scan -v   # the Listening services row".into()),
    }
}

fn postgres_remedy(f: &Finding, os: &Os) -> Remedy {
    let d = f.detail.as_str();
    if d.contains("SSL turned off") {
        return Remedy {
            summary: "PostgreSQL has TLS turned off, so connections are plaintext.".into(),
            steps: vec![
                code(
                    "Turn TLS on in postgresql.conf, with your certificate:",
                    "ssl = on\nssl_cert_file = '/etc/ssl/certs/server.crt'\nssl_key_file = '/etc/ssl/private/server.key'\nssl_groups = 'X25519MLKEM768:X25519:prime256v1'   # PostgreSQL 18+",
                ),
                step("Require it for remote clients: use `hostssl` instead of `host` lines in pg_hba.conf."),
                code("Reload:", "sudo systemctl reload postgresql"),
            ],
            verify: Some(probe_cmd(f)),
        };
    }
    Remedy {
        summary: "PostgreSQL negotiates only classical groups. Before version 18 it can't use PQ groups at all, even on OpenSSL 3.5.".into(),
        steps: vec![
            code("Check the server version:", "psql -c 'SHOW server_version;'"),
            step("PostgreSQL 17 or older: upgrade to 18 (pg_upgrade or a dump/restore). Before 18, `ssl_ecdh_curve` takes a single classical curve. Some distros backport multi-group support (e.g. AlmaLinux's PostgreSQL 16)."),
            code(
                "PostgreSQL 18+: list the hybrid first in postgresql.conf (the default doesn't include it), then reload:",
                "ssl_groups = 'X25519MLKEM768:X25519:prime256v1'\nsudo systemctl reload postgresql",
            ),
            if matches!(os, Os::Remote) {
                step("The server also needs OpenSSL 3.5+. Managed databases (RDS, Cloud SQL, ...): set `ssl_groups` in the parameter group if the engine version allows it (RDS PostgreSQL 18 does).")
            } else {
                os.openssl_upgrade()
            },
            step("Clients need OpenSSL 3.5+ too: libpq, PHP's pdo_pgsql, psycopg, node-postgres, and the JDBC driver on JDK 27."),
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
                    "Turn TLS on in the [mysqld] (or [mariadbd]) section of my.cnf, with your certificate, and refuse plaintext:",
                    "[mysqld]\nssl_cert = /etc/mysql/tls/server-cert.pem\nssl_key = /etc/mysql/tls/server-key.pem\nrequire_secure_transport = ON",
                ),
                code("Restart:", "sudo systemctl restart mysql   # or mariadb"),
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
    let (how, cfg) = match name {
        "redis" => (
            "Redis/Valkey: use a build with TLS (`BUILD_TLS=yes`; distro packages have it) linked to OpenSSL 3.5+, then in redis.conf:",
            "tls-port 6380\nport 0\ntls-cert-file /etc/redis/tls/redis.crt\ntls-key-file /etc/redis/tls/redis.key\ntls-ca-cert-file /etc/redis/tls/ca.crt\ntls-protocols \"TLSv1.3\"",
        ),
        "mongodb" => (
            "MongoDB: in mongod.conf:",
            "net:\n  tls:\n    mode: requireTLS\n    certificateKeyFile: /etc/mongodb/tls/mongod.pem",
        ),
        "elasticsearch" => (
            "Elasticsearch: in elasticsearch.yml (and run it on a JDK 27+ for PQ by default):",
            "xpack.security.http.ssl.enabled: true\nxpack.security.http.ssl.keystore.path: certs/http.p12",
        ),
        "kibana" => (
            "Kibana: in kibana.yml (Node 22.20+ makes it PQ by default):",
            "server.ssl.enabled: true\nserver.ssl.certificate: /etc/kibana/tls/kibana.crt\nserver.ssl.key: /etc/kibana/tls/kibana.key",
        ),
        "grafana" => (
            "Grafana: in grafana.ini (Go 1.24+ builds are PQ by default):",
            "[server]\nprotocol = https\ncert_file = /etc/grafana/tls/grafana.crt\ncert_key = /etc/grafana/tls/grafana.key",
        ),
        "otlp" => (
            "OpenTelemetry Collector: add TLS to the OTLP receiver (Go 1.24+ builds are PQ by default):",
            "receivers:\n  otlp:\n    protocols:\n      grpc:\n        tls:\n          cert_file: /etc/otel/tls/server.crt\n          key_file: /etc/otel/tls/server.key",
        ),
        "kafka" => (
            "Kafka: add an SSL listener (brokers on JDK 27+ are PQ by default):",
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
            "Cassandra/ScyllaDB: turn on client_encryption_options in cassandra.yaml / scylla.yaml (Cassandra on JDK 27+ is PQ by default):",
            "client_encryption_options:\n  enabled: true\n  keystore: /etc/cassandra/tls/server.p12",
        ),
        "clickhouse" => (
            "ClickHouse: enable the secure ports in config.xml. Its TLS sets a single ECDH curve (prime256v1 unless `ecdhCurve` says otherwise), so it will be classical even on OpenSSL 3.5: for PQ, terminate TLS in a proxy on OpenSSL 3.5+ instead.",
            "<tcp_port_secure>9440</tcp_port_secure>\n<https_port>8443</https_port>",
        ),
        "neo4j" => (
            "Neo4j: require TLS on Bolt in neo4j.conf (on JDK 27+, PQ by default):",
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
            "etcd: serve clients over TLS (Go 1.24+ builds are PQ by default):",
            "etcd --listen-client-urls https://0.0.0.0:2379 --advertise-client-urls https://etcd.example.com:2379 \\\n  --cert-file /etc/etcd/tls/server.crt --key-file /etc/etcd/tls/server.key",
        ),
        "consul" => (
            "Consul: turn on the HTTPS port (it's off by default) with TLS for the HTTPS interface (Go 1.24+ builds are PQ by default):",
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
        "weaviate" => (
            "Weaviate: put a TLS reverse proxy with OpenSSL 3.5+ (or a Go 1.24+ proxy) in front of the REST port. For gRPC, Weaviate's own TLS (`GRPC_CERT_FILE`, `GRPC_KEY_FILE`) uses Go's defaults, which are PQ in Go 1.24+ builds.",
            "",
        ),
        "milvus" => (
            "Milvus: enable TLS in milvus.yaml (Go 1.24+ builds are PQ by default):",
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
    let go = "It's written in Go: builds with Go 1.24+ offer X25519MLKEM768 by default when nothing sets the curve list. Upgrade to a release built with Go 1.24+ (`<binary> version` usually prints the Go version).";
    let jvm = "Its TLS is Java's (JSSE): run it on JDK 27+ (X25519MLKEM768 on by default), and make sure `jdk.tls.namedGroups` doesn't override the list.";
    let otp = "Its TLS is Erlang/OTP `ssl`: OTP 28.3+ supports X25519MLKEM768 and OTP 29+ prefers it by default. Upgrade Erlang (and the product release that bundles it).";
    let ring = "Its built-in TLS uses rustls with the ring crypto provider, which has no ML-KEM, so no setting makes it PQ. Terminate TLS in a reverse proxy that is (nginx on OpenSSL 3.5+, or a Go 1.24+ proxy).";
    Some(step(match name {
        "etcd" | "milvus" => go,
        "consul" => "Consul is Go: Go 1.24+ builds offer X25519MLKEM768 by default. Upgrade Consul, and remove any explicit curve list from its TLS settings (Consul only sets curves when configured to).",
        "vault" => "Vault 1.19.4+ and 1.20+ use the hybrid X25519MLKEM768 for TLS 1.3 when the client offers it. Upgrade Vault.",
        "weaviate" => "Weaviate's gRPC TLS uses Go's defaults (PQ in Go 1.24+ builds). Its built-in REST TLS pins P-256, so put a PQ TLS proxy in front of the REST port.",
        "kafka" => "Kafka brokers use Java's TLS (JSSE) unless configured otherwise: run them on JDK 27+ (X25519MLKEM768 on by default), keep `ssl.enabled.protocols` including TLSv1.3, and check that `jdk.tls.namedGroups` isn't set. librdkafka clients need OpenSSL 3.5+.",
        "cassandra" | "neo4j" | "elasticsearch" => jvm,
        "rabbitmq" => "RabbitMQ's TLS is Erlang/OTP `ssl`: OTP 28.3+ supports X25519MLKEM768 and OTP 29+ prefers it by default. Upgrade Erlang, and if `ssl_options.supported_groups` is set (RabbitMQ 4.3.7+), include x25519mlkem768.",
        "couchdb" => otp,
        "mqtt" => "Mosquitto uses OpenSSL: run it on OpenSSL 3.5+. EMQX uses Erlang/OTP `ssl`: OTP 29+ prefers X25519MLKEM768 by default.",
        "memcached" => "Memcached's TLS uses OpenSSL and sets no groups of its own: run a build linked to OpenSSL 3.5+.",
        "oracle" => "Oracle's TLS comes with the database release, not the OS. Check Oracle's documentation for your release for ML-KEM in TLS, and ask Oracle support for its timeline.",
        "clickhouse" => "ClickHouse's TLS setup (Poco) sets a single ECDH curve, prime256v1 unless `ecdhCurve` says otherwise, which replaces OpenSSL's group list: it stays classical even on OpenSSL 3.5. Terminate TLS in a PQ proxy for now.",
        "qdrant" | "meilisearch" => ring,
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
            step("nats-server sets its own curve list. Up to 2.11 it is X25519, P-256, P-384, P-521 only, so even a Go 1.24+ build stays classical. From 2.12 the list starts with X25519MLKEM768. Upgrade to nats-server 2.12+."),
            step("If the tls block sets `curve_preferences`, add X25519MLKEM768 or remove the line."),
            step("Clients: Go clients built with Go 1.24+ offer it; other clients follow their runtime's TLS library."),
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
            step("CockroachDB is Go and doesn't set a curve list, so Go's defaults apply: releases built with Go 1.24+ offer X25519MLKEM768. Upgrade CockroachDB (`cockroach version` shows the Go version it was built with)."),
            step("Clients connect with PostgreSQL drivers: libpq-based ones need OpenSSL 3.5+, the pgx Go driver needs Go 1.24+, JDBC needs JDK 27."),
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

/// The plan as text for a terminal.
pub fn render(findings: &[Finding], st: &Style) -> String {
    let todo: Vec<&Finding> = findings.iter().filter(|f| f.fix.is_some()).collect();
    if todo.is_empty() {
        return format!(
            "{} every layer pq-doctor checked is post-quantum.\n",
            st.status(Status::Pq)
        );
    }
    let mut out = String::new();
    out.push_str(&format!(
        "{} {}\n",
        st.bold(&format!(
            "{} thing{} to fix.",
            todo.len(),
            if todo.len() == 1 { "" } else { "s" }
        )),
        st.dim("pq-doctor changes nothing: run these yourself, then run pq-doctor again.")
    ));
    // The same step often fixes several rows (one OS upgrade fixes nginx,
    // curl and PHP). Print it once and point back to it.
    let mut seen: std::collections::HashMap<&Step, String> = std::collections::HashMap::new();
    for (i, f) in todo.iter().enumerate() {
        let r = f.fix.as_ref().unwrap();
        out.push_str(&format!(
            "\n{} {}  {}\n",
            st.bold(&format!("{}.", i + 1)),
            st.bold(&f.layer),
            st.status(f.status)
        ));
        let w = st.width.saturating_sub(10);
        for (k, line) in crate::ui::wrap(&f.detail, w).iter().enumerate() {
            let label = if k == 0 { "Found" } else { "     " };
            out.push_str(&format!("   {}  {}\n", st.dim(label), line));
        }
        for (k, line) in crate::ui::wrap(&r.summary, w).iter().enumerate() {
            let label = if k == 0 { "Why  " } else { "     " };
            out.push_str(&format!("   {}  {}\n", st.dim(label), line));
        }
        for (j, s) in r.steps.iter().enumerate() {
            let id = format!("{}{}", i + 1, (b'a' + j as u8) as char);
            let letter = (b'a' + j as u8) as char;
            if let Some(first) = seen.get(s) {
                out.push_str(&format!(
                    "   {letter}. {}\n",
                    st.dim(&format!("Same as step {first} above."))
                ));
                continue;
            }
            seen.insert(s, id);
            for (k, line) in crate::ui::wrap(&s.text, st.width.saturating_sub(6))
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
        if let Some(v) = &r.verify {
            out.push_str(&format!("   {}\n", st.dim("Check")));
            for line in v.lines() {
                out.push_str(&format!("        {}\n", st.code(line)));
            }
        }
        out.push_str(&format!(
            "   {}   {}\n",
            st.dim("More"),
            st.dim(&crate::report::glossary_link(&f.check))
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
        assert!(gone.summary.contains("couldn't reach"));
        assert_eq!(gone.verify.as_deref(), Some("pq-doctor probe x:443"));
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
            "sudo pq-doctor scan"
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
                "SSH-2.0-OpenSSH_8.9p1 Ubuntu: offers only classical kex",
            ),
            &Os::Remote,
        )
        .unwrap();
        assert!(old.steps[0].text.contains("8.9"));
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
        let out = render(&fs, &Style::plain(100));
        assert!(out.starts_with("1 thing to fix"));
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
        let out = render(&two, &Style::plain(100));
        assert_eq!(out.matches("do-release-upgrade").count(), 1, "{out}");
        assert!(out.contains("Same as step 1a above."));
        let none = render(&fs[..1], &Style::plain(100));
        assert!(none.starts_with("post-quantum every layer"));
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
}
