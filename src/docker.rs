//! `pq-doctor docker`: audit running containers from the host.
//!
//! For each container: copy a static Linux pq-doctor in, run the host audit
//! inside it (so it sees that container's own OpenSSL, PHP, curl, Node, ...
//! and the services it listens on), read the JSON back, and remove the copy.
//! Images and Compose files are left alone. Only the `docker` CLI is used.
//! Without `--online` the image is never pulled: it has to be present
//! locally already, or `--binary` names a binary to copy in.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use serde::Deserialize;

use crate::report::{Finding, Status};

/// Where the copy goes inside each container.
const IN_CONTAINER: &str = "/tmp/.pq-doctor";

pub struct Options {
    pub containers: Vec<String>,
    pub offline: bool,
    pub timeout_secs: u64,
    /// Image to take the static Linux binary from.
    pub image: String,
    /// Use this binary instead (must be a static Linux build).
    pub binary: Option<PathBuf>,
}

#[derive(Deserialize)]
struct ReportIn {
    findings: Vec<Finding>,
    /// What pq-doctor contacted from inside the container (0.12+).
    #[serde(default)]
    contacted: Vec<crate::net::Contact>,
}

fn docker(args: &[&str]) -> Result<String> {
    let out = Command::new("docker")
        .args(args)
        .output()
        .context("running `docker` (is the Docker CLI installed and on PATH?)")?;
    if !out.status.success() {
        bail!(
            "docker {}: {}",
            args.first().unwrap_or(&""),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Docker reports `amd64`/`arm64`; that's also what `--platform` takes.
fn container_arch(container: &str) -> Result<String> {
    let image = docker(&["inspect", "--format", "{{.Image}}", container])?;
    let arch = docker(&["image", "inspect", "--format", "{{.Architecture}}", &image])?;
    Ok(match arch.as_str() {
        "x86_64" => "amd64".into(),
        "aarch64" => "arm64".into(),
        other => other.to_string(),
    })
}

/// Copy the pq-doctor binary for `arch` out of `image` into `dir`. Only
/// `online` pulls the image; otherwise it must be present locally.
fn extract_binary(image: &str, arch: &str, dir: &Path, online: bool) -> Result<PathBuf> {
    let platform = format!("linux/{arch}");
    let id = if online {
        // The pull goes through the network gate like every outside contact.
        let registry = crate::plan::registry_of(image);
        let (host, port) = match registry.rsplit_once(':') {
            Some((h, p)) if p.parse::<u16>().is_ok() => (h, p.parse().unwrap_or(443)),
            _ => (registry.as_str(), 443),
        };
        crate::net::gate().allow(host, port, crate::net::Why::Pull)?;
        // Best effort: a local image (or one already pulled) works without a pull.
        let pulled = docker(&["pull", "--quiet", "--platform", &platform, image]);
        docker(&["create", "--platform", &platform, image]).map_err(|e| match pulled {
            Err(p) => anyhow::anyhow!("{p:#}"),
            Ok(_) => e,
        })?
    } else {
        docker(&[
            "create",
            "--pull",
            "never",
            "--platform",
            &platform,
            image,
        ])
        .map_err(|e| {
            anyhow::anyhow!(
                "{e:#}; pq-doctor doesn't pull images without --online: run `docker pull --platform {platform} {image}` first, or add --online"
            )
        })?
    };
    let dest = dir.join(format!("pq-doctor-{arch}"));
    let copied = docker(&[
        "cp",
        &format!("{id}:/usr/local/bin/pq-doctor"),
        &dest.to_string_lossy(),
    ]);
    let _ = docker(&["rm", &id]);
    copied?;
    Ok(dest)
}

fn audit_one(container: &str, bin: &Path, opts: &Options) -> Vec<Finding> {
    let fail = |why: String| {
        vec![Finding::new(container.to_string(), Status::Unknown, why).with_check("docker")]
    };
    if let Err(e) = docker(&[
        "cp",
        &bin.to_string_lossy(),
        &format!("{container}:{IN_CONTAINER}"),
    ]) {
        return fail(format!(
            "couldn't copy pq-doctor into the container (read-only filesystem?): {e:#}"
        ));
    }
    let timeout = opts.timeout_secs.to_string();
    let mut args = vec!["exec", "-u", "0"];
    // Air-gapped here: air-gapped in there too (0.12+ reads it; older
    // binaries run offline anyway, with --offline).
    if crate::net::gate().airgap.is_some() {
        args.extend(["-e", "PQ_DOCTOR_NETWORK=off"]);
    }
    args.extend([
        container,
        IN_CONTAINER,
        "--json",
        "--color",
        "never",
        "--timeout",
        &timeout,
    ]);
    // `--offline` is accepted (as the default) by every release, so an
    // older --binary still runs offline.
    args.push(if opts.offline {
        "--offline"
    } else {
        "--online"
    });
    let result = docker(&args);
    // Remove the copy with the binary itself, so it works without `rm`
    // (distroless) and in a sticky /tmp.
    let _ = docker(&[
        "exec",
        "-u",
        "0",
        "-e",
        "PQD_REMOVE_SELF=1",
        container,
        IN_CONTAINER,
    ]);

    let raw = match result {
        Ok(r) => r,
        Err(e) => return fail(format!("audit inside the container failed: {e:#}")),
    };
    let report: ReportIn = match serde_json::from_str(&raw) {
        Ok(r) => r,
        Err(e) => return fail(format!("unexpected output from the audit: {e}")),
    };
    for mut c in report.contacted {
        c.why = format!("{}, from container {container}", c.why);
        crate::net::gate().record(c);
    }
    if report.findings.is_empty() {
        return vec![Finding::new(
            container,
            Status::Unknown,
            "nothing to check inside: no TLS library, runtimes or listening services found",
        )
        .with_check("docker")];
    }
    report
        .findings
        .into_iter()
        .map(|mut f| {
            f.layer = format!("{container} · {}", f.layer);
            f
        })
        .collect()
}

/// Where the docker CLI sends its requests: `DOCKER_HOST`, else the current
/// context's endpoint (read from the CLI's config; nothing is contacted).
fn daemon_endpoint() -> Option<String> {
    std::env::var("DOCKER_HOST")
        .ok()
        .filter(|h| !h.is_empty())
        .or_else(|| {
            docker(&[
                "context",
                "inspect",
                "--format",
                "{{.Endpoints.docker.Host}}",
            ])
            .ok()
        })
}

/// The host of a remote daemon endpoint (`tcp://h:2376`, `ssh://u@h`), or
/// `None` for a local socket or pipe.
pub fn remote_daemon(endpoint: &str) -> Option<(String, u16)> {
    let (scheme, rest) = endpoint.split_once("://")?;
    let default = match scheme {
        "tcp" | "http" | "https" => 2375,
        "ssh" => 22,
        _ => return None,
    };
    let authority = rest.split('/').next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => {
            let (h, after) = v6.split_once(']')?;
            (h, after.strip_prefix(':').and_then(|p| p.parse().ok()))
        }
        None => match authority.rsplit_once(':') {
            Some((h, p)) => (h, p.parse().ok()),
            None => (authority, None),
        },
    };
    Some((host.to_string(), port.unwrap_or(default)))
}

/// The docker CLI's daemon, when it is on another machine.
pub fn remote_daemon_here() -> Option<(String, u16)> {
    daemon_endpoint()
        .as_deref()
        .and_then(remote_daemon)
        .filter(|(h, _)| !crate::net::is_local(h))
}

/// Before any docker command: air-gapped, a daemon on another machine is
/// outside contact too, and refused.
pub fn check_daemon() -> Result<()> {
    if crate::net::gate().airgap.is_some() {
        if let Some((host, port)) = remote_daemon_here() {
            crate::net::refuse_targets(
                [(host.as_str(), port)],
                crate::net::Why::Target("Docker daemon"),
            )?;
        }
    }
    Ok(())
}

/// The containers to audit: the ones named, else every running one.
fn containers(named: &[String]) -> Result<Vec<String>> {
    let containers = if named.is_empty() {
        let names = docker(&["ps", "--format", "{{.Names}}"])?;
        let mut v: Vec<String> = names
            .lines()
            .map(str::to_string)
            .filter(|s| !s.is_empty())
            .collect();
        v.sort();
        v
    } else {
        named.to_vec()
    };
    if containers.is_empty() {
        bail!("no running containers (name some, or start them first)");
    }
    Ok(containers)
}

/// `docker --no-exec`: read each container's filesystem from the host
/// (`docker export`, streamed, never written to disk) and judge it the way
/// `pq-doctor image` judges an image. Nothing runs inside the containers.
pub fn audit_no_exec(named: &[String]) -> Result<Vec<Finding>> {
    check_daemon()?;
    docker(&["version", "--format", "{{.Server.Version}}"])
        .context("can't reach the Docker daemon")?;
    let containers = containers(named)?;
    let mut findings = Vec::new();
    for (i, c) in containers.iter().enumerate() {
        crate::progress::step(format!(
            "Reading container {c} ({} of {})",
            i + 1,
            containers.len()
        ));
        if c.starts_with('-') {
            findings.push(
                Finding::new(c.clone(), Status::Unknown, "not a container name")
                    .with_check("docker"),
            );
            continue;
        }
        let read = crate::image::DockerStream::start(&["export", c]).and_then(|mut s| {
            let r = crate::image::read_flat(s.stdout(), crate::image::LIMITS);
            s.finish(r)
        });
        match read {
            Ok(img) => {
                let (mut rows, _) = crate::image::findings(&img);
                // The fix plan for this container's own base image.
                crate::heal::attach(&mut rows, &crate::image::os(&img));
                findings.extend(rows.into_iter().map(|mut f| {
                    f.layer = format!("{c} · {}", f.layer);
                    f
                }));
            }
            Err(e) => findings.push(
                Finding::new(
                    c.clone(),
                    Status::Unknown,
                    format!("couldn't read its filesystem: {e:#}"),
                )
                .with_check("docker"),
            ),
        }
    }
    Ok(findings)
}

pub fn audit(opts: &Options) -> Result<Vec<Finding>> {
    check_daemon()?;
    docker(&["version", "--format", "{{.Server.Version}}"])
        .context("can't reach the Docker daemon")?;
    let containers = containers(&opts.containers)?;

    let tmp = std::env::temp_dir().join(format!("pq-doctor-docker-{}", std::process::id()));
    std::fs::create_dir_all(&tmp)?;
    let mut binaries: HashMap<String, Result<PathBuf, String>> = HashMap::new();
    let mut findings = Vec::new();
    for (i, c) in containers.iter().enumerate() {
        crate::progress::step(format!(
            "Auditing container {c} ({} of {})",
            i + 1,
            containers.len()
        ));
        let bin = match &opts.binary {
            Some(b) => Ok(b.clone()),
            None => {
                let arch = match container_arch(c) {
                    Ok(a) => a,
                    Err(e) => {
                        findings.push(
                            Finding::new(c.clone(), Status::Unknown, format!("{e:#}"))
                                .with_check("docker"),
                        );
                        continue;
                    }
                };
                binaries
                    .entry(arch.clone())
                    .or_insert_with(|| {
                        extract_binary(&opts.image, &arch, &tmp, !opts.offline)
                            .map_err(|e| format!("{e:#}"))
                    })
                    .clone()
                    .map_err(|e| anyhow::anyhow!(e))
            }
        };
        match bin {
            Ok(b) => findings.extend(audit_one(c, &b, opts)),
            Err(e) => findings.push(
                Finding::new(
                    c.clone(),
                    Status::Unknown,
                    format!("no pq-doctor binary for this container: {e:#}. Try --binary <static linux build>"),
                )
                .with_check("docker"),
            ),
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(findings)
}

/// Inside a container, after an audit: delete our own copy.
pub fn remove_self_if_asked() -> bool {
    if std::env::var_os("PQD_REMOVE_SELF").is_none() {
        return false;
    }
    if let Ok(exe) = std::env::current_exe() {
        if exe.to_string_lossy() == IN_CONTAINER {
            let _ = std::fs::remove_file(exe);
        }
    }
    true
}

/// True when this process runs inside a container.
pub fn in_container() -> bool {
    Path::new("/.dockerenv").exists()
        || Path::new("/run/.containerenv").exists()
        || std::env::var_os("KUBERNETES_SERVICE_HOST").is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_daemons() {
        assert_eq!(remote_daemon("unix:///var/run/docker.sock"), None);
        assert_eq!(remote_daemon("npipe:////./pipe/docker_engine"), None);
        assert_eq!(
            remote_daemon("tcp://10.0.0.5:2376"),
            Some(("10.0.0.5".into(), 2376))
        );
        assert_eq!(
            remote_daemon("ssh://me@build.internal"),
            Some(("build.internal".into(), 22))
        );
        assert_eq!(
            remote_daemon("tcp://[::1]:2375"),
            Some(("::1".into(), 2375))
        );
    }
}
