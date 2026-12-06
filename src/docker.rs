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
    let mut args = vec![
        "exec",
        "-u",
        "0",
        container,
        IN_CONTAINER,
        "--json",
        "--color",
        "never",
        "--timeout",
        &timeout,
    ];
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

pub fn audit(opts: &Options) -> Result<Vec<Finding>> {
    docker(&["version", "--format", "{{.Server.Version}}"])
        .context("can't reach the Docker daemon")?;
    let containers = if opts.containers.is_empty() {
        let names = docker(&["ps", "--format", "{{.Names}}"])?;
        let mut v: Vec<String> = names
            .lines()
            .map(str::to_string)
            .filter(|s| !s.is_empty())
            .collect();
        v.sort();
        v
    } else {
        opts.containers.clone()
    };
    if containers.is_empty() {
        bail!("no running containers (name some, or start them first)");
    }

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
