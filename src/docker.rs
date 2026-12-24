//! `pq-doctor docker`: audit running containers from the host.
//!
//! For each container: copy a static Linux pq-doctor in, run the host audit
//! inside it (so it sees that container's own OpenSSL, PHP, curl, Node, ...
//! and the services it listens on), read the JSON back, and remove the copy.
//! Images and Compose files are left alone. Only the engine's CLI is used:
//! `docker`, `podman` (rootless too) or `nerdctl` (containerd), which share
//! `ps`, `inspect`, `create`, `cp`, `exec` and `export`; or `incus`
//! (LXC system containers: `incus file push` and `incus exec`).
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

/// The container engine whose CLI `pq-doctor docker` drives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Engine {
    Docker,
    Podman,
    Nerdctl,
    Incus,
}

impl Engine {
    /// The CLI's name.
    pub fn cli(self) -> &'static str {
        match self {
            Engine::Docker => "docker",
            Engine::Podman => "podman",
            Engine::Nerdctl => "nerdctl",
            Engine::Incus => "incus",
        }
    }

    /// `--engine`, else the first of docker, podman, nerdctl on PATH
    /// (`on_path` is the lookup, for tests). Incus is never picked unasked.
    pub fn pick(choice: Option<Engine>, on_path: &dyn Fn(&str) -> bool) -> Engine {
        choice.unwrap_or_else(|| {
            [Engine::Docker, Engine::Podman, Engine::Nerdctl]
                .into_iter()
                .find(|e| on_path(e.cli()))
                .unwrap_or(Engine::Docker)
        })
    }

    /// `ps`, `inspect`, `create`, `cp`, `exec`, `export`: Docker's syntax.
    fn docker_like(self) -> bool {
        self != Engine::Incus
    }
}

/// Is `prog` an executable file in a PATH directory?
pub fn on_path(prog: &str) -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|d| {
        let p = d.join(prog);
        p.is_file() || (cfg!(windows) && p.with_extension("exe").is_file())
    })
}

pub struct Options {
    pub engine: Engine,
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

/// Run the engine's CLI; its trimmed stdout.
fn run(engine: Engine, args: &[&str]) -> Result<String> {
    use std::io::Read as _;
    use std::process::Stdio;
    const CAP: usize = 64 << 20;
    let cli = engine.cli();
    let mut child = Command::new(cli)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("running `{cli}` (is it installed and on PATH?)"))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_thread = std::thread::spawn(move || {
        let mut v = Vec::new();
        if let Some(p) = stdout {
            let _ = p.take(CAP as u64 + 1).read_to_end(&mut v);
        }
        let truncated = v.len() > CAP;
        v.truncate(CAP);
        (v, truncated)
    });
    let err_thread = std::thread::spawn(move || {
        let mut v = Vec::new();
        if let Some(p) = stderr {
            let _ = p.take(CAP as u64 + 1).read_to_end(&mut v);
        }
        let truncated = v.len() > CAP;
        v.truncate(CAP);
        (v, truncated)
    });
    let status = child.wait()?;
    let (out, out_trunc) = out_thread.join().unwrap_or_default();
    let (err, err_trunc) = err_thread.join().unwrap_or_default();
    if !status.success() {
        let mut msg = String::from_utf8_lossy(&err).trim().to_string();
        if err_trunc {
            msg.push_str(" [stderr truncated]");
        }
        bail!("{cli} {}: {msg}", args.first().unwrap_or(&""));
    }
    if out_trunc {
        bail!(
            "{cli} {}: output over the 64 MiB limit",
            args.first().unwrap_or(&"")
        );
    }
    Ok(String::from_utf8_lossy(&out).trim().to_string())
}

fn docker(args: &[&str]) -> Result<String> {
    run(Engine::Docker, args)
}

/// `amd64`/`arm64`, as `--platform` takes them (engines and Incus also say
/// `x86_64`/`aarch64`).
fn platform_arch(arch: &str) -> String {
    match arch {
        "x86_64" => "amd64".into(),
        "aarch64" => "arm64".into(),
        other => other.to_string(),
    }
}

fn container_arch(engine: Engine, container: &str) -> Result<String> {
    let image = run(engine, &["inspect", "--format", "{{.Image}}", container])?;
    let arch = run(
        engine,
        &["image", "inspect", "--format", "{{.Architecture}}", &image],
    )?;
    Ok(platform_arch(&arch))
}

/// Copy the pq-doctor binary for `arch` out of `image` into `dir`. Only
/// `online` pulls the image; otherwise it must be present locally.
fn extract_binary(
    engine: Engine,
    image: &str,
    arch: &str,
    dir: &Path,
    online: bool,
) -> Result<PathBuf> {
    let cli = engine.cli();
    let docker = |args: &[&str]| run(engine, args);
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
                "{e:#}; pq-doctor doesn't pull images without --online: run `{cli} pull --platform {platform} {image}` first, or add --online"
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

/// The arguments that copy `bin` into `container`.
fn copy_in_args(engine: Engine, bin: &str, container: &str) -> Vec<String> {
    if engine.docker_like() {
        vec![
            "cp".into(),
            bin.into(),
            format!("{container}:{IN_CONTAINER}"),
        ]
    } else {
        // Incus: `file push` sets the mode itself (no `cp` preserving it).
        vec![
            "file".into(),
            "push".into(),
            "--mode".into(),
            "0755".into(),
            bin.into(),
            format!("{container}{IN_CONTAINER}"),
        ]
    }
}

/// The arguments that run `cmd` in `container` as root, with `env`.
fn exec_args(engine: Engine, container: &str, env: &[&str], cmd: &[&str]) -> Vec<String> {
    let mut a: Vec<String> = vec!["exec".into()];
    if engine.docker_like() {
        a.extend(["-u".into(), "0".into()]);
        for e in env {
            a.extend(["-e".into(), (*e).into()]);
        }
        a.push(container.into());
    } else {
        // `incus exec <instance> [--env K=V] --user 0 -- <cmd>`
        a.push(container.into());
        for e in env {
            a.extend(["--env".into(), (*e).into()]);
        }
        a.extend(["--user".into(), "0".into(), "--".into()]);
    }
    a.extend(cmd.iter().map(|c| c.to_string()));
    a
}

fn audit_one(container: &str, bin: &Path, opts: &Options) -> Vec<Finding> {
    let engine = opts.engine;
    let run_v = |args: Vec<String>| {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        run(engine, &refs)
    };
    let fail = |why: String| {
        vec![Finding::new(container.to_string(), Status::Unknown, why).with_check("docker")]
    };
    if let Err(e) = run_v(copy_in_args(engine, &bin.to_string_lossy(), container)) {
        return fail(format!(
            "couldn't copy pq-doctor into the container (read-only filesystem?): {e:#}"
        ));
    }
    let timeout = opts.timeout_secs.to_string();
    let mut env = vec![];
    // Air-gapped here: air-gapped in there too (0.12+ reads it; older
    // binaries run offline anyway, with --offline).
    if crate::net::gate().airgap.is_some() {
        env.push("PQ_DOCTOR_NETWORK=off");
    }
    // `--offline` is accepted (as the default) by every release, so an
    // older --binary still runs offline.
    let cmd = [
        IN_CONTAINER,
        "--json",
        "--color",
        "never",
        "--timeout",
        &timeout,
        if opts.offline {
            "--offline"
        } else {
            "--online"
        },
    ];
    let result = run_v(exec_args(engine, container, &env, &cmd));
    // Remove the copy with the binary itself, so it works without `rm`
    // (distroless) and in a sticky /tmp.
    let _ = run_v(exec_args(
        engine,
        container,
        &["PQD_REMOVE_SELF=1"],
        &[IN_CONTAINER],
    ));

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

/// The address of an Incus remote (`https://host:8443`), from
/// `incus remote list --format json` output and the default remote's name.
/// `None` for the local unix socket.
pub fn incus_remote(list: &str, default: &str) -> Option<(String, u16)> {
    let v: serde_json::Value = serde_json::from_str(list).ok()?;
    let addr = v.get(default)?.get("Addr")?.as_str()?;
    let rest = addr.strip_prefix("https://")?;
    let authority = rest.split('/').next().unwrap_or("");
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
    // No port in the address: Incus' default.
    Some((host.to_string(), port.unwrap_or(8443)))
}

/// The engine's daemon or API, when it is on another machine: Docker's
/// `DOCKER_HOST` or context, Podman's `CONTAINER_HOST`, Incus' default
/// remote. nerdctl talks to a local containerd socket only.
pub fn remote_endpoint(engine: Engine) -> Option<(String, u16)> {
    let found = match engine {
        Engine::Docker => return remote_daemon_here(),
        Engine::Podman => std::env::var("CONTAINER_HOST")
            .ok()
            .as_deref()
            .and_then(remote_daemon),
        Engine::Nerdctl => None,
        Engine::Incus => {
            let default = run(engine, &["remote", "get-default"]).ok()?;
            if default == "local" {
                return None;
            }
            let list = run(engine, &["remote", "list", "--format", "json"]).ok()?;
            incus_remote(&list, &default)
        }
    };
    found.filter(|(h, _)| !crate::net::is_local(h))
}

/// Before any docker command: air-gapped, a daemon on another machine is
/// outside contact too, and refused.
pub fn check_daemon() -> Result<()> {
    check_engine(Engine::Docker)
}

/// [`check_daemon`] for any engine.
pub fn check_engine(engine: Engine) -> Result<()> {
    if crate::net::gate().airgap.is_some() {
        if let Some((host, port)) = remote_endpoint(engine) {
            crate::net::refuse_targets(
                [(host.as_str(), port)],
                crate::net::Why::Target(match engine {
                    Engine::Docker => "Docker daemon",
                    Engine::Podman => "Podman service",
                    Engine::Nerdctl => "containerd",
                    Engine::Incus => "Incus remote",
                }),
            )?;
        }
    }
    Ok(())
}

/// Running Incus containers and their architecture, from
/// `incus list --format json`. Virtual machines are left out: run
/// `pq-doctor scan` inside them.
pub fn incus_containers(json: &str) -> Result<(Vec<(String, String)>, usize)> {
    let v: Vec<serde_json::Value> =
        serde_json::from_str(json).context("unexpected `incus list --format json` output")?;
    let mut out = Vec::new();
    let mut vms = 0;
    for i in &v {
        let get = |k: &str| i.get(k).and_then(serde_json::Value::as_str).unwrap_or("");
        if get("status") != "Running" || get("name").is_empty() {
            continue;
        }
        if get("type") == "virtual-machine" {
            vms += 1;
            continue;
        }
        out.push((get("name").to_string(), platform_arch(get("architecture"))));
    }
    out.sort();
    Ok((out, vms))
}

/// Make sure the engine answers.
fn reach(engine: Engine) -> Result<()> {
    let args: &[&str] = match engine {
        Engine::Docker => &["version", "--format", "{{.Server.Version}}"],
        // Podman (rootless or not) and nerdctl: no daemon version to ask
        // for that works everywhere; `ps` is the check.
        Engine::Podman | Engine::Nerdctl => &["ps", "--quiet"],
        Engine::Incus => &["list", "--format", "csv", "--columns", "n"],
    };
    match run(engine, args) {
        Ok(_) => Ok(()),
        Err(e) => Err(e.context(match engine {
            Engine::Docker => {
                "can't reach the Docker daemon (Podman or containerd? --engine podman / nerdctl)"
            }
            Engine::Podman => "can't reach Podman",
            Engine::Nerdctl => "can't reach containerd through nerdctl",
            Engine::Incus => "can't reach Incus",
        })),
    }
}

/// The containers to audit: the ones named, else every running one; with
/// each one's architecture when the listing gives it (Incus), and a note.
fn containers(engine: Engine, named: &[String]) -> Result<(Vec<String>, Option<String>)> {
    let mut note = None;
    let containers = if !named.is_empty() {
        named.to_vec()
    } else if engine == Engine::Incus {
        let (v, vms) = incus_containers(&run(engine, &["list", "--format", "json"])?)?;
        if vms > 0 {
            note = Some(format!(
                "{vms} running Incus virtual machine{} left out: run `pq-doctor scan` inside {}.",
                if vms == 1 { "" } else { "s" },
                if vms == 1 { "it" } else { "them" }
            ));
        }
        v.into_iter().map(|(n, _)| n).collect()
    } else {
        let names = run(engine, &["ps", "--format", "{{.Names}}"])?;
        let mut v: Vec<String> = names
            .lines()
            .map(str::to_string)
            .filter(|s| !s.is_empty())
            .collect();
        v.sort();
        v
    };
    for name in &containers {
        if name.is_empty()
            || name.starts_with('-')
            || name.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            bail!("invalid container name {name:?} (names cannot start with '-' or contain whitespace/control characters)");
        }
    }
    if containers.is_empty() {
        bail!("no running containers (name some, or start them first)");
    }
    Ok((containers, note))
}

/// `docker --no-exec`: read each container's filesystem from the host
/// (`docker export`, streamed, never written to disk) and judge it the way
/// `pq-doctor image` judges an image. Nothing runs inside the containers.
pub fn audit_no_exec(engine: Engine, named: &[String]) -> Result<Vec<Finding>> {
    if engine == Engine::Incus {
        bail!(
            "--no-exec isn't available for Incus: `incus export` writes a backup of the whole instance, not a filesystem stream. \
             Audit Incus containers with exec (the default), or export one yourself and read its rootfs with `pq-doctor scan --config-root`"
        );
    }
    check_engine(engine)?;
    reach(engine)?;
    let (containers, _) = containers(engine, named)?;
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
        let read = crate::image::DockerStream::start_with(engine.cli(), &["export", c]).and_then(
            |mut s| {
                let r = crate::image::read_flat(s.stdout(), crate::image::LIMITS);
                s.finish(r)
            },
        );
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

/// The audit, and a note for under the table (Incus VMs left out).
pub fn audit(opts: &Options) -> Result<(Vec<Finding>, Option<String>)> {
    let engine = opts.engine;
    check_engine(engine)?;
    reach(engine)?;
    let (containers, note) = containers(engine, &opts.containers)?;

    let tmp = private_temp_dir("pq-doctor-docker")?;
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
            None if engine == Engine::Incus => Err(anyhow::anyhow!(
                "Incus has no OCI image to take it from: pass --binary with a static Linux pq-doctor (the release's pq-doctor-<arch>-unknown-linux-musl) for this container's architecture"
            )),
            None => {
                let arch = match container_arch(engine, c) {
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
                        extract_binary(engine, &opts.image, &arch, &tmp, !opts.offline)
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
    Ok((findings, note))
}

/// Create a fresh private temp directory (0700 on unix), never reusing a
/// predictable path or following a pre-planted symlink.
fn private_temp_dir(tag: &str) -> Result<PathBuf> {
    let base = std::env::temp_dir();
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
        ^ (u64::from(std::process::id()) << 32);
    for i in 0u64..100 {
        let p = base.join(format!(
            "{tag}-{}-{:x}",
            std::process::id(),
            seed.wrapping_add(i)
        ));
        let created = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                let mut b = std::fs::DirBuilder::new();
                b.mode(0o700);
                b.create(&p)
            }
            #[cfg(not(unix))]
            {
                std::fs::create_dir(&p)
            }
        };
        match created {
            Ok(()) => {
                let meta = std::fs::symlink_metadata(&p)?;
                if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
                    return Ok(p);
                }
                anyhow::bail!("{}: not a private directory", p.display());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    anyhow::bail!("could not create a private temp directory")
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

    #[test]
    fn engine_auto_detection_order() {
        let only = |names: &'static [&'static str]| move |p: &str| names.contains(&p);
        assert_eq!(
            Engine::pick(None, &only(&["docker", "podman"])),
            Engine::Docker
        );
        assert_eq!(
            Engine::pick(None, &only(&["nerdctl", "podman"])),
            Engine::Podman
        );
        assert_eq!(Engine::pick(None, &only(&["nerdctl"])), Engine::Nerdctl);
        // Incus is never picked unasked; nothing found: docker, whose error says so.
        assert_eq!(Engine::pick(None, &only(&["incus"])), Engine::Docker);
        assert_eq!(
            Engine::pick(Some(Engine::Incus), &only(&["docker"])),
            Engine::Incus
        );
    }

    #[test]
    fn copy_and_exec_per_engine() {
        for e in [Engine::Docker, Engine::Podman, Engine::Nerdctl] {
            assert_eq!(
                copy_in_args(e, "/tmp/pqd", "web"),
                ["cp", "/tmp/pqd", "web:/tmp/.pq-doctor"]
            );
            assert_eq!(
                exec_args(
                    e,
                    "web",
                    &["PQ_DOCTOR_NETWORK=off"],
                    &[IN_CONTAINER, "--json"]
                ),
                [
                    "exec",
                    "-u",
                    "0",
                    "-e",
                    "PQ_DOCTOR_NETWORK=off",
                    "web",
                    "/tmp/.pq-doctor",
                    "--json"
                ]
            );
        }
        assert_eq!(
            copy_in_args(Engine::Incus, "/tmp/pqd", "c1"),
            [
                "file",
                "push",
                "--mode",
                "0755",
                "/tmp/pqd",
                "c1/tmp/.pq-doctor"
            ]
        );
        assert_eq!(
            exec_args(Engine::Incus, "c1", &["PQD_REMOVE_SELF=1"], &[IN_CONTAINER]),
            [
                "exec",
                "c1",
                "--env",
                "PQD_REMOVE_SELF=1",
                "--user",
                "0",
                "--",
                "/tmp/.pq-doctor"
            ]
        );
    }

    #[test]
    fn incus_listing_and_remotes() {
        let list = r#"[
          {"name": "web", "status": "Running", "status_code": 103, "type": "container", "architecture": "x86_64"},
          {"name": "db", "status": "Running", "type": "container", "architecture": "aarch64"},
          {"name": "old", "status": "Stopped", "type": "container", "architecture": "x86_64"},
          {"name": "vm1", "status": "Running", "type": "virtual-machine", "architecture": "x86_64"}
        ]"#;
        let (c, vms) = incus_containers(list).unwrap();
        assert_eq!(
            c,
            [
                ("db".to_string(), "arm64".to_string()),
                ("web".to_string(), "amd64".to_string())
            ]
        );
        assert_eq!(vms, 1);
        assert!(incus_containers("{}").is_err());

        let remotes = r#"{"local": {"Addr": "unix://", "Protocol": "incus"},
                          "prod": {"Addr": "https://10.0.0.9:8443", "Protocol": "incus"},
                          "lab": {"Addr": "https://lab.internal", "Protocol": "incus"},
                          "v6": {"Addr": "https://[fd00::9]:9443", "Protocol": "incus"}}"#;
        assert_eq!(
            incus_remote(remotes, "prod"),
            Some(("10.0.0.9".into(), 8443))
        );
        assert_eq!(
            incus_remote(remotes, "lab"),
            Some(("lab.internal".into(), 8443))
        );
        assert_eq!(incus_remote(remotes, "v6"), Some(("fd00::9".into(), 9443)));
        assert_eq!(incus_remote(remotes, "local"), None);
        assert_eq!(incus_remote(remotes, "missing"), None);
    }
}
