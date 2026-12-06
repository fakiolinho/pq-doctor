//! `pq-doctor swarm`: the published ports of Docker Swarm services, probed
//! on a node's address.
//!
//! A port published in `ingress` mode (the default) is answered by every
//! node through the routing mesh, so one address reaches them all: the
//! manager pq-doctor talks to, or `--swarm-host`. A `host`-mode port only
//! listens on the nodes running one of the service's tasks; it is probed on
//! the same address and labelled, so an unreachable row explains itself.
//! Services without published ports live on overlay networks only, which
//! nothing outside the swarm reaches: they are listed under the table.
//!
//! Only the `docker` CLI is used (`docker info`, `docker service ls`,
//! `docker service inspect`), or a file of `docker service inspect` output.

use anyhow::{bail, Context, Result};
use serde_json::Value;

use crate::target::{kind_for_port, Kind, Target};
use crate::tls::StartTls;

#[derive(Debug, Default)]
pub struct Discovery {
    pub targets: Vec<Target>,
    /// Published ports that look plaintext or unknown, as `service:port`.
    pub skipped: Vec<String>,
    /// Services with no published port (overlay networks only).
    pub unpublished: Vec<String>,
}

fn s<'a>(v: &'a Value, path: &str) -> &'a str {
    v.pointer(path).and_then(Value::as_str).unwrap_or("")
}

/// Targets on `host` from `docker service inspect` output (a JSON array of
/// services; `Endpoint.Ports` are the ports in effect).
pub fn services(inspect: &Value, host: &str, all_ports: bool, d: &mut Discovery) {
    let list = inspect.as_array().map(Vec::as_slice).unwrap_or(&[]);
    for svc in list {
        let name = s(svc, "/Spec/Name");
        if name.is_empty() {
            continue;
        }
        let ports = svc
            .pointer("/Endpoint/Ports")
            .or_else(|| svc.pointer("/Spec/EndpointSpec/Ports"))
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut published = false;
        for p in ports {
            let proto = s(p, "/Protocol");
            let Some(port) = p
                .get("PublishedPort")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok())
                .filter(|n| *n > 0)
            else {
                continue;
            };
            published = true;
            if !(proto.is_empty() || proto == "tcp") {
                continue;
            }
            let target = p
                .get("TargetPort")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok())
                .unwrap_or(0);
            let hint = format!("{} {name}", s(p, "/Name"));
            let kind = kind_for_port(port, &hint)
                .or_else(|| kind_for_port(target, &hint))
                .or(all_ports.then_some(Kind::Tls(StartTls::None)));
            let host_mode = s(p, "/PublishMode") == "host";
            match kind {
                Some(kind) => {
                    let mut t = Target::new(kind, host, port);
                    t.label = Some(format!(
                        "swarm service {name}:{port}{}",
                        if host_mode {
                            " (host mode: only on nodes running a task)"
                        } else {
                            ""
                        }
                    ));
                    d.targets.push(t);
                }
                None => d.skipped.push(format!("{name}:{port}")),
            }
        }
        if !published {
            d.unpublished.push(name.to_string());
        }
    }
}

/// What `docker info --format '{{json .Swarm}}'` says about this node.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Node {
    /// `active` when the node is in a swarm.
    pub state: String,
    /// Whether it is a manager (only managers list services).
    pub manager: bool,
    /// The address it advertises to the swarm.
    pub addr: String,
    /// The swarm's cluster ID (managers only).
    pub cluster: String,
}

pub fn node(json: &str) -> Result<Node> {
    let v: Value = serde_json::from_str(json.trim())
        .context("unexpected `docker info --format '{{json .Swarm}}'` output")?;
    Ok(Node {
        state: s(&v, "/LocalNodeState").to_string(),
        manager: v
            .get("ControlAvailable")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        addr: s(&v, "/NodeAddr").to_string(),
        cluster: s(&v, "/Cluster/ID").to_string(),
    })
}

/// The address the published ports are probed on: `--swarm-host`, else the
/// remote daemon's host (`DOCKER_HOST=ssh://manager`), else the node's
/// advertised address.
pub fn probe_host(flag: Option<&str>, remote: Option<&str>, node: &Node) -> Result<String> {
    if let Some(h) = flag.or(remote) {
        return Ok(h.to_string());
    }
    if node.addr.is_empty() {
        bail!("the node advertises no address: pass --swarm-host <a node's address>");
    }
    Ok(node.addr.clone())
}

/// The report's default asset: the cluster ID, else the probed address.
pub fn asset(node: Option<&Node>, host: &str) -> String {
    match node {
        Some(n) if !n.cluster.is_empty() => n.cluster.clone(),
        _ => host.to_string(),
    }
}

fn docker(args: &[&str]) -> Result<String> {
    let out = std::process::Command::new("docker")
        .args(args)
        .output()
        .context("running `docker` (is the Docker CLI installed and on PATH?)")?;
    if !out.status.success() {
        bail!(
            "docker {}: {}",
            args.iter().take(2).copied().collect::<Vec<_>>().join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// List the services (the ones named, else all) through the docker CLI:
/// this node's swarm state and the `docker service inspect` output.
pub fn list(named: &[String]) -> Result<(Node, Value)> {
    crate::docker::check_daemon()?;
    let node = node(&docker(&["info", "--format", "{{json .Swarm}}"])?)?;
    if node.state != "active" {
        bail!(
            "this Docker daemon isn't part of a swarm (LocalNodeState: {}); point DOCKER_HOST at a manager, or use --services-json",
            if node.state.is_empty() { "unknown" } else { &node.state }
        );
    }
    if !node.manager {
        bail!("this node is a worker: only managers list services. Point DOCKER_HOST at a manager (e.g. ssh://user@manager), or use --services-json");
    }
    let ids: Vec<String> = if named.is_empty() {
        docker(&["service", "ls", "--quiet"])?
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect()
    } else {
        named.to_vec()
    };
    if ids.is_empty() {
        return Ok((node, Value::Array(vec![])));
    }
    let mut args = vec!["service", "inspect"];
    args.extend(ids.iter().map(String::as_str));
    let raw = docker(&args)?;
    let v = serde_json::from_str(&raw).context("unexpected `docker service inspect` output")?;
    Ok((node, v))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// `docker service inspect web db metrics worker` (trimmed).
    fn inspect() -> Value {
        json!([
            {"ID": "k3n", "Spec": {"Name": "web", "EndpointSpec": {"Mode": "vip"}},
             "Endpoint": {"Spec": {"Mode": "vip"},
                "Ports": [
                    {"Protocol": "tcp", "TargetPort": 443, "PublishedPort": 8443, "PublishMode": "ingress"},
                    {"Protocol": "tcp", "TargetPort": 80, "PublishedPort": 8080, "PublishMode": "ingress"},
                    {"Protocol": "udp", "TargetPort": 443, "PublishedPort": 8443, "PublishMode": "ingress"}
                ],
                "VirtualIPs": [{"NetworkID": "ingress", "Addr": "10.0.0.5/24"}]}},
            {"ID": "p0q", "Spec": {"Name": "db"},
             "Endpoint": {"Ports": [
                {"Protocol": "tcp", "TargetPort": 5432, "PublishedPort": 15432, "PublishMode": "host"}]}},
            {"ID": "z9z", "Spec": {"Name": "metrics"},
             "Endpoint": {"Ports": [
                {"Protocol": "tcp", "TargetPort": 9100, "PublishedPort": 9100, "PublishMode": "ingress"}]}},
            {"ID": "w1w", "Spec": {"Name": "worker"}, "Endpoint": {"Spec": {}}}
        ])
    }

    #[test]
    fn published_ports_become_targets() {
        let mut d = Discovery::default();
        services(&inspect(), "10.1.2.3", false, &mut d);
        let got: Vec<(String, u16, Kind, String)> = d
            .targets
            .iter()
            .map(|t| (t.host.clone(), t.port, t.kind, t.label()))
            .collect();
        assert_eq!(
            got,
            vec![
                (
                    "10.1.2.3".into(),
                    8443,
                    Kind::Tls(StartTls::None),
                    "swarm service web:8443".into()
                ),
                (
                    "10.1.2.3".into(),
                    15432,
                    Kind::Tls(StartTls::Postgres),
                    "swarm service db:15432 (host mode: only on nodes running a task)".into()
                ),
            ]
        );
        assert_eq!(d.skipped, ["web:8080", "metrics:9100"]);
        assert_eq!(d.unpublished, ["worker"]);

        let mut d = Discovery::default();
        services(&inspect(), "mgr.internal", true, &mut d);
        assert_eq!(d.targets.len(), 4);
        assert!(d.skipped.is_empty());
    }

    #[test]
    fn spec_ports_when_the_endpoint_has_none() {
        let v = json!([{"Spec": {"Name": "api", "EndpointSpec": {"Ports": [
            {"Protocol": "tcp", "TargetPort": 443, "PublishedPort": 443}]}}}]);
        let mut d = Discovery::default();
        services(&v, "h", false, &mut d);
        assert_eq!(d.targets[0].port, 443);
        // Not an array: nothing, no panic.
        services(&json!({"message": "x"}), "h", false, &mut d);
        assert_eq!(d.targets.len(), 1);
    }

    #[test]
    fn node_state_and_host() {
        let n = node(r#"{"NodeID":"abc","NodeAddr":"192.168.1.10","LocalNodeState":"active","ControlAvailable":true,"Error":"","RemoteManagers":[{"NodeID":"abc","Addr":"192.168.1.10:2377"}],"Nodes":3,"Managers":1,"Cluster":{"ID":"4vs8ys4ldjhw9e0kbw8cnc2gh","Version":{"Index":10}}}"#).unwrap();
        assert_eq!(
            n,
            Node {
                state: "active".into(),
                manager: true,
                addr: "192.168.1.10".into(),
                cluster: "4vs8ys4ldjhw9e0kbw8cnc2gh".into()
            }
        );
        assert_eq!(probe_host(None, None, &n).unwrap(), "192.168.1.10");
        assert_eq!(probe_host(None, Some("mgr"), &n).unwrap(), "mgr");
        assert_eq!(probe_host(Some("lb"), Some("mgr"), &n).unwrap(), "lb");
        assert_eq!(asset(Some(&n), "192.168.1.10"), "4vs8ys4ldjhw9e0kbw8cnc2gh");
        assert_eq!(asset(None, "lb.example"), "lb.example");

        let inactive = node(r#"{"NodeID":"","NodeAddr":"","LocalNodeState":"inactive","ControlAvailable":false,"Error":"","RemoteManagers":null}"#).unwrap();
        assert_eq!(inactive.state, "inactive");
        assert!(probe_host(None, None, &inactive).is_err());
        assert!(node("not json").is_err());
    }
}
