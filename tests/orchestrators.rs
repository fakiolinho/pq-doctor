//! `swarm`, `nomad`, `ecs`, `mesh` and `k8s --routes-json` from saved JSON:
//! their reports against the published schema, their gates, their plans.
//! Nothing outside this machine is contacted: targets are 127.0.0.1 on a
//! closed port, or not probed.

use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::Value;

const SCHEMA: &str = include_str!("../docs/reference/report.schema.json");

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pq-doctor"));
    c.env("NO_COLOR", "1").env_remove("PQ_DOCTOR_NETWORK");
    c
}

fn tmp(name: &str, body: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("pq-doctor-orch-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let p = d.join(name);
    std::fs::write(&p, body).unwrap();
    p
}

fn closed_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn run(args: &[&str]) -> Output {
    bin().args(args).output().unwrap()
}

fn report(args: &[&str]) -> Value {
    let o = run(args);
    assert!(
        matches!(o.status.code(), Some(0 | 2)),
        "{args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    let schema: Value = serde_json::from_str(SCHEMA).unwrap();
    let validator = jsonschema::draft202012::new(&schema).unwrap();
    let errors: Vec<String> = validator.iter_errors(&v).map(|e| e.to_string()).collect();
    assert!(errors.is_empty(), "{args:?}: {errors:?}");
    v
}

fn layers(v: &Value) -> Vec<String> {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["layer"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn swarm_from_inspect_json() {
    let port = closed_port();
    let f = tmp(
        "inspect.json",
        &format!(
            r#"[{{"Spec": {{"Name": "web"}}, "Endpoint": {{"Ports": [
                {{"Protocol": "tcp", "TargetPort": 443, "PublishedPort": {port}, "PublishMode": "ingress"}}]}}}},
               {{"Spec": {{"Name": "worker"}}, "Endpoint": {{}}}}]"#
        ),
    );
    let v = report(&[
        "swarm",
        "--services-json",
        f.to_str().unwrap(),
        "--swarm-host",
        "127.0.0.1",
        "--all-ports",
        "--json",
    ]);
    assert_eq!(v["scope"], "swarm");
    assert_eq!(v["asset"], "127.0.0.1");
    assert_eq!(layers(&v), [format!("swarm service web:{port}")]);
    // --services-json needs --swarm-host.
    let o = run(&["swarm", "--services-json", f.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1));
}

#[test]
fn nomad_from_service_info_json() {
    let port = closed_port();
    let f = tmp(
        "web.json",
        &format!(
            r#"[{{"Address": "127.0.0.1", "Datacenter": "dc1", "Namespace": "default",
                 "Port": {port}, "ServiceName": "web", "Tags": ["https"]}}]"#
        ),
    );
    let v = report(&["nomad", "--services-json", f.to_str().unwrap(), "--json"]);
    assert_eq!(v["scope"], "nomad");
    assert_eq!(v["asset"], "dc1");
    assert_eq!(layers(&v), [format!("nomad service web 127.0.0.1:{port}")]);
}

#[test]
fn nomad_api_is_gated_air_gapped() {
    let o = bin()
        .env("PQ_DOCTOR_NETWORK", "off")
        .env("NOMAD_ADDR", "https://nomad.example.com:4646")
        .args(["nomad"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("refusing to contact nomad.example.com:4646 (Nomad API)"),
        "{err}"
    );
}

const ECS_JSON: &str = r#"{"services": [
  {"serviceName": "web", "clusterArn": "arn:aws:ecs:eu-west-1:123456789012:cluster/shop",
   "loadBalancers": [{"targetGroupArn": "tg-web", "containerName": "web", "containerPort": 443}]}]}"#;
const ELB_JSON: &str = r#"{"TargetGroups": [{"TargetGroupArn": "tg-web", "LoadBalancerArns": ["lb-1"]}],
  "LoadBalancers": [{"LoadBalancerArn": "lb-1", "DNSName": "shop-1.eu-west-1.elb.amazonaws.com",
                     "LoadBalancerName": "shop", "Scheme": "internet-facing", "Type": "application"}],
  "Listeners": [{"LoadBalancerArn": "lb-1", "Port": 443, "Protocol": "HTTPS",
                 "SslPolicy": "ELBSecurityPolicy-2016-08"}]}"#;

#[test]
fn ecs_policy_rows_without_a_connection() {
    let a = tmp("services.json", ECS_JSON);
    let b = tmp("elb.json", ELB_JSON);
    let args = [
        "ecs",
        "--from-json",
        a.to_str().unwrap(),
        "--from-json",
        b.to_str().unwrap(),
        "--no-probe",
    ];
    let mut j = args.to_vec();
    j.push("--json");
    let v = report(&j);
    assert_eq!(v["scope"], "ecs");
    assert_eq!(
        v["asset"],
        "arn:aws:ecs:eu-west-1:123456789012:cluster/shop"
    );
    assert_eq!(layers(&v), ["ALB shop:443 TLS policy"]);
    assert_eq!(v["findings"][0]["status"], "not_pq");
    assert_eq!(v["findings"][0]["check"], "aws-elb-policy");
    // Air-gapped is fine without probes: nothing leaves the machine.
    let o = bin()
        .env("PQ_DOCTOR_NETWORK", "off")
        .args(args)
        .args(["--fix"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        out.contains("--ssl-policy ELBSecurityPolicy-TLS13-1-0-PQ-2025-09"),
        "{out}"
    );
    assert!(String::from_utf8_lossy(&o.stderr).contains("Contacted: nothing outside this machine"));
    // Probing the load balancer air-gapped is refused.
    let o = bin()
        .env("PQ_DOCTOR_NETWORK", "off")
        .args(&args[..5])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
}

#[test]
fn ecs_aws_cli_needs_online_and_no_air_gap() {
    let o = run(&["ecs", "--region", "eu-west-1"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("add --online"));
    let o = bin()
        .env("PQ_DOCTOR_NETWORK", "off")
        .args(["ecs", "--region", "eu-west-1"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("refusing to run the aws CLI"));
    let o = run(&["ecs", "--region", "eu-west-1", "--plan"]);
    assert_eq!(o.status.code(), Some(0));
    let plan = String::from_utf8_lossy(&o.stdout);
    assert!(
        plan.contains("REFUSED (needs --online): aws ecs list-clusters"),
        "{plan}"
    );
}

#[test]
fn mesh_from_kubectl_json() {
    let f = tmp(
        "mesh.json",
        r#"{"kind": "List", "items": [
          {"kind": "Deployment", "metadata": {"name": "istiod", "namespace": "istio-system"},
           "spec": {"template": {"spec": {"containers": [{"name": "discovery",
             "image": "docker.io/istio/pilot:1.26.3"}]}}}},
          {"kind": "Deployment", "metadata": {"name": "linkerd-destination", "namespace": "linkerd"},
           "spec": {"template": {"spec": {"containers": [{"name": "linkerd-proxy",
             "image": "cr.l5d.io/linkerd/proxy:edge-25.10.7"}]}}}}]}"#,
    );
    let v = report(&["mesh", "--from-json", f.to_str().unwrap(), "--json"]);
    assert_eq!(v["scope"], "mesh");
    let st: Vec<&str> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["status"].as_str().unwrap())
        .collect();
    assert_eq!(st, ["not_pq", "pq"]);
}

#[test]
fn k8s_routes_json() {
    let f = tmp(
        "routes.json",
        r#"{"items": [{"metadata": {"name": "r", "namespace": "shop"},
            "spec": {"host": "127.0.0.1", "tls": {"termination": "edge"}}}]}"#,
    );
    let v = report(&[
        "k8s",
        "--routes-json",
        f.to_str().unwrap(),
        "--json",
        "--timeout",
        "1",
    ]);
    assert_eq!(v["scope"], "k8s");
    assert_eq!(layers(&v), ["route shop/r 127.0.0.1 (edge)"]);
}

#[test]
fn k8s_gateway_api_json() {
    let port = closed_port();
    let gw = tmp(
        "gateways.json",
        &format!(
            r#"{{"items": [{{"metadata": {{"name": "gw", "namespace": "shop"}},
                "spec": {{"listeners": [{{"name": "https", "port": {port}, "protocol": "HTTPS"}}]}}}}]}}"#
        ),
    );
    let routes = tmp(
        "gateway-routes.json",
        r#"{"kind": "List", "items": [{"kind": "HTTPRoute",
            "metadata": {"name": "web", "namespace": "shop"},
            "spec": {"parentRefs": [{"name": "gw", "sectionName": "https"}],
                     "hostnames": ["127.0.0.1"]}}]}"#,
    );
    let v = report(&[
        "k8s",
        "--gateways-json",
        gw.to_str().unwrap(),
        "--gateway-routes-json",
        routes.to_str().unwrap(),
        "--json",
        "--timeout",
        "1",
    ]);
    assert_eq!(v["scope"], "k8s");
    assert_eq!(layers(&v), [format!("gateway shop/gw 127.0.0.1:{port}")]);
    assert_eq!(v["findings"][0]["check"], "ingress");
    // --gateway-routes-json needs the Gateways file.
    let o = run(&["k8s", "--gateway-routes-json", routes.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1));
    // --plan lists both files and the target without contacting anything.
    let o = run(&[
        "k8s",
        "--gateways-json",
        gw.to_str().unwrap(),
        "--gateway-routes-json",
        routes.to_str().unwrap(),
        "--plan",
        "--json",
    ]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let plan: Value = serde_json::from_slice(&o.stdout).unwrap();
    let reads = plan["reads"].as_array().unwrap();
    assert!(reads
        .iter()
        .any(|r| r.as_str().unwrap().contains("gateways.json")));
    assert!(reads
        .iter()
        .any(|r| r.as_str().unwrap().contains("gateway-routes.json")));
    assert!(plan["outbound"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x.as_str().unwrap().contains(&format!("127.0.0.1:{port}"))));
}

#[test]
fn docker_engine_is_validated_and_planned() {
    let o = run(&["docker", "--engine", "rkt"]);
    assert_eq!(o.status.code(), Some(1));
    let o = run(&["docker", "--engine", "podman", "--plan"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&o.stdout).contains("podman exec -u 0"));
    let o = run(&["docker", "--engine", "incus", "--no-exec"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("isn't available for Incus"));
}
