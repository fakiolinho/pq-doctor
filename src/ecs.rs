//! `pq-doctor ecs`: Amazon ECS (EC2 and Fargate) services and the load
//! balancers in front of them.
//!
//! Each HTTPS (ALB) or TLS (NLB) listener gets a row for its SSL policy:
//! AWS's post-quantum policies (every name with a `PQ` part, e.g.
//! `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`) offer X25519MLKEM768,
//! SecP256r1MLKEM768 and SecP384r1MLKEM1024 on TLS 1.3; every other policy
//! is classical. That needs no connection. Each listener is then probed at
//! the load balancer's DNS name and port, like `probe`.
//!
//! No AWS SDK: the input is the aws CLI's JSON, from files (`--from-json`)
//! or by running the aws CLI, which makes the AWS API calls itself with the
//! user's credentials. pq-doctor can't route those through its network
//! gate, so running it needs `--online` and is refused air-gapped.
//!
//! Policy names: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html
//! and https://docs.aws.amazon.com/elasticloadbalancing/latest/network/describe-ssl-policies.html

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{bail, Context, Result};
use serde_json::Value;

use crate::heal::{Remedy, Step};
use crate::report::{Finding, Status};
use crate::target::{kind_for_port, Kind, Target};
use crate::tls::StartTls;

/// The aws CLI's JSON, gathered from any number of files or calls.
#[derive(Debug, Default)]
pub struct Data {
    /// `aws ecs describe-services` → `services`.
    pub services: Vec<Value>,
    /// `aws elbv2 describe-load-balancers` → `LoadBalancers`.
    pub load_balancers: Vec<Value>,
    /// `aws elbv2 describe-listeners` → `Listeners`.
    pub listeners: Vec<Value>,
    /// `aws elbv2 describe-target-groups` → `TargetGroups`.
    pub target_groups: Vec<Value>,
}

impl Data {
    /// Add one output, recognised by its top-level key.
    pub fn ingest(&mut self, v: &Value) -> Result<()> {
        let arr = |k: &str| v.get(k).and_then(Value::as_array).cloned();
        let mut known = false;
        for (key, into) in [
            ("services", &mut self.services),
            ("LoadBalancers", &mut self.load_balancers),
            ("Listeners", &mut self.listeners),
            ("TargetGroups", &mut self.target_groups),
        ] {
            if let Some(items) = arr(key) {
                into.extend(items);
                known = true;
            }
        }
        if !known {
            if v.get("serviceArns").is_some() || v.get("clusterArns").is_some() {
                bail!("this is `aws ecs list-services`/`list-clusters` output, which has no load balancers: give `aws ecs describe-services` output");
            }
            bail!("not aws CLI JSON pq-doctor reads: expected `aws ecs describe-services`, `aws elbv2 describe-load-balancers`, `describe-listeners` or `describe-target-groups` output");
        }
        Ok(())
    }
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

/// Is this ELB SSL policy post-quantum? `None` when there is none.
pub fn pq_policy(name: &str) -> Option<bool> {
    if name.is_empty() {
        return None;
    }
    Some(name.split('-').any(|part| part == "PQ"))
}

/// What a PQ policy offers, for the row.
fn pq_groups(name: &str) -> &'static str {
    if name.contains("CNSA2") {
        "MLKEM1024 (pure ML-KEM, no hybrid) and secp384r1 on TLS 1.3"
    } else {
        "X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 on TLS 1.3 (TLS 1.2 clients get a classical group)"
    }
}

/// The PQ policy closest to `current`: the same TLS floor (1.3, 1.2, or
/// 1.0 for policies that still allow 1.0/1.1), FIPS if it was FIPS.
pub fn pq_replacement(current: &str) -> String {
    let fips = current.contains("FIPS");
    let floor = if current.contains("TLS13-1-3") {
        "TLS13-1-3"
    } else if current.contains("1-2") {
        "TLS13-1-2"
    } else {
        "TLS13-1-0"
    };
    format!(
        "ELBSecurityPolicy-{floor}-{}PQ-2025-09",
        if fips { "FIPS-" } else { "" }
    )
}

/// The policy rows, the probe targets and what was left out.
#[derive(Debug, Default)]
pub struct Analysis {
    pub rows: Vec<Finding>,
    pub targets: Vec<Target>,
    /// Listeners not probed: plaintext HTTP, or TCP/UDP on a port that
    /// doesn't look like TLS.
    pub skipped: Vec<String>,
    /// ECS services with no load balancer.
    pub no_lb: Vec<String>,
    /// ECS services behind a Classic Load Balancer (not covered).
    pub classic: Vec<String>,
    /// Notes for under the table.
    pub notes: Vec<String>,
    /// The ECS clusters the services are in.
    pub clusters: BTreeSet<String>,
}

fn lb_label(lb: &Value) -> String {
    let kind = match s(lb, "Type") {
        "application" => "ALB",
        "network" => "NLB",
        "gateway" => "GWLB",
        _ => "load balancer",
    };
    format!("{kind} {}", s(lb, "LoadBalancerName"))
}

/// Link services → target groups → load balancers → listeners, and judge.
pub fn analyse(data: &Data) -> Analysis {
    let mut a = Analysis::default();
    // Load balancer ARN → the ECS services behind it.
    let tg_lbs: BTreeMap<&str, Vec<&str>> = data
        .target_groups
        .iter()
        .map(|tg| {
            let lbs = tg
                .get("LoadBalancerArns")
                .and_then(Value::as_array)
                .map(|v| v.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            (s(tg, "TargetGroupArn"), lbs)
        })
        .collect();
    let mut behind: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    let mut unlinked = false;
    for svc in &data.services {
        let name = s(svc, "serviceName");
        let cluster = s(svc, "clusterArn");
        if !cluster.is_empty() {
            a.clusters.insert(cluster.to_string());
        }
        let lbs = svc
            .get("loadBalancers")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if lbs.is_empty() {
            a.no_lb.push(name.to_string());
        }
        for l in lbs {
            let tg = s(l, "targetGroupArn");
            if tg.is_empty() {
                if !s(l, "loadBalancerName").is_empty() {
                    a.classic.push(name.to_string());
                }
                continue;
            }
            match tg_lbs.get(tg) {
                Some(arns) => {
                    for arn in arns {
                        behind.entry(arn).or_default().insert(name.to_string());
                    }
                }
                None => unlinked = true,
            }
        }
    }
    // With services and their target groups known, only their load
    // balancers; otherwise every load balancer given.
    let restrict = !data.services.is_empty() && !unlinked;
    if unlinked {
        a.notes.push(
            "Some services' target groups weren't in the input, so every load balancer given is checked: add `aws elbv2 describe-target-groups` output to link services to load balancers.".into(),
        );
    }
    let lbs: BTreeMap<&str, &Value> = data
        .load_balancers
        .iter()
        .map(|lb| (s(lb, "LoadBalancerArn"), lb))
        .collect();
    let mut listeners: Vec<&Value> = data.listeners.iter().collect();
    listeners.sort_by_key(|l| {
        (
            s(l, "LoadBalancerArn").to_string(),
            l.get("Port").and_then(Value::as_u64).unwrap_or(0),
        )
    });
    let mut seen_lb = BTreeSet::new();
    for l in listeners {
        let arn = s(l, "LoadBalancerArn");
        if restrict && !behind.contains_key(arn) {
            continue;
        }
        let Some(lb) = lbs.get(arn) else {
            continue;
        };
        seen_lb.insert(arn);
        let Some(port) = l
            .get("Port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
        else {
            continue;
        };
        let dns = s(lb, "DNSName");
        let services = behind
            .get(arn)
            .map(|v| v.iter().cloned().collect::<Vec<_>>().join(", "))
            .unwrap_or_default();
        let for_services = if services.is_empty() {
            String::new()
        } else {
            format!(" (ECS: {services})")
        };
        let name = format!("{}:{port}", lb_label(lb));
        let internal = s(lb, "Scheme") == "internal";
        match s(l, "Protocol") {
            "HTTPS" | "TLS" => {
                let policy = s(l, "SslPolicy");
                let (status, detail) = match pq_policy(policy) {
                    Some(true) => (
                        Status::Pq,
                        format!(
                            "SSL policy {policy}: a post-quantum policy, offers {}{for_services} (inferred)",
                            pq_groups(policy)
                        ),
                    ),
                    Some(false) => (
                        Status::NotPq,
                        format!(
                            "SSL policy {policy}: classical key exchange only; AWS's PQ policies have PQ in the name (e.g. {}){for_services} (inferred)",
                            pq_replacement(policy)
                        ),
                    ),
                    None => (
                        Status::Unknown,
                        format!("the listener has no SslPolicy in the input{for_services}"),
                    ),
                };
                a.rows.push(
                    Finding::new(format!("{name} TLS policy"), status, detail)
                        .with_check("aws-elb-policy"),
                );
                if !dns.is_empty() {
                    let mut t = Target::new(Kind::Tls(StartTls::None), dns, port);
                    t.label = Some(format!(
                        "{name}{}{for_services}",
                        if internal { " internal" } else { "" }
                    ));
                    a.targets.push(t);
                }
            }
            // TCP on an NLB may be TLS passed through to the tasks.
            "TCP" | "TCP_UDP" if !dns.is_empty() => match kind_for_port(port, "") {
                Some(kind) => {
                    let mut t = Target::new(kind, dns, port);
                    t.label = Some(format!(
                        "{name} TCP passthrough{}{for_services}",
                        if internal { " internal" } else { "" }
                    ));
                    a.targets.push(t);
                }
                None => a.skipped.push(format!("{name} (TCP)")),
            },
            other => a.skipped.push(format!(
                "{name} ({})",
                if other.is_empty() {
                    "no protocol"
                } else {
                    other
                }
            )),
        }
    }
    let missing: Vec<&str> = behind
        .keys()
        .filter(|arn| !lbs.contains_key(*arn))
        .copied()
        .collect();
    if !missing.is_empty() {
        a.notes.push(format!(
            "{} load balancer{} behind these services weren't in the input (`aws elbv2 describe-load-balancers`).",
            missing.len(),
            if missing.len() == 1 { "" } else { "s" }
        ));
    }
    if !data.load_balancers.is_empty() && data.listeners.is_empty() {
        a.notes.push("No listeners in the input: add `aws elbv2 describe-listeners --load-balancer-arn <arn>` output for each load balancer.".into());
    }
    a
}

/// The `aws-elb-policy` row's fix.
pub fn remedy(f: &Finding) -> Option<Remedy> {
    if f.check != "aws-elb-policy" || f.status != Status::NotPq {
        return None;
    }
    let current = f
        .detail
        .strip_prefix("SSL policy ")
        .and_then(|d| d.split(':').next())
        .unwrap_or("");
    let new = pq_replacement(current);
    Some(Remedy {
        summary: "The load balancer's TLS policy is classical: switch the listener to one of AWS's post-quantum policies (same TLS versions, plus ML-KEM on TLS 1.3).".into(),
        steps: vec![
            Step {
                text: "Change the listener's policy (no downtime; the console's default for new listeners, ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09, is PQ too):".into(),
                code: Some(format!(
                    "aws elbv2 modify-listener --listener-arn <listener ARN> --ssl-policy {new}"
                )),
            },
            Step {
                text: "In CloudFormation, CDK or Terraform set SslPolicy / ssl_policy to it: their default is still ELBSecurityPolicy-2016-08, which is classical. Policy list: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html".into(),
                code: None,
            },
        ],
        verify: Some("pq-doctor ecs".into()),
    })
}

/// The ECS clusters' asset: the cluster ARN when there is exactly one.
pub fn asset(a: &Analysis) -> Option<String> {
    (a.clusters.len() == 1).then(|| a.clusters.iter().next().cloned())?
}

/// Running the aws CLI contacts AWS: only with `--online`, never air-gapped.
pub fn preflight(gate: &crate::net::Gate) -> Result<()> {
    if let Some(src) = &gate.airgap {
        bail!(
            "air-gapped by {src}: refusing to run the aws CLI, which contacts the AWS APIs. Run the aws commands elsewhere and give their output with --from-json"
        );
    }
    if !gate.online {
        bail!(
            "listing ECS services runs the aws CLI, which contacts the AWS APIs with your credentials: add --online, or give saved aws CLI output with --from-json"
        );
    }
    Ok(())
}

/// The region the aws CLI will use: `--region`, `AWS_REGION`,
/// `AWS_DEFAULT_REGION`, else `aws configure get region` (a local read).
pub fn region(flag: Option<&str>) -> Result<String> {
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    if let Some(r) = flag
        .map(String::from)
        .or_else(|| env("AWS_REGION"))
        .or_else(|| env("AWS_DEFAULT_REGION"))
    {
        return Ok(r);
    }
    let out = std::process::Command::new("aws")
        .args(["configure", "get", "region"])
        .output()
        .context("running `aws` (is the AWS CLI installed and on PATH?)")?;
    let r = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if r.is_empty() {
        bail!("no AWS region: pass --region, or set AWS_REGION");
    }
    Ok(r)
}

/// The API hosts the aws CLI contacts for `region`.
pub fn api_hosts(region: &str) -> [String; 2] {
    let suffix = if region.starts_with("cn-") {
        "amazonaws.com.cn"
    } else {
        "amazonaws.com"
    };
    [
        format!("ecs.{region}.{suffix}"),
        format!("elasticloadbalancing.{region}.{suffix}"),
    ]
}

fn aws(region: &str, args: &[&str]) -> Result<Value> {
    let out = std::process::Command::new("aws")
        .args(args)
        .args(["--region", region, "--output", "json"])
        .output()
        .context("running `aws` (is the AWS CLI installed and on PATH?)")?;
    if !out.status.success() {
        bail!(
            "aws {}: {}",
            args.iter().take(2).copied().collect::<Vec<_>>().join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    serde_json::from_slice(&out.stdout)
        .with_context(|| format!("unexpected output from aws {}", args.join(" ")))
}

fn strings<'a>(v: &'a Value, key: &str) -> Vec<&'a str> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

/// Gather everything through the aws CLI (read-only `list-*`/`describe-*`
/// calls). Records the AWS API hosts as contacted.
pub fn fetch(region: &str, clusters: &[String]) -> Result<Data> {
    let why = "ecs: AWS API, called by the aws CLI";
    for h in api_hosts(region) {
        crate::net::gate().record(crate::net::Contact {
            host: h,
            port: 443,
            why: why.into(),
        });
    }
    let mut data = Data::default();
    let clusters: Vec<String> = if clusters.is_empty() {
        strings(&aws(region, &["ecs", "list-clusters"])?, "clusterArns")
            .into_iter()
            .map(String::from)
            .collect()
    } else {
        clusters.to_vec()
    };
    for (i, c) in clusters.iter().enumerate() {
        crate::progress::step(format!(
            "Listing ECS services in {c} ({} of {})",
            i + 1,
            clusters.len()
        ));
        let arns = aws(region, &["ecs", "list-services", "--cluster", c])?;
        for chunk in strings(&arns, "serviceArns").chunks(10) {
            let mut args = vec!["ecs", "describe-services", "--cluster", c, "--services"];
            args.extend(chunk);
            data.ingest(&aws(region, &args)?)?;
        }
    }
    let tgs: BTreeSet<&str> = data
        .services
        .iter()
        .flat_map(|s| {
            s.get("loadBalancers")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[])
        })
        .map(|l| s(l, "targetGroupArn"))
        .filter(|a| !a.is_empty())
        .collect();
    let tgs: Vec<String> = tgs.into_iter().map(String::from).collect();
    for chunk in tgs.chunks(20) {
        let mut args = vec!["elbv2", "describe-target-groups", "--target-group-arns"];
        args.extend(chunk.iter().map(String::as_str));
        data.ingest(&aws(region, &args)?)?;
    }
    let lbs: BTreeSet<String> = data
        .target_groups
        .iter()
        .flat_map(|tg| strings(tg, "LoadBalancerArns"))
        .map(String::from)
        .collect();
    let lbs: Vec<String> = lbs.into_iter().collect();
    for chunk in lbs.chunks(20) {
        let mut args = vec!["elbv2", "describe-load-balancers", "--load-balancer-arns"];
        args.extend(chunk.iter().map(String::as_str));
        data.ingest(&aws(region, &args)?)?;
    }
    for lb in &lbs {
        data.ingest(&aws(
            region,
            &["elbv2", "describe-listeners", "--load-balancer-arn", lb],
        )?)?;
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ALB: &str =
        "arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/shop-alb/50dc6c495c0c9188";
    const NLB: &str =
        "arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/net/db-nlb/73e2d6bc24d8a067";
    const OTHER: &str =
        "arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/other/aaaaaaaaaaaaaaaa";
    const TG_WEB: &str =
        "arn:aws:elasticloadbalancing:eu-west-1:123456789012:targetgroup/web/6d0ecf831eec9f09";
    const TG_DB: &str =
        "arn:aws:elasticloadbalancing:eu-west-1:123456789012:targetgroup/db/1111111111111111";
    const CLUSTER: &str = "arn:aws:ecs:eu-west-1:123456789012:cluster/shop";

    fn data() -> Data {
        let mut d = Data::default();
        // aws ecs describe-services --cluster shop --services web db worker legacy
        d.ingest(&json!({"services": [
            {"serviceName": "web", "clusterArn": CLUSTER, "launchType": "FARGATE", "status": "ACTIVE",
             "loadBalancers": [{"targetGroupArn": TG_WEB, "containerName": "web", "containerPort": 8443}]},
            {"serviceName": "db", "clusterArn": CLUSTER, "launchType": "EC2",
             "loadBalancers": [{"targetGroupArn": TG_DB, "containerName": "pg", "containerPort": 5432}]},
            {"serviceName": "worker", "clusterArn": CLUSTER, "launchType": "FARGATE", "loadBalancers": []},
            {"serviceName": "legacy", "clusterArn": CLUSTER,
             "loadBalancers": [{"loadBalancerName": "legacy-clb", "containerName": "app", "containerPort": 80}]}
        ], "failures": []}))
        .unwrap();
        // aws elbv2 describe-target-groups
        d.ingest(&json!({"TargetGroups": [
            {"TargetGroupArn": TG_WEB, "LoadBalancerArns": [ALB]},
            {"TargetGroupArn": TG_DB, "LoadBalancerArns": [NLB]}
        ]}))
        .unwrap();
        // aws elbv2 describe-load-balancers
        d.ingest(&json!({"LoadBalancers": [
            {"LoadBalancerArn": ALB, "DNSName": "shop-alb-1234.eu-west-1.elb.amazonaws.com",
             "LoadBalancerName": "shop-alb", "Scheme": "internet-facing", "Type": "application"},
            {"LoadBalancerArn": NLB, "DNSName": "db-nlb-5678.elb.eu-west-1.amazonaws.com",
             "LoadBalancerName": "db-nlb", "Scheme": "internal", "Type": "network"},
            {"LoadBalancerArn": OTHER, "DNSName": "other.eu-west-1.elb.amazonaws.com",
             "LoadBalancerName": "other", "Scheme": "internet-facing", "Type": "application"}
        ]}))
        .unwrap();
        // aws elbv2 describe-listeners, once per load balancer
        d.ingest(&json!({"Listeners": [
            {"ListenerArn": "l1", "LoadBalancerArn": ALB, "Port": 443, "Protocol": "HTTPS",
             "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-2021-06"},
            {"ListenerArn": "l2", "LoadBalancerArn": ALB, "Port": 80, "Protocol": "HTTP"},
            {"ListenerArn": "l3", "LoadBalancerArn": ALB, "Port": 8443, "Protocol": "HTTPS",
             "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"}
        ]}))
        .unwrap();
        d.ingest(&json!({"Listeners": [
            {"ListenerArn": "l4", "LoadBalancerArn": NLB, "Port": 5432, "Protocol": "TCP"},
            {"ListenerArn": "l5", "LoadBalancerArn": NLB, "Port": 6000, "Protocol": "TLS",
             "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04"}
        ]}))
        .unwrap();
        d.ingest(&json!({"Listeners": [
            {"ListenerArn": "l6", "LoadBalancerArn": OTHER, "Port": 443, "Protocol": "HTTPS",
             "SslPolicy": "ELBSecurityPolicy-2016-08"}
        ]}))
        .unwrap();
        d
    }

    #[test]
    fn policies() {
        for pq in [
            "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
            "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09",
            "ELBSecurityPolicy-TLS13-1-0-FIPS-PQ-2025-09",
            "ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-PQ-2025-09",
            "ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07",
        ] {
            assert_eq!(pq_policy(pq), Some(true), "{pq}");
        }
        for classical in [
            "ELBSecurityPolicy-2016-08",
            "ELBSecurityPolicy-TLS13-1-2-2021-06",
            "ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04",
            "ELBSecurityPolicy-FS-1-2-Res-2020-10",
            // Not a PQ part, only letters in another word.
            "ELBSecurityPolicy-TLS-1-2-PQX-2099-01",
        ] {
            assert_eq!(pq_policy(classical), Some(false), "{classical}");
        }
        assert_eq!(pq_policy(""), None);
        assert_eq!(
            pq_replacement("ELBSecurityPolicy-2016-08"),
            "ELBSecurityPolicy-TLS13-1-0-PQ-2025-09"
        );
        assert_eq!(
            pq_replacement("ELBSecurityPolicy-TLS13-1-2-2021-06"),
            "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"
        );
        assert_eq!(
            pq_replacement("ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04"),
            "ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09"
        );
        assert_eq!(
            pq_replacement("ELBSecurityPolicy-TLS13-1-3-2021-06"),
            "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"
        );
    }

    #[test]
    fn services_are_linked_to_their_listeners() {
        let a = analyse(&data());
        let rows: Vec<(String, Status)> =
            a.rows.iter().map(|f| (f.layer.clone(), f.status)).collect();
        assert_eq!(
            rows,
            vec![
                ("ALB shop-alb:443 TLS policy".to_string(), Status::NotPq),
                ("ALB shop-alb:8443 TLS policy".to_string(), Status::Pq),
                ("NLB db-nlb:6000 TLS policy".to_string(), Status::NotPq),
            ]
        );
        assert!(a.rows[0].detail.contains("(ECS: web)") && a.rows[0].inferred());
        assert!(a.rows[1].detail.contains("X25519MLKEM768"));
        assert!(a.rows.iter().all(|f| f.check == "aws-elb-policy"));
        // The unrelated "other" load balancer is left out.
        assert!(!a.rows.iter().any(|f| f.layer.contains("other")));
        let targets: Vec<(String, u16, String)> = a
            .targets
            .iter()
            .map(|t| (t.host.clone(), t.port, t.label()))
            .collect();
        assert_eq!(
            targets,
            vec![
                (
                    "shop-alb-1234.eu-west-1.elb.amazonaws.com".into(),
                    443,
                    "ALB shop-alb:443 (ECS: web)".into()
                ),
                (
                    "shop-alb-1234.eu-west-1.elb.amazonaws.com".into(),
                    8443,
                    "ALB shop-alb:8443 (ECS: web)".into()
                ),
                (
                    "db-nlb-5678.elb.eu-west-1.amazonaws.com".into(),
                    5432,
                    "NLB db-nlb:5432 TCP passthrough internal (ECS: db)".into()
                ),
                (
                    "db-nlb-5678.elb.eu-west-1.amazonaws.com".into(),
                    6000,
                    "NLB db-nlb:6000 internal (ECS: db)".into()
                ),
            ]
        );
        assert_eq!(a.targets[2].kind, Kind::Tls(StartTls::Postgres));
        assert_eq!(a.skipped, ["ALB shop-alb:80 (HTTP)"]);
        assert_eq!(a.no_lb, ["worker"]);
        assert_eq!(a.classic, ["legacy"]);
        assert!(a.notes.is_empty(), "{:?}", a.notes);
        assert_eq!(asset(&a).as_deref(), Some(CLUSTER));
    }

    #[test]
    fn load_balancers_alone_are_all_checked() {
        let mut d = data();
        d.services.clear();
        d.target_groups.clear();
        let a = analyse(&d);
        assert!(a.rows.iter().any(|f| f.layer == "ALB other:443 TLS policy"));
        assert_eq!(asset(&a), None);

        // Services whose target groups are missing: every LB, with a note.
        let mut d = data();
        d.target_groups.clear();
        let a = analyse(&d);
        assert!(a.rows.iter().any(|f| f.layer.contains("other")));
        assert!(a.notes[0].contains("describe-target-groups"));
    }

    #[test]
    fn input_is_recognised() {
        let mut d = Data::default();
        let e = d
            .ingest(&json!({"serviceArns": ["arn:aws:ecs:..."]}))
            .unwrap_err();
        assert!(e.to_string().contains("describe-services"), "{e}");
        assert!(d.ingest(&json!({"Reservations": []})).is_err());
        assert!(d.ingest(&json!([])).is_err());
    }

    #[test]
    fn remedy_names_the_closest_pq_policy() {
        let a = analyse(&data());
        let r = remedy(&a.rows[2]).unwrap();
        assert!(r.steps[0]
            .code
            .as_deref()
            .unwrap()
            .ends_with("--ssl-policy ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09"));
        assert!(remedy(&a.rows[1]).is_none());
    }

    #[test]
    fn running_the_aws_cli_needs_online_and_no_air_gap() {
        use crate::net::{AirGap, Gate, Trace};
        let off = Gate::new(None, false, Trace::default()).unwrap();
        assert!(preflight(&off)
            .unwrap_err()
            .to_string()
            .contains("--online"));
        let on = Gate::new(None, true, Trace::default()).unwrap();
        assert!(preflight(&on).is_ok());
        let gapped = Gate::new(Some(AirGap::Flag), false, Trace::default()).unwrap();
        assert!(preflight(&gapped)
            .unwrap_err()
            .to_string()
            .contains("air-gapped"));
        assert_eq!(
            api_hosts("eu-west-1"),
            [
                "ecs.eu-west-1.amazonaws.com".to_string(),
                "elasticloadbalancing.eu-west-1.amazonaws.com".to_string()
            ]
        );
        assert_eq!(
            api_hosts("cn-north-1")[0],
            "ecs.cn-north-1.amazonaws.com.cn"
        );
    }
}
