//! `pq-doctor cloud aws`: ALB/NLB listeners, CloudFront distributions,
//! API Gateway custom domains, ACM certificates for the CBOM, and
//! data-at-rest/KMS inventory (KMS keys, S3 bucket encryption, RDS instances
//! and clusters, DynamoDB tables, Redshift clusters, ElastiCache replication
//! groups, OpenSearch domains, ECR repositories, EFS, EBS volumes/snapshots,
//! EBS default encryption, SQS queues and SNS topics).
//!
//! Verdicts, from the resources' TLS settings (no connection):
//! - ALB/NLB listeners: the SSL policy name, as `ecs` judges it (AWS's PQ
//!   policies have a `PQ` part in the name).
//!   https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html
//! - CloudFront: hybrid ML-KEM (X25519MLKEM768, SecP256r1MLKEM768) on
//!   TLS 1.3 for viewer connections under every security policy, on by
//!   default since September 2025.
//!   https://aws.amazon.com/about-aws/whats-new/2025/09/amazon-cloudfront-TLS-policy-post-quantum-support
//!   https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html
//! - API Gateway custom domains (Regional, private): policies with a `PQ`
//!   part (`SecurityPolicy_TLS13_1_2_PQ_2025_09`, ...) use hybrid PQ key
//!   exchange; the rest don't. Edge-optimized domains have no PQ policy in
//!   the list, and AWS doesn't say whether their CloudFront edge's ML-KEM
//!   applies: unknown.
//!   https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-security-policies-list.html
//!
//! Data-at-rest/KMS verdicts, from the resources' metadata (no connection):
//! - KMS keys: `SYMMETRIC_DEFAULT`/AES-256/HMAC-256+ are PQ-ready symmetric
//!   keys; RSA, ECC and SM2 key specs are classical asymmetric keys; ML-DSA,
//!   ML-KEM and SLH-DSA specs are PQ-ready; unknown specs are info.
//! - S3 buckets: default `AES256` (SSE-S3) or `aws:kms` (SSE-KMS, AES-256
//!   data encryption with a symmetric KMS key) is PQ ready; no explicit
//!   configuration is info (S3 still applies SSE-S3 by default since 2023).
//! - RDS instances and clusters: `StorageEncrypted=true` is PQ ready (AES-256
//!   storage encryption with a symmetric KMS key); `false` is not PQ ready.
//! - DynamoDB tables: AES-256 at rest (AWS owned key by default, SSE-KMS when
//!   configured); a reported disabled/failed encryption state is not PQ ready.
//! - Redshift clusters, ElastiCache replication groups and OpenSearch domains:
//!   encryption at rest enabled/disabled with a KMS key; disabled is not PQ
//!   ready.
//! - ECR repositories: AES256 (default) or KMS encryption at rest; PQ ready.
//! - EBS snapshots: encrypted snapshots are PQ ready; unencrypted are not.
//! - EBS default encryption (`get-ebs-encryption-by-default`): enabled is PQ
//! - EBS volume encryption (`describe-volumes`): encrypted is PQ
//!   ready, disabled is not PQ ready.
//! - SQS queues: SSE-KMS or SSE-SQS is PQ ready; SqsManagedSseEnabled=false
//!   with no KMS key is not PQ ready.
//! - SNS topics: SSE-KMS (`KmsMasterKeyId`) is PQ ready; no KMS key is not
//!   PQ ready (SNS SSE is opt-in).
//!
//! Data-at-rest verdicts are inferred from metadata and do not verify deployed
//! encryption or KMS key custody/rotation beyond what the API reports.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{bail, Result};
use serde_json::{json, Value};

use super::{last, parse_time, s, Analysis, CloudCert};
use crate::heal::{Remedy, Step};
use crate::report::{Finding, Status};
use crate::target::{Kind, Target};
use crate::tls::StartTls;

fn resource_name(id: &str) -> &str {
    id.rsplit(['/', ':']).next().unwrap_or(id)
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

/// The aws CLI's JSON, gathered from files or calls.
#[derive(Debug, Default)]
pub struct Data {
    /// `aws elbv2 describe-load-balancers` → `LoadBalancers`.
    pub load_balancers: Vec<Value>,
    /// `aws elbv2 describe-listeners` → `Listeners`.
    pub listeners: Vec<Value>,
    /// `aws cloudfront list-distributions` → `DistributionList.Items`.
    pub distributions: Vec<Value>,
    /// `aws apigateway get-domain-names` → `items`, with the region.
    pub api_domains: Vec<(String, Value)>,
    /// `aws acm list-certificates` → `CertificateSummaryList`.
    pub certs: Vec<Value>,
    /// `aws sts get-caller-identity` → `Account`.
    pub account: Option<String>,
    /// `aws kms describe-key` → `KeyMetadata` objects (`KeyRotationEnabled`
    /// merged in when the fetch could read it).
    pub kms_keys: Vec<Value>,
    /// `aws s3api list-buckets` → bucket names.
    pub s3_buckets: Vec<String>,
    /// `aws s3api get-bucket-encryption` configs by bucket, with `None` for
    /// buckets with no explicit encryption configuration.
    pub s3_encryption: BTreeMap<String, Option<Value>>,
    /// `aws rds describe-db-instances` → `DBInstances`.
    pub rds_instances: Vec<Value>,
    /// `aws rds describe-db-clusters` → `DBClusters`.
    pub rds_clusters: Vec<Value>,
    /// `aws dynamodb list-tables` → table names, with the region.
    pub dynamodb_listed: Vec<(String, String)>,
    /// `aws dynamodb describe-table` → `Table` objects.
    pub dynamodb_tables: Vec<Value>,
    /// `aws efs describe-file-systems` → `FileSystems`.
    pub efs_filesystems: Vec<Value>,
    /// `aws ec2 get-ebs-encryption-by-default` per region (`""` when unknown).
    pub ebs_default: Vec<(String, bool)>,
    /// `aws ec2 describe-volumes` → `Volumes`.
    pub ebs_volumes: Vec<Value>,
    /// `aws ec2 describe-snapshots --owner-ids self` → `Snapshots`.
    pub ebs_snapshots: Vec<Value>,
    /// `aws redshift describe-clusters` → `Clusters`.
    pub redshift_clusters: Vec<Value>,
    /// `aws elasticache describe-replication-groups` → `ReplicationGroups`.
    pub elasticache_replication_groups: Vec<Value>,
    /// `aws opensearch describe-domains` → `DomainStatusList`.
    pub opensearch_domains: Vec<Value>,
    /// `aws ecr describe-repositories` → `repositories`.
    pub ecr_repositories: Vec<Value>,
    /// `aws sqs list-queues` → queue URLs, with the region.
    pub sqs_listed: Vec<(String, String)>,
    /// `aws sqs get-queue-attributes` → wrappers with QueueUrl and Attributes.
    pub sqs_queues: Vec<Value>,
    /// `aws sns list-topics` → topic ARNs, with the region.
    pub sns_listed: Vec<(String, String)>,
    /// `aws sns get-topic-attributes` → wrappers with TopicArn and Attributes.
    pub sns_topics: Vec<Value>,
    /// The regions scanned.
    pub regions: BTreeSet<String>,
    /// Calls that failed (no permission, service not in the region).
    pub notes: Vec<String>,
}

/// The `region` and `account` parts of an ARN.
fn arn_part(arn: &str, i: usize) -> Option<&str> {
    arn.strip_prefix("arn:")?
        .split(':')
        .nth(i - 1)
        .filter(|p| !p.is_empty())
}

/// The region in an API Gateway regional domain name
/// (`d-abc.execute-api.eu-west-1.amazonaws.com`).
fn region_in_host(h: &str) -> Option<&str> {
    let mut parts = h.split('.');
    parts.find(|p| *p == "execute-api")?;
    parts.next()
}

impl Data {
    /// Add one output, recognised by its top-level key. `region`: the
    /// region the call was made in, when known.
    pub fn ingest(&mut self, v: &Value, region: Option<&str>) -> Result<()> {
        let arr = |k: &str| v.get(k).and_then(Value::as_array).cloned();
        let mut known = false;
        if let Some(lbs) = arr("LoadBalancers") {
            self.load_balancers.extend(lbs);
            known = true;
        }
        if let Some(ls) = arr("Listeners") {
            self.listeners.extend(ls);
            known = true;
        }
        if let Some(dl) = v.get("DistributionList") {
            self.distributions.extend(
                dl.get("Items")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default(),
            );
            known = true;
        }
        if let Some(items) = arr("items") {
            for d in items {
                let r = region
                    .map(String::from)
                    .or_else(|| region_in_host(s(&d, "regionalDomainName")).map(String::from))
                    .or_else(|| arn_part(s(&d, "regionalCertificateArn"), 3).map(String::from))
                    .unwrap_or_default();
                self.api_domains.push((r, d));
            }
            known = true;
        }
        if let Some(c) = arr("CertificateSummaryList") {
            self.certs.extend(c);
            known = true;
        }
        if let Some(meta) = v.get("KeyMetadata").filter(|m| m.is_object()) {
            if meta.get("KeyId").is_some() || meta.get("Arn").is_some() {
                self.kms_keys.push(meta.clone());
                known = true;
            }
        }
        if let Some(bs) = arr("Buckets") {
            for b in bs {
                let name = s(&b, "Name");
                if !name.is_empty() && !self.s3_buckets.iter().any(|x| x == name) {
                    self.s3_buckets.push(name.to_string());
                }
            }
            known = true;
        }
        if let Some(bucket) = v.get("Bucket").and_then(Value::as_str) {
            let cfg = v
                .get("ServerSideEncryptionConfiguration")
                .filter(|x| !x.is_null())
                .cloned();
            self.s3_encryption.insert(bucket.to_string(), cfg);
            known = true;
        }
        if let Some(dbs) = arr("DBInstances") {
            self.rds_instances.extend(dbs);
            known = true;
        }
        if let Some(clusters) = arr("DBClusters") {
            self.rds_clusters.extend(clusters);
            known = true;
        }
        if let Some(names) = arr("TableNames") {
            let r = region.unwrap_or("");
            for n in names {
                if let Some(n) = n.as_str().filter(|n| !n.is_empty()) {
                    if !self
                        .dynamodb_listed
                        .iter()
                        .any(|(rr, nn)| rr == r && nn == n)
                    {
                        self.dynamodb_listed.push((r.to_string(), n.to_string()));
                    }
                }
            }
            known = true;
        }
        if let Some(t) = v.get("Table").filter(|t| t.is_object()) {
            if !s(t, "TableName").is_empty() || !s(t, "TableArn").is_empty() {
                self.dynamodb_tables.push(t.clone());
                known = true;
            }
        }
        if let Some(filesystems) = arr("FileSystems") {
            self.efs_filesystems.extend(filesystems);
            known = true;
        }
        if let Some(volumes) = arr("Volumes") {
            self.ebs_volumes.extend(volumes);
            known = true;
        }
        if let Some(snapshots) = arr("Snapshots") {
            self.ebs_snapshots.extend(snapshots);
            known = true;
        }
        if let Some(clusters) = arr("Clusters").filter(|a| {
            a.iter().any(|c| {
                c.get("ClusterIdentifier").is_some()
                    || c.get("ClusterStatus").is_some()
                    || c.get("Encrypted").is_some()
            })
        }) {
            self.redshift_clusters.extend(clusters);
            known = true;
        }
        if let Some(groups) = arr("ReplicationGroups") {
            self.elasticache_replication_groups.extend(groups);
            known = true;
        }
        if let Some(domains) = arr("DomainStatusList") {
            self.opensearch_domains.extend(domains);
            known = true;
        }
        if let Some(repos) = arr("repositories") {
            self.ecr_repositories.extend(repos);
            known = true;
        }
        if let Some(urls) = arr("QueueUrls").or_else(|| arr("queueUrls")) {
            let r = region.unwrap_or("");
            for u in urls {
                if let Some(u) = u.as_str().filter(|u| !u.is_empty()) {
                    if !self.sqs_listed.iter().any(|(rr, uu)| rr == r && uu == u) {
                        self.sqs_listed.push((r.to_string(), u.to_string()));
                    }
                }
            }
            known = true;
        }
        if let Some(topics) =
            arr("Topics").filter(|a| a.iter().any(|t| t.get("TopicArn").is_some()))
        {
            let r = region.unwrap_or("");
            for t in topics {
                let arn = s(&t, "TopicArn");
                if !arn.is_empty() && !self.sns_listed.iter().any(|(rr, aa)| rr == r && aa == arn) {
                    self.sns_listed.push((r.to_string(), arn.to_string()));
                }
            }
            known = true;
        }
        if let Some(attrs) = v.get("Attributes").and_then(Value::as_object) {
            let queue_identity = v
                .get("QueueUrl")
                .and_then(Value::as_str)
                .filter(|x| !x.is_empty())
                .map(String::from)
                .or_else(|| {
                    attrs
                        .get("QueueArn")
                        .and_then(Value::as_str)
                        .filter(|x| !x.is_empty())
                        .map(String::from)
                });
            let topic_identity = v
                .get("TopicArn")
                .and_then(Value::as_str)
                .filter(|x| !x.is_empty())
                .map(String::from)
                .or_else(|| {
                    attrs
                        .get("TopicArn")
                        .and_then(Value::as_str)
                        .filter(|x| !x.is_empty())
                        .map(String::from)
                });
            if let Some(url) = queue_identity {
                let mut wrapper = v.clone();
                if let Some(obj) = wrapper.as_object_mut() {
                    obj.insert("QueueUrl".into(), Value::String(url));
                }
                self.sqs_queues.push(wrapper);
                known = true;
            } else if let Some(arn) = topic_identity {
                let mut wrapper = v.clone();
                if let Some(obj) = wrapper.as_object_mut() {
                    obj.insert("TopicArn".into(), Value::String(arn));
                }
                self.sns_topics.push(wrapper);
                known = true;
            }
        }
        if let Some(enabled) = v.get("EbsEncryptionByDefault").and_then(Value::as_bool) {
            let r = v
                .get("Region")
                .and_then(Value::as_str)
                .filter(|x| !x.is_empty())
                .or(region)
                .unwrap_or("");
            self.ebs_default.push((r.to_string(), enabled));
            known = true;
        }
        if v.get("Account").is_some() && v.get("Arn").is_some() {
            self.account = Some(s(v, "Account").to_string());
            known = true;
        }
        if v.get("Regions").is_some() {
            known = true;
        }
        if !known {
            if v.get("Certificate").is_some() {
                bail!("this is `aws acm describe-certificate` output: give `aws acm list-certificates --includes keyTypes=...` output");
            }
            if v.get("ServerSideEncryptionConfiguration").is_some() {
                bail!("this is `aws s3api get-bucket-encryption` output without a bucket name: add \"Bucket\": \"<name>\" (the live run does this itself)");
            }
            bail!("not aws CLI JSON pq-doctor reads: expected `aws elbv2 describe-load-balancers`, `describe-listeners`, `aws cloudfront list-distributions`, `aws apigateway get-domain-names`, `aws acm list-certificates`, `aws kms describe-key`, `aws s3api list-buckets`, `aws s3api get-bucket-encryption` (with a Bucket field), `aws rds describe-db-instances`, `aws rds describe-db-clusters`, `aws dynamodb list-tables`, `aws dynamodb describe-table`, `aws redshift describe-clusters`, `aws elasticache describe-replication-groups`, `aws opensearch describe-domains`, `aws ecr describe-repositories`, `aws efs describe-file-systems`, `aws ec2 describe-volumes`, `aws ec2 describe-snapshots`, `aws ec2 get-ebs-encryption-by-default`, `aws sqs list-queues`, `aws sqs get-queue-attributes` (with a QueueUrl field), `aws sns list-topics`, `aws sns get-topic-attributes` or `aws sts get-caller-identity` output");
        }
        if let Some(r) = region {
            self.regions.insert(r.to_string());
        }
        Ok(())
    }
}

/// Is this API Gateway security policy post-quantum? `None` when there is none.
pub fn apigw_pq(policy: &str) -> Option<bool> {
    (!policy.is_empty()).then(|| policy.split('_').any(|p| p == "PQ"))
}

/// The PQ API Gateway policy closest to `current` (FIPS if it was FIPS).
/// There is no TLS 1.3-only PQ policy; every PQ one allows TLS 1.2.
pub fn apigw_replacement(current: &str) -> &'static str {
    if current.contains("FIPS") {
        "SecurityPolicy_TLS13_1_2_FIPS_PFS_PQ_2025_09"
    } else if current.contains("PFS") {
        "SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09"
    } else {
        "SecurityPolicy_TLS13_1_2_PQ_2025_09"
    }
}

/// ACM's key algorithm (`RSA_2048`, `RSA-2048`, `EC_prime256v1`) as
/// (algorithm, bits, curve).
fn acm_key(k: &str) -> (String, Option<u32>, Option<String>) {
    let k = k.replace('-', "_");
    if let Some(bits) = k.strip_prefix("RSA_") {
        return ("RSA".into(), bits.parse().ok(), None);
    }
    if let Some(c) = k.strip_prefix("EC_") {
        let (curve, bits) = match c {
            "prime256v1" => ("P-256", 256),
            "secp384r1" => ("P-384", 384),
            "secp521r1" => ("P-521", 521),
            other => (other, 0),
        };
        return (
            "EC".into(),
            (bits > 0).then_some(bits),
            Some(curve.to_string()),
        );
    }
    (k, None, None)
}

/// Grade an AWS KMS key spec for data-at-rest/key-custody readiness.
fn kms_key_assessment(spec: &str) -> (Status, &'static str) {
    let u = spec.to_ascii_uppercase();
    if u.starts_with("ML_DSA")
        || u.starts_with("ML-DSA")
        || u.starts_with("ML_KEM")
        || u.starts_with("ML-KEM")
        || u.starts_with("SLH_DSA")
        || u.starts_with("SLH-DSA")
    {
        (
            Status::Pq,
            "post-quantum key spec; source/API metadata only; verify usage and custody",
        )
    } else if u == "SYMMETRIC_DEFAULT"
        || u == "AES_256"
        || u == "AES256"
        || u == "HMAC_256"
        || u == "HMAC_384"
        || u == "HMAC_512"
    {
        (
            Status::Pq,
            "symmetric 256-bit key; PQ-ready against Grover for encryption/MAC use (not an asymmetric signature or key-exchange key)",
        )
    } else if u == "AES_128" || u == "AES128" || u == "HMAC_224" || u == "HMAC_128" {
        (
            Status::Partial,
            "symmetric key below 256-bit; prefer a 256-bit key for quantum margin",
        )
    } else if u.starts_with("RSA_") || u.starts_with("ECC_") || u == "SM2" {
        (
            Status::NotPq,
            "classical asymmetric key; migrate signing to ML-DSA and key establishment/wrapping to ML-KEM where supported, or use a symmetric AES-256 key for encryption at rest",
        )
    } else if spec.is_empty() {
        (
            Status::Info,
            "key spec is missing from the input; verify the KMS key spec",
        )
    } else {
        (
            Status::Info,
            "key spec is not classified; verify its algorithm and quantum readiness",
        )
    }
}

const CLOUDFRONT_PQ: &str = "CloudFront offers X25519MLKEM768 and SecP256r1MLKEM768 on TLS 1.3 to viewers under every security policy, on by default since September 2025 (TLS 1.2 clients get a classical group)";

/// Judge everything. `now`: Unix seconds, for certificate expiry.
pub fn analyse(d: &Data, now: i64) -> Analysis {
    let mut a = Analysis {
        regions: d.regions.clone(),
        ..Default::default()
    };
    a.notes.extend(d.notes.iter().cloned());
    let mut account = d.account.clone();
    // Load balancers by region: `ecs`'s listener rows, all of them.
    let mut by_region: BTreeMap<String, crate::ecs::Data> = BTreeMap::new();
    for lb in &d.load_balancers {
        let arn = s(lb, "LoadBalancerArn");
        let region = arn_part(arn, 3).unwrap_or("").to_string();
        if account.is_none() {
            account = arn_part(arn, 4).map(String::from);
        }
        a.names.insert(s(lb, "LoadBalancerName").to_string());
        by_region
            .entry(region)
            .or_default()
            .load_balancers
            .push(lb.clone());
    }
    for l in &d.listeners {
        let region = arn_part(s(l, "LoadBalancerArn"), 3)
            .unwrap_or("")
            .to_string();
        if let Some(e) = by_region.get_mut(&region) {
            e.listeners.push(l.clone());
        }
    }
    let several = by_region.len() > 1;
    let mut skipped = vec![];
    for (region, elb) in &by_region {
        if !region.is_empty() {
            a.regions.insert(region.clone());
        }
        let e = crate::ecs::analyse(elb);
        for mut f in e.rows {
            if several {
                f.layer = format!("{} ({region})", f.layer);
            }
            a.rows.push(f);
        }
        a.targets.extend(e.targets);
        skipped.extend(e.skipped);
        a.notes.extend(e.notes);
    }
    if !skipped.is_empty() {
        a.notes.push(format!(
            "Listeners without TLS (not judged): {}.",
            skipped.join(", ")
        ));
    }

    for dist in &d.distributions {
        let id = s(dist, "Id");
        if account.is_none() {
            account = arn_part(s(dist, "ARN"), 4).map(String::from);
        }
        let aliases: Vec<&str> = dist
            .pointer("/Aliases/Items")
            .and_then(Value::as_array)
            .map(|v| v.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let domain = s(dist, "DomainName");
        let shown = aliases.first().copied().unwrap_or(domain);
        let vc = dist.get("ViewerCertificate").cloned().unwrap_or_default();
        let policy = match s(&vc, "MinimumProtocolVersion") {
            "" => "TLSv1 (the default certificate's)",
            p => p,
        };
        let mut viewer: Vec<&str> = vec![s(
            dist.get("DefaultCacheBehavior").unwrap_or(&Value::Null),
            "ViewerProtocolPolicy",
        )];
        if let Some(items) = dist
            .pointer("/CacheBehaviors/Items")
            .and_then(Value::as_array)
        {
            viewer.extend(items.iter().map(|b| s(b, "ViewerProtocolPolicy")));
        }
        let plain = viewer.contains(&"allow-all");
        let mut detail = format!("security policy {policy}: {CLOUDFRONT_PQ}");
        if plain {
            detail.push_str("; but it also serves plain HTTP (ViewerProtocolPolicy allow-all), which has no key exchange at all");
        }
        if dist.get("Enabled") == Some(&Value::Bool(false)) {
            detail.push_str("; the distribution is disabled");
        }
        detail.push_str(" (inferred)");
        a.rows.push(
            Finding::new(
                format!("CloudFront {id} ({shown})"),
                if plain { Status::Partial } else { Status::Pq },
                detail,
            )
            .with_check("aws-cloudfront"),
        );
        for h in aliases.iter().copied().chain([domain]) {
            if !h.is_empty() && !h.starts_with('*') {
                let mut t = Target::new(Kind::Tls(StartTls::None), h, 443);
                t.label = Some(format!("CloudFront {id}"));
                a.targets.push(t);
            }
        }
    }

    for (region, dom) in &d.api_domains {
        let name = s(dom, "domainName");
        let types: Vec<&str> = dom
            .pointer("/endpointConfiguration/types")
            .and_then(Value::as_array)
            .map(|v| v.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let policy = s(dom, "securityPolicy");
        if !region.is_empty() {
            a.regions.insert(region.clone());
        }
        let kind = if types.is_empty() {
            "REGIONAL".to_string()
        } else {
            types.join("+")
        };
        let at = if region.is_empty() {
            kind.clone()
        } else {
            format!("{kind}, {region}")
        };
        let (status, detail) = if types.contains(&"EDGE") {
            (
                Status::Unknown,
                format!("security policy {policy} ({at}): edge-optimized; API Gateway lists no post-quantum policy for edge-optimized domains, and AWS doesn't say whether the CloudFront edge in front of them negotiates ML-KEM. --probe checks it"),
            )
        } else {
            match apigw_pq(policy) {
                Some(true) => (
                    Status::Pq,
                    format!("security policy {policy} ({at}): a post-quantum policy, hybrid ML-KEM key exchange on TLS 1.3 (inferred)"),
                ),
                Some(false) => (
                    Status::NotPq,
                    format!(
                        "security policy {policy} ({at}): classical key exchange only; API Gateway's PQ policies have PQ in the name (e.g. {}) (inferred)",
                        apigw_replacement(policy)
                    ),
                ),
                None => (
                    Status::Unknown,
                    format!("security policy none ({at}): the domain had no securityPolicy in the input"),
                ),
            }
        };
        a.rows.push(
            Finding::new(format!("API Gateway domain {name}"), status, detail)
                .with_check("aws-apigw-policy"),
        );
        if !name.is_empty() && !types.contains(&"PRIVATE") {
            let mut t = Target::new(Kind::Tls(StartTls::None), name, 443);
            t.label = Some(format!("API Gateway {name}"));
            a.targets.push(t);
        }
    }

    let mut cert_rows = vec![];
    for c in &d.certs {
        let arn = s(c, "CertificateArn");
        if let Some(r) = arn_part(arn, 3) {
            a.regions.insert(r.to_string());
        }
        if account.is_none() {
            account = arn_part(arn, 4).map(String::from);
        }
        let (alg, bits, curve) = acm_key(s(c, "KeyAlgorithm"));
        let domain = s(c, "DomainName");
        let sans: Vec<String> = c
            .get("SubjectAlternativeNameSummaries")
            .and_then(Value::as_array)
            .map(|v| {
                v.iter()
                    .filter_map(Value::as_str)
                    .filter(|n| *n != domain)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        let cert = CloudCert {
            provider: "aws-acm".into(),
            id: arn.to_string(),
            domain: if domain.is_empty() { last(arn) } else { domain }.to_string(),
            sans,
            key_algorithm: alg,
            key_size: bits,
            curve,
            not_before_unix: c.get("NotBefore").and_then(parse_time),
            not_after_unix: c.get("NotAfter").and_then(parse_time),
            issuer: None,
            sha256: None,
            state: c.get("Status").and_then(Value::as_str).map(String::from),
            in_use: c.get("InUse").and_then(Value::as_bool),
        };
        cert_rows.push(cert.finding("ACM", now));
    }
    a.rows.extend(cert_rows);

    // KMS keys: key spec, usage, state and automatic rotation (when fetched).
    let mut keys: Vec<&Value> = d.kms_keys.iter().collect();
    keys.sort_by(|x, y| {
        s(x, "KeyId")
            .cmp(s(y, "KeyId"))
            .then(s(x, "Arn").cmp(s(y, "Arn")))
    });
    for meta in keys {
        let arn = s(meta, "Arn");
        if let Some(r) = arn_part(arn, 3) {
            a.regions.insert(r.to_string());
        }
        if account.is_none() {
            account = arn_part(arn, 4).map(String::from);
        }
        let id = match (s(meta, "KeyId"), last(arn)) {
            ("", "") => continue,
            ("", l) => l.to_string(),
            (i, _) => i.to_string(),
        };
        if !arn.is_empty() {
            a.names.insert(arn.to_string());
        }
        a.names.insert(id.clone());
        let raw_spec = match (s(meta, "KeySpec"), s(meta, "CustomerMasterKeySpec")) {
            ("", c) => c,
            (k, _) => k,
        };
        let spec = if raw_spec.is_empty() {
            "missing".to_string()
        } else {
            raw_spec.to_string()
        };
        let (status, verdict) = kms_key_assessment(raw_spec);
        let mut parts = vec![format!("spec {spec}")];
        let usage = s(meta, "KeyUsage");
        if !usage.is_empty() {
            parts.push(format!("usage {usage}"));
        }
        let state = s(meta, "KeyState");
        if !state.is_empty() {
            parts.push(format!("state {state}"));
        }
        let manager = s(meta, "KeyManager");
        if !manager.is_empty() {
            parts.push(format!("{manager} key"));
        }
        if meta.get("Enabled") == Some(&Value::Bool(false)) {
            parts.push("disabled".into());
        }
        if let Some(rot) = meta.get("KeyRotationEnabled").and_then(Value::as_bool) {
            parts.push(if rot {
                "automatic rotation enabled".into()
            } else {
                "automatic rotation disabled".into()
            });
        }
        let detail = format!(
            "KMS key {id}: {}: {verdict} (inferred from KMS metadata; key custody and rotation are only as reported by the API)",
            parts.join(", ")
        );
        a.rows
            .push(Finding::new(format!("KMS key {id}"), status, detail).with_check("aws-kms-key"));
    }

    // S3 buckets: default encryption configuration or S3's SSE-S3 default.
    let mut bucket_names: BTreeSet<String> = d.s3_buckets.iter().cloned().collect();
    bucket_names.extend(d.s3_encryption.keys().cloned());
    for name in bucket_names {
        a.names.insert(name.clone());
        let layer = format!("S3 bucket {name} encryption");
        let Some(entry) = d.s3_encryption.get(&name) else {
            a.rows.push(
                Finding::new(
                    layer,
                    Status::Info,
                    format!("S3 bucket {name}: encryption configuration was not inspected (no `aws s3api get-bucket-encryption` output for this bucket); verify explicit encryption and key custody"),
                )
                .with_check("aws-s3-encryption"),
            );
            continue;
        };
        let Some(cfg) = entry else {
            a.rows.push(
                Finding::new(
                    layer,
                    Status::Info,
                    format!("S3 bucket {name}: no explicit bucket encryption configuration; S3 applies SSE-S3 (AES-256) by default to new objects since January 2023; verify legacy objects, bucket policy and key custody (inferred)"),
                )
                .with_check("aws-s3-encryption"),
            );
            continue;
        };
        let rules = cfg
            .get("Rules")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut algorithms: Vec<String> = Vec::new();
        let mut kms_ids: Vec<String> = Vec::new();
        for rule in &rules {
            let dflt = rule
                .get("ApplyServerSideEncryptionByDefault")
                .cloned()
                .unwrap_or_default();
            let alg = s(&dflt, "SSEAlgorithm");
            if !alg.is_empty() && !algorithms.iter().any(|x| x == alg) {
                algorithms.push(alg.to_string());
            }
            let kid = match (s(&dflt, "KMSMasterKeyID"), s(&dflt, "KMSMasterKeyId")) {
                ("", b) => b,
                (a, _) => a,
            };
            if !kid.is_empty() {
                a.names.insert(kid.to_string());
                if !kms_ids.iter().any(|x| x == kid) {
                    kms_ids.push(kid.to_string());
                }
            }
        }
        let alg_l = algorithms.join(",").to_ascii_lowercase();
        let (status, detail) = if algorithms.is_empty() {
            (
                Status::Info,
                format!("S3 bucket {name}: encryption rules have no SSEAlgorithm; verify bucket encryption (inferred)"),
            )
        } else if alg_l.contains("aes256") && !alg_l.contains("kms") {
            (
                Status::Pq,
                format!("S3 bucket {name}: default encryption is AES256 (SSE-S3, AES-256); key custody and rotation are not verified (inferred)"),
            )
        } else if alg_l.contains("aws:kms") {
            let key_desc = if kms_ids.is_empty() {
                "the default AWS KMS key".to_string()
            } else {
                format!("KMS key {}", kms_ids.join(", "))
            };
            (
                Status::Pq,
                format!(
                    "S3 bucket {name}: default encryption is {} with {key_desc}; SSE-KMS encrypts objects with AES-256 and requires a symmetric KMS key, verify its spec, rotation and custody (inferred)",
                    algorithms.join(", ")
                ),
            )
        } else {
            (
                Status::Info,
                format!(
                    "S3 bucket {name}: encryption algorithm {} is not classified; verify it uses AES-256 and key custody (inferred)",
                    algorithms.join(", ")
                ),
            )
        };
        a.rows
            .push(Finding::new(layer, status, detail).with_check("aws-s3-encryption"));
    }

    // DynamoDB tables: SSE metadata or DynamoDB's default AWS-owned AES-256.
    let mut tables: Vec<&Value> = d.dynamodb_tables.iter().collect();
    tables.sort_by(|x, y| {
        s(x, "TableName")
            .cmp(s(y, "TableName"))
            .then(s(x, "TableArn").cmp(s(y, "TableArn")))
    });
    let mut described: BTreeSet<String> = BTreeSet::new();
    for table in tables {
        let arn = s(table, "TableArn");
        if let Some(r) = arn_part(arn, 3) {
            a.regions.insert(r.to_string());
        }
        if account.is_none() {
            account = arn_part(arn, 4).map(String::from);
        }
        let id = match (s(table, "TableName"), last(arn)) {
            ("", "") => continue,
            ("", l) => l.to_string(),
            (i, _) => i.to_string(),
        };
        described.insert(id.clone());
        a.names.insert(id.clone());
        if !arn.is_empty() {
            a.names.insert(arn.to_string());
        }
        let sse = table.get("SSEDescription").filter(|v| v.is_object());
        let sse_status = sse.map(|x| s(x, "Status")).unwrap_or("");
        let sse_type = sse.map(|x| s(x, "SSEType")).unwrap_or("");
        let kms = sse.map(|x| s(x, "KMSMasterKeyArn")).unwrap_or("");
        if !kms.is_empty() {
            a.names.insert(kms.to_string());
        }
        let up = sse_status.to_ascii_uppercase();
        let stype = sse_type.to_ascii_uppercase();
        let empty_sse =
            sse.is_none() || (sse_status.is_empty() && sse_type.is_empty() && kms.is_empty());
        let (status, detail) = if up == "DISABLED" || up == "FAILED" {
            (
                Status::NotPq,
                format!("DynamoDB table {id}: SSEDescription status {sse_status}; enable server-side encryption with a symmetric KMS key (AES-256) or the AWS-owned key"),
            )
        } else if empty_sse {
            (
                Status::Pq,
                format!("DynamoDB table {id}: DynamoDB encrypts table data at rest with AES-256 using AWS owned keys by default; explicit KMS encryption and key custody are not verified (inferred)"),
            )
        } else if stype.contains("KMS") || !kms.is_empty() {
            let key_desc = if kms.is_empty() {
                "an AWS-managed KMS key".to_string()
            } else {
                format!("KMS key {kms}")
            };
            (
                Status::Pq,
                format!("DynamoDB table {id}: SSEDescription status {}, SSEType {}; DynamoDB encrypts table data at rest with AES-256 using {key_desc}; verify key spec, rotation and custody (inferred)", if sse_status.is_empty() { "missing" } else { sse_status }, if sse_type.is_empty() { "missing" } else { sse_type }),
            )
        } else if stype.contains("AES") {
            (
                Status::Pq,
                format!("DynamoDB table {id}: SSEDescription SSEType {sse_type}, AES-256 at rest; verify key custody and rotation (inferred)"),
            )
        } else {
            (
                Status::Info,
                format!("DynamoDB table {id}: SSEDescription status {}, SSEType {} are not classified; verify server-side encryption and key custody (inferred)", if sse_status.is_empty() { "missing" } else { sse_status }, if sse_type.is_empty() { "missing" } else { sse_type }),
            )
        };
        a.rows.push(
            Finding::new(format!("DynamoDB table {id}"), status, detail)
                .with_check("aws-dynamodb-encryption"),
        );
    }
    let mut listed = d.dynamodb_listed.clone();
    listed.sort();
    listed.dedup();
    for (region, name) in listed {
        if described.contains(&name) {
            continue;
        }
        a.names.insert(name.clone());
        let where_ = if region.is_empty() {
            String::new()
        } else {
            format!(" in {region}")
        };
        a.rows.push(
            Finding::new(
                format!("DynamoDB table {name}"),
                Status::Info,
                format!("DynamoDB table {name}{where_}: encryption metadata was not inspected (no `aws dynamodb describe-table` output for this table); DynamoDB encrypts tables at rest with AES-256 by default, verify explicit KMS encryption and key custody (inferred)"),
            )
            .with_check("aws-dynamodb-encryption"),
        );
    }

    // RDS instances: storage encryption and KMS key reference.
    let mut dbs: Vec<&Value> = d.rds_instances.iter().collect();
    dbs.sort_by(|x, y| s(x, "DBInstanceIdentifier").cmp(s(y, "DBInstanceIdentifier")));
    for db in dbs {
        let arn = s(db, "DBInstanceArn");
        if let Some(r) = arn_part(arn, 3) {
            a.regions.insert(r.to_string());
        }
        if account.is_none() {
            account = arn_part(arn, 4).map(String::from);
        }
        let id = match (s(db, "DBInstanceIdentifier"), last(arn)) {
            ("", "") => continue,
            ("", l) => l.to_string(),
            (i, _) => i.to_string(),
        };
        if !arn.is_empty() {
            a.names.insert(arn.to_string());
        }
        a.names.insert(id.clone());
        let engine = s(db, "Engine");
        let engine_s = if engine.is_empty() {
            String::new()
        } else {
            format!(" ({engine})")
        };
        let kms = s(db, "KmsKeyId");
        let encrypted = db.get("StorageEncrypted").and_then(Value::as_bool);
        let (status, detail) = match encrypted {
            Some(true) => {
                let key_desc = if kms.is_empty() {
                    "the default AWS KMS key".to_string()
                } else {
                    a.names.insert(kms.to_string());
                    format!("KMS key {kms}")
                };
                (
                    Status::Pq,
                    format!("RDS instance {id}{engine_s}: StorageEncrypted=true with {key_desc}; RDS encrypts storage with AES-256 using a symmetric KMS key; verify key spec, rotation and custody (inferred)"),
                )
            }
            Some(false) => (
                Status::NotPq,
                format!("RDS instance {id}{engine_s}: StorageEncrypted=false; storage is not encrypted. Take an encrypted snapshot/restore with a symmetric KMS key (AES-256)"),
            ),
            None => (
                Status::Info,
                format!("RDS instance {id}{engine_s}: StorageEncrypted is missing from the input; verify storage encryption (inferred)"),
            ),
        };
        a.rows.push(
            Finding::new(
                format!("RDS instance {id} storage encryption"),
                status,
                detail,
            )
            .with_check("aws-rds-encryption"),
        );
    }

    // RDS clusters: storage encryption and KMS key reference.
    let mut clusters: Vec<&Value> = d.rds_clusters.iter().collect();
    clusters.sort_by(|x, y| s(x, "DBClusterIdentifier").cmp(s(y, "DBClusterIdentifier")));
    for cluster in clusters {
        let arn = s(cluster, "DBClusterArn");
        if let Some(r) = arn_part(arn, 3) {
            a.regions.insert(r.to_string());
        }
        if account.is_none() {
            account = arn_part(arn, 4).map(String::from);
        }
        let id = match (s(cluster, "DBClusterIdentifier"), last(arn)) {
            ("", "") => continue,
            ("", l) => l.to_string(),
            (i, _) => i.to_string(),
        };
        if !arn.is_empty() {
            a.names.insert(arn.to_string());
        }
        a.names.insert(id.clone());
        let engine = s(cluster, "Engine");
        let engine_s = if engine.is_empty() {
            String::new()
        } else {
            format!(" ({engine})")
        };
        let kms = s(cluster, "KmsKeyId");
        let encrypted = cluster.get("StorageEncrypted").and_then(Value::as_bool);
        let (status, detail) = match encrypted {
            Some(true) => {
                let key_desc = if kms.is_empty() {
                    "the default AWS KMS key".to_string()
                } else {
                    a.names.insert(kms.to_string());
                    format!("KMS key {kms}")
                };
                (
                    Status::Pq,
                    format!("RDS cluster {id}{engine_s}: StorageEncrypted=true with {key_desc}; RDS encrypts cluster storage with AES-256 using a symmetric KMS key; verify key spec, rotation and custody (inferred)"),
                )
            }
            Some(false) => (
                Status::NotPq,
                format!("RDS cluster {id}{engine_s}: StorageEncrypted=false; storage is not encrypted. Snapshot the cluster and restore a new encrypted cluster with a symmetric KMS key (AES-256)"),
            ),
            None => (
                Status::Info,
                format!("RDS cluster {id}{engine_s}: StorageEncrypted is missing from the input; verify storage encryption (inferred)"),
            ),
        };
        a.rows.push(
            Finding::new(
                format!("RDS cluster {id} storage encryption"),
                status,
                detail,
            )
            .with_check("aws-rds-cluster-encryption"),
        );
    }

    // Redshift clusters: encryption at rest and KMS key reference.
    let mut redshift: Vec<&Value> = d.redshift_clusters.iter().collect();
    redshift.sort_by_key(|x| s(x, "ClusterIdentifier").to_string());
    for cluster in redshift {
        let id = s(cluster, "ClusterIdentifier");
        if id.is_empty() {
            continue;
        }
        a.names.insert(id.to_string());
        let kms = s(cluster, "KmsKeyId");
        let encrypted = cluster.get("Encrypted").and_then(Value::as_bool);
        let (status, detail) = match encrypted {
            Some(true) => {
                let key_desc = if kms.is_empty() {
                    "the default AWS KMS key".to_string()
                } else {
                    a.names.insert(kms.to_string());
                    format!("KMS key {kms}")
                };
                (
                    Status::Pq,
                    format!("Redshift cluster {id}: Encrypted=true with {key_desc}; Redshift encrypts cluster storage at rest with AES-256 using a symmetric KMS key; verify key spec, rotation and custody (inferred)"),
                )
            }
            Some(false) => (
                Status::NotPq,
                format!("Redshift cluster {id}: Encrypted=false; cluster storage is not encrypted at rest. Snapshot and restore a new encrypted cluster with a symmetric KMS key (AES-256)"),
            ),
            None => (
                Status::Info,
                format!("Redshift cluster {id}: Encrypted is missing from the input; verify cluster encryption and key custody (inferred)"),
            ),
        };
        a.rows.push(
            Finding::new(
                format!("Redshift cluster {id} storage encryption"),
                status,
                detail,
            )
            .with_check("aws-redshift-encryption"),
        );
    }

    // ElastiCache replication groups: at-rest encryption and KMS key reference.
    let mut cache_groups: Vec<&Value> = d.elasticache_replication_groups.iter().collect();
    cache_groups.sort_by_key(|x| s(x, "ReplicationGroupId").to_string());
    for group in cache_groups {
        let id = s(group, "ReplicationGroupId");
        if id.is_empty() {
            continue;
        }
        a.names.insert(id.to_string());
        let arn = s(group, "ARN");
        if !arn.is_empty() {
            a.names.insert(arn.to_string());
        }
        let kms = s(group, "KmsKeyId");
        let encrypted = group
            .get("AtRestEncryptionEnabled")
            .and_then(Value::as_bool);
        let (status, detail) = match encrypted {
            Some(true) => {
                let key_desc = if kms.is_empty() {
                    "the default AWS KMS key".to_string()
                } else {
                    a.names.insert(kms.to_string());
                    format!("KMS key {kms}")
                };
                (
                    Status::Pq,
                    format!("ElastiCache replication group {id}: AtRestEncryptionEnabled=true with {key_desc}; ElastiCache encrypts data at rest with AES-256 using a symmetric KMS key; verify key spec, rotation and custody (inferred)"),
                )
            }
            Some(false) => (
                Status::NotPq,
                format!("ElastiCache replication group {id}: AtRestEncryptionEnabled=false; cached data is stored unencrypted at rest. Create a replacement replication group with at-rest encryption and a symmetric KMS key, then migrate"),
            ),
            None => (
                Status::Info,
                format!("ElastiCache replication group {id}: AtRestEncryptionEnabled is missing from the input; verify at-rest encryption and key custody (inferred)"),
            ),
        };
        a.rows.push(
            Finding::new(
                format!("ElastiCache replication group {id} encryption"),
                status,
                detail,
            )
            .with_check("aws-elasticache-encryption"),
        );
    }

    // OpenSearch domains: encryption at rest and KMS key reference.
    let mut search: Vec<&Value> = d.opensearch_domains.iter().collect();
    search.sort_by_key(|x| s(x, "DomainName").to_string());
    for domain in search {
        let arn = s(domain, "ARN");
        if let Some(r) = arn_part(arn, 3) {
            a.regions.insert(r.to_string());
        }
        if account.is_none() {
            account = arn_part(arn, 4).map(String::from);
        }
        let id = match (s(domain, "DomainName"), last(arn)) {
            ("", "") => continue,
            ("", l) => l.to_string(),
            (i, _) => i.to_string(),
        };
        a.names.insert(id.clone());
        if !arn.is_empty() {
            a.names.insert(arn.to_string());
        }
        let ear = domain
            .get("EncryptionAtRestOptions")
            .unwrap_or(&Value::Null);
        let enabled = ear.get("Enabled").and_then(Value::as_bool);
        let kms = match (s(ear, "KmsKeyId"), s(ear, "KmsKeyID")) {
            ("", b) => b,
            (a, _) => a,
        };
        if !kms.is_empty() {
            a.names.insert(kms.to_string());
        }
        let version = s(domain, "EngineVersion");
        let (status, detail) = match enabled {
            Some(true) => {
                let key_desc = if kms.is_empty() {
                    "the default AWS KMS key".to_string()
                } else {
                    format!("KMS key {kms}")
                };
                (
                    Status::Pq,
                    format!("OpenSearch domain {id}{}: EncryptionAtRestOptions Enabled=true with {key_desc}; OpenSearch encrypts data at rest with AES-256 using a symmetric KMS key; verify key spec, rotation and custody (inferred)", if version.is_empty() { String::new() } else { format!(" ({version})") }),
                )
            }
            Some(false) => (
                Status::NotPq,
                format!("OpenSearch domain {id}{}: EncryptionAtRestOptions Enabled=false; data at rest is not encrypted. Snapshot the domain and create a replacement domain with encryption at rest and a symmetric KMS key", if version.is_empty() { String::new() } else { format!(" ({version})") }),
            ),
            None => (
                Status::Info,
                format!("OpenSearch domain {id}{}: EncryptionAtRestOptions.Enabled is missing from the input; verify encryption at rest and key custody (inferred)", if version.is_empty() { String::new() } else { format!(" ({version})") }),
            ),
        };
        a.rows.push(
            Finding::new(format!("OpenSearch domain {id} encryption"), status, detail)
                .with_check("aws-opensearch-encryption"),
        );
    }

    // ECR repositories: AES256 or KMS encryption at rest.
    let mut repos: Vec<&Value> = d.ecr_repositories.iter().collect();
    repos.sort_by_key(|x| s(x, "repositoryName").to_string());
    for repo in repos {
        let arn = s(repo, "repositoryArn");
        if let Some(r) = arn_part(arn, 3) {
            a.regions.insert(r.to_string());
        }
        if account.is_none() {
            account = arn_part(arn, 4).map(String::from);
        }
        let id = match (s(repo, "repositoryName"), last(arn)) {
            ("", "") => continue,
            ("", l) => l.to_string(),
            (i, _) => i.to_string(),
        };
        a.names.insert(id.clone());
        if !arn.is_empty() {
            a.names.insert(arn.to_string());
        }
        let enc = repo.get("encryptionConfiguration").unwrap_or(&Value::Null);
        let kind = s(enc, "encryptionType");
        let kms = match (s(enc, "kmsKey"), s(enc, "kmsKeyArn")) {
            ("", b) => b,
            (a, _) => a,
        };
        if !kms.is_empty() {
            a.names.insert(kms.to_string());
        }
        let up = kind.to_ascii_uppercase();
        let (status, detail) = if up.contains("AES") {
            (
                Status::Pq,
                format!("ECR repository {id}: encryptionConfiguration encryptionType {kind} (AES-256 at rest); verify registry key custody (inferred)"),
            )
        } else if up.contains("KMS") || !kms.is_empty() {
            let key_desc = if kms.is_empty() {
                "the default AWS KMS key".to_string()
            } else {
                format!("KMS key {kms}")
            };
            (
                Status::Pq,
                format!("ECR repository {id}: encryptionConfiguration encryptionType {} with {key_desc}; image layers are encrypted at rest with a symmetric KMS key; verify key spec, rotation and custody (inferred)", if kind.is_empty() { "missing" } else { kind }),
            )
        } else {
            (
                Status::Info,
                format!("ECR repository {id}: encryption configuration {} is missing or not classified; verify AES-256/KMS encryption and key custody (inferred)", if kind.is_empty() { "missing" } else { kind }),
            )
        };
        a.rows.push(
            Finding::new(format!("ECR repository {id} encryption"), status, detail)
                .with_check("aws-ecr-encryption"),
        );
    }

    // EFS file systems: encryption at rest and KMS key reference.
    let mut efs_fs: Vec<&Value> = d.efs_filesystems.iter().collect();
    efs_fs.sort_by_key(|x| s(x, "FileSystemId").to_string());
    for fs_value in efs_fs {
        let id = s(fs_value, "FileSystemId");
        if id.is_empty() {
            continue;
        }
        let name = s(fs_value, "Name");
        let rg = s(fs_value, "OwnerId");
        let arn = s(fs_value, "FileSystemArn");
        if !arn.is_empty() {
            a.names.insert(arn.to_string());
        }
        a.names.insert(id.to_string());
        if !name.is_empty() {
            a.names.insert(name.to_string());
        }
        if !rg.is_empty() {
            a.names.insert(rg.to_string());
        }
        let kms = s(fs_value, "KmsKeyId");
        if !kms.is_empty() {
            a.names.insert(kms.to_string());
        }
        let encrypted = fs_value.get("Encrypted").and_then(Value::as_bool);
        let (status, detail) = match encrypted {
            Some(true) => {
                let key_desc = if kms.is_empty() {
                    "AWS-managed KMS key".to_string()
                } else {
                    format!("KMS key {kms}")
                };
                (
                    Status::Pq,
                    format!(
                        "EFS file system {id}{}: Encrypted=true with {key_desc}; EFS encrypts data and metadata at rest with AES-256 using a symmetric KMS key; verify key spec/rotation/custody (inferred)",
                        if name.is_empty() { String::new() } else { format!(" ({name})") }
                    ),
                )
            }
            Some(false) => (
                Status::NotPq,
                format!(
                    "EFS file system {id}{}: Encrypted=false; data is stored unencrypted at rest. Create an encrypted EFS file system with a symmetric KMS key and migrate data (encryption is set at file-system creation)",
                    if name.is_empty() { String::new() } else { format!(" ({name})") }
                ),
            ),
            None => (
                Status::Info,
                format!(
                    "EFS file system {id}: Encrypted is missing from the input; verify EFS encryption and key custody (inferred)"
                ),
            ),
        };
        a.rows.push(
            Finding::new(format!("EFS file system {id} encryption"), status, detail)
                .with_check("aws-efs-encryption"),
        );
    }

    // Existing EBS volumes: encryption at rest and KMS key reference.
    let mut ebs_volumes: Vec<&Value> = d.ebs_volumes.iter().collect();
    ebs_volumes.sort_by_key(|v| s(v, "VolumeId").to_string());
    for vol in ebs_volumes {
        let id = s(vol, "VolumeId");
        if id.is_empty() {
            continue;
        }
        let tag_name = vol
            .get("Tags")
            .and_then(Value::as_array)
            .and_then(|tags| tags.iter().find(|t| s(t, "Key") == "Name"))
            .map(|t| s(t, "Value").to_string())
            .filter(|n| !n.is_empty());
        let az = s(vol, "AvailabilityZone");
        let kms = s(vol, "KmsKeyId");
        a.names.insert(id.to_string());
        if let Some(n) = &tag_name {
            a.names.insert(n.clone());
        }
        if !kms.is_empty() {
            a.names.insert(kms.to_string());
        }
        let label = match &tag_name {
            Some(n) => format!("{id} ({n})"),
            None => id.to_string(),
        };
        let where_ = if az.is_empty() {
            String::new()
        } else {
            format!(" in {az}")
        };
        let encrypted = vol.get("Encrypted").and_then(Value::as_bool);
        let (status, detail) = match encrypted {
            Some(true) => {
                let key_desc = if kms.is_empty() {
                    "AWS-managed KMS key".to_string()
                } else {
                    format!("KMS key {kms}")
                };
                (
                    Status::Pq,
                    format!(
                        "EBS volume {label}{where_}: Encrypted=true with {key_desc}; EBS encrypts volume data and snapshots at rest with AES-256 using a symmetric KMS key; verify key spec/rotation/custody (inferred)"
                    ),
                )
            }
            Some(false) => (
                Status::NotPq,
                format!(
                    "EBS volume {label}{where_}: Encrypted=false; volume data and snapshots are unencrypted at rest. Snapshot the volume, copy the snapshot with encryption using a symmetric KMS key, and create/attach the encrypted volume"
                ),
            ),
            None => (
                Status::Info,
                format!(
                    "EBS volume {label}{where_}: Encrypted is missing from the input; verify EBS volume encryption and key custody (inferred)"
                ),
            ),
        };
        a.rows.push(
            Finding::new(format!("EBS volume {id} encryption"), status, detail)
                .with_check("aws-ebs-volume-encryption"),
        );
    }

    // EBS snapshots: encryption at rest and KMS key reference.
    let mut snapshots: Vec<&Value> = d.ebs_snapshots.iter().collect();
    snapshots.sort_by_key(|v| s(v, "SnapshotId").to_string());
    for snap in snapshots {
        let id = s(snap, "SnapshotId");
        if id.is_empty() {
            continue;
        }
        // `describe-snapshots --owner-ids self` should only return the
        // account's snapshots, but saved output or an API quirk may include
        // public/foreign ones; never attribute another owner's snapshot to
        // this account when the caller's account id is known.
        let owner = s(snap, "OwnerId");
        if let Some(acct) = account.as_deref() {
            if !owner.is_empty() && owner != acct {
                continue;
            }
        }
        let kms = s(snap, "KmsKeyId");
        let volume = s(snap, "VolumeId");
        a.names.insert(id.to_string());
        if !kms.is_empty() {
            a.names.insert(kms.to_string());
        }
        if !volume.is_empty() {
            a.names.insert(volume.to_string());
        }
        let encrypted = snap.get("Encrypted").and_then(Value::as_bool);
        let (status, detail) = match encrypted {
            Some(true) => {
                let key_desc = if kms.is_empty() {
                    "AWS-managed KMS key".to_string()
                } else {
                    format!("KMS key {kms}")
                };
                (
                    Status::Pq,
                    format!("EBS snapshot {id}{}: Encrypted=true with {key_desc}; EBS snapshot storage is encrypted at rest with AES-256 using a symmetric KMS key; verify key spec/rotation/custody (inferred)", if volume.is_empty() { String::new() } else { format!(" (from volume {volume})") }),
                )
            }
            Some(false) => (
                Status::NotPq,
                format!("EBS snapshot {id}: Encrypted=false; snapshot data is stored unencrypted at rest. Copy the snapshot with encryption using a symmetric KMS key and replace references"),
            ),
            None => (
                Status::Info,
                format!("EBS snapshot {id}: Encrypted is missing from the input; verify snapshot encryption and key custody (inferred)"),
            ),
        };
        a.rows.push(
            Finding::new(format!("EBS snapshot {id} encryption"), status, detail)
                .with_check("aws-ebs-snapshot-encryption"),
        );
    }

    // EBS account/region default encryption.
    let mut ebs = d.ebs_default.clone();
    ebs.sort_by(|x, y| x.0.cmp(&y.0));
    for (region, enabled) in ebs {
        let where_ = if region.is_empty() {
            String::new()
        } else {
            format!(" in {region}")
        };
        let layer = if region.is_empty() {
            "EBS default encryption".to_string()
        } else {
            format!("EBS default encryption ({region})")
        };
        let (status, detail) = if enabled {
            (
                Status::Pq,
                format!("EBS encryption by default is enabled{where_}: new volumes and snapshots are encrypted with AWS KMS symmetric keys (AES-256); verify key spec/rotation and existing volumes (inferred)"),
            )
        } else {
            (
                Status::NotPq,
                format!("EBS encryption by default is disabled{where_}: new EBS volumes and snapshots are not encrypted unless launched with encryption; enable it with a symmetric KMS key (AES-256) (inferred)"),
            )
        };
        a.rows
            .push(Finding::new(layer, status, detail).with_check("aws-ebs-default-encryption"));
    }

    // SQS queues: SSE-KMS / SSE-SQS / disabled / missing metadata.
    let mut sqs_seen: BTreeSet<String> = BTreeSet::new();
    let mut queues: Vec<&Value> = d.sqs_queues.iter().collect();
    queues.sort_by_key(|q| s(q, "QueueUrl").to_string());
    for q in queues {
        let url = s(q, "QueueUrl");
        if url.is_empty() {
            continue;
        }
        let attrs = q.get("Attributes").cloned().unwrap_or(Value::Null);
        let arn = s(&attrs, "QueueArn");
        if let Some(r) = arn_part(arn, 3) {
            a.regions.insert(r.to_string());
        }
        if account.is_none() {
            account = arn_part(arn, 4).map(String::from);
        }
        let mut name = resource_name(url).to_string();
        if name.is_empty() {
            name = resource_name(arn).to_string();
        }
        if name.is_empty() {
            continue;
        }
        sqs_seen.insert(name.clone());
        a.names.insert(name.clone());
        if !arn.is_empty() {
            a.names.insert(arn.to_string());
        }
        let kms = s(&attrs, "KmsMasterKeyId");
        let managed = attrs
            .get("SqsManagedSseEnabled")
            .and_then(Value::as_str)
            .map(|v| v.eq_ignore_ascii_case("true"));
        let (status, detail) = if !kms.is_empty() {
            a.names.insert(kms.to_string());
            (
                Status::Pq,
                format!(
                    "SQS queue {name}: SSE-KMS with KMS key {kms}; SQS encrypts message bodies at rest with AES-256 using a symmetric KMS key; verify key spec, rotation and custody (inferred)"
                ),
            )
        } else if managed == Some(true) {
            (
                Status::Pq,
                format!(
                    "SQS queue {name}: SSE-SQS enabled with SQS-managed encryption keys; SQS encrypts message bodies at rest; verify key custody/rotation and consider SSE-KMS with a customer-managed symmetric key (inferred)"
                ),
            )
        } else if managed == Some(false) {
            (
                Status::NotPq,
                format!(
                    "SQS queue {name}: server-side encryption is disabled (SqsManagedSseEnabled=false and no KmsMasterKeyId); enable SSE-SQS or SSE-KMS with a symmetric KMS key"
                ),
            )
        } else {
            (
                Status::Info,
                format!(
                    "SQS queue {name}: encryption attributes are missing from the input; verify SqsManagedSseEnabled/KmsMasterKeyId (inferred)"
                ),
            )
        };
        a.rows.push(
            Finding::new(format!("SQS queue {name} encryption"), status, detail)
                .with_check("aws-sqs-encryption"),
        );
    }
    let mut sqs_listed = d.sqs_listed.clone();
    sqs_listed.sort();
    sqs_listed.dedup();
    for (region, url) in sqs_listed {
        let name = resource_name(&url).to_string();
        if name.is_empty() || sqs_seen.contains(&name) {
            continue;
        }
        a.names.insert(name.clone());
        let where_ = if region.is_empty() {
            String::new()
        } else {
            format!(" in {region}")
        };
        a.rows.push(
            Finding::new(
                format!("SQS queue {name} encryption"),
                Status::Info,
                format!(
                    "SQS queue {name}{where_}: encryption metadata was not inspected (no `aws sqs get-queue-attributes` output for this queue); Amazon SQS supports SSE-SQS/SSE-KMS, verify encryption and key custody (inferred)"
                ),
            )
            .with_check("aws-sqs-encryption"),
        );
    }

    // SNS topics: SSE-KMS enabled (KmsMasterKeyId) or not.
    let mut sns_seen: BTreeSet<String> = BTreeSet::new();
    let mut topics: Vec<&Value> = d.sns_topics.iter().collect();
    topics.sort_by_key(|t| s(t, "TopicArn").to_string());
    for t in topics {
        let arn = s(t, "TopicArn");
        let attrs = t.get("Attributes").cloned().unwrap_or(Value::Null);
        let arn = if arn.is_empty() {
            s(&attrs, "TopicArn").to_string()
        } else {
            arn.to_string()
        };
        if arn.is_empty() {
            continue;
        }
        let name = resource_name(&arn).to_string();
        if name.is_empty() {
            continue;
        }
        if let Some(r) = arn_part(&arn, 3) {
            a.regions.insert(r.to_string());
        }
        if account.is_none() {
            account = arn_part(&arn, 4).map(String::from);
        }
        sns_seen.insert(name.clone());
        a.names.insert(name.clone());
        a.names.insert(arn.clone());
        let kms = s(&attrs, "KmsMasterKeyId");
        let (status, detail) = if !kms.is_empty() {
            a.names.insert(kms.to_string());
            (
                Status::Pq,
                format!(
                    "SNS topic {name}: SSE-KMS with KMS key {kms}; SNS encrypts messages at rest with AES-256 using a symmetric KMS key; verify key spec, rotation and custody (inferred)"
                ),
            )
        } else {
            (
                Status::NotPq,
                format!(
                    "SNS topic {name}: no KmsMasterKeyId configured; Amazon SNS server-side encryption is opt-in and is not enabled here; enable SSE with a symmetric KMS key (set-topic-attributes KmsMasterKeyId)"
                ),
            )
        };
        a.rows.push(
            Finding::new(format!("SNS topic {name} encryption"), status, detail)
                .with_check("aws-sns-encryption"),
        );
    }
    let mut sns_listed = d.sns_listed.clone();
    sns_listed.sort();
    sns_listed.dedup();
    for (region, arn) in sns_listed {
        let name = resource_name(&arn).to_string();
        if name.is_empty() || sns_seen.contains(&name) {
            continue;
        }
        a.names.insert(name.clone());
        let where_ = if region.is_empty() {
            String::new()
        } else {
            format!(" in {region}")
        };
        a.rows.push(
            Finding::new(
                format!("SNS topic {name} encryption"),
                Status::Info,
                format!(
                    "SNS topic {name}{where_}: encryption metadata was not inspected (no `aws sns get-topic-attributes` output for this topic); verify KmsMasterKeyId/SSE and key custody (inferred)"
                ),
            )
            .with_check("aws-sns-encryption"),
        );
    }

    if let Some(acct) = &account {
        a.names.insert(acct.clone());
    }
    a.account = account;
    a
}

/// The `aws-apigw-policy` and `aws-cloudfront` rows' fixes (`aws-elb-policy`
/// is `ecs`'s).
pub fn remedy(f: &Finding) -> Option<Remedy> {
    match (f.check.as_str(), f.status) {
        ("aws-apigw-policy", Status::NotPq) => {
            let rest = f.detail.strip_prefix("security policy ")?;
            let (current, rest) = rest.split_once(" (")?;
            let at = rest.split(')').next().unwrap_or("");
            let region = at.split(", ").nth(1);
            let domain = f.layer.strip_prefix("API Gateway domain ").unwrap_or("<domain>");
            let new = apigw_replacement(current);
            Some(Remedy {
                summary: "The custom domain's security policy is classical: switch it to one of API Gateway's post-quantum (PQ) policies. Enhanced policies need endpoint access mode STRICT.".into(),
                steps: vec![
                    Step {
                        text: "Change the policy (takes about 15 minutes; lastUpdateStatus goes PENDING, then AVAILABLE):".into(),
                        code: Some(format!(
                            "aws apigateway update-domain-name --domain-name {domain}{} \\\n  --patch-operations '[{{\"op\":\"replace\",\"path\":\"/securityPolicy\",\"value\":\"{new}\"}},{{\"op\":\"replace\",\"path\":\"/endpointAccessMode\",\"value\":\"STRICT\"}}]'",
                            region.map(|r| format!(" --region {r}")).unwrap_or_default()
                        )),
                    },
                    Step {
                        text: "Enhanced (SecurityPolicy_*) policies can't be used with mutual TLS or with HTTP API mappings on the same domain; every PQ policy also allows TLS 1.2. Policies: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-security-policies-list.html".into(),
                        code: None,
                    },
                ],
                verify: Some("pq-doctor cloud aws --online".into()),
            })
        }
        ("aws-cloudfront", Status::Partial) => Some(Remedy {
            summary: "CloudFront's HTTPS is post-quantum, but this distribution also answers plain HTTP: redirect it to HTTPS.".into(),
            steps: vec![Step {
                text: "Set ViewerProtocolPolicy to redirect-to-https (or https-only) on the default and every other cache behavior, in the console, CloudFormation (AWS::CloudFront::Distribution) or Terraform (viewer_protocol_policy).".into(),
                code: None,
            }],
            verify: Some("pq-doctor cloud aws --online".into()),
        }),
        ("aws-kms-key", Status::NotPq | Status::Partial) => {
            let key = f.layer.strip_prefix("KMS key ")?;
            Some(Remedy {
                summary: format!("KMS key {key} is classical asymmetric or below 256-bit: create a replacement key (post-quantum ML-DSA/ML-KEM where supported, or a symmetric AES-256 key for encryption), update aliases/applications, re-encrypt or re-wrap data with it, then retire the old key."),
                steps: vec![
                    step("Choose the replacement spec: ML-DSA for signing, ML-KEM for key establishment/wrapping where KMS supports it, or SYMMETRIC_DEFAULT (AES-256) for encryption at rest."),
                    code(
                        "Create the replacement key, enable rotation, and update aliases or application key ids:",
                        "aws kms create-key --key-spec SYMMETRIC_DEFAULT --key-usage ENCRYPT_DECRYPT\naws kms enable-key-rotation --key-id <new-key-id>",
                    ),
                    step("Re-encrypt data or re-wrap data keys with the new key (for asymmetric signing keys, dual-sign and rotate verification keys) before scheduling deletion of the old key."),
                    step("Re-run the cloud audit to confirm the old classical/partial key is no longer in use."),
                ],
                verify: Some("pq-doctor cloud aws --online".into()),
            })
        }
        ("aws-rds-encryption", Status::NotPq) => {
            let id = f
                .layer
                .strip_prefix("RDS instance ")?
                .strip_suffix(" storage encryption")?;
            Some(Remedy {
                summary: format!("RDS instance {id} storage is not encrypted at rest. Enable storage encryption with a symmetric KMS key (AES-256); existing unencrypted instances are migrated by restoring from an encrypted snapshot/copy."),
                steps: vec![
                    step("Take a snapshot, copy it with encryption using a symmetric KMS key, and restore a new encrypted DB instance; cut over during a maintenance window."),
                    code(
                        "Encrypt a snapshot copy and restore it as a new instance (replace names/region):",
                        "aws rds create-db-snapshot --db-instance-identifier <db> --db-snapshot-identifier <db>-pre-encrypt\naws rds copy-db-snapshot --source-db-snapshot-identifier <db>-pre-encrypt --target-db-snapshot-identifier <db>-encrypted --kms-key-id <kms-key-arn> --encrypted\naws rds restore-db-instance-from-db-snapshot --db-instance-identifier <new-db> --db-snapshot-identifier <db>-encrypted --kms-key-id <kms-key-arn>",
                    ),
                    step("Update the application endpoint/DNS and connection secrets, verify the restored instance, then delete the unencrypted instance after cutover."),
                ],
                verify: Some("pq-doctor cloud aws --online".into()),
            })
        }
        ("aws-rds-cluster-encryption", Status::NotPq) => {
            let id = f
                .layer
                .strip_prefix("RDS cluster ")?
                .strip_suffix(" storage encryption")?;
            Some(Remedy {
                summary: format!("RDS cluster {id} storage is not encrypted at rest. Enable storage encryption with a symmetric KMS key (AES-256); migrate by restoring from an encrypted cluster snapshot/copy."),
                steps: vec![
                    step("Take a cluster snapshot, restore a new cluster from it with encryption using a symmetric KMS key, and cut over during a maintenance window."),
                    code(
                        "Snapshot the cluster and restore an encrypted cluster (replace names/engine/region):",
                        "aws rds create-db-cluster-snapshot --db-cluster-identifier <cluster> --db-cluster-snapshot-identifier <cluster>-pre-encrypt
aws rds restore-db-cluster-from-snapshot --db-cluster-identifier <new-cluster> --snapshot-identifier <cluster>-pre-encrypt --engine <engine> --kms-key-id <kms-key-arn>",
                    ),
                    step("Update the application endpoint/DNS and secrets, verify the restored cluster, then delete the unencrypted cluster after cutover."),
                ],
                verify: Some("pq-doctor cloud aws --online".into()),
            })
        }
        ("aws-dynamodb-encryption", Status::NotPq) => {
            let id = f.layer.strip_prefix("DynamoDB table ")?;
            Some(Remedy {
                summary: format!("DynamoDB table {id} reports server-side encryption disabled or failed: enable encryption with a symmetric KMS key (AES-256)."),
                steps: vec![
                    code(
                        "Enable DynamoDB server-side encryption with a KMS key:",
                        "aws dynamodb update-table --table-name <table> --sse-specification Enabled=true,SSEType=KMS",
                    ),
                    step("Verify the table's SSEDescription status is ENABLED, the KMS key is symmetric AES-256 with rotation enabled, and key policies/custody are correct."),
                ],
                verify: Some("pq-doctor cloud aws --online".into()),
            })
        }
        ("aws-redshift-encryption", Status::NotPq) => {
            let id = f
                .layer
                .strip_prefix("Redshift cluster ")?
                .strip_suffix(" storage encryption")?;
            Some(Remedy {
                summary: format!("Redshift cluster {id} storage is not encrypted at rest. Create an encrypted copy of the cluster from a snapshot using a symmetric KMS key (AES-256)."),
                steps: vec![
                    code(
                        "Take a snapshot, copy it with encryption using a KMS key, and restore a new encrypted cluster (replace names/region):",
                        "aws redshift create-cluster-snapshot --cluster-identifier <cluster> --snapshot-identifier <cluster>-pre-encrypt
aws redshift copy-cluster-snapshot --source-snapshot-identifier <cluster>-pre-encrypt --target-snapshot-identifier <cluster>-encrypted --kms-key-id <kms-key-arn>
aws redshift restore-from-cluster-snapshot --cluster-identifier <new-cluster> --snapshot-identifier <cluster>-encrypted",
                    ),
                    step("Update the application endpoint/credentials, verify the restored cluster, then delete the unencrypted cluster after cutover."),
                ],
                verify: Some("pq-doctor cloud aws --online".into()),
            })
        }
        ("aws-elasticache-encryption", Status::NotPq) => {
            let id = f
                .layer
                .strip_prefix("ElastiCache replication group ")?
                .strip_suffix(" encryption")?;
            Some(Remedy {
                summary: format!("ElastiCache replication group {id} does not encrypt data at rest. Encryption at rest is set at creation: create a replacement group with a symmetric KMS key and migrate."),
                steps: vec![
                    code(
                        "Create a replacement replication group with at-rest encryption (replace IDs, node type and subnet group):",
                        "aws elasticache create-replication-group --replication-group-id <new-id> --replication-group-description <description> --engine redis --cache-node-type <node-type> --at-rest-encryption-enabled --kms-key-id <kms-key-arn>",
                    ),
                    step("Migrate data/endpoints to the new group, update applications, verify, then delete the unencrypted group."),
                ],
                verify: Some("pq-doctor cloud aws --online".into()),
            })
        }
        ("aws-ebs-snapshot-encryption", Status::NotPq) => {
            let id = f
                .layer
                .strip_prefix("EBS snapshot ")?
                .strip_suffix(" encryption")?;
            Some(Remedy {
                summary: format!("EBS snapshot {id} is not encrypted at rest. Copy it with encryption using a symmetric KMS key and replace references to the unencrypted snapshot."),
                steps: vec![
                    code(
                        "Copy the snapshot with encryption:",
                        "aws ec2 copy-snapshot --source-snapshot-id <snapshot-id> --encrypted --kms-key-id <kms-key-arn> --description <encrypted-copy>",
                    ),
                    step("Replace AMI/launch-template/backup references with the encrypted copy, verify, then delete the unencrypted snapshot and any AMIs derived from it."),
                ],
                verify: Some("pq-doctor cloud aws --online".into()),
            })
        }
        ("aws-opensearch-encryption", Status::NotPq) => {
            let id = f
                .layer
                .strip_prefix("OpenSearch domain ")?
                .strip_suffix(" encryption")?;
            Some(Remedy {
                summary: format!("OpenSearch domain {id} has encryption at rest disabled. Encryption at rest is set at domain creation: snapshot the domain and create a replacement domain with encryption at rest and a symmetric KMS key."),
                steps: vec![
                    code(
                        "Create a new OpenSearch domain with encryption at rest enabled and a symmetric KMS key (replace version/instance settings):",
                        "aws opensearch create-domain --domain-name <new-domain> --engine-version <version> --encryption-at-rest-options Enabled=true,KmsKeyId=<kms-key-arn>",
                    ),
                    step("Restore a snapshot or reindex data into the encrypted domain, update application endpoints, verify, then delete the unencrypted domain."),
                ],
                verify: Some("pq-doctor cloud aws --online".into()),
            })
        }
        ("aws-efs-encryption", Status::NotPq) => {
            let id = f
                .layer
                .strip_prefix("EFS file system ")?
                .strip_suffix(" encryption")?;
            Some(Remedy {
                summary: format!("EFS file system {id} is not encrypted at rest. EFS encryption is set only at file-system creation: create an encrypted file system with a symmetric KMS key and migrate data, then remove the unencrypted one."),
                steps: vec![
                    code(
                        "Create a new encrypted EFS file system with a symmetric KMS key:",
                        "aws efs create-file-system --encrypted --kms-key-id <kms-key-arn> --creation-token <new-token>",
                    ),
                    step("Mount the new file system and copy data with AWS DataSync or a controlled copy; update mount targets/access points and applications, then delete the old unencrypted file system."),
                ],
                verify: Some("pq-doctor cloud aws --online".into()),
            })
        }
        ("aws-ebs-volume-encryption", Status::NotPq) => {
            let id = f
                .layer
                .strip_prefix("EBS volume ")?
                .strip_suffix(" encryption")?;
            Some(Remedy {
                summary: format!("EBS volume {id} is not encrypted at rest. Encrypt existing volumes by snapshotting, copying the snapshot with encryption using a symmetric KMS key, and replacing the volume with an encrypted copy; snapshots inherit the volume encryption."),
                steps: vec![
                    code(
                        "Snapshot the volume, copy the snapshot with encryption, and create an encrypted volume in the same availability zone:",
                        "aws ec2 create-snapshot --volume-id <volume-id> --description <before-encryption>
aws ec2 copy-snapshot --source-snapshot-id <snapshot-id> --encrypted --kms-key-id <kms-key-arn> --description <encrypted-copy>
aws ec2 create-volume --availability-zone <az> --snapshot-id <encrypted-snapshot-id>",
                    ),
                    step("Detach the old volume, attach the new encrypted volume, update fstab/launch templates/autoscaling groups as needed, verify data and snapshots, then delete the old volume and unencrypted snapshots."),
                    step("Enable EBS encryption by default with a symmetric KMS key so future volumes and snapshots are encrypted."),
                ],
                verify: Some("pq-doctor cloud aws --online".into()),
            })
        }
        ("aws-sqs-encryption", Status::NotPq) => {
            let id = f
                .layer
                .strip_prefix("SQS queue ")?
                .strip_suffix(" encryption")?;
            Some(Remedy {
                summary: format!("SQS queue {id} has server-side encryption disabled. Enable SSE-SQS (SQS-managed keys) or SSE-KMS with a symmetric KMS key (AES-256)."),
                steps: vec![
                    code(
                        "Enable SSE-SQS, or SSE-KMS with a customer-managed symmetric key:",
                        "aws sqs set-queue-attributes --queue-url <queue-url> --attributes '{\"SqsManagedSseEnabled\":\"true\"}'\n# or: --attributes '{\"KmsMasterKeyId\":\"<kms-key-arn>\"}'",
                    ),
                    step("Verify GetQueueAttributes reports SqsManagedSseEnabled=true or KmsMasterKeyId, and the KMS key is symmetric AES-256 with rotation/custody controls."),
                    step("New messages are encrypted once SSE is enabled; messages already stored before enabling remain unencrypted until consumed or purged."),
                ],
                verify: Some("pq-doctor cloud aws --online".into()),
            })
        }
        ("aws-sns-encryption", Status::NotPq) => {
            let id = f
                .layer
                .strip_prefix("SNS topic ")?
                .strip_suffix(" encryption")?;
            Some(Remedy {
                summary: format!("SNS topic {id} has no KMS key configured for server-side encryption. Enable SSE with a symmetric KMS key (AES-256)."),
                steps: vec![
                    code(
                        "Enable SSE on the topic:",
                        "aws sns set-topic-attributes --topic-arn <topic-arn> --attribute-name KmsMasterKeyId --attribute-value <kms-key-arn>",
                    ),
                    step("Verify GetTopicAttributes reports KmsMasterKeyId, and the KMS key is symmetric AES-256 with rotation/custody controls."),
                ],
                verify: Some("pq-doctor cloud aws --online".into()),
            })
        }
        ("aws-ebs-default-encryption", Status::NotPq) => {
            let region = f
                .layer
                .strip_prefix("EBS default encryption (")
                .and_then(|x| x.strip_suffix(')'));
            let region_flag = region.map(|r| format!(" --region {r}")).unwrap_or_default();
            Some(Remedy {
                summary: "EBS encryption by default is disabled in this region: new EBS volumes and snapshots are unencrypted unless each one opts in.".into(),
                steps: vec![
                    code(
                        "Enable EBS encryption by default in the region (uses the AWS-managed EBS KMS key unless a customer-managed symmetric key is set):",
                        format!("aws ec2 enable-ebs-encryption-by-default{region_flag}"),
                    ),
                    step("Optionally set a customer-managed symmetric KMS key as the default with `aws ec2 modify-ebs-default-kms-key-id` and verify rotation."),
                    step("Encrypt existing unencrypted volumes/snapshots separately; default encryption only applies to new resources."),
                ],
                verify: Some("pq-doctor cloud aws --online".into()),
            })
        }
        _ => None,
    }
}

/// The key types `acm list-certificates` lists: by default it lists only
/// RSA 1024/2048 ones.
pub const ACM_KEY_TYPES: &str =
    "keyTypes=RSA_1024,RSA_2048,RSA_3072,RSA_4096,EC_prime256v1,EC_secp384r1,EC_secp521r1";

/// The regional services `fetch` calls in each region.
pub const REGIONAL: [&str; 14] = [
    "elasticloadbalancing",
    "apigateway",
    "acm",
    "dynamodb",
    "ec2",
    "efs",
    "elasticache",
    "kms",
    "rds",
    "redshift",
    "es",
    "api.ecr",
    "sqs",
    "sns",
];

/// The API hosts the aws CLI contacts for these regions (`home`: where the
/// account and the region list are asked).
pub fn api_hosts(home: &str, regions: &[String], all_regions: bool) -> Vec<String> {
    let mut h: Vec<String> = Vec::new();
    let mut add = |host: String| {
        if !h.contains(&host) {
            h.push(host);
        }
    };
    add(crate::ecs::api_host("sts", home));
    if all_regions {
        add(crate::ecs::api_host("ec2", home));
    }
    add(crate::ecs::api_host("s3", home));
    add(if home.starts_with("cn-") {
        "cloudfront.cn-northwest-1.amazonaws.com.cn".into()
    } else {
        "cloudfront.amazonaws.com".into()
    });
    for r in regions {
        for svc in REGIONAL {
            add(crate::ecs::api_host(svc, r));
        }
    }
    h
}

const WHY: &str = "cloud aws: AWS API, called by the aws CLI";

/// Every enabled region (`aws ec2 describe-regions`).
pub fn all_regions(home: &str) -> Result<Vec<String>> {
    super::record([crate::ecs::api_host("ec2", home)], WHY);
    let v = crate::ecs::aws(home, &["ec2", "describe-regions"])?;
    let mut r: Vec<String> = v
        .get("Regions")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|x| s(x, "RegionName").to_string())
                .filter(|n| !n.is_empty())
                .collect()
        })
        .unwrap_or_default();
    r.sort();
    Ok(r)
}

/// Gather everything through the aws CLI: read-only describe/list/get
/// calls. Records the AWS API hosts as contacted. A call that fails (no
/// permission) becomes a note; only `sts get-caller-identity` failing (no
/// credentials) stops the run.
pub fn fetch(home: &str, regions: &[String]) -> Result<Data> {
    super::record(api_hosts(home, regions, false), WHY);
    let mut d = Data::default();
    let id = crate::ecs::aws(home, &["sts", "get-caller-identity"])?;
    d.ingest(&id, None)?;
    fn try_call(d: &mut Data, region: &str, args: &[&str], what: &str) {
        match crate::ecs::aws(region, args) {
            Ok(v) => {
                if let Err(e) = d.ingest(&v, Some(region)) {
                    d.notes.push(format!("{what} in {region}: {e}"));
                }
            }
            Err(e) => d.notes.push(format!("{what} in {region} failed: {e}")),
        }
    }
    crate::progress::step("Listing CloudFront distributions");
    try_call(
        &mut d,
        home,
        &["cloudfront", "list-distributions"],
        "aws cloudfront list-distributions",
    );
    crate::progress::step("Listing S3 buckets and encryption settings");
    match crate::ecs::aws(home, &["s3api", "list-buckets"]) {
        Ok(v) => {
            if let Err(e) = d.ingest(&v, Some(home)) {
                d.notes.push(format!("aws s3api list-buckets: {e}"));
            }
            let buckets: Vec<String> = d.s3_buckets.clone();
            for b in buckets {
                match crate::ecs::aws(home, &["s3api", "get-bucket-encryption", "--bucket", &b]) {
                    Ok(mut enc) => {
                        if let Some(obj) = enc.as_object_mut() {
                            obj.insert("Bucket".into(), Value::String(b.clone()));
                        }
                        if let Err(e) = d.ingest(&enc, Some(home)) {
                            d.notes
                                .push(format!("aws s3api get-bucket-encryption {b}: {e}"));
                        }
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        if msg.contains("ServerSideEncryptionConfigurationNotFoundError")
                            || msg
                                .to_ascii_lowercase()
                                .contains("server side encryption configuration was not found")
                        {
                            let _ = d.ingest(&json!({"Bucket": b}), Some(home));
                        } else {
                            d.notes
                                .push(format!("aws s3api get-bucket-encryption {b} failed: {e}"));
                        }
                    }
                }
            }
        }
        Err(e) => d.notes.push(format!("aws s3api list-buckets failed: {e}")),
    }
    for (i, r) in regions.iter().enumerate() {
        crate::progress::step(format!(
            "Listing load balancers, API domains and certificates in {r} ({} of {})",
            i + 1,
            regions.len()
        ));
        let before = d.load_balancers.len();
        try_call(
            &mut d,
            r,
            &["elbv2", "describe-load-balancers"],
            "aws elbv2 describe-load-balancers",
        );
        let lbs: Vec<String> = d.load_balancers[before..]
            .iter()
            .filter(|lb| matches!(s(lb, "Type"), "application" | "network"))
            .map(|lb| s(lb, "LoadBalancerArn").to_string())
            .collect();
        for lb in &lbs {
            try_call(
                &mut d,
                r,
                &["elbv2", "describe-listeners", "--load-balancer-arn", lb],
                "aws elbv2 describe-listeners",
            );
        }
        try_call(
            &mut d,
            r,
            &["apigateway", "get-domain-names"],
            "aws apigateway get-domain-names",
        );
        try_call(
            &mut d,
            r,
            &["acm", "list-certificates", "--includes", ACM_KEY_TYPES],
            "aws acm list-certificates",
        );
        try_call(
            &mut d,
            r,
            &["rds", "describe-db-instances"],
            "aws rds describe-db-instances",
        );
        try_call(
            &mut d,
            r,
            &["rds", "describe-db-clusters"],
            "aws rds describe-db-clusters",
        );
        try_call(
            &mut d,
            r,
            &["redshift", "describe-clusters"],
            "aws redshift describe-clusters",
        );
        try_call(
            &mut d,
            r,
            &["elasticache", "describe-replication-groups"],
            "aws elasticache describe-replication-groups",
        );
        match crate::ecs::aws(r, &["opensearch", "list-domain-names"]) {
            Ok(v) => {
                let names: Vec<String> = v
                    .get("DomainNames")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| {
                                let n = s(x, "DomainName");
                                if n.is_empty() {
                                    x.as_str()
                                } else {
                                    Some(n)
                                }
                            })
                            .filter(|n| !n.is_empty())
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default();
                for name in names {
                    match crate::ecs::aws(
                        r,
                        &["opensearch", "describe-domains", "--domain-names", &name],
                    ) {
                        Ok(desc) => {
                            if let Err(e) = d.ingest(&desc, Some(r)) {
                                d.notes.push(format!(
                                    "aws opensearch describe-domains {name} in {r}: {e}"
                                ));
                            }
                        }
                        Err(e) => d.notes.push(format!(
                            "aws opensearch describe-domains {name} in {r} failed: {e}"
                        )),
                    }
                }
            }
            Err(e) => d.notes.push(format!(
                "aws opensearch list-domain-names in {r} failed: {e}"
            )),
        }
        try_call(
            &mut d,
            r,
            &["ecr", "describe-repositories"],
            "aws ecr describe-repositories",
        );
        match crate::ecs::aws(r, &["dynamodb", "list-tables"]) {
            Ok(v) => {
                let names: Vec<String> = v
                    .get("TableNames")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .filter(|n| !n.is_empty())
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default();
                if let Err(e) = d.ingest(&v, Some(r)) {
                    d.notes
                        .push(format!("aws dynamodb list-tables in {r}: {e}"));
                }
                for table in names {
                    match crate::ecs::aws(
                        r,
                        &["dynamodb", "describe-table", "--table-name", &table],
                    ) {
                        Ok(desc) => {
                            if let Err(e) = d.ingest(&desc, Some(r)) {
                                d.notes.push(format!(
                                    "aws dynamodb describe-table {table} in {r}: {e}"
                                ));
                            }
                        }
                        Err(e) => d.notes.push(format!(
                            "aws dynamodb describe-table {table} in {r} failed: {e}"
                        )),
                    }
                }
            }
            Err(e) => d
                .notes
                .push(format!("aws dynamodb list-tables in {r} failed: {e}")),
        }
        try_call(
            &mut d,
            r,
            &["efs", "describe-file-systems"],
            "aws efs describe-file-systems",
        );
        try_call(
            &mut d,
            r,
            &["ec2", "get-ebs-encryption-by-default"],
            "aws ec2 get-ebs-encryption-by-default",
        );
        try_call(
            &mut d,
            r,
            &["ec2", "describe-volumes"],
            "aws ec2 describe-volumes",
        );
        try_call(
            &mut d,
            r,
            &["ec2", "describe-snapshots", "--owner-ids", "self"],
            "aws ec2 describe-snapshots",
        );
        match crate::ecs::aws(r, &["sqs", "list-queues"]) {
            Ok(v) => {
                let urls: Vec<String> = v
                    .get("QueueUrls")
                    .or_else(|| v.get("queueUrls"))
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .filter(|u| !u.is_empty())
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default();
                if let Err(e) = d.ingest(&v, Some(r)) {
                    d.notes.push(format!("aws sqs list-queues in {r}: {e}"));
                }
                for url in urls {
                    match crate::ecs::aws(
                        r,
                        &[
                            "sqs",
                            "get-queue-attributes",
                            "--queue-url",
                            &url,
                            "--attribute-names",
                            "All",
                        ],
                    ) {
                        Ok(mut attrs) => {
                            if let Some(obj) = attrs.as_object_mut() {
                                obj.insert("QueueUrl".into(), Value::String(url.clone()));
                            }
                            if let Err(e) = d.ingest(&attrs, Some(r)) {
                                d.notes.push(format!(
                                    "aws sqs get-queue-attributes {url} in {r}: {e}"
                                ));
                            }
                        }
                        Err(e) => d.notes.push(format!(
                            "aws sqs get-queue-attributes {url} in {r} failed: {e}"
                        )),
                    }
                }
            }
            Err(e) => d
                .notes
                .push(format!("aws sqs list-queues in {r} failed: {e}")),
        }
        match crate::ecs::aws(r, &["sns", "list-topics"]) {
            Ok(v) => {
                let arns: Vec<String> = v
                    .get("Topics")
                    .or_else(|| v.get("topics"))
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|t| {
                                let arn = s(t, "TopicArn");
                                if arn.is_empty() {
                                    t.get("topicArn").and_then(Value::as_str)
                                } else {
                                    Some(arn)
                                }
                            })
                            .filter(|a| !a.is_empty())
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default();
                if let Err(e) = d.ingest(&v, Some(r)) {
                    d.notes.push(format!("aws sns list-topics in {r}: {e}"));
                }
                for arn in arns {
                    match crate::ecs::aws(r, &["sns", "get-topic-attributes", "--topic-arn", &arn])
                    {
                        Ok(attrs) => {
                            if let Err(e) = d.ingest(&attrs, Some(r)) {
                                d.notes.push(format!(
                                    "aws sns get-topic-attributes {arn} in {r}: {e}"
                                ));
                            }
                        }
                        Err(e) => d.notes.push(format!(
                            "aws sns get-topic-attributes {arn} in {r} failed: {e}"
                        )),
                    }
                }
            }
            Err(e) => d
                .notes
                .push(format!("aws sns list-topics in {r} failed: {e}")),
        }
        match crate::ecs::aws(r, &["kms", "list-keys"]) {
            Ok(v) => {
                let keys: Vec<String> = v
                    .get("Keys")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .map(|k| {
                                let id = s(k, "KeyId");
                                if id.is_empty() {
                                    s(k, "KeyArn").to_string()
                                } else {
                                    id.to_string()
                                }
                            })
                            .filter(|k| !k.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                for key in keys {
                    match crate::ecs::aws(r, &["kms", "describe-key", "--key-id", &key]) {
                        Ok(desc) => {
                            let mut meta = desc.get("KeyMetadata").cloned().unwrap_or(Value::Null);
                            if meta.is_object() {
                                if let Ok(rot) = crate::ecs::aws(
                                    r,
                                    &["kms", "get-key-rotation-status", "--key-id", &key],
                                ) {
                                    if let Some(enabled) = rot.get("KeyRotationEnabled") {
                                        meta["KeyRotationEnabled"] = enabled.clone();
                                    }
                                }
                                let wrapped = json!({"KeyMetadata": meta});
                                if let Err(e) = d.ingest(&wrapped, Some(r)) {
                                    d.notes.push(format!("aws kms describe-key {key}: {e}"));
                                }
                            }
                        }
                        Err(e) => d
                            .notes
                            .push(format!("aws kms describe-key {key} in {r} failed: {e}")),
                    }
                }
            }
            Err(e) => d
                .notes
                .push(format!("aws kms list-keys in {r} failed: {e}")),
        }
        d.regions.insert(r.clone());
    }
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    pub(crate) fn fixture(name: &str) -> Value {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/cloud/aws")
            .join(name);
        serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap()
    }

    fn data() -> Data {
        let mut d = Data::default();
        for f in [
            "sts-get-caller-identity.json",
            "elbv2-describe-load-balancers.eu-west-1.json",
            "elbv2-describe-listeners.eu-west-1.json",
            "cloudfront-list-distributions.json",
            "apigateway-get-domain-names.eu-west-1.json",
            "acm-list-certificates.json",
            "kms-describe-key.symmetric.json",
            "kms-describe-key.rsa.json",
            "s3-list-buckets.json",
            "s3-get-bucket-encryption.shop-assets.json",
            "s3-get-bucket-encryption.shop-legacy.json",
            "rds-describe-db-instances.eu-west-1.json",
            "rds-describe-db-clusters.eu-west-1.json",
            "redshift-describe-clusters.eu-west-1.json",
            "elasticache-describe-replication-groups.eu-west-1.json",
            "opensearch-describe-domains.eu-west-1.json",
            "ecr-describe-repositories.eu-west-1.json",
            "dynamodb-list-tables.eu-west-1.json",
            "dynamodb-describe-table.legacy-events.json",
            "dynamodb-describe-table.shop-orders.json",
            "efs-describe-file-systems.eu-west-1.json",
            "ec2-describe-volumes.eu-west-1.json",
            "ec2-describe-snapshots.eu-west-1.json",
            "sqs-list-queues.eu-west-1.json",
            "sqs-get-queue-attributes.shop-queue.json",
            "sqs-get-queue-attributes.legacy-queue.json",
            "sns-list-topics.eu-west-1.json",
            "sns-get-topic-attributes.shop-topic.json",
            "sns-get-topic-attributes.legacy-topic.json",
        ] {
            d.ingest(&fixture(f), None).unwrap();
        }
        d.ingest(
            &fixture("ec2-get-ebs-encryption-by-default.eu-west-1.json"),
            Some("eu-west-1"),
        )
        .unwrap();
        d.ingest(
            &fixture("ec2-get-ebs-encryption-by-default.us-east-1.json"),
            Some("us-east-1"),
        )
        .unwrap();
        d
    }

    const NOW: i64 = 1_796_489_003; // 2026-12-06

    #[test]
    fn verdicts_per_service() {
        let a = analyse(&data(), NOW);
        let rows: Vec<(&str, Status, &str)> = a
            .rows
            .iter()
            .map(|f| (f.layer.as_str(), f.status, f.check.as_str()))
            .collect();
        assert_eq!(
            rows,
            vec![
                (
                    "ALB shop-alb:443 TLS policy",
                    Status::NotPq,
                    "aws-elb-policy"
                ),
                ("ALB shop-alb:8443 TLS policy", Status::Pq, "aws-elb-policy"),
                ("NLB mqtt-nlb:8883 TLS policy", Status::Pq, "aws-elb-policy"),
                (
                    "CloudFront E2QWRUHAPOMQZL (shop.example.com)",
                    Status::Pq,
                    "aws-cloudfront"
                ),
                (
                    "CloudFront E1LEGACYALLOW (d2legacy.cloudfront.net)",
                    Status::Partial,
                    "aws-cloudfront"
                ),
                (
                    "API Gateway domain api.example.com",
                    Status::NotPq,
                    "aws-apigw-policy"
                ),
                (
                    "API Gateway domain pq-api.example.com",
                    Status::Pq,
                    "aws-apigw-policy"
                ),
                (
                    "API Gateway domain edge-api.example.com",
                    Status::Unknown,
                    "aws-apigw-policy"
                ),
                (
                    "ACM certificate shop.example.com",
                    Status::Info,
                    "cloud-cert"
                ),
                (
                    "ACM certificate api.example.com",
                    Status::Info,
                    "cloud-cert"
                ),
                (
                    "KMS key 11111111-2222-3333-4444-555555555555",
                    Status::Pq,
                    "aws-kms-key"
                ),
                (
                    "KMS key 66666666-7777-8888-9999-000000000000",
                    Status::NotPq,
                    "aws-kms-key"
                ),
                (
                    "S3 bucket shop-assets encryption",
                    Status::Pq,
                    "aws-s3-encryption"
                ),
                (
                    "S3 bucket shop-legacy encryption",
                    Status::Info,
                    "aws-s3-encryption"
                ),
                (
                    "DynamoDB table legacy-events",
                    Status::Pq,
                    "aws-dynamodb-encryption"
                ),
                (
                    "DynamoDB table shop-orders",
                    Status::Pq,
                    "aws-dynamodb-encryption"
                ),
                (
                    "DynamoDB table uninspected-table",
                    Status::Info,
                    "aws-dynamodb-encryption"
                ),
                (
                    "RDS instance legacy-db storage encryption",
                    Status::NotPq,
                    "aws-rds-encryption"
                ),
                (
                    "RDS instance shop-db storage encryption",
                    Status::Pq,
                    "aws-rds-encryption"
                ),
                (
                    "RDS cluster legacy-aurora storage encryption",
                    Status::NotPq,
                    "aws-rds-cluster-encryption"
                ),
                (
                    "RDS cluster shop-aurora storage encryption",
                    Status::Pq,
                    "aws-rds-cluster-encryption"
                ),
                (
                    "Redshift cluster legacy-warehouse storage encryption",
                    Status::NotPq,
                    "aws-redshift-encryption"
                ),
                (
                    "Redshift cluster shop-warehouse storage encryption",
                    Status::Pq,
                    "aws-redshift-encryption"
                ),
                (
                    "ElastiCache replication group legacy-cache encryption",
                    Status::NotPq,
                    "aws-elasticache-encryption"
                ),
                (
                    "ElastiCache replication group shop-cache encryption",
                    Status::Pq,
                    "aws-elasticache-encryption"
                ),
                (
                    "OpenSearch domain legacy-search encryption",
                    Status::NotPq,
                    "aws-opensearch-encryption"
                ),
                (
                    "OpenSearch domain shop-search encryption",
                    Status::Pq,
                    "aws-opensearch-encryption"
                ),
                (
                    "ECR repository shop-images encryption",
                    Status::Pq,
                    "aws-ecr-encryption"
                ),
                (
                    "ECR repository shop-kms-images encryption",
                    Status::Pq,
                    "aws-ecr-encryption"
                ),
                (
                    "EFS file system fs-0123456789abcdef0 encryption",
                    Status::Pq,
                    "aws-efs-encryption"
                ),
                (
                    "EFS file system fs-0fedcba9876543210 encryption",
                    Status::NotPq,
                    "aws-efs-encryption"
                ),
                (
                    "EBS volume vol-0123456789abcdef0 encryption",
                    Status::Pq,
                    "aws-ebs-volume-encryption"
                ),
                (
                    "EBS volume vol-0fedcba9876543210 encryption",
                    Status::NotPq,
                    "aws-ebs-volume-encryption"
                ),
                (
                    "EBS snapshot snap-0123456789abcdef0 encryption",
                    Status::Pq,
                    "aws-ebs-snapshot-encryption"
                ),
                (
                    "EBS snapshot snap-0fedcba9876543210 encryption",
                    Status::NotPq,
                    "aws-ebs-snapshot-encryption"
                ),
                (
                    "EBS default encryption (eu-west-1)",
                    Status::Pq,
                    "aws-ebs-default-encryption"
                ),
                (
                    "EBS default encryption (us-east-1)",
                    Status::NotPq,
                    "aws-ebs-default-encryption"
                ),
                (
                    "SQS queue legacy-queue encryption",
                    Status::NotPq,
                    "aws-sqs-encryption"
                ),
                (
                    "SQS queue shop-queue encryption",
                    Status::Pq,
                    "aws-sqs-encryption"
                ),
                (
                    "SNS topic legacy-topic encryption",
                    Status::NotPq,
                    "aws-sns-encryption"
                ),
                (
                    "SNS topic shop-topic encryption",
                    Status::Pq,
                    "aws-sns-encryption"
                ),
            ]
        );
        let detail = |i: usize| a.rows[i].detail.as_str();
        assert!(detail(3).contains("X25519MLKEM768") && a.rows[3].inferred());
        assert!(detail(4).contains("plain HTTP"));
        assert!(
            detail(5).contains("SecurityPolicy_TLS13_1_2_PQ_2025_09"),
            "{}",
            detail(5)
        );
        assert!(
            detail(8).starts_with("RSA-2048, expires 2027-"),
            "{}",
            detail(8)
        );
        assert!(detail(9).starts_with("EC P-256"), "{}", detail(9));
        assert!(
            detail(10).contains("SYMMETRIC_DEFAULT")
                && detail(10).contains("automatic rotation enabled"),
            "{}",
            detail(10)
        );
        assert!(
            detail(11).contains("RSA_2048")
                && detail(11).contains("classical asymmetric")
                && detail(11).contains("automatic rotation disabled"),
            "{}",
            detail(11)
        );
        assert!(detail(12).contains("SSE-S3") && a.rows[12].inferred());
        assert!(detail(13).contains("SSE-S3 (AES-256) by default"));
        assert!(
            detail(14).contains("AWS owned keys")
                && detail(15).contains("SSEType KMS")
                && detail(15).contains("KMS key")
        );
        assert!(detail(16).contains("not inspected"));
        assert!(detail(17).contains("StorageEncrypted=false"));
        assert!(detail(18).contains("StorageEncrypted=true"));
        assert!(detail(19).contains("StorageEncrypted=false"));
        assert!(detail(20).contains("StorageEncrypted=true"));
        assert!(detail(21).contains("Encrypted=false") && detail(22).contains("Encrypted=true"));
        assert!(
            detail(23).contains("AtRestEncryptionEnabled=false")
                && detail(24).contains("AtRestEncryptionEnabled=true")
        );
        assert!(detail(25).contains("Enabled=false") && detail(26).contains("Enabled=true"));
        assert!(detail(27).contains("AES-256") && detail(28).contains("KMS key"));
        assert!(detail(29).contains("Encrypted=true") && detail(30).contains("Encrypted=false"));
        assert!(detail(31).contains("Encrypted=true") && detail(32).contains("Encrypted=false"));
        assert!(detail(33).contains("Encrypted=true") && detail(34).contains("Encrypted=false"));
        assert!(detail(35).contains("enabled") && detail(36).contains("disabled"));
        assert_eq!(a.account.as_deref(), Some("123456789012"));
        assert_eq!(
            a.regions.iter().collect::<Vec<_>>(),
            ["eu-west-1", "us-east-1"]
        );
        assert!(a.names.contains("shop-alb") && a.names.contains("123456789012"));
        // HTTP listener and the gateway load balancer are left out with a note.
        assert!(
            a.notes.iter().any(|n| n.contains("shop-alb:80 (HTTP)")),
            "{:?}",
            a.notes
        );
        // Probe targets: listeners, CloudFront names, public API domains.
        let hosts: Vec<String> = a
            .targets
            .iter()
            .map(|t| format!("{}:{}", t.host, t.port))
            .collect();
        assert!(hosts.contains(&"shop-alb-1234.eu-west-1.elb.amazonaws.com:443".to_string()));
        assert!(hosts.contains(&"shop.example.com:443".to_string()));
        assert!(hosts.contains(&"d111111abcdef8.cloudfront.net:443".to_string()));
        assert!(hosts.contains(&"api.example.com:443".to_string()));
    }

    #[test]
    fn remedies() {
        let a = analyse(&data(), NOW);
        let r = remedy(&a.rows[5]).unwrap();
        let code = r.steps[0].code.as_deref().unwrap();
        assert!(
            code.contains("--domain-name api.example.com --region eu-west-1"),
            "{code}"
        );
        assert!(code.contains("SecurityPolicy_TLS13_1_2_PQ_2025_09") && code.contains("STRICT"));
        assert!(remedy(&a.rows[4]).is_some());
        assert!(remedy(&a.rows[3]).is_none() && remedy(&a.rows[6]).is_none());
        // ELB rows keep ecs's fix.
        assert!(crate::ecs::remedy(&a.rows[0]).is_some());
        // Data-at-rest/KMS rows carry their fixes.
        let kms = remedy(&a.rows[11]).unwrap();
        assert!(kms.summary.contains("66666666-7777-8888-9999-000000000000"));
        assert!(remedy(&a.rows[10]).is_none());
        assert!(remedy(&a.rows[12]).is_none() && remedy(&a.rows[13]).is_none());
        let rds = remedy(&a.rows[17]).unwrap();
        assert!(rds.summary.contains("legacy-db"));
        assert!(rds.steps[1]
            .code
            .as_deref()
            .unwrap()
            .contains("copy-db-snapshot"));
        assert!(remedy(&a.rows[14]).is_none() && remedy(&a.rows[15]).is_none());
        let cluster = remedy(&a.rows[19]).unwrap();
        assert!(cluster.summary.contains("legacy-aurora"));
        assert!(cluster.steps[1]
            .code
            .as_deref()
            .unwrap()
            .contains("restore-db-cluster-from-snapshot"));
        let redshift = remedy(&a.rows[21]).unwrap();
        assert!(redshift.steps[0]
            .code
            .as_deref()
            .unwrap()
            .contains("copy-cluster-snapshot"));
        assert!(remedy(&a.rows[22]).is_none());
        let cache = remedy(&a.rows[23]).unwrap();
        assert!(cache.steps[0]
            .code
            .as_deref()
            .unwrap()
            .contains("at-rest-encryption-enabled"));
        assert!(remedy(&a.rows[24]).is_none());
        let search = remedy(&a.rows[25]).unwrap();
        assert!(search.steps[0]
            .code
            .as_deref()
            .unwrap()
            .contains("create-domain"));
        assert!(remedy(&a.rows[26]).is_none());
        assert!(remedy(&a.rows[27]).is_none() && remedy(&a.rows[28]).is_none());
        assert!(remedy(&a.rows[29]).is_none());
        let efs = remedy(&a.rows[30]).unwrap();
        assert!(efs.steps[0]
            .code
            .as_deref()
            .unwrap()
            .contains("create-file-system"));
        assert!(remedy(&a.rows[31]).is_none());
        let vol = remedy(&a.rows[32]).unwrap();
        assert!(vol.steps[0]
            .code
            .as_deref()
            .unwrap()
            .contains("copy-snapshot"));
        let snap = remedy(&a.rows[34]).unwrap();
        assert!(snap.steps[0]
            .code
            .as_deref()
            .unwrap()
            .contains("copy-snapshot"));
        assert!(remedy(&a.rows[33]).is_none());
        let ebs = remedy(&a.rows[36]).unwrap();
        assert!(ebs.steps[0]
            .code
            .as_deref()
            .unwrap()
            .contains("--region us-east-1"));
        let sqs = remedy(&a.rows[37]).unwrap();
        assert!(sqs.steps[0]
            .code
            .as_deref()
            .unwrap()
            .contains("set-queue-attributes"));
        assert!(remedy(&a.rows[38]).is_none());
        let sns = remedy(&a.rows[39]).unwrap();
        assert!(sns.steps[0]
            .code
            .as_deref()
            .unwrap()
            .contains("set-topic-attributes"));
        assert!(remedy(&a.rows[40]).is_none());
    }

    #[test]
    fn several_regions_name_the_region() {
        let mut d = data();
        d.ingest(
            &json!({"LoadBalancers": [{"LoadBalancerArn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/shop-alb/1",
              "DNSName": "shop-alb-9.us-east-1.elb.amazonaws.com", "LoadBalancerName": "shop-alb", "Type": "application"}],
              "Listeners": [{"LoadBalancerArn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/shop-alb/1",
              "Port": 443, "Protocol": "HTTPS", "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"}]}),
            None,
        )
        .unwrap();
        let a = analyse(&d, NOW);
        assert!(a
            .rows
            .iter()
            .any(|f| f.layer == "ALB shop-alb:443 TLS policy (us-east-1)"));
        assert!(a
            .rows
            .iter()
            .any(|f| f.layer == "ALB shop-alb:443 TLS policy (eu-west-1)"));
    }

    #[test]
    fn policies_and_keys() {
        assert_eq!(apigw_pq("SecurityPolicy_TLS13_1_2_PQ_2025_09"), Some(true));
        assert_eq!(
            apigw_pq("SecurityPolicy_TLS13_1_2_FIPS_PFS_PQ_2025_09"),
            Some(true)
        );
        assert_eq!(apigw_pq("SecurityPolicy_TLS13_1_3_2025_09"), Some(false));
        assert_eq!(apigw_pq("TLS_1_2"), Some(false));
        assert_eq!(apigw_pq(""), None);
        assert_eq!(
            apigw_replacement("SecurityPolicy_TLS13_1_3_FIPS_2025_09"),
            "SecurityPolicy_TLS13_1_2_FIPS_PFS_PQ_2025_09"
        );
        assert_eq!(acm_key("RSA_2048"), ("RSA".into(), Some(2048), None));
        assert_eq!(acm_key("RSA-4096"), ("RSA".into(), Some(4096), None));
        assert_eq!(
            acm_key("EC_secp384r1"),
            ("EC".into(), Some(384), Some("P-384".into()))
        );
        assert_eq!(kms_key_assessment("SYMMETRIC_DEFAULT").0, Status::Pq);
        assert_eq!(kms_key_assessment("AES_256").0, Status::Pq);
        assert_eq!(kms_key_assessment("HMAC_256").0, Status::Pq);
        assert_eq!(kms_key_assessment("AES_128").0, Status::Partial);
        assert_eq!(kms_key_assessment("HMAC_224").0, Status::Partial);
        assert_eq!(kms_key_assessment("RSA_2048").0, Status::NotPq);
        assert_eq!(kms_key_assessment("ECC_NIST_P256").0, Status::NotPq);
        assert_eq!(kms_key_assessment("SM2").0, Status::NotPq);
        assert_eq!(kms_key_assessment("ML_DSA_65").0, Status::Pq);
        assert_eq!(kms_key_assessment("ML_KEM_768").0, Status::Pq);
        assert_eq!(kms_key_assessment("SLH_DSA_SHA2_128S").0, Status::Pq);
        assert_eq!(kms_key_assessment("").0, Status::Info);
        assert_eq!(kms_key_assessment("FUTURE_SPEC").0, Status::Info);
    }

    #[test]
    fn input_is_recognised() {
        let mut d = Data::default();
        assert!(d
            .ingest(&json!({"Certificate": {}}), None)
            .unwrap_err()
            .to_string()
            .contains("list-certificates"));
        assert!(d.ingest(&json!({"Reservations": []}), None).is_err());
        // An empty distribution list is fine.
        d.ingest(&json!({"DistributionList": {"Quantity": 0}}), None)
            .unwrap();
        assert!(d.distributions.is_empty());
        // Raw get-bucket-encryption output needs the bucket name attached.
        let e = d
            .ingest(
                &json!({"ServerSideEncryptionConfiguration": {"Rules": []}}),
                None,
            )
            .unwrap_err()
            .to_string();
        assert!(e.contains("Bucket"), "{e}");
        d.ingest(
            &json!({"Bucket": "b", "ServerSideEncryptionConfiguration": null}),
            None,
        )
        .unwrap();
        assert_eq!(d.s3_encryption.get("b"), Some(&None));
        d.ingest(&json!({"EbsEncryptionByDefault": true}), Some("eu-west-1"))
            .unwrap();
        assert_eq!(d.ebs_default, [("eu-west-1".into(), true)]);
        d.ingest(
            &json!({"QueueUrls": ["https://sqs.eu-west-1.amazonaws.com/123456789012/q"]}),
            Some("eu-west-1"),
        )
        .unwrap();
        assert_eq!(d.sqs_listed.len(), 1);
        d.ingest(
            &json!({"QueueUrl": "https://sqs.eu-west-1.amazonaws.com/123456789012/q",
                    "Attributes": {"QueueArn": "arn:aws:sqs:eu-west-1:123456789012:q",
                                   "SqsManagedSseEnabled": "true"}}),
            Some("eu-west-1"),
        )
        .unwrap();
        assert_eq!(d.sqs_queues.len(), 1);
        d.ingest(
            &json!({"Topics": [{"TopicArn": "arn:aws:sns:eu-west-1:123456789012:t"}]}),
            Some("eu-west-1"),
        )
        .unwrap();
        assert_eq!(d.sns_listed.len(), 1);
        d.ingest(
            &json!({"Attributes": {"TopicArn": "arn:aws:sns:eu-west-1:123456789012:t",
                                   "KmsMasterKeyId": "alias/aws/sns"}}),
            Some("eu-west-1"),
        )
        .unwrap();
        assert_eq!(d.sns_topics.len(), 1);
        assert!(d
            .ingest(&json!({"Attributes": {"Foo": "bar"}}), None)
            .is_err());
    }

    #[test]
    fn hosts() {
        let h = api_hosts("eu-west-1", &["eu-west-1".into(), "us-east-1".into()], true);
        assert_eq!(
            h,
            [
                "sts.eu-west-1.amazonaws.com",
                "ec2.eu-west-1.amazonaws.com",
                "s3.eu-west-1.amazonaws.com",
                "cloudfront.amazonaws.com",
                "elasticloadbalancing.eu-west-1.amazonaws.com",
                "apigateway.eu-west-1.amazonaws.com",
                "acm.eu-west-1.amazonaws.com",
                "dynamodb.eu-west-1.amazonaws.com",
                "efs.eu-west-1.amazonaws.com",
                "elasticache.eu-west-1.amazonaws.com",
                "kms.eu-west-1.amazonaws.com",
                "rds.eu-west-1.amazonaws.com",
                "redshift.eu-west-1.amazonaws.com",
                "es.eu-west-1.amazonaws.com",
                "api.ecr.eu-west-1.amazonaws.com",
                "sqs.eu-west-1.amazonaws.com",
                "sns.eu-west-1.amazonaws.com",
                "elasticloadbalancing.us-east-1.amazonaws.com",
                "apigateway.us-east-1.amazonaws.com",
                "acm.us-east-1.amazonaws.com",
                "dynamodb.us-east-1.amazonaws.com",
                "ec2.us-east-1.amazonaws.com",
                "efs.us-east-1.amazonaws.com",
                "elasticache.us-east-1.amazonaws.com",
                "kms.us-east-1.amazonaws.com",
                "rds.us-east-1.amazonaws.com",
                "redshift.us-east-1.amazonaws.com",
                "es.us-east-1.amazonaws.com",
                "api.ecr.us-east-1.amazonaws.com",
                "sqs.us-east-1.amazonaws.com",
                "sns.us-east-1.amazonaws.com",
            ]
        );
    }
}
