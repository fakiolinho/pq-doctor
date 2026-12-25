//! `cloud aws|gcp|azure` from the canned CLI output in tests/fixtures/cloud:
//! reports against the published schema, the asset and labels, the CBOM,
//! --redact, --plan, exit codes and the network gate. No cloud is called:
//! except where a fake CLI stands in for gcloud, the CLIs only run with
//! --online, which these tests never give.

use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::Value;

const SCHEMA: &str = include_str!("../docs/reference/report.schema.json");

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pq-doctor"));
    c.env("NO_COLOR", "1").env_remove("PQ_DOCTOR_NETWORK");
    c
}

fn fixtures(cloud: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/cloud")
        .join(cloud)
        .to_string_lossy()
        .into_owned()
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

fn by_check(v: &Value, check: &str) -> Vec<(String, String)> {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["check"] == check)
        .map(|f| {
            (
                f["layer"].as_str().unwrap().to_string(),
                f["status"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn aws_from_saved_output() {
    let dir = fixtures("aws");
    let v = report(&["cloud", "aws", "--from-json", &dir, "--json"]);
    assert_eq!(v["scope"], "cloud-aws");
    assert_eq!(v["asset"], "123456789012");
    assert_eq!(v["labels"]["cloud"], "aws");
    assert_eq!(v["labels"]["regions"], "eu-west-1,us-east-1");
    assert_eq!(
        by_check(&v, "aws-cloudfront"),
        [
            (
                "CloudFront E2QWRUHAPOMQZL (shop.example.com)".into(),
                "pq".into()
            ),
            (
                "CloudFront E1LEGACYALLOW (d2legacy.cloudfront.net)".into(),
                "partial".into()
            ),
        ]
    );
    assert_eq!(by_check(&v, "aws-elb-policy").len(), 3);
    assert_eq!(by_check(&v, "aws-apigw-policy").len(), 3);
    assert_eq!(by_check(&v, "cloud-cert").len(), 2);
    assert_eq!(
        by_check(&v, "aws-kms-key"),
        [
            (
                "KMS key 11111111-2222-3333-4444-555555555555".into(),
                "pq".into()
            ),
            (
                "KMS key 66666666-7777-8888-9999-000000000000".into(),
                "not_pq".into()
            ),
        ]
    );
    assert_eq!(
        by_check(&v, "aws-s3-encryption"),
        [
            ("S3 bucket shop-assets encryption".into(), "pq".into()),
            ("S3 bucket shop-legacy encryption".into(), "info".into()),
        ]
    );
    assert_eq!(
        by_check(&v, "aws-dynamodb-encryption"),
        [
            ("DynamoDB table legacy-events".into(), "pq".into()),
            ("DynamoDB table shop-orders".into(), "pq".into()),
            ("DynamoDB table uninspected-table".into(), "info".into()),
        ]
    );
    assert_eq!(
        by_check(&v, "aws-rds-encryption"),
        [
            (
                "RDS instance legacy-db storage encryption".into(),
                "not_pq".into()
            ),
            (
                "RDS instance shop-db storage encryption".into(),
                "pq".into()
            ),
        ]
    );
    assert_eq!(
        by_check(&v, "aws-rds-cluster-encryption"),
        [
            (
                "RDS cluster legacy-aurora storage encryption".into(),
                "not_pq".into()
            ),
            (
                "RDS cluster shop-aurora storage encryption".into(),
                "pq".into()
            ),
        ]
    );
    assert_eq!(
        by_check(&v, "aws-redshift-encryption"),
        [
            (
                "Redshift cluster legacy-warehouse storage encryption".into(),
                "not_pq".into()
            ),
            (
                "Redshift cluster shop-warehouse storage encryption".into(),
                "pq".into()
            ),
        ]
    );
    assert_eq!(
        by_check(&v, "aws-elasticache-encryption"),
        [
            (
                "ElastiCache replication group legacy-cache encryption".into(),
                "not_pq".into()
            ),
            (
                "ElastiCache replication group shop-cache encryption".into(),
                "pq".into()
            ),
        ]
    );
    assert_eq!(
        by_check(&v, "aws-opensearch-encryption"),
        [
            (
                "OpenSearch domain legacy-search encryption".into(),
                "not_pq".into()
            ),
            (
                "OpenSearch domain shop-search encryption".into(),
                "pq".into()
            ),
        ]
    );
    assert_eq!(
        by_check(&v, "aws-ecr-encryption"),
        [
            ("ECR repository shop-images encryption".into(), "pq".into()),
            (
                "ECR repository shop-kms-images encryption".into(),
                "pq".into()
            ),
        ]
    );
    assert_eq!(
        by_check(&v, "aws-efs-encryption"),
        [
            (
                "EFS file system fs-0123456789abcdef0 encryption".into(),
                "pq".into()
            ),
            (
                "EFS file system fs-0fedcba9876543210 encryption".into(),
                "not_pq".into()
            ),
        ]
    );
    assert_eq!(
        by_check(&v, "aws-ebs-volume-encryption"),
        [
            (
                "EBS volume vol-0123456789abcdef0 encryption".into(),
                "pq".into()
            ),
            (
                "EBS volume vol-0fedcba9876543210 encryption".into(),
                "not_pq".into()
            ),
        ]
    );
    assert_eq!(
        by_check(&v, "aws-ebs-snapshot-encryption"),
        [
            (
                "EBS snapshot snap-0123456789abcdef0 encryption".into(),
                "pq".into()
            ),
            (
                "EBS snapshot snap-0fedcba9876543210 encryption".into(),
                "not_pq".into()
            ),
        ]
    );
    assert!(!v["findings"].as_array().unwrap().iter().any(|f| f["layer"]
        .as_str()
        .unwrap()
        .contains("snap-ffffffffffffffff")));
    assert_eq!(
        by_check(&v, "aws-ebs-default-encryption"),
        [
            ("EBS default encryption (eu-west-1)".into(), "pq".into()),
            ("EBS default encryption (us-east-1)".into(), "not_pq".into()),
        ]
    );
    assert_eq!(
        by_check(&v, "aws-sqs-encryption"),
        [
            ("SQS queue legacy-queue encryption".into(), "not_pq".into()),
            ("SQS queue shop-queue encryption".into(), "pq".into()),
        ]
    );
    assert_eq!(
        by_check(&v, "aws-sns-encryption"),
        [
            ("SNS topic legacy-topic encryption".into(), "not_pq".into()),
            ("SNS topic shop-topic encryption".into(), "pq".into()),
        ]
    );
    let cert = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "cloud-cert")
        .unwrap();
    assert_eq!(cert["evidence"]["protocol"], "x509");
    assert_eq!(cert["evidence"]["cloud_cert"]["key_algorithm"], "RSA");
    assert_eq!(cert["evidence"]["cloud_cert"]["key_size"], 2048);
    // The non-PQ rows carry their fix.
    let api = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["layer"] == "API Gateway domain api.example.com")
        .unwrap();
    assert!(api["fix"]["steps"][0]["code"]
        .as_str()
        .unwrap()
        .contains("update-domain-name"));
    let rds = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["layer"] == "RDS instance legacy-db storage encryption")
        .unwrap();
    assert!(rds["fix"]["steps"][1]["code"]
        .as_str()
        .unwrap()
        .contains("copy-db-snapshot"));
    let cluster = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["layer"] == "RDS cluster legacy-aurora storage encryption")
        .unwrap();
    assert!(cluster["fix"]["steps"][1]["code"]
        .as_str()
        .unwrap()
        .contains("restore-db-cluster-from-snapshot"));
    let ebs = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["layer"] == "EBS default encryption (us-east-1)")
        .unwrap();
    assert!(ebs["fix"]["steps"][0]["code"]
        .as_str()
        .unwrap()
        .contains("--region us-east-1"));
    // Nothing was contacted: verdicts need no connection.
    assert!(v.get("contacted").is_none());
    // --asset and --asset-label still win.
    let v = report(&[
        "cloud",
        "aws",
        "--from-json",
        &dir,
        "--json",
        "--asset",
        "prod",
        "--asset-label",
        "cloud=amazon",
    ]);
    assert_eq!(v["asset"], "prod");
    assert_eq!(v["labels"]["cloud"], "amazon");
    assert_eq!(v["labels"]["regions"], "eu-west-1,us-east-1");
}

#[test]
fn gcp_and_azure_from_saved_output() {
    let v = report(&["cloud", "gcp", "--from-json", &fixtures("gcp"), "--json"]);
    assert_eq!(v["scope"], "cloud-gcp");
    assert_eq!(v["asset"], "shop-prod-4821");
    assert_eq!(v["labels"]["cloud"], "gcp");
    assert_eq!(
        by_check(&v, "gcp-ssl-policy"),
        [
            (
                "HTTPS proxy api-proxy (europe-west1) TLS policy".into(),
                "pq".into()
            ),
            ("SSL proxy mqtt-proxy TLS policy".into(), "not_pq".into()),
            ("HTTPS proxy shop-proxy TLS policy".into(), "pq".into()),
        ]
    );
    assert_eq!(
        by_check(&v, "gcp-bucket-encryption"),
        [
            ("Cloud Storage bucket shop-assets".into(), "pq".into()),
            ("Cloud Storage bucket shop-cmek".into(), "pq".into()),
        ]
    );
    assert_eq!(
        by_check(&v, "gcp-disk-encryption"),
        [
            ("Compute Engine disk shop-cmek".into(), "pq".into()),
            ("Compute Engine disk shop-data".into(), "pq".into()),
        ]
    );
    assert_eq!(
        by_check(&v, "gcp-kms-key"),
        [
            ("Cloud KMS key data-key".into(), "pq".into()),
            ("Cloud KMS key pq-key".into(), "pq".into()),
            ("Cloud KMS key signing-key".into(), "not_pq".into()),
        ]
    );
    assert_eq!(
        by_check(&v, "gcp-cloudsql-encryption"),
        [
            ("Cloud SQL instance shop-sql".into(), "pq".into()),
            ("Cloud SQL instance shop-sql-gmek".into(), "pq".into()),
        ]
    );
    assert_eq!(
        by_check(&v, "gcp-bigquery-encryption"),
        [
            ("BigQuery dataset shop_analytics".into(), "pq".into()),
            ("BigQuery dataset shop_cmek".into(), "pq".into()),
        ]
    );
    assert_eq!(
        by_check(&v, "gcp-spanner-encryption"),
        [
            ("Cloud Spanner instance shop-spanner".into(), "pq".into()),
            (
                "Cloud Spanner instance shop-spanner-cmek".into(),
                "pq".into()
            ),
        ]
    );
    assert_eq!(
        by_check(&v, "gcp-filestore-encryption"),
        [
            ("Filestore instance shop-filestore".into(), "pq".into()),
            ("Filestore instance shop-filestore-cmek".into(), "pq".into()),
        ]
    );
    assert_eq!(
        by_check(&v, "gcp-bigtable-encryption"),
        [
            ("Bigtable instance shop-bigtable".into(), "pq".into()),
            ("Bigtable instance shop-bigtable-cmek".into(), "pq".into()),
        ]
    );
    assert_eq!(
        by_check(&v, "gcp-firestore-encryption"),
        [
            ("Firestore database (default)".into(), "pq".into()),
            ("Firestore database shop-cmek".into(), "pq".into()),
        ]
    );
    assert_eq!(
        by_check(&v, "gcp-snapshot-encryption"),
        [
            ("Compute Engine snapshot shop-cmek".into(), "pq".into()),
            ("Compute Engine snapshot shop-plain".into(), "pq".into()),
        ]
    );
    assert_eq!(
        by_check(&v, "gcp-alloydb-encryption"),
        [
            ("AlloyDB cluster shop-alloydb".into(), "pq".into()),
            ("AlloyDB cluster shop-alloydb-cmek".into(), "pq".into()),
        ]
    );
    let v = report(&[
        "cloud",
        "azure",
        "--from-json",
        &fixtures("azure"),
        "--json",
    ]);
    assert_eq!(v["scope"], "cloud-azure");
    assert_eq!(v["asset"], "00000000-1111-2222-3333-444444444444");
    assert_eq!(by_check(&v, "azure-afd-tls").len(), 4);
    assert_eq!(by_check(&v, "azure-appgw-policy").len(), 3);
    assert_eq!(by_check(&v, "azure-appservice-tls").len(), 3);
    assert_eq!(by_check(&v, "cloud-cert").len(), 1);
    assert_eq!(
        by_check(&v, "azure-keyvault-key"),
        [
            ("Key Vault key shop-aes".into(), "info".into()),
            ("Key Vault key shop-rsa".into(), "not_pq".into()),
        ]
    );
    assert_eq!(
        by_check(&v, "azure-storage-encryption"),
        [
            (
                "Storage account shopkvstorage encryption".into(),
                "info".into()
            ),
            ("Storage account shopstorage encryption".into(), "pq".into()),
        ]
    );
    assert_eq!(
        by_check(&v, "azure-disk-encryption"),
        [
            ("Managed disk shop-data encryption".into(), "pq".into()),
            ("Managed disk shop-keys encryption".into(), "info".into()),
        ]
    );
    assert_eq!(
        by_check(&v, "azure-sql-encryption"),
        [
            (
                "SQL database shop-sql/legacy-sql-db encryption".into(),
                "not_pq".into()
            ),
            (
                "SQL database shop-sql/shop-db encryption".into(),
                "pq".into()
            ),
        ]
    );
    assert_eq!(
        by_check(&v, "azure-cosmosdb-encryption"),
        [
            (
                "Cosmos DB account shop-cosmos encryption".into(),
                "pq".into()
            ),
            (
                "Cosmos DB account shop-cosmos-cmk encryption".into(),
                "info".into()
            ),
        ]
    );
    assert_eq!(
        by_check(&v, "azure-postgres-encryption"),
        [
            (
                "PostgreSQL flexible server shop-pg encryption".into(),
                "pq".into()
            ),
            (
                "PostgreSQL flexible server shop-pg-cmk encryption".into(),
                "info".into()
            ),
        ]
    );
    assert_eq!(
        by_check(&v, "azure-mysql-encryption"),
        [
            (
                "MySQL flexible server shop-mysql encryption".into(),
                "pq".into()
            ),
            (
                "MySQL flexible server shop-mysql-cmk encryption".into(),
                "info".into()
            ),
        ]
    );
    assert_eq!(
        by_check(&v, "azure-redis-encryption"),
        [
            (
                "Redis cache legacy-redis encryption".into(),
                "not_pq".into()
            ),
            ("Redis cache shop-redis encryption".into(), "pq".into()),
        ]
    );
    assert_eq!(
        by_check(&v, "azure-servicebus-encryption"),
        [
            (
                "Service Bus namespace shop-bus encryption".into(),
                "pq".into()
            ),
            (
                "Service Bus namespace shop-bus-cmk encryption".into(),
                "info".into()
            ),
        ]
    );
    assert_eq!(
        by_check(&v, "azure-acr-encryption"),
        [
            ("Container registry shopacr encryption".into(), "pq".into()),
            (
                "Container registry shopacr-cmk encryption".into(),
                "info".into()
            ),
        ]
    );
    // One file works as well as a directory.
    let one = format!("{}/afd-custom-domain-list.shop-fd.json", fixtures("azure"));
    let v = report(&["cloud", "azure", "--from-json", &one, "--json"]);
    assert_eq!(by_check(&v, "azure-afd-tls").len(), 3);
}

#[test]
fn cbom_lists_the_certificates() {
    for (cloud, n) in [("aws", 2), ("gcp", 2), ("azure", 1)] {
        let o = run(&["cloud", cloud, "--from-json", &fixtures(cloud), "--cbom"]);
        assert_eq!(o.status.code(), Some(0));
        let bom: Value = serde_json::from_slice(&o.stdout).unwrap();
        let certs = bom["components"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["cryptoProperties"]["assetType"] == "certificate")
            .count();
        assert_eq!(certs, n, "{cloud}");
        assert_eq!(
            bom["metadata"]["properties"][0]["value"],
            format!("cloud-{cloud}")
        );
    }
}

#[test]
fn redact_hides_accounts_and_names() {
    for (cloud, leaks) in [
        (
            "aws",
            &[
                "123456789012",
                "shop-alb",
                "shop.example.com",
                "api.example.com",
                "shop-assets",
                "shop-legacy",
                "legacy-db",
                "shop-db",
                "legacy-aurora",
                "shop-aurora",
                "legacy-warehouse",
                "shop-warehouse",
                "legacy-cache",
                "shop-cache",
                "snap-0123456789abcdef0",
                "snap-0fedcba9876543210",
                "legacy-search",
                "shop-search",
                "shop-images",
                "shop-kms-images",
                "legacy-events",
                "shop-orders",
                "uninspected-table",
                "11111111-2222-3333-4444-555555555555",
                "66666666-7777-8888-9999-000000000000",
                "fs-0123456789abcdef0",
                "fs-0fedcba9876543210",
                "shop-shared",
                "legacy-shared",
                "vol-0123456789abcdef0",
                "vol-0fedcba9876543210",
                "legacy-data",
                "shop-queue",
                "legacy-queue",
                "shop-topic",
                "legacy-topic",
            ][..],
        ),
        (
            "gcp",
            &[
                "shop-prod-4821",
                "shop-proxy",
                "legacy-compat",
                "34.120.10.20",
                "shop-assets",
                "shop-cmek",
                "shop-data",
                "bucket-key",
                "disk-key",
                "data-key",
                "pq-key",
                "signing-key",
                "sql-key",
                "shop-sql",
                "shop-sql-gmek",
                "shop_analytics",
                "shop_cmek",
                "bq-key",
                "shop-spanner",
                "shop-spanner-cmek",
                "spanner-key",
                "shop-filestore",
                "shop-filestore-cmek",
                "filestore-key",
                "shop-bigtable",
                "shop-bigtable-cmek",
                "bigtable-key",
                "shop-cmek",
                "firestore-key",
                "snapshot-key",
                "alloydb-key",
                "shop-plain",
                "shop-alloydb",
            ][..],
        ),
        (
            "azure",
            &[
                "00000000-1111-2222-3333-444444444444",
                "shop-rg",
                "shop-agw",
                "shop-kv",
                "legacy-cdn",
                "shop-web",
                "shop-storage",
                "shopkvstorage",
                "shopstorage",
                "shop-rsa",
                "shop-aes",
                "shop-data",
                "shop-keys",
                "shop-sql",
                "shop-db",
                "legacy-sql-db",
                "cosmos-key",
                "shop-cosmos",
                "shop-cosmos-cmk",
                "shop-pg",
                "shop-pg-cmk",
                "pg-key",
                "shop-mysql",
                "shop-mysql-cmk",
                "mysql-key",
                "shopacr",
                "shopacr-cmk",
                "acr-key",
                "legacy-redis",
                "shop-redis",
                "shop-bus",
                "servicebus-key",
            ][..],
        ),
    ] {
        for format in ["--json", "--cbom"] {
            let o = run(&[
                "cloud",
                cloud,
                "--from-json",
                &fixtures(cloud),
                format,
                "--redact-key",
                "k",
                "--fix",
            ]);
            assert_eq!(o.status.code(), Some(0), "{cloud}");
            let out = String::from_utf8_lossy(&o.stdout);
            for leak in leaks {
                assert!(!out.contains(leak), "{cloud} {format}: {leak} in {out}");
            }
        }
    }
}

#[test]
fn exit_codes() {
    let dir = fixtures("aws");
    let o = run(&["cloud", "aws", "--from-json", &dir, "--strict"]);
    assert_eq!(o.status.code(), Some(2));
    let o = run(&["cloud", "aws", "--from-json", &dir, "--min-coverage", "50"]);
    assert_eq!(o.status.code(), Some(0));
    let o = run(&["cloud", "aws", "--from-json", &dir, "--min-coverage", "90"]);
    assert_eq!(o.status.code(), Some(2));
    // Only certificates: nothing to judge.
    let certs = format!("{dir}/acm-list-certificates.json");
    let o = run(&["cloud", "aws", "--from-json", &certs, "--strict"]);
    assert_eq!(o.status.code(), Some(3));
    // Not the right cloud's output.
    let o = run(&["cloud", "gcp", "--from-json", &dir]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("not gcloud JSON"));
    // Flags of another cloud.
    let o = run(&["cloud", "gcp", "--region", "eu-west-1", "--plan"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("--region is for `cloud aws`"));
}

#[test]
fn the_cli_needs_online_and_no_air_gap() {
    for (cloud, cli) in [("aws", "aws"), ("gcp", "gcloud"), ("azure", "az")] {
        let mut args = vec!["cloud", cloud];
        match cloud {
            "aws" => args.extend(["--region", "eu-west-1"]),
            "gcp" => args.extend(["--project", "p-1"]),
            _ => {}
        }
        let o = run(&args);
        assert_eq!(o.status.code(), Some(1), "{cloud}");
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(
            err.contains("add --online") && err.contains(&format!("the {cli} CLI")),
            "{err}"
        );
        assert!(
            err.contains("Contacted: nothing outside this machine"),
            "{err}"
        );
        let o = bin()
            .env("PQ_DOCTOR_NETWORK", "off")
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&o.stderr).contains(&format!("refusing to run the {cli} CLI"))
        );
        // --online under air-gap stops before anything runs.
        let o = bin()
            .env("PQ_DOCTOR_NETWORK", "off")
            .args(&args)
            .arg("--online")
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(1));
    }
    // Saved output needs no network, air-gapped included; probing it does.
    let dir = fixtures("aws");
    let o = bin()
        .env("PQ_DOCTOR_NETWORK", "off")
        .args(["cloud", "aws", "--from-json", &dir])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0));
    let o = bin()
        .env("PQ_DOCTOR_NETWORK", "off")
        .args(["cloud", "aws", "--from-json", &dir, "--probe"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("(cloud --probe)"));
}

#[test]
fn plans() {
    let o = run(&[
        "cloud",
        "aws",
        "--region",
        "eu-west-1",
        "--region",
        "us-east-1",
        "--plan",
    ]);
    assert_eq!(o.status.code(), Some(0));
    let plan = String::from_utf8_lossy(&o.stdout);
    for want in [
        "REFUSED (needs --online): aws sts get-caller-identity (--region eu-west-1)",
        "in eu-west-1, us-east-1: aws elbv2 describe-load-balancers",
        "aws rds describe-db-instances, describe-db-clusters",
        "aws dynamodb list-tables and per table describe-table",
        "aws redshift describe-clusters",
        "aws elasticache describe-replication-groups",
        "aws opensearch list-domain-names and per domain describe-domains",
        "aws ecr describe-repositories",
        "aws efs describe-file-systems",
        "aws ec2 describe-volumes, describe-snapshots --owner-ids self",
        "aws kms list-keys and per key describe-key and get-key-rotation-status",
        "aws s3api list-buckets and per bucket aws s3api get-bucket-encryption",
        "acm.us-east-1.amazonaws.com:443/tcp",
        "efs.us-east-1.amazonaws.com:443/tcp",
        "dynamodb.us-east-1.amazonaws.com:443/tcp",
        "elasticache.us-east-1.amazonaws.com:443/tcp",
        "kms.us-east-1.amazonaws.com:443/tcp",
        "rds.us-east-1.amazonaws.com:443/tcp",
        "redshift.us-east-1.amazonaws.com:443/tcp",
        "es.us-east-1.amazonaws.com:443/tcp",
        "api.ecr.us-east-1.amazonaws.com:443/tcp",
        "cloudfront:ListDistributions",
        "s3:GetEncryptionConfiguration",
        "elasticfilesystem:DescribeFileSystems",
        "ec2:DescribeVolumes",
        "rds:DescribeDBClusters",
        "dynamodb:ListTables",
        "dynamodb:DescribeTable",
        "redshift:DescribeClusters",
        "elasticache:DescribeReplicationGroups",
        "es:ListDomainNames",
        "es:DescribeDomains",
        "ecr:DescribeRepositories",
        "ec2:DescribeSnapshots",
        "aws sqs list-queues and per queue get-queue-attributes",
        "aws sns list-topics and per topic get-topic-attributes",
        "sqs.us-east-1.amazonaws.com:443/tcp",
        "sns.us-east-1.amazonaws.com:443/tcp",
        "sqs:ListQueues",
        "sqs:GetQueueAttributes",
        "sns:ListTopics",
        "sns:GetTopicAttributes",
    ] {
        assert!(plan.contains(want), "{want} not in {plan}");
    }
    let o = run(&[
        "cloud",
        "gcp",
        "--project",
        "p-1",
        "--plan",
        "--online",
        "--json",
    ]);
    let p: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(p["command"], "cloud gcp");
    assert!(p["runs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "gcloud compute ssl-policies list --project=p-1 --format=json"));
    assert!(p["runs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "gcloud storage buckets list --project=p-1 --format=json"));
    assert!(p["runs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "gcloud compute disks list --project=p-1 --format=json"));
    assert!(p["runs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "gcloud sql instances list --project=p-1 --format=json"));
    assert!(p["runs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "gcloud bigquery datasets list --project=p-1 --format=json"));
    assert!(p["runs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "gcloud spanner instances list --project=p-1 --format=json"));
    assert!(p["runs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "gcloud filestore instances list --project=p-1 --format=json"));
    assert!(p["runs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "gcloud bigtable instances list --project=p-1 --format=json"));
    assert!(p["runs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "gcloud firestore databases list --project=p-1 --format=json"));
    assert!(p["runs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "gcloud compute snapshots list --project=p-1 --format=json"));
    assert!(p["runs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "gcloud alloydb clusters list --project=p-1 --format=json"));
    for want in [
        "gcloud kms locations list --project=p-1 --format=json",
        "gcloud kms keyrings list --location=<location> --project=p-1 --format=json",
        "gcloud kms keys list --location=<location> --keyring=<keyring> --project=p-1 --format=json",
    ] {
        assert!(p["runs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == want), "{want} not in {p:?}");
    }
    assert!(p["outbound"].as_array().unwrap().iter().any(|h| h
        .as_str()
        .unwrap()
        .contains("cloudkms.googleapis.com:443/tcp")));
    assert!(p["outbound"].as_array().unwrap().iter().any(|h| h
        .as_str()
        .unwrap()
        .contains("bigquery.googleapis.com:443/tcp")));
    assert!(p["outbound"].as_array().unwrap().iter().any(|h| h
        .as_str()
        .unwrap()
        .contains("spanner.googleapis.com:443/tcp")));
    assert!(p["outbound"]
        .as_array()
        .unwrap()
        .iter()
        .any(|h| h.as_str().unwrap().contains("file.googleapis.com:443/tcp")));
    assert!(p["outbound"].as_array().unwrap().iter().any(|h| h
        .as_str()
        .unwrap()
        .contains("bigtableadmin.googleapis.com:443/tcp")));
    assert!(p["outbound"].as_array().unwrap().iter().any(|h| h
        .as_str()
        .unwrap()
        .contains("firestore.googleapis.com:443/tcp")));
    assert!(p["outbound"].as_array().unwrap().iter().any(|h| h
        .as_str()
        .unwrap()
        .contains("alloydb.googleapis.com:443/tcp")));
    assert!(p["privileges"].as_array().unwrap().iter().any(|h| h
        .as_str()
        .unwrap()
        .contains("roles/cloudkms.viewer")
        && h.as_str()
            .unwrap()
            .contains("roles/bigquery.metadataViewer")
        && h.as_str().unwrap().contains("roles/spanner.viewer")
        && h.as_str().unwrap().contains("roles/file.viewer")
        && h.as_str().unwrap().contains("roles/bigtable.viewer")
        && h.as_str().unwrap().contains("roles/datastore.viewer")
        && h.as_str().unwrap().contains("roles/alloydb.viewer")));
    // From files with --probe: the endpoints it would contact.
    let o = run(&[
        "cloud",
        "azure",
        "--from-json",
        &fixtures("azure"),
        "--probe",
        "--plan",
    ]);
    let plan = String::from_utf8_lossy(&o.stdout);
    assert!(
        plan.contains("shop-fd-ep-abc123.z01.azurefd.net:443"),
        "{plan}"
    );
    assert!(plan.contains("Runs\n  - nothing"), "{plan}");
    let o = run(&["cloud", "azure", "--plan", "--online"]);
    assert_eq!(o.status.code(), Some(0));
    let plan = String::from_utf8_lossy(&o.stdout);
    for want in [
        "az storage account list",
        "az disk list",
        "az cosmosdb list",
        "az acr list",
        "az redis list",
        "az servicebus namespace list",
        "az postgres flexible-server list",
        "az mysql flexible-server list",
        "az sql server list",
        "az sql db tde show",
        "az keyvault key list",
        "az keyvault key show",
        "az keyvault key rotation-policy show",
        "Key Vault Reader",
    ] {
        assert!(plan.contains(want), "{want} not in {plan}");
    }
}

#[cfg(unix)]
#[test]
fn gcp_live_kms_enumeration_uses_locations_keyrings_and_keys() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("pq-doctor-gcp-kms-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let gcloud = dir.join("gcloud");
    std::fs::write(
        &gcloud,
        r#"#!/bin/sh
echo "$*" >> "$GCLOUD_LOG"
case "$*" in
  "kms locations list"*)
    echo '[{"name":"projects/p-1/locations/europe-west1","locationId":"europe-west1"},{"name":"projects/p-1/locations/global"}]'
    ;;
  "kms keyrings list"*"--location=europe-west1"*)
    echo '[{"name":"projects/p-1/locations/europe-west1/keyRings/shop"}]'
    ;;
  "kms keys list"*"--location=europe-west1 --keyring=shop"*)
    echo '[{"name":"projects/p-1/locations/europe-west1/keyRings/shop/cryptoKeys/data-key","purpose":"ENCRYPT_DECRYPT","versionTemplate":{"algorithm":"GOOGLE_SYMMETRIC_ENCRYPTION"}},{"name":"projects/p-1/locations/europe-west1/keyRings/shop/cryptoKeys/sign-key","purpose":"ASYMMETRIC_SIGN","versionTemplate":{"algorithm":"RSA_SIGN_PKCS1_2048_SHA256"}}]'
    ;;
  "compute snapshots list"*)
    echo '[{"kind":"compute#snapshot","name":"shop-snap","selfLink":"https://www.googleapis.com/compute/v1/projects/p-1/global/snapshots/shop-snap","snapshotEncryptionKey":{"kmsKeyName":"projects/p-1/locations/europe-west1/keyRings/shop/cryptoKeys/snap-key"}}]'
    ;;
  "alloydb clusters list"*)
    echo '[{"name":"projects/p-1/locations/europe-west1/clusters/shop-alloydb","databaseVersion":"POSTGRES_16","state":"READY"}]'
    ;;
  *)
    echo '[]'
    ;;
esac
"#,
    )
    .unwrap();
    std::fs::set_permissions(&gcloud, std::fs::Permissions::from_mode(0o755)).unwrap();
    let log = dir.join("calls.log");
    let out = bin()
        .env("PATH", &dir)
        .env("GCLOUD_LOG", &log)
        .args(["cloud", "gcp", "--online", "--project", "p-1", "--json"])
        .output()
        .unwrap();
    assert!(
        matches!(out.status.code(), Some(0 | 2)),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["scope"], "cloud-gcp");
    assert_eq!(
        by_check(&v, "gcp-kms-key"),
        [
            ("Cloud KMS key data-key".into(), "pq".into()),
            ("Cloud KMS key sign-key".into(), "not_pq".into()),
        ]
    );
    assert_eq!(
        by_check(&v, "gcp-snapshot-encryption"),
        [("Compute Engine snapshot shop-snap".into(), "pq".into())]
    );
    assert_eq!(
        by_check(&v, "gcp-alloydb-encryption"),
        [("AlloyDB cluster shop-alloydb".into(), "pq".into())]
    );
    let calls = std::fs::read_to_string(&log).unwrap();
    assert!(
        calls.contains("kms locations list --project=p-1 --format=json"),
        "{calls}"
    );
    assert!(
        calls.contains("kms keyrings list --location=global --project=p-1 --format=json"),
        "{calls}"
    );
    assert!(
        calls.contains(
            "kms keys list --location=europe-west1 --keyring=shop --project=p-1 --format=json"
        ),
        "{calls}"
    );
    assert!(
        calls.contains("bigquery datasets list --project=p-1 --format=json"),
        "{calls}"
    );
    assert!(
        calls.contains("spanner instances list --project=p-1 --format=json"),
        "{calls}"
    );
    assert!(
        calls.contains("filestore instances list --project=p-1 --format=json"),
        "{calls}"
    );
    assert!(
        calls.contains("bigtable instances list --project=p-1 --format=json"),
        "{calls}"
    );
    assert!(
        calls.contains("firestore databases list --project=p-1 --format=json"),
        "{calls}"
    );
    assert!(
        calls.contains("compute snapshots list --project=p-1 --format=json"),
        "{calls}"
    );
    assert!(
        calls.contains("alloydb clusters list --project=p-1 --format=json"),
        "{calls}"
    );
    assert!(v["contacted"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["host"] == "cloudkms.googleapis.com"));
    assert!(v["contacted"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["host"] == "alloydb.googleapis.com"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn aws_live_fetch_includes_dynamodb_and_rds_clusters() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("pq-doctor-aws-live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let aws = dir.join("aws");
    std::fs::write(
        &aws,
        r#"#!/bin/sh
echo "$*" >> "$AWS_LOG"
case "$*" in
  "sts get-caller-identity"*)
    echo '{"Account":"123456789012","Arn":"arn:aws:iam::123456789012:user/test"}'
    ;;
  "s3api list-buckets"*)
    echo '{"Buckets":[]}'
    ;;
  "rds describe-db-clusters"*)
    echo '{"DBClusters":[{"DBClusterIdentifier":"shop-aurora","DBClusterArn":"arn:aws:rds:eu-west-1:123456789012:cluster:shop-aurora","Engine":"aurora-postgresql","StorageEncrypted":true,"KmsKeyId":"arn:aws:kms:eu-west-1:123456789012:key/abc"}]}'
    ;;
  "dynamodb list-tables"*)
    echo '{"TableNames":["shop-orders"]}'
    ;;
  "dynamodb describe-table"*)
    echo '{"Table":{"TableName":"shop-orders","TableArn":"arn:aws:dynamodb:eu-west-1:123456789012:table/shop-orders","SSEDescription":{"Status":"ENABLED","SSEType":"KMS","KMSMasterKeyArn":"arn:aws:kms:eu-west-1:123456789012:key/abc"}}}'
    ;;
  "redshift describe-clusters"*)
    echo '{"Clusters":[{"ClusterIdentifier":"shop-warehouse","Encrypted":true,"KmsKeyId":"arn:aws:kms:eu-west-1:123456789012:key/abc"}]}'
    ;;
  "elasticache describe-replication-groups"*)
    echo '{"ReplicationGroups":[{"ReplicationGroupId":"shop-cache","AtRestEncryptionEnabled":true,"KmsKeyId":"arn:aws:kms:eu-west-1:123456789012:key/abc"}]}'
    ;;
  "opensearch list-domain-names"*)
    echo '{"DomainNames":[{"DomainName":"shop-search","EngineType":"OpenSearch"}]}'
    ;;
  "opensearch describe-domains"*)
    echo '{"DomainStatusList":[{"DomainName":"shop-search","ARN":"arn:aws:es:eu-west-1:123456789012:domain/shop-search","EncryptionAtRestOptions":{"Enabled":true,"KmsKeyId":"arn:aws:kms:eu-west-1:123456789012:key/abc"}}]}'
    ;;
  "ecr describe-repositories"*)
    echo '{"repositories":[{"repositoryName":"shop-images","repositoryArn":"arn:aws:ecr:eu-west-1:123456789012:repository/shop-images","encryptionConfiguration":{"encryptionType":"AES256"}}]}'
    ;;
  "ec2 describe-snapshots"*)
    echo '{"Snapshots":[{"SnapshotId":"snap-0123456789abcdef0","Encrypted":true,"KmsKeyId":"arn:aws:kms:eu-west-1:123456789012:key/abc"}]}'
    ;;
  "sqs list-queues"*)
    echo '{"QueueUrls":["https://sqs.eu-west-1.amazonaws.com/123456789012/shop-queue"]}'
    ;;
  "sqs get-queue-attributes"*)
    echo '{"Attributes":{"QueueArn":"arn:aws:sqs:eu-west-1:123456789012:shop-queue","SqsManagedSseEnabled":"true","KmsMasterKeyId":"arn:aws:kms:eu-west-1:123456789012:key/abc"}}'
    ;;
  "sns list-topics"*)
    echo '{"Topics":[{"TopicArn":"arn:aws:sns:eu-west-1:123456789012:shop-topic"}]}'
    ;;
  "sns get-topic-attributes"*)
    echo '{"Attributes":{"TopicArn":"arn:aws:sns:eu-west-1:123456789012:shop-topic","KmsMasterKeyId":"alias/aws/sns"}}'
    ;;
  *)
    echo '{}'
    ;;
esac
"#,
    )
    .unwrap();
    std::fs::set_permissions(&aws, std::fs::Permissions::from_mode(0o755)).unwrap();
    let log = dir.join("calls.log");
    let out = bin()
        .env("PATH", &dir)
        .env("AWS_LOG", &log)
        .args([
            "cloud",
            "aws",
            "--online",
            "--region",
            "eu-west-1",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        matches!(out.status.code(), Some(0 | 2)),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        by_check(&v, "aws-dynamodb-encryption"),
        [("DynamoDB table shop-orders".into(), "pq".into())]
    );
    assert_eq!(
        by_check(&v, "aws-rds-cluster-encryption"),
        [(
            "RDS cluster shop-aurora storage encryption".into(),
            "pq".into()
        )]
    );
    assert_eq!(
        by_check(&v, "aws-redshift-encryption"),
        [(
            "Redshift cluster shop-warehouse storage encryption".into(),
            "pq".into()
        )]
    );
    assert_eq!(
        by_check(&v, "aws-elasticache-encryption"),
        [(
            "ElastiCache replication group shop-cache encryption".into(),
            "pq".into()
        )]
    );
    assert_eq!(
        by_check(&v, "aws-ebs-snapshot-encryption"),
        [(
            "EBS snapshot snap-0123456789abcdef0 encryption".into(),
            "pq".into()
        )]
    );
    assert_eq!(
        by_check(&v, "aws-opensearch-encryption"),
        [(
            "OpenSearch domain shop-search encryption".into(),
            "pq".into()
        )]
    );
    assert_eq!(
        by_check(&v, "aws-ecr-encryption"),
        [("ECR repository shop-images encryption".into(), "pq".into())]
    );
    assert_eq!(
        by_check(&v, "aws-sqs-encryption"),
        [("SQS queue shop-queue encryption".into(), "pq".into())]
    );
    assert_eq!(
        by_check(&v, "aws-sns-encryption"),
        [("SNS topic shop-topic encryption".into(), "pq".into())]
    );
    let calls = std::fs::read_to_string(&log).unwrap();
    assert!(
        calls.contains("dynamodb list-tables --region eu-west-1 --output json"),
        "{calls}"
    );
    assert!(
        calls.contains(
            "dynamodb describe-table --table-name shop-orders --region eu-west-1 --output json"
        ),
        "{calls}"
    );
    assert!(
        calls.contains("rds describe-db-clusters --region eu-west-1 --output json"),
        "{calls}"
    );
    assert!(
        calls.contains("redshift describe-clusters --region eu-west-1 --output json"),
        "{calls}"
    );
    assert!(
        calls.contains("elasticache describe-replication-groups --region eu-west-1 --output json"),
        "{calls}"
    );
    assert!(
        calls.contains("ec2 describe-snapshots --owner-ids self --region eu-west-1 --output json"),
        "{calls}"
    );
    assert!(
        calls.contains("opensearch list-domain-names --region eu-west-1 --output json"),
        "{calls}"
    );
    assert!(
        calls.contains(
            "opensearch describe-domains --domain-names shop-search --region eu-west-1 --output json"
        ),
        "{calls}"
    );
    assert!(
        calls.contains("ecr describe-repositories --region eu-west-1 --output json"),
        "{calls}"
    );
    assert!(
        calls.contains("sqs list-queues --region eu-west-1 --output json"),
        "{calls}"
    );
    assert!(
        calls.contains(
            "sqs get-queue-attributes --queue-url https://sqs.eu-west-1.amazonaws.com/123456789012/shop-queue --attribute-names All --region eu-west-1 --output json"
        ),
        "{calls}"
    );
    assert!(
        calls.contains("sns list-topics --region eu-west-1 --output json"),
        "{calls}"
    );
    assert!(
        calls.contains(
            "sns get-topic-attributes --topic-arn arn:aws:sns:eu-west-1:123456789012:shop-topic --region eu-west-1 --output json"
        ),
        "{calls}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn azure_live_fetch_includes_sql_tde_and_cosmosdb() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("pq-doctor-az-live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let az = dir.join("az");
    std::fs::write(
        &az,
        r#"#!/bin/sh
echo "$*" >> "$AZ_LOG"
case "$*" in
  "account show"*)
    echo '{"id":"00000000-1111-2222-3333-444444444444","tenantId":"t","environmentName":"AzureCloud"}'
    ;;
  "sql server list"*)
    echo '[{"id":"/subscriptions/00000000-1111-2222-3333-444444444444/resourceGroups/shop-rg/providers/Microsoft.Sql/servers/shop-sql","name":"shop-sql","type":"Microsoft.Sql/servers"}]'
    ;;
  "sql db list"*)
    echo '[{"id":"/subscriptions/00000000-1111-2222-3333-444444444444/resourceGroups/shop-rg/providers/Microsoft.Sql/servers/shop-sql/databases/shop-db","name":"shop-db","type":"Microsoft.Sql/servers/databases"},{"id":"/subscriptions/00000000-1111-2222-3333-444444444444/resourceGroups/shop-rg/providers/Microsoft.Sql/servers/shop-sql/databases/master","name":"master","type":"Microsoft.Sql/servers/databases"}]'
    ;;
  "sql db tde show"*)
    echo '{"id":"/subscriptions/00000000-1111-2222-3333-444444444444/resourceGroups/shop-rg/providers/Microsoft.Sql/servers/shop-sql/databases/shop-db/transparentDataEncryption/current","name":"current","type":"Microsoft.Sql/servers/databases/transparentDataEncryption","status":"Enabled"}'
    ;;
  "cosmosdb list"*)
    echo '[{"id":"/subscriptions/00000000-1111-2222-3333-444444444444/resourceGroups/shop-rg/providers/Microsoft.DocumentDB/databaseAccounts/shop-cosmos","name":"shop-cosmos","type":"Microsoft.DocumentDB/databaseAccounts","properties":{"documentEndpoint":"https://shop-cosmos.documents.azure.com:443/"}}]'
    ;;
  "acr list"*)
    echo '[{"id":"/subscriptions/00000000-1111-2222-3333-444444444444/resourceGroups/shop-rg/providers/Microsoft.ContainerRegistry/registries/shopacr","name":"shopacr","type":"Microsoft.ContainerRegistry/registries"}]'
    ;;
  "postgres flexible-server list"*)
    echo '[{"id":"/subscriptions/00000000-1111-2222-3333-444444444444/resourceGroups/shop-rg/providers/Microsoft.DBforPostgreSQL/flexibleServers/shop-pg","name":"shop-pg","type":"Microsoft.DBforPostgreSQL/flexibleServers","properties":{"dataEncryption":{"type":"SystemManaged"}}}]'
    ;;
  "mysql flexible-server list"*)
    echo '[{"id":"/subscriptions/00000000-1111-2222-3333-444444444444/resourceGroups/shop-rg/providers/Microsoft.DBforMySQL/flexibleServers/shop-mysql","name":"shop-mysql","type":"Microsoft.DBforMySQL/flexibleServers","properties":{"dataEncryption":{"type":"SystemManaged"}}}]'
    ;;
  "redis list"*)
    echo '[{"id":"/subscriptions/00000000-1111-2222-3333-444444444444/resourceGroups/shop-rg/providers/Microsoft.Cache/Redis/shop-redis","name":"shop-redis","type":"Microsoft.Cache/Redis","sku":{"name":"Standard","capacity":2},"properties":{}}]'
    ;;
  "servicebus namespace list"*)
    echo '[{"id":"/subscriptions/00000000-1111-2222-3333-444444444444/resourceGroups/shop-rg/providers/Microsoft.ServiceBus/namespaces/shop-bus","name":"shop-bus","type":"Microsoft.ServiceBus/Namespaces","sku":{"name":"Premium","tier":"Premium","capacity":1},"properties":{}}]'
    ;;
  *)
    echo '[]'
    ;;
esac
"#,
    )
    .unwrap();
    std::fs::set_permissions(&az, std::fs::Permissions::from_mode(0o755)).unwrap();
    let log = dir.join("calls.log");
    let out = bin()
        .env("PATH", &dir)
        .env("AZ_LOG", &log)
        .args(["cloud", "azure", "--online", "--json"])
        .output()
        .unwrap();
    assert!(
        matches!(out.status.code(), Some(0 | 2)),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        by_check(&v, "azure-sql-encryption"),
        [(
            "SQL database shop-sql/shop-db encryption".into(),
            "pq".into()
        )]
    );
    assert_eq!(
        by_check(&v, "azure-cosmosdb-encryption"),
        [(
            "Cosmos DB account shop-cosmos encryption".into(),
            "pq".into()
        )]
    );
    assert_eq!(
        by_check(&v, "azure-postgres-encryption"),
        [(
            "PostgreSQL flexible server shop-pg encryption".into(),
            "pq".into()
        )]
    );
    assert_eq!(
        by_check(&v, "azure-mysql-encryption"),
        [(
            "MySQL flexible server shop-mysql encryption".into(),
            "pq".into()
        )]
    );
    assert_eq!(
        by_check(&v, "azure-acr-encryption"),
        [("Container registry shopacr encryption".into(), "pq".into())]
    );
    assert_eq!(
        by_check(&v, "azure-redis-encryption"),
        [("Redis cache shop-redis encryption".into(), "pq".into())]
    );
    assert_eq!(
        by_check(&v, "azure-servicebus-encryption"),
        [(
            "Service Bus namespace shop-bus encryption".into(),
            "pq".into()
        )]
    );
    let calls = std::fs::read_to_string(&log).unwrap();
    assert!(calls.contains("cosmosdb list"), "{calls}");
    assert!(calls.contains("acr list"), "{calls}");
    assert!(calls.contains("redis list"), "{calls}");
    assert!(calls.contains("servicebus namespace list"), "{calls}");
    assert!(calls.contains("postgres flexible-server list"), "{calls}");
    assert!(calls.contains("mysql flexible-server list"), "{calls}");
    assert!(calls.contains("sql server list"), "{calls}");
    assert!(
        calls.contains(
            "sql db tde show --server shop-sql --resource-group shop-rg --database shop-db"
        ),
        "{calls}"
    );
    assert!(!calls.contains("--database master"), "{calls}");
    let _ = std::fs::remove_dir_all(&dir);
}
