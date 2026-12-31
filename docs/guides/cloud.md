# Cloud accounts

`pq-doctor code` statically checks Terraform/CloudFormation/Kubernetes/Helm configs before deployment for the same class of settings (`code-cloud-tls`, `code-cloud-storage`, and ELB policies in `code-terraform-tls`/`code-cloudformation-tls`), so IaC gaps can be caught before the runtime inventory runs. `pq-doctor cloud aws|gcp|azure` lists every TLS-terminating resource in an AWS account, a Google Cloud project or an Azure subscription, judges each one's TLS settings against what the provider documents about post-quantum key exchange, and lists the managed certificates for the [CBOM](../reference/cbom.md). It also inventories data-at-rest settings and key custody: AWS KMS keys, S3 bucket encryption, RDS instance/cluster and EFS storage encryption, DynamoDB table encryption, Redshift cluster encryption, ElastiCache replication-group encryption, OpenSearch domain encryption, ECR repository encryption, EBS volume/snapshot encryption, EBS default encryption, SQS queue encryption and SNS topic encryption; GCP Cloud Storage buckets, Compute disks and snapshots, Cloud SQL instances, BigQuery datasets, Cloud Spanner instances, Filestore instances, Bigtable instances, Firestore databases, AlloyDB clusters and Cloud KMS keys; Azure Key Vault keys, Storage account encryption, managed disks, Azure SQL TDE, Cosmos DB accounts, PostgreSQL/MySQL flexible servers, Container Registry encryption, Azure Cache for Redis caches and Service Bus namespaces.

```bash
pq-doctor cloud aws --online --all-regions
pq-doctor cloud gcp --online --project shop-prod
pq-doctor cloud azure --online --subscription "Shop Production" --fix
```

| Cloud | Resources judged | Certificates listed |
|---|---|---|
| AWS | ALB and NLB listeners (every load balancer, not only ECS ones), CloudFront distributions, API Gateway custom domains; KMS keys, S3 bucket encryption, RDS instance/cluster encryption, DynamoDB table encryption, Redshift cluster encryption, ElastiCache replication-group encryption, OpenSearch domain encryption, ECR repository encryption, EFS storage encryption, EBS volume/snapshot/default encryption, SQS queue encryption, SNS topic encryption | ACM |
| Google Cloud | Target HTTPS and SSL proxies (Application Load Balancers, proxy Network Load Balancers) and their SSL policies; Cloud Storage bucket, Compute disk/snapshot, Cloud SQL, BigQuery dataset, Cloud Spanner, Filestore, Bigtable, Firestore and AlloyDB cluster encryption; Cloud KMS key algorithm inventory | Certificate Manager, Compute Engine SSL certificates |
| Azure | Front Door (Standard and Premium) endpoints and custom domains, Application Gateway TLS policies, App Service and Function apps; Key Vault keys, Storage account encryption, managed disk encryption, Azure SQL TDE, Cosmos DB accounts, PostgreSQL and MySQL flexible servers, Container Registry encryption, Azure Cache for Redis caches, Service Bus namespaces | Key Vault |

The verdicts need no connection to the resources: they come from each resource's TLS policy and the provider's documentation (sources below), and are marked inferred. `--probe` also connects to the public endpoints it found (load balancer DNS names and IPs, CloudFront, API, Front Door and App Service host names) for a TLS handshake each, as [`probe`](probing.md) does, with `--parallel` and `--rate`. Probing is off by default.

Every row that isn't PQ ready carries its fix (`--fix`, [`heal --from`](heal.md)): the policy to switch to and the command or setting.

## How it reads the cloud

**No SDKs.** pq-doctor runs the cloud's own CLI (`aws`, `gcloud`, `az`) with your existing credentials, profile or SSO session, and makes only read-only list, describe, get and show calls (the full list per cloud is below and in `--plan`). The CLI calls the cloud's APIs itself; pq-doctor's network gate can't see inside it, so:

- running the CLI needs `--online`, and is refused [air-gapped](air-gapped.md) (with `--airgapped`, `PQ_DOCTOR_NETWORK=off` or `network = "off"`);
- the API hosts the CLI contacts are recorded in the run's [contact line](../reference/security.md#the-contact-line) and the report's `contacted` list;
- pq-doctor itself never reads your credentials, and never asks for a secret, a private key or a certificate's private part.

A call that fails for lack of permission (one service, one vault) becomes a note under the table; the rest of the run goes on. Only the first call (who am I) failing stops the run.

**Offline review.** Run the commands anywhere (a jump host, CloudShell, a colleague's laptop), save their JSON, and give the files or a directory of them with `--from-json`. Each file is recognised by its contents, so names and order don't matter. Nothing leaves the machine, so this works air-gapped:

```bash
pq-doctor cloud aws --from-json ./aws-out/ --json -o aws.json
```

`--from-json` takes files and directories (their `*.json` files, not recursive), and is repeatable. The same saved JSON can be attached to an attestation with `pq-doctor attest ... --cloud aws|gcp|azure --cloud-json DIR`, which adds its cloud/KMS data-at-rest rows to `cloud-evidence.json`.

**Local playground.** [`scripts/aws-playground.sh`](https://github.com/fakiolinho/pq-doctor/blob/main/scripts/aws-playground.sh) starts [Moto](https://github.com/getmoto/moto) in Docker, seeds KMS, S3, DynamoDB, RDS, Redshift, ElastiCache, OpenSearch, ECR, EFS, EBS, SQS, SNS, ACM, ELBv2 and API Gateway resources through the real AWS CLI, runs `pq-doctor cloud aws --online`, and asserts the resulting rows, statuses and fixes (34 rows across 18 checks). It needs Docker, the AWS CLI, Python 3 and a built binary; it never reads your AWS credentials or contacts AWS (`KEEP_PLAYGROUND=1` leaves the container running for inspection). It verifies the AWS CLI/API response contract and fetch path against an emulator; run it before shipping a new AWS check or changing an API call, and also verify against a real sandbox account. Google Cloud and Azure control-plane list APIs have no complete free local emulator. [`scripts/gcp-azure-playground.sh`](https://github.com/fakiolinho/pq-doctor/blob/main/scripts/gcp-azure-playground.sh) replays the sanitized recorded CLI outputs in `tests/fixtures/cloud/{gcp,azure}` through fake `gcloud`/`az` shims, runs `pq-doctor cloud gcp --online` and `pq-doctor cloud azure --online`, asserts the live-fetch rows match `--from-json`, and checks contact lines, `--plan`, fixes and redaction (needs `python3` and a built binary; `KEEP_PLAYGROUND=1` keeps the temp directory). With `EMULATORS=1` (the default `auto` runs it when Docker is available) it also starts `fsouza/fake-gcs-server` in Docker and verifies a Cloud Storage bucket row through `--from-json`; Azure service emulators such as Azurite or the Cosmos DB emulator cover data-plane APIs rather than the ARM control-plane `az ... list` metadata this command reads. CI runs both the AWS Moto and GCP/Azure contract playgrounds.


## The report

| Field | AWS | Google Cloud | Azure |
|---|---|---|---|
| `scope` | `cloud-aws` | `cloud-gcp` | `cloud-azure` |
| `asset` (unless `--asset`) | the account id | the project id | the subscription id |
| `labels` (under any `--asset-label`) | `cloud=aws`, `regions=<the regions scanned or seen>` | `cloud=gcp` | `cloud=azure` |

Rows: one per listener, distribution, domain, proxy, gateway policy or app, then one `info` row per certificate (check `cloud-cert`), then data-at-rest/key-custody rows: AWS KMS keys, S3 buckets, RDS instances and clusters, DynamoDB tables, Redshift clusters, ElastiCache replication groups, OpenSearch domains, ECR repositories, EFS file systems, EBS volumes/snapshots, EBS default-encryption regions, SQS queues and SNS topics; GCP Cloud Storage buckets, Compute disks and snapshots, Cloud KMS keys, Cloud SQL instances, BigQuery datasets, Cloud Spanner instances, Filestore instances, Bigtable instances, Firestore databases and AlloyDB clusters; Azure Key Vault keys, Storage accounts, managed disks, SQL databases (TDE), Cosmos DB accounts, PostgreSQL flexible servers, MySQL flexible servers, Redis caches, Service Bus namespaces and container registries (`aws-kms-key`, `aws-s3-encryption`, `aws-rds-encryption`, `aws-rds-cluster-encryption`, `aws-dynamodb-encryption`, `aws-redshift-encryption`, `aws-elasticache-encryption`, `aws-opensearch-encryption`, `aws-ecr-encryption`, `aws-efs-encryption`, `aws-ebs-volume-encryption`, `aws-ebs-snapshot-encryption`, `aws-ebs-default-encryption`, `aws-sqs-encryption`, `aws-sns-encryption`, `gcp-bucket-encryption`, `gcp-disk-encryption`, `gcp-kms-key`, `gcp-cloudsql-encryption`, `gcp-bigquery-encryption`, `gcp-spanner-encryption`, `gcp-filestore-encryption`, `gcp-bigtable-encryption`, `gcp-firestore-encryption`, `gcp-snapshot-encryption`, `gcp-alloydb-encryption`, `azure-keyvault-key`, `azure-storage-encryption`, `azure-disk-encryption`, `azure-sql-encryption`, `azure-cosmosdb-encryption`, `azure-postgres-encryption`, `azure-mysql-encryption`, `azure-acr-encryption`, `azure-redis-encryption`, `azure-servicebus-encryption`). Certificate rows are not verdicts: `--profile nist` reports each certificate key's NIST classical tier and change date, and key exchange is what protects recorded traffic. Their metadata (key algorithm and size, expiry, domains, state) is in the row's `evidence.cloud_cert` and becomes a certificate in `--cbom`; nothing private is read. Data-at-rest/KMS rows are inferred from metadata only; they do not verify deployed encryption or key custody beyond what the API reports. Each check is in the [findings glossary](../reference/findings.md#cloud-accounts).

`--redact` replaces account, project and subscription ids, resource group and resource names (also inside ARNs and resource ids), host names and addresses with pseudonyms, in every format and in the CBOM. `--strict` and `--min-coverage` work as for every command; with only certificates (info rows) there is nothing to judge (exit 3).

## AWS

```bash
pq-doctor cloud aws --online                      # the CLI's region
pq-doctor cloud aws --online --region eu-west-1 --region us-east-1
pq-doctor cloud aws --online --all-regions        # every region enabled in the account
```

The region is `--region` (repeatable), else `AWS_REGION`, `AWS_DEFAULT_REGION`, else the CLI profile's. CloudFront is global and listed once. ACM certificates for CloudFront live in `us-east-1`: include it to list them.

**Verdicts**

| Resource | PQ ready | Not PQ ready | Unknown |
|---|---|---|---|
| ALB / NLB listener (HTTPS, TLS) | An SSL policy with a `PQ` part: `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`, `…-TLS13-1-3-PQ-2025-09`, the `…-FIPS-PQ-2025-09` and CNSA 2.0 ones. `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` on TLS 1.3; the CNSA 2.0 ones pure `MLKEM1024` and `secp384r1` ([ALB](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html), [NLB](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/describe-ssl-policies.html)) | Every other policy, including `ELBSecurityPolicy-2016-08` | No policy in the input |
| CloudFront distribution | Always: hybrid post-quantum key exchange is on for viewer connections under every security policy, automatically, since September 2025: `X25519MLKEM768` and `SecP256r1MLKEM768`, TLS 1.3 only ([announcement](https://aws.amazon.com/about-aws/whats-new/2025/09/amazon-cloudfront-TLS-policy-post-quantum-support), [supported protocols and ciphers](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html)). *Partly ready* when a cache behavior's `ViewerProtocolPolicy` is `allow-all`: plain HTTP is served too | | |
| API Gateway custom domain (Regional, private) | A security policy with a `PQ` part: `SecurityPolicy_TLS13_1_2_PQ_2025_09`, `…_PFS_PQ_2025_09`, `…_FIPS_PFS_PQ_2025_09` ([supported security policies](https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-security-policies-list.html)) | `TLS_1_0`, `TLS_1_2`, and the enhanced policies without `PQ` (`SecurityPolicy_TLS13_1_3_2025_09`, ...) | |
| API Gateway custom domain (edge-optimized) | | | Always: API Gateway lists no PQ policy for edge-optimized domains, and AWS doesn't say whether the CloudFront edge in front of them negotiates ML-KEM. `--probe` shows what it does |

CloudFront's ML-KEM covers viewer (client to edge) connections; CloudFront to your origin is a separate connection (an ALB origin is judged on its own row). The fixes: `aws elbv2 modify-listener --ssl-policy <PQ policy>` for listeners, `aws apigateway update-domain-name` with the PQ policy and `endpointAccessMode` `STRICT` for API domains ([how](https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-custom-domain-tls-version.html); enhanced policies can't be combined with mutual TLS or HTTP API mappings), and `redirect-to-https` for CloudFront behaviors that allow HTTP. Load balancers without TLS listeners and gateway load balancers are listed under the table, not judged.

**Data at rest and KMS**

| Resource | PQ ready | Not PQ ready | Info |
|---|---|---|---|
| KMS key (`aws-kms-key`) | `SYMMETRIC_DEFAULT`, `AES_256`, `HMAC_256`/`384`/`512`; `ML_DSA_*`, `ML_KEM_*`, `SLH_DSA_*` key specs | `RSA_*`, `ECC_*`, `SM2` key specs *(partly ready: `AES_128`, `HMAC_224`)* | key spec missing or not classified; rotation/state appear in the detail |
| S3 bucket (`aws-s3-encryption`) | default `SSEAlgorithm` `AES256` (SSE-S3) or `aws:kms` (SSE-KMS; AES-256 data encryption with a symmetric KMS key) | | no explicit bucket encryption configuration (S3 still applies SSE-S3 by default to new objects since January 2023); configuration not in the input; unrecognised algorithm |
| RDS instance (`aws-rds-encryption`) | `StorageEncrypted=true` (AES-256 with a symmetric KMS key) | `StorageEncrypted=false` | `StorageEncrypted` missing from the input |
| RDS cluster (`aws-rds-cluster-encryption`) | `StorageEncrypted=true` (AES-256 with a symmetric KMS key) | `StorageEncrypted=false` (snapshot/restore encrypted cluster) | `StorageEncrypted` missing from the input |
| DynamoDB table (`aws-dynamodb-encryption`) | AES-256 at rest: AWS owned keys by default (no `SSEDescription`), or `SSEType=KMS` with a symmetric KMS key (key ARN in detail) | `SSEDescription` reports disabled/failed | no `describe-table` output for a listed table, or unclassified SSE type |
| Redshift cluster (`aws-redshift-encryption`) | `Encrypted=true` (AES-256 with a symmetric KMS key) | `Encrypted=false` (snapshot/copy/restore encrypted cluster) | `Encrypted` missing from the input |
| ElastiCache replication group (`aws-elasticache-encryption`) | `AtRestEncryptionEnabled=true` (AES-256 with a symmetric KMS key) | `AtRestEncryptionEnabled=false` (create encrypted replacement group and migrate) | field missing from the input |
| OpenSearch domain (`aws-opensearch-encryption`) | `EncryptionAtRestOptions.Enabled=true` (AES-256 with a symmetric KMS key) | `EncryptionAtRestOptions.Enabled=false` (snapshot/reindex into encrypted replacement domain) | `Enabled` missing from the input |
| ECR repository (`aws-ecr-encryption`) | `encryptionType` `AES256` or `KMS` with a symmetric KMS key | | encryption configuration missing or unclassified |
| EFS file system (`aws-efs-encryption`) | `Encrypted=true` (AES-256 with a symmetric KMS key) | `Encrypted=false` | `Encrypted` missing from the input |
| EBS volume (`aws-ebs-volume-encryption`) | `Encrypted=true` (AES-256 with a symmetric KMS key) | `Encrypted=false` (snapshot + encrypted copy + new volume) | `Encrypted` missing from the input |
| EBS snapshot (`aws-ebs-snapshot-encryption`) | `Encrypted=true` (AES-256 with a symmetric KMS key) | `Encrypted=false` (copy snapshot encrypted and replace references) | `Encrypted` missing from the input |
| EBS default (`aws-ebs-default-encryption`) | `EbsEncryptionByDefault=true` in the region | `EbsEncryptionByDefault=false` | |
| SQS queue (`aws-sqs-encryption`) | SSE-KMS (`KmsMasterKeyId`) or SSE-SQS (`SqsManagedSseEnabled=true`) | `SqsManagedSseEnabled=false` and no `KmsMasterKeyId` | encryption attributes missing from the input |
| SNS topic (`aws-sns-encryption`) | SSE-KMS: `KmsMasterKeyId` configured (symmetric KMS key, AES-256) | no `KmsMasterKeyId` configured (SNS SSE is opt-in) | metadata not inspected |

Key specs and encryption settings are inferred from API metadata; KMS key custody, rotation status (reported when fetched), existing unencrypted volumes and deployed encryption are only as reliable as the input. `--fix` gives the replacement-key, S3 bucket-encryption, RDS instance/cluster encrypted-snapshot restore, DynamoDB SSE enablement, Redshift/ElastiCache/OpenSearch encrypted replacement, EFS encrypted-file-system migration, EBS volume/snapshot copy encryption, EBS-default, SQS SSE enablement and SNS SSE enablement commands.

**What it runs** (read-only, `--output json`):

```bash
aws sts get-caller-identity
aws ec2 describe-regions                                  # --all-regions only
aws cloudfront list-distributions
aws s3api list-buckets
aws s3api get-bucket-encryption --bucket <bucket>         # per bucket
# in each region:
aws elbv2 describe-load-balancers
aws elbv2 describe-listeners --load-balancer-arn <arn>    # per ALB and NLB
aws apigateway get-domain-names
aws acm list-certificates --includes keyTypes=RSA_1024,RSA_2048,RSA_3072,RSA_4096,EC_prime256v1,EC_secp384r1,EC_secp521r1
aws rds describe-db-instances
aws rds describe-db-clusters
aws dynamodb list-tables
aws dynamodb describe-table --table-name <table>            # per table
aws redshift describe-clusters
aws elasticache describe-replication-groups
aws opensearch list-domain-names
aws opensearch describe-domains --domain-names <domain>        # per domain
aws ecr describe-repositories
aws efs describe-file-systems
aws ec2 describe-volumes
aws ec2 describe-snapshots --owner-ids self
aws ec2 get-ebs-encryption-by-default
aws sqs list-queues
aws sqs get-queue-attributes --queue-url <url> --attribute-names All  # per queue
aws sns list-topics
aws sns get-topic-attributes --topic-arn <arn>                       # per topic
aws kms list-keys
aws kms describe-key --key-id <key-id>                    # per key
aws kms get-key-rotation-status --key-id <key-id>         # per key (best effort)
```

`acm list-certificates` lists only RSA 1024/2048 certificates unless `--includes keyTypes=...` names the others. Contacted: `sts.<home region>.amazonaws.com`, `ec2.<home region>.amazonaws.com` (with `--all-regions` or in each region), `s3.<home region>.amazonaws.com`, `cloudfront.amazonaws.com`, and `elasticloadbalancing.`, `apigateway.`, `acm.`, `dynamodb.`, `elasticache.`, `api.ecr.`, `es.`, `efs.`, `kms.`, `rds.`, `redshift.`, `sqs.` and `sns.<region>.amazonaws.com` per region.

**Offline:** run the same commands, one file per command and region (`> elbv2-lbs.eu-west-1.json`, ...), and give the directory. For DynamoDB include both `list-tables` and each table's `describe-table` output. The account id comes from `sts get-caller-identity` or, without it, from the ARNs; regions from the ARNs and host names. `get-bucket-encryption` output has no bucket name: add `"Bucket": "<bucket>"` (the live run does this itself), for example `aws s3api get-bucket-encryption --bucket B | jq '. + {Bucket: "B"}' > s3-enc-B.json`. `sqs get-queue-attributes` output needs a queue identity: add `"QueueUrl": "<url>"` (or include `QueueArn` via `--attribute-names All`); the live run adds `QueueUrl` itself. `sns get-topic-attributes` output carries `Attributes.TopicArn`; include `sns list-topics` too if you want `info` rows for listed topics with no attributes output. EBS default-encryption output has no region: add `"Region": "<region>"` (the live run passes it) for each region's file. `aws ec2 describe-volumes` output works directly (`"Volumes"`). KMS rotation is merged from `get-key-rotation-status` by the live run; saved `describe-key` output still grades the key spec/usage without it.

**Minimal IAM policy.** `sts:GetCallerIdentity` needs no permission. API Gateway's read action is `apigateway:GET` on the resource path.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "PqDoctorCloudRead",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeRegions",
        "ec2:GetEbsEncryptionByDefault",
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeListeners",
        "cloudfront:ListDistributions",
        "acm:ListCertificates",
        "s3:ListAllMyBuckets",
        "s3:GetEncryptionConfiguration",
        "rds:DescribeDBInstances",
        "rds:DescribeDBClusters",
        "dynamodb:ListTables",
        "dynamodb:DescribeTable",
        "redshift:DescribeClusters",
        "elasticache:DescribeReplicationGroups",
        "es:ListDomainNames",
        "es:DescribeDomains",
        "ecr:DescribeRepositories",
        "ec2:DescribeSnapshots",
        "elasticfilesystem:DescribeFileSystems",
        "ec2:DescribeVolumes",
        "sqs:ListQueues",
        "sqs:GetQueueAttributes",
        "sns:ListTopics",
        "sns:GetTopicAttributes",
        "kms:ListKeys",
        "kms:DescribeKey",
        "kms:GetKeyRotationStatus"
      ],
      "Resource": "*"
    },
    {
      "Sid": "PqDoctorApiGatewayDomains",
      "Effect": "Allow",
      "Action": "apigateway:GET",
      "Resource": "arn:aws:apigateway:*::/domainnames"
    }
  ]
}
```

The AWS managed `SecurityAudit` or `ReadOnlyAccess` policies cover it too.

## Google Cloud

```bash
pq-doctor cloud gcp --online --project shop-prod
```

The project is `--project`, else `gcloud config get-value project` (a local read).

**Verdicts.** Each target HTTPS proxy (global, classic and regional, external and internal Application Load Balancers) and target SSL proxy (proxy Network Load Balancers) is judged by its SSL policy's `postQuantumKeyExchange` ([post-quantum TLS](https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls), [SslPolicy reference](https://docs.cloud.google.com/compute/docs/reference/rest/v1/sslPolicies)):

| Setting | Verdict |
|---|---|
| `ENABLED` | PQ ready: `X25519MLKEM768` on TLS 1.3 |
| `DEFAULT`, or no SSL policy on the proxy | PQ ready from November 2026: Google turned it on by default during October 2026 (*unknown* during October, *not PQ ready* before) |
| `DEFERRED` | Not PQ ready: held off until October 2027, when it turns on anyway |

It covers the client to load balancer connection only. The fix for `DEFERRED` is `gcloud compute ssl-policies update <policy> --post-quantum-key-exchange=ENABLED` (with `--global` or `--region`); every proxy using that policy gets it. The row's detail also names the forwarding rules in front of the proxy (address, port, scheme); `--probe` contacts the external ones.

**What it runs** (read-only, `--project=<id> --format=json`):

```bash
gcloud compute target-https-proxies list
gcloud compute target-ssl-proxies list
gcloud compute ssl-policies list
gcloud compute forwarding-rules list
gcloud compute ssl-certificates list
gcloud certificate-manager certificates list
gcloud storage buckets list
gcloud compute disks list
gcloud compute snapshots list
gcloud sql instances list
gcloud bigquery datasets list
gcloud spanner instances list
gcloud filestore instances list
gcloud bigtable instances list
gcloud firestore databases list
gcloud alloydb clusters list
gcloud kms locations list
gcloud kms keyrings list --location=<location>               # per location
gcloud kms keys list --location=<location> --keyring=<keyring>  # per key ring
```

The `compute` lists cover global and regional resources together. `gcloud certificate-manager certificates list` lists the global location; for regional Certificate Manager certificates, save `gcloud certificate-manager certificates list --location=<region> --format=json` too and give it with `--from-json`. Certificates whose public PEM is in the output get their key algorithm, size and SHA-256 from it. Contacted: `compute.googleapis.com`, `certificatemanager.googleapis.com`, `storage.googleapis.com`, `sqladmin.googleapis.com`, `cloudkms.googleapis.com`, `bigquery.googleapis.com`, `spanner.googleapis.com`, `file.googleapis.com`, `bigtableadmin.googleapis.com`, `firestore.googleapis.com` and `alloydb.googleapis.com` (gcloud may also refresh its token at `oauth2.googleapis.com`).

**Data at rest.** `gcloud storage buckets list`, `gcloud compute disks list`, `gcloud compute snapshots list`, `gcloud sql instances list`, `gcloud bigquery datasets list`, `gcloud spanner instances list`, `gcloud filestore instances list`, `gcloud bigtable instances list`, `gcloud firestore databases list` and `gcloud alloydb clusters list` add one `pq` row per Cloud Storage bucket (`gcp-bucket-encryption`), Compute Engine disk (`gcp-disk-encryption`) and snapshot (`gcp-snapshot-encryption`), Cloud SQL instance (`gcp-cloudsql-encryption`), BigQuery dataset (`gcp-bigquery-encryption`), Cloud Spanner instance (`gcp-spanner-encryption`), Filestore instance (`gcp-filestore-encryption`), Bigtable instance (`gcp-bigtable-encryption`), Firestore database (`gcp-firestore-encryption`) and AlloyDB cluster (`gcp-alloydb-encryption`). Google encrypts all ten with AES-256 at rest by default using Google-managed keys; the row's detail names the CMEK key when `encryption.defaultKmsKeyName`, `diskEncryptionKey.kmsKeyName`, `snapshotEncryptionKey.kmsKeyName`, `diskEncryptionConfiguration.kmsKeyName`, `defaultEncryptionConfiguration.kmsKeyName`, `encryptionConfig.kmsKeyName`, `cmekConfig.kmsKeyName` or `kmsKeyName` is configured and asks you to verify that Cloud KMS key's algorithm (symmetric AES-256 verifies with `GOOGLE_SYMMETRIC_ENCRYPTION`), custody and rotation. AlloyDB clusters reporting `CUSTOMER_MANAGED_ENCRYPTION` without a key in the input are `info`. The `pq` verdict is an inferred default-encryption fact, not proof that a bucket policy, dataset permissions or CMEK configuration is complete.

**Cloud KMS keys.** Live runs enumerate `gcloud kms locations list`, then `gcloud kms keyrings list --location=<location>` per location and `gcloud kms keys list --location=<location> --keyring=<keyring>` per key ring (capped at 100 locations and 500 key rings, with a note when truncated; if the Cloud KMS API is disabled or a permission is missing, that becomes a note and the rest of the report still runs). `gcloud kms keys list` output can also be included in `--from-json`. One `gcp-kms-key` row per key, with algorithm from `versionTemplate.algorithm`/`primary.algorithm` (`GOOGLE_SYMMETRIC_ENCRYPTION`, `AES_256`, `HMAC_SHA256+`, `PQ_*`/`ML_DSA*`/`ML_KEM*` `pq`; `AES_128`/`HMAC_224` `partial`; `RSA_*`/`EC_SIGN_*`/`EC_DECRYPT_*` `not_pq`; missing/unknown `info`), plus purpose, primary state and rotation period when present. Only key metadata is read; no key material is read.

**Offline:** the same commands with `--format=json`, one file each (including `gcloud kms keys list` per key ring; locations/key rings are optional offline). The project comes from the resources' URLs, or from `gcloud config list --format=json`.

**Permissions.** The predefined roles `roles/compute.viewer`, `roles/certificatemanager.viewer`, `roles/cloudsql.viewer`, `roles/cloudkms.viewer`, `roles/storage.buckets.list` (e.g. `roles/storage.objectViewer`/bucket viewer), `roles/bigquery.metadataViewer`, `roles/spanner.viewer`, `roles/file.viewer`, `roles/bigtable.viewer`, `roles/datastore.viewer` and `roles/alloydb.viewer` on the project, or a custom role with only: `compute.targetHttpsProxies.list`, `compute.regionTargetHttpsProxies.list`, `compute.targetSslProxies.list`, `compute.sslPolicies.list`, `compute.regionSslPolicies.list`, `compute.globalForwardingRules.list`, `compute.forwardingRules.list`, `compute.sslCertificates.list`, `compute.regionSslCertificates.list`, `compute.disks.list`, `compute.snapshots.list`, `cloudsql.instances.list`, `bigquery.datasets.get`, `spanner.instances.list`, `file.instances.list`, `bigtable.instances.list`, `datastore.databases.list`, `alloydb.clusters.list`, `cloudkms.locations.list`, `cloudkms.keyRings.list`, `cloudkms.cryptoKeys.list`, `storage.buckets.list`, `certificatemanager.certs.list`. Without Cloud KMS permissions, saved `gcloud kms keys list` JSON can still be given with `--from-json`.

## Azure

```bash
pq-doctor cloud azure --online
pq-doctor cloud azure --online --subscription 00000000-1111-2222-3333-444444444444
```

The subscription is `--subscription` (name or id), else the az CLI's current one.

**Verdicts**

| Resource | Verdict | Source |
|---|---|---|
| Front Door endpoint (default `*.azurefd.net` domain) | PQ ready: always the Standard TLS key exchange policy, `SecP256r1MLKEM768` and `X25519MLKEM768` on TLS 1.3 | [TLS key exchange policy](https://learn.microsoft.com/en-us/azure/frontdoor/tls-key-exchange-policy) |
| Front Door custom domain | `tlsSettings.serverTlsGroupPolicy`: `Standard` (the default, also when absent) or `Enhanced` (`SecP256r1MLKEM768`, no X25519 groups): PQ ready. `Custom`: PQ ready if `serverTlsGroups` has a hybrid group (`SecP256r1MLKEM768`, `X25519MLKEM768`, `SecP384r1MLKEM1024`), not PQ ready if only classical ones | [TLS key exchange policy](https://learn.microsoft.com/en-us/azure/frontdoor/tls-key-exchange-policy), [customDomains schema](https://learn.microsoft.com/en-us/azure/templates/microsoft.cdn/profiles/customdomains) |
| App Service, Function app | PQ ready: App Service's front end negotiates `X25519MLKEM768` with TLS 1.3 clients in public Azure, platform-managed, with no setting. *Partly ready* when `httpsOnly` is off. *Unknown*: Functions on Azure Container Apps (not covered), apps in an App Service Environment (not named in the documentation), sovereign clouds (`environmentName` other than `AzureCloud`) | [TLS/SSL in App Service](https://learn.microsoft.com/en-us/azure/app-service/overview-tls), [rollout post](https://azure.github.io/AppService/2026/11/09/post-quantum-tls-app-service-azure-functions.html) |
| Application Gateway (gateway policy and each SSL profile) | Not PQ ready when it can't offer TLS 1.3 (hybrid ML-KEM needs TLS 1.3): v1 SKUs, the 2015 and 2017 predefined policies, v1 `Custom` policies, and gateways with no policy that predate the 2022 default. *Unknown* with TLS 1.3 (v2 with `AppGwSslPolicy20220101`/`20220101S` or `CustomV2`): Microsoft documents no post-quantum key exchange for Application Gateway | [TLS policy overview](https://learn.microsoft.com/en-us/azure/application-gateway/application-gateway-ssl-policy-overview) |

Front Door's key exchange policy covers the client to Front Door connection only; Front Door to your origin is separate. Classic CDN profiles (`Standard_Microsoft` and the like) and Front Door (classic) aren't judged; they are listed under the table. Gateways without an HTTPS listener are listed, not judged.

**What it runs** (read-only, `-o json`, with `--subscription`):

```bash
az account show
az network application-gateway list
az afd profile list
az afd endpoint list --profile-name <profile> --resource-group <rg>        # per Front Door profile
az afd custom-domain list --profile-name <profile> --resource-group <rg>   # per Front Door profile
az webapp list
az storage account list
az disk list
az cosmosdb list
az acr list
az redis list
az servicebus namespace list
az postgres flexible-server list
az mysql flexible-server list
az keyvault list
az sql server list
az sql db list --server <server> --resource-group <rg>                    # per SQL server
az sql db tde show --server <server> --resource-group <rg> --database <db> # per user database
az keyvault certificate list --vault-name <vault>                          # per vault
az keyvault certificate show --id <certificate id>                         # per certificate
az keyvault key list --vault-name <vault>                                  # per vault
az keyvault key show --id <key id>                                         # per key
az keyvault key rotation-policy show --vault-name <vault> --name <key>     # per key (best effort)
```

`az keyvault certificate show` returns the certificate's metadata and policy (key type and size, subject, names, expiry); pq-doctor never calls `az keyvault secret show`, which would return the private key. Contacted: `management.azure.com` and `<vault>.vault.azure.net` per Key Vault (az may also refresh its token at `login.microsoftonline.com`).

**Data at rest and Key Vault keys.** `az acr list` adds one `azure-acr-encryption` row per Container Registry: platform-managed AES-256 encryption is `pq`; a customer-managed `encryption.keyVaultProperties.keyIdentifier` is `info` (verify the Key Vault key type/custody); inferred. `az redis list` adds one `azure-redis-encryption` row per Azure Cache for Redis cache: disks are encrypted with Microsoft-managed keys by default (`pq`, inferred; data in memory is not service-encrypted), but Basic/Standard C0/C1 SKUs have no disk encryption (`not_pq`; move to a supported SKU/Azure Managed Redis or encrypt in the application), and a metadata-reported customer-managed key is `info` (verify the Key Vault key type/custody). `az servicebus namespace list` adds one `azure-servicebus-encryption` row per Service Bus namespace: Premium namespaces use Microsoft-managed SSE keys by default (`pq`, inferred); a customer-managed Key Vault key (`properties.encryption.keySource=Microsoft.KeyVault` / `keyVaultProperties`) is `info` (verify the Key Vault key type/custody; infrastructure double encryption is noted when enabled); non-Premium tiers or missing metadata are `info` because at-rest encryption metadata is not reported for them. `az postgres flexible-server list` and `az mysql flexible-server list` add one `pq` row per PostgreSQL (`azure-postgres-encryption`) and MySQL (`azure-mysql-encryption`) flexible server when service-managed AES-256 encryption is reported (or `dataEncryption` is absent / `SystemManaged`); a customer-managed Key Vault key (`dataEncryption.type` `AzureKeyVault` or `primaryKeyUri`) is `info` (verify the Key Vault key type/custody), inferred. `az sql db tde show` adds one `azure-sql-encryption` row per user database: TDE `Enabled` is `pq` (AES-256 at rest; the key protector is not reported by this TDE metadata call and should be verified), `Disabled` is `not_pq`, missing/unrecognised status is `info`. `az cosmosdb list` adds one `azure-cosmosdb-encryption` row per account: Microsoft-managed AES-256 by default is `pq`, a customer-managed `keyVaultKeyUri` is `info` (verify the Key Vault key type/custody), both inferred. `az keyvault key list` + `az keyvault key show` add one `azure-keyvault-key` row per key: `ML-DSA`/`ML-KEM`/`SLH` key types `pq`; `RSA`/`RSA-HSM`/`EC`/`EC-HSM` `not_pq` (classical asymmetric); `oct` or missing/unknown `info`. Only metadata (`kid`, `kty`, `key_ops`, attributes) and rotation-policy metadata when readable are read, never private key material or secrets. `az storage account list` adds one `azure-storage-encryption` row per account: platform-managed `Microsoft.Storage` encryption `pq` (AES-256), customer-managed Key Vault keys `info` (verify the Key Vault key type/custody), disabled services `not_pq`, missing metadata `info`. `az disk list` adds one `azure-disk-encryption` row per managed disk: `EncryptionAtRestWithPlatformKey` `pq` (platform-managed keys, AES-256), customer-managed Key Vault key encryption `info` (verify key type/custody), missing metadata `info`. `--fix` gives the key-rotation and storage-encryption steps.

**Offline:** the same commands, one file each (`az keyvault key show` outputs work directly; `az keyvault key list` alone has no `kty`, so include `show` output for key types; rotation-policy output can be attached as a `rotationPolicy` field to a key-show object; `az sql db tde show` output works directly and `az sql db list`/`az sql server list` files are optional). The subscription comes from `az account show`, or from the resource ids.

**Permissions.** The built-in **Reader** role on the subscription covers everything including Storage accounts, managed disks, Azure SQL servers/databases/TDE metadata, Cosmos DB accounts, container registries, Redis caches, Service Bus namespaces and PostgreSQL/MySQL flexible servers, but not Key Vault certificates/keys. For those: **Key Vault Reader** on each vault that uses Azure RBAC ("read metadata of key vaults and its certificates, keys, and secrets", without secret values or key material: [built-in roles](https://learn.microsoft.com/azure/role-based-access-control/built-in-roles/security#key-vault-reader)), or the `list` and `get` certificate/key permissions in a vault's access policy. Without them the vault is a note under the table.
