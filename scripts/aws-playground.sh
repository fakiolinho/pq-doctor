#!/usr/bin/env bash
# Local AWS playground: run Moto in Docker, seed real resources through the
# AWS CLI, run `pq-doctor cloud aws --online` against it, and assert the rows
# and fixes. No AWS account, credentials or network calls to AWS are needed.
#
# Requires: docker, aws (CLI v1 or v2), python3, and a built pq-doctor binary
# (target/debug/pq-doctor unless PQ_DOCTOR_BIN is set; built if missing).
# Moto is an emulator, not AWS: use it to verify the CLI/API response contract
# and end-to-end fetch path, then verify against a real sandbox account.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BIN=${PQ_DOCTOR_BIN:-"$ROOT/target/debug/pq-doctor"}
MOTO_IMAGE=${MOTO_IMAGE:-motoserver/moto:latest}
KEEP=${KEEP_PLAYGROUND:-}

die() { echo "aws-playground: $*" >&2; exit 1; }
command -v docker >/dev/null 2>&1 || die "docker is required"
command -v python3 >/dev/null 2>&1 || die "python3 is required"
REAL_AWS=$(command -v aws || true)
[ -n "$REAL_AWS" ] || die "the AWS CLI (aws) is required"
if [ ! -x "$BIN" ]; then
  echo "aws-playground: building $BIN" >&2
  cargo build -p pq-doctor --locked --manifest-path "$ROOT/Cargo.toml" --quiet
fi

TMP=$(mktemp -d "${TMPDIR:-/tmp}/pq-doctor-aws-playground.XXXXXX")
CONTAINER="pq-doctor-moto-$$"
PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')
ENDPOINT="http://127.0.0.1:$PORT"
cleanup() {
  if [ -z "$KEEP" ]; then
    docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
    rm -rf "$TMP"
  else
    echo "aws-playground: left container $CONTAINER on $ENDPOINT (KEEP_PLAYGROUND=1)" >&2
  fi
}
trap cleanup EXIT INT TERM

docker run -d --name "$CONTAINER" \
  -e MOTO_EC2_LOAD_DEFAULT_AMIS=false \
  -p "127.0.0.1:$PORT:5000" \
  "$MOTO_IMAGE" >/dev/null
for _ in $(seq 1 60); do
  if curl -fsS -m 2 "$ENDPOINT/moto-api/" >/dev/null 2>&1; then break; fi
  sleep 0.5
done
curl -fsS -m 2 "$ENDPOINT/moto-api/" >/dev/null || die "Moto did not start on $ENDPOINT"
curl -fsS -X POST "$ENDPOINT/moto-api/reset" >/dev/null

# Isolated dummy credentials/config; never read the user's real AWS config.
: >"$TMP/aws-config"
: >"$TMP/aws-credentials"
unset AWS_PROFILE AWS_ENDPOINT_URL AWS_SESSION_TOKEN AWS_SECURITY_TOKEN
export AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test
export AWS_REGION=us-east-1 AWS_DEFAULT_REGION=us-east-1
export AWS_CONFIG_FILE="$TMP/aws-config" AWS_SHARED_CREDENTIALS_FILE="$TMP/aws-credentials"
export AWS_EC2_METADATA_DISABLED=true AWS_PAGER=""
export PATH="$TMP/bin:$PATH"
mkdir -p "$TMP/bin"
cat >"$TMP/bin/aws" <<EOF
#!/bin/sh
exec "$REAL_AWS" --endpoint-url "$ENDPOINT" "\$@"
EOF
chmod 0755 "$TMP/bin/aws"
api() { "$REAL_AWS" --endpoint-url "$ENDPOINT" "$@"; }

echo "aws-playground: seeding Moto at $ENDPOINT"
K1=$(api kms create-key --key-spec SYMMETRIC_DEFAULT --key-usage ENCRYPT_DECRYPT \
  --query KeyMetadata.Arn --output text)
api kms create-key --key-spec RSA_2048 --key-usage SIGN_VERIFY \
  --query KeyMetadata.Arn --output text >/dev/null

api s3api create-bucket --bucket shop-assets >/dev/null
api s3api put-bucket-encryption --bucket shop-assets \
  --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}' >/dev/null
api s3api create-bucket --bucket shop-kms >/dev/null
api s3api put-bucket-encryption --bucket shop-kms \
  --server-side-encryption-configuration "{\"Rules\":[{\"ApplyServerSideEncryptionByDefault\":{\"SSEAlgorithm\":\"aws:kms\",\"KMSMasterKeyID\":\"$K1\"}}]}" >/dev/null
api s3api create-bucket --bucket shop-legacy >/dev/null

api dynamodb create-table --table-name shop-orders \
  --attribute-definitions AttributeName=id,AttributeType=S \
  --key-schema AttributeName=id,KeyType=HASH --billing-mode PAY_PER_REQUEST \
  --sse-specification Enabled=true,SSEType=KMS,KMSMasterKeyId="$K1" >/dev/null
api dynamodb create-table --table-name legacy-events \
  --attribute-definitions AttributeName=id,AttributeType=S \
  --key-schema AttributeName=id,KeyType=HASH --billing-mode PAY_PER_REQUEST >/dev/null

api rds create-db-instance --db-instance-identifier shop-db --db-instance-class db.t3.micro \
  --engine postgres --master-username u --master-user-password Password123 \
  --allocated-storage 20 --storage-encrypted --kms-key-id "$K1" >/dev/null
api rds create-db-instance --db-instance-identifier legacy-db --db-instance-class db.t3.micro \
  --engine postgres --master-username u --master-user-password Password123 \
  --allocated-storage 20 --no-storage-encrypted >/dev/null
api rds create-db-cluster --db-cluster-identifier shop-aurora --engine aurora-postgresql \
  --master-username u --master-user-password Password123 \
  --storage-encrypted --kms-key-id "$K1" >/dev/null
api rds create-db-cluster --db-cluster-identifier legacy-aurora --engine aurora-postgresql \
  --master-username u --master-user-password Password123 --no-storage-encrypted >/dev/null

api redshift create-cluster --cluster-identifier shop-warehouse --node-type dc2.large \
  --master-username u --master-user-password Password123 --cluster-type single-node \
  --encrypted --kms-key-id "$K1" >/dev/null
api redshift create-cluster --cluster-identifier legacy-warehouse --node-type dc2.large \
  --master-username u --master-user-password Password123 --cluster-type single-node \
  --no-encrypted >/dev/null

api elasticache create-replication-group --replication-group-id shop-cache \
  --replication-group-description test --engine redis --cache-node-type cache.t3.micro \
  --at-rest-encryption-enabled --kms-key-id "$K1" >/dev/null
api elasticache create-replication-group --replication-group-id legacy-cache \
  --replication-group-description test --engine redis --cache-node-type cache.t3.micro \
  --no-at-rest-encryption-enabled >/dev/null

api opensearch create-domain --domain-name shop-search --engine-version OpenSearch_2.11 \
  --encryption-at-rest-options "Enabled=true,KmsKeyId=$K1" >/dev/null
api opensearch create-domain --domain-name legacy-search --engine-version OpenSearch_2.11 \
  --encryption-at-rest-options Enabled=false >/dev/null
api sqs create-queue --queue-name shop-queue \
  --attributes "{\"KmsMasterKeyId\":\"$K1\",\"KmsDataKeyReusePeriodSeconds\":\"300\"}" >/dev/null
api sqs create-queue --queue-name legacy-queue \
  --attributes '{"SqsManagedSseEnabled":"false"}' >/dev/null
api sns create-topic --name shop-topic --attributes "{\"KmsMasterKeyId\":\"$K1\"}" >/dev/null
api sns create-topic --name legacy-topic >/dev/null
api ecr create-repository --repository-name shop-images \
  --encryption-configuration encryptionType=AES256 >/dev/null
api ecr create-repository --repository-name shop-kms-images \
  --encryption-configuration "encryptionType=KMS,kmsKey=$K1" >/dev/null

api efs create-file-system --creation-token shop-efs --encrypted --kms-key-id "$K1" >/dev/null
api efs create-file-system --creation-token legacy-efs >/dev/null

vol_enc=$(api ec2 create-volume --availability-zone us-east-1a --size 1 \
  --encrypted --kms-key-id "$K1" --query VolumeId --output text)
vol_plain=$(api ec2 create-volume --availability-zone us-east-1a --size 1 \
  --no-encrypted --query VolumeId --output text)
api ec2 create-snapshot --volume-id "$vol_enc" --description shop-encrypted >/dev/null
api ec2 create-snapshot --volume-id "$vol_plain" --description legacy-unencrypted >/dev/null
api ec2 enable-ebs-encryption-by-default >/dev/null

cert=$(api acm request-certificate --domain-name shop.example.com \
  --validation-method DNS --key-algorithm RSA_2048 --query CertificateArn --output text)
subnet_a=$(api ec2 describe-subnets --query 'Subnets[0].SubnetId' --output text)
subnet_b=$(api ec2 describe-subnets --query 'Subnets[1].SubnetId' --output text)
[ "$subnet_a" != "$subnet_b" ] || die "Moto returned no usable default subnets"
lb=$(api elbv2 create-load-balancer --name shop-alb --subnets "$subnet_a" "$subnet_b" \
  --type application --scheme internet-facing --query 'LoadBalancers[0].LoadBalancerArn' --output text)
api elbv2 create-listener --load-balancer-arn "$lb" --protocol HTTPS --port 443 \
  --ssl-policy ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09 \
  --certificates "CertificateArn=$cert" \
  --default-actions Type=fixed-response,FixedResponseConfig='{StatusCode=200}' >/dev/null
api elbv2 create-listener --load-balancer-arn "$lb" --protocol HTTPS --port 8443 \
  --ssl-policy ELBSecurityPolicy-2016-08 \
  --certificates "CertificateArn=$cert" \
  --default-actions Type=fixed-response,FixedResponseConfig='{StatusCode=200}' >/dev/null

api apigateway create-domain-name --domain-name api.example.com \
  --endpoint-configuration types=REGIONAL \
  --security-policy SecurityPolicy_TLS13_1_2_PQ_2025_09 >/dev/null

REPORT="$TMP/report.json"
echo "aws-playground: running pq-doctor cloud aws"
set +e
"$BIN" cloud aws --online --region us-east-1 --json >"$REPORT" 2>"$TMP/stderr"
rc=$?
set -e
if [ "$rc" -ne 0 ] && [ "$rc" -ne 2 ]; then
  cat "$TMP/stderr" >&2
  die "pq-doctor exited $rc"
fi

REPORT="$REPORT" python3 - <<'PY'
import collections, json, os, sys

d = json.load(open(os.environ["REPORT"]))
rows = d["findings"]
by = collections.defaultdict(list)
for f in rows:
    by[f["check"]].append(f)

def by_layer(check):
    return {f["layer"]: f["status"] for f in by[check]}

assert d.get("notes", []) == [], f"unexpected API notes: {d.get('notes')}"
assert by_layer("aws-s3-encryption") == {
    "S3 bucket shop-assets encryption": "pq",
    "S3 bucket shop-kms encryption": "pq",
    "S3 bucket shop-legacy encryption": "info",
}, by_layer("aws-s3-encryption")
assert by_layer("aws-dynamodb-encryption") == {
    "DynamoDB table legacy-events": "pq",
    "DynamoDB table shop-orders": "pq",
}, by_layer("aws-dynamodb-encryption")
assert sorted(f["status"] for f in by["aws-kms-key"]) == ["not_pq", "pq"]
for check, expected in {
    "aws-rds-encryption": {
        "RDS instance legacy-db storage encryption": "not_pq",
        "RDS instance shop-db storage encryption": "pq",
    },
    "aws-rds-cluster-encryption": {
        "RDS cluster legacy-aurora storage encryption": "not_pq",
        "RDS cluster shop-aurora storage encryption": "pq",
    },
    "aws-redshift-encryption": {
        "Redshift cluster legacy-warehouse storage encryption": "not_pq",
        "Redshift cluster shop-warehouse storage encryption": "pq",
    },
    "aws-elasticache-encryption": {
        "ElastiCache replication group legacy-cache encryption": "not_pq",
        "ElastiCache replication group shop-cache encryption": "pq",
    },
    "aws-opensearch-encryption": {
        "OpenSearch domain legacy-search encryption": "not_pq",
        "OpenSearch domain shop-search encryption": "pq",
    },
    "aws-ecr-encryption": {
        "ECR repository shop-images encryption": "pq",
        "ECR repository shop-kms-images encryption": "pq",
    },
    "aws-sqs-encryption": {
        "SQS queue legacy-queue encryption": "not_pq",
        "SQS queue shop-queue encryption": "pq",
    },
    "aws-sns-encryption": {
        "SNS topic legacy-topic encryption": "not_pq",
        "SNS topic shop-topic encryption": "pq",
    },
    "aws-ebs-default-encryption": {
        "EBS default encryption (us-east-1)": "pq",
    },
    "aws-elb-policy": {
        "ALB shop-alb:443 TLS policy": "pq",
        "ALB shop-alb:8443 TLS policy": "not_pq",
    },
    "aws-apigw-policy": {
        "API Gateway domain api.example.com": "pq",
    },
    "cloud-cert": {
        "ACM certificate shop.example.com": "info",
    },
}.items():
    got = by_layer(check)
    assert got == expected, f"{check}: {got} != {expected}"

for check in ("aws-efs-encryption", "aws-ebs-volume-encryption", "aws-ebs-snapshot-encryption"):
    assert sorted(f["status"] for f in by[check]) == ["not_pq", "pq"], (
        check,
        by_layer(check),
    )
assert len(by["aws-ebs-snapshot-encryption"]) == 2, "foreign/default snapshots leaked"

# Every not_pq row has actionable fix steps.
no_fix = [f["layer"] for f in rows if f["status"] == "not_pq" and not (f.get("fix") and f["fix"].get("steps"))]
assert not no_fix, f"not_pq rows without fixes: {no_fix}"
assert d.get("contacted"), "expected the cloud contact line"
print(f"aws-playground: ok: {len(rows)} rows verified across {len(by)} checks")
PY
