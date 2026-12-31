#!/usr/bin/env bash
# Local GCP/Azure contract playground.
#
# Replays the sanitized recorded CLI outputs in tests/fixtures/cloud/{gcp,azure}
# through fake gcloud/az shims, runs `pq-doctor cloud gcp --online` and
# `pq-doctor cloud azure --online`, and asserts the live-fetch path against the
# same rows as `--from-json`, plus contact lines, plan commands, fixes and
# redaction. No cloud credentials or network calls to GCP/Azure are needed.
#
# With EMULATORS=1 (or EMULATORS=auto when Docker is available), it also starts
# fsouza/fake-gcs-server and checks Cloud Storage bucket metadata from the
# emulator through `pq-doctor cloud gcp --from-json`. Azure's control-plane
# list APIs have no complete free local emulator, so the replay fixtures cover
# them; service emulators such as Azurite/Cosmos DB exercise data-plane APIs
# that `az ... list` does not read.
#
# Requires: python3, a built pq-doctor binary (target/debug/pq-doctor unless
# PQ_DOCTOR_BIN is set; built if missing). EMULATORS=1 additionally needs
# docker; EMULATORS=auto skips the emulator if docker is unavailable.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BIN=${PQ_DOCTOR_BIN:-"$ROOT/target/debug/pq-doctor"}
FIXTURES="$ROOT/tests/fixtures/cloud"
EMULATORS=${EMULATORS:-auto}
FAKE_GCS_IMAGE=${FAKE_GCS_IMAGE:-fsouza/fake-gcs-server:latest}

die() { echo "gcp-azure-playground: $*" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || die "python3 is required"
if [ ! -x "$BIN" ]; then
  echo "gcp-azure-playground: building $BIN" >&2
  cargo build -p pq-doctor --locked --manifest-path "$ROOT/Cargo.toml" --quiet
fi

TMP=$(mktemp -d "${TMPDIR:-/tmp}/pq-doctor-gcp-az-playground.XXXXXX")
GCS_CONTAINER=""
cleanup() {
  if [ -n "$GCS_CONTAINER" ]; then
    docker rm -f "$GCS_CONTAINER" >/dev/null 2>&1 || true
  fi
  if [ -z "${KEEP_PLAYGROUND:-}" ]; then
    rm -rf "$TMP"
  else
    echo "gcp-azure-playground: kept $TMP (KEEP_PLAYGROUND=1)" >&2
  fi
}
trap cleanup EXIT INT TERM

mkdir -p "$TMP/bin" "$TMP/home" "$TMP/gcloud-config" "$TMP/az-config"
export PQ_CLOUD_FIXTURES="$FIXTURES"
export PQ_CLOUD_LOG="$TMP/calls.log"
: >"$PQ_CLOUD_LOG"

cat >"$TMP/bin/cloud-replay" <<'PY'
#!/usr/bin/env python3
"""Replay sanitized gcloud/az CLI responses from recorded fixture files."""
import json
import os
import sys
from pathlib import Path

fixtures = Path(os.environ["PQ_CLOUD_FIXTURES"])
log = os.environ["PQ_CLOUD_LOG"]
prog = os.path.basename(sys.argv[0])
args = sys.argv[1:]
with open(log, "a", encoding="utf-8") as f:
    f.write(prog + " " + " ".join(args) + "\n")


def flag(args, name):
    for i, a in enumerate(args):
        if a == name and i + 1 < len(args):
            return args[i + 1]
        if a.startswith(name + "="):
            return a.split("=", 1)[1]
    return None


def fail(msg):
    sys.stderr.write(f"replay: unsupported {prog} {' '.join(args)} ({msg})\n")
    raise SystemExit(42)


def show(rel):
    path = fixtures / rel
    if not path.is_file():
        fail(f"missing fixture {rel}")
    text = path.read_text(encoding="utf-8")
    sys.stdout.write(text)
    if not text.endswith("\n"):
        sys.stdout.write("\n")


def out(value):
    sys.stdout.write(json.dumps(value) + "\n")


GCLOUD_LISTS = {
    "compute target-https-proxies list": "gcp/compute-target-https-proxies-list.json",
    "compute target-ssl-proxies list": "gcp/compute-target-ssl-proxies-list.json",
    "compute ssl-policies list": "gcp/compute-ssl-policies-list.json",
    "compute forwarding-rules list": "gcp/compute-forwarding-rules-list.json",
    "compute ssl-certificates list": "gcp/compute-ssl-certificates-list.json",
    "certificate-manager certificates list": "gcp/certificate-manager-certificates-list.json",
    "storage buckets list": "gcp/storage-buckets-list.json",
    "compute disks list": "gcp/compute-disks-list.json",
    "compute snapshots list": "gcp/compute-snapshots-list.json",
    "sql instances list": "gcp/sql-instances-list.json",
    "bigquery datasets list": "gcp/bigquery-datasets-list.json",
    "spanner instances list": "gcp/spanner-instances-list.json",
    "filestore instances list": "gcp/filestore-instances-list.json",
    "bigtable instances list": "gcp/bigtable-instances-list.json",
    "firestore databases list": "gcp/firestore-databases-list.json",
    "alloydb clusters list": "gcp/alloydb-clusters-list.json",
}

if prog == "gcloud":
    raw = " ".join(args)
    if raw == "config get-value project":
        sys.stdout.write("shop-prod-4821\n")
        raise SystemExit(0)
    if "kms locations list" in raw:
        out([{
            "name": "projects/shop-prod-4821/locations/europe-west1",
            "locationId": "europe-west1",
        }])
        raise SystemExit(0)
    if "kms keyrings list" in raw:
        if flag(args, "--location") == "europe-west1":
            out([{
                "name": "projects/shop-prod-4821/locations/europe-west1/keyRings/shop"
            }])
        else:
            out([])
        raise SystemExit(0)
    if "kms keys list" in raw:
        if (
            flag(args, "--location") == "europe-west1"
            and flag(args, "--keyring") == "shop"
        ):
            show("gcp/kms-keys-list.json")
        else:
            out([])
        raise SystemExit(0)
    for prefix, rel in GCLOUD_LISTS.items():
        if raw.startswith(prefix + " "):
            show(rel)
            raise SystemExit(0)
    fail("unknown gcloud command")


def az_clean(args):
    clean = []
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-o", "--output") and i + 1 < len(args) and args[i + 1] == "json":
            i += 2
            continue
        if a == "--subscription":
            i += 2
            continue
        if a.startswith("--subscription="):
            i += 1
            continue
        clean.append(a)
        i += 1
    return clean


if prog == "az":
    c = az_clean(args)
    fixed = {
        ("account", "show"): "azure/account-show.json",
        ("network", "application-gateway", "list"): "azure/network-application-gateway-list.json",
        ("afd", "profile", "list"): "azure/afd-profile-list.json",
        ("webapp", "list"): "azure/webapp-list.json",
        ("storage", "account", "list"): "azure/storage-account-list.json",
        ("disk", "list"): "azure/disk-list.json",
        ("cosmosdb", "list"): "azure/cosmosdb-list.json",
        ("acr", "list"): "azure/acr-list.json",
        ("redis", "list"): "azure/redis-list.json",
        ("servicebus", "namespace", "list"): "azure/servicebus-namespace-list.json",
        ("postgres", "flexible-server", "list"): "azure/postgres-flexible-server-list.json",
        ("mysql", "flexible-server", "list"): "azure/mysql-flexible-server-list.json",
        ("sql", "server", "list"): "azure/sql-server-list.json",
        ("sql", "db", "list"): "azure/sql-database-list.shop-sql.json",
        ("keyvault", "certificate", "show"): "azure/keyvault-certificate-show.shop-kv.json",
    }
    for prefix, rel in fixed.items():
        if tuple(c[: len(prefix)]) == prefix:
            show(rel)
            raise SystemExit(0)
    if c[:3] == ["afd", "endpoint", "list"]:
        if flag(c, "--profile-name") == "shop-fd":
            show("azure/afd-endpoint-list.shop-fd.json")
        else:
            out([])
        raise SystemExit(0)
    if c[:3] == ["afd", "custom-domain", "list"]:
        if flag(c, "--profile-name") == "shop-fd":
            show("azure/afd-custom-domain-list.shop-fd.json")
        else:
            out([])
        raise SystemExit(0)
    if c[:4] == ["sql", "db", "tde", "show"]:
        db = flag(c, "--database")
        if db in ("shop-db", "legacy-sql-db"):
            show(f"azure/sql-tde-show.shop-sql.{db}.json")
            raise SystemExit(0)
        fail(f"unknown database {db}")
    if c[:2] == ["keyvault", "list"]:
        out([{
            "id": "/subscriptions/00000000-1111-2222-3333-444444444444/resourceGroups/shop-rg/providers/Microsoft.KeyVault/vaults/shop-kv",
            "name": "shop-kv",
            "type": "Microsoft.KeyVault/vaults",
            "properties": {"vaultUri": "https://shop-kv.vault.azure.net/"},
        }])
        raise SystemExit(0)
    if c[:3] == ["keyvault", "certificate", "list"]:
        out([{
            "id": "https://shop-kv.vault.azure.net/certificates/shop-tls",
            "name": "shop-tls",
        }])
        raise SystemExit(0)
    if c[:3] == ["keyvault", "key", "list"]:
        out([
            {
                "kid": "https://shop-kv.vault.azure.net/keys/shop-aes",
                "attributes": {"enabled": True},
            },
            {
                "kid": "https://shop-kv.vault.azure.net/keys/shop-rsa",
                "attributes": {"enabled": True},
            },
        ])
        raise SystemExit(0)
    if c[:3] == ["keyvault", "key", "show"]:
        kid = flag(c, "--id") or ""
        if kid.endswith("/keys/shop-aes"):
            show("azure/keyvault-key-show.shop-kv.oct.json")
            raise SystemExit(0)
        if kid.endswith("/keys/shop-rsa"):
            show("azure/keyvault-key-show.shop-kv.rsa.json")
            raise SystemExit(0)
        fail(f"unknown key {kid}")
    if c[:4] == ["keyvault", "key", "rotation-policy", "show"]:
        out({
            "attributes": {"enabled": True},
            "lifetimeActions": [{
                "action": {"type": "Rotate"},
                "trigger": {"timeBeforeExpiry": "P30D"},
            }],
        })
        raise SystemExit(0)
    fail("unknown az command")

fail(f"unknown command name {prog}")
PY
chmod +x "$TMP/bin/cloud-replay"
ln -s cloud-replay "$TMP/bin/gcloud"
ln -s cloud-replay "$TMP/bin/az"

export PATH="$TMP/bin:$PATH"
export HOME="$TMP/home"
export CLOUDSDK_CONFIG="$TMP/gcloud-config"
export AZURE_CONFIG_DIR="$TMP/az-config"
export NO_COLOR=1
unset GOOGLE_APPLICATION_CREDENTIALS CLOUDSDK_AUTH_ACCESS_TOKEN AZURE_ACCESS_TOKEN AZURE_SECRET
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_PROFILE 2>/dev/null || true

run_cloud() {
  local name=$1
  shift
  set +e
  "$BIN" "$@" >"$TMP/$name.out" 2>"$TMP/$name.err"
  local rc=$?
  set -e
  if [ "$rc" -ne 0 ] && [ "$rc" -ne 2 ]; then
    cat "$TMP/$name.err" >&2
    die "$name exited $rc"
  fi
}

echo "gcp-azure-playground: replaying sanitized GCP CLI output"
run_cloud gcp-online cloud gcp --online --project shop-prod-4821 --json
run_cloud gcp-offline cloud gcp --from-json "$FIXTURES/gcp" --json
run_cloud gcp-redacted cloud gcp --from-json "$FIXTURES/gcp" --json --redact-key k --fix
run_cloud gcp-plan cloud gcp --plan --online --project shop-prod-4821 --json

echo "gcp-azure-playground: replaying sanitized Azure CLI output"
run_cloud azure-online cloud azure --online --subscription 00000000-1111-2222-3333-444444444444 --json
run_cloud azure-offline cloud azure --from-json "$FIXTURES/azure" --json
run_cloud azure-redacted cloud azure --from-json "$FIXTURES/azure" --json --redact-key k --fix
run_cloud azure-plan cloud azure --plan --online --subscription 00000000-1111-2222-3333-444444444444 --json

TMP="$TMP" python3 - <<'PY'
import collections
import json
import os
from pathlib import Path

tmp = Path(os.environ["TMP"])


def load(name):
    return json.loads((tmp / f"{name}.out").read_text(encoding="utf-8"))


def by_check(v):
    out = collections.defaultdict(list)
    for f in v["findings"]:
        out[f["check"]].append((f["layer"], f["status"]))
    return out


def rows(v):
    return [(f["check"], f["layer"], f["status"]) for f in v["findings"]]


gcp_online = load("gcp-online")
gcp_offline = load("gcp-offline")
assert gcp_online["scope"] == "cloud-gcp"
assert gcp_online["asset"] == "shop-prod-4821"
assert gcp_online["labels"]["cloud"] == "gcp"
assert gcp_online.get("notes", []) == [], gcp_online.get("notes")
assert rows(gcp_online) == rows(gcp_offline), "GCP online replay and --from-json rows differ"
assert len(gcp_online["findings"]) == 28, len(gcp_online["findings"])
g = by_check(gcp_online)
assert len(g["gcp-ssl-policy"]) == 3
assert len(g["cloud-cert"]) == 2
for check, expected in {
    "gcp-bucket-encryption": [
        ("Cloud Storage bucket shop-assets", "pq"),
        ("Cloud Storage bucket shop-cmek", "pq"),
    ],
    "gcp-disk-encryption": [
        ("Compute Engine disk shop-cmek", "pq"),
        ("Compute Engine disk shop-data", "pq"),
    ],
    "gcp-snapshot-encryption": [
        ("Compute Engine snapshot shop-cmek", "pq"),
        ("Compute Engine snapshot shop-plain", "pq"),
    ],
    "gcp-kms-key": [
        ("Cloud KMS key data-key", "pq"),
        ("Cloud KMS key pq-key", "pq"),
        ("Cloud KMS key signing-key", "not_pq"),
    ],
    "gcp-cloudsql-encryption": [
        ("Cloud SQL instance shop-sql", "pq"),
        ("Cloud SQL instance shop-sql-gmek", "pq"),
    ],
    "gcp-bigquery-encryption": [
        ("BigQuery dataset shop_analytics", "pq"),
        ("BigQuery dataset shop_cmek", "pq"),
    ],
    "gcp-spanner-encryption": [
        ("Cloud Spanner instance shop-spanner", "pq"),
        ("Cloud Spanner instance shop-spanner-cmek", "pq"),
    ],
    "gcp-filestore-encryption": [
        ("Filestore instance shop-filestore", "pq"),
        ("Filestore instance shop-filestore-cmek", "pq"),
    ],
    "gcp-bigtable-encryption": [
        ("Bigtable instance shop-bigtable", "pq"),
        ("Bigtable instance shop-bigtable-cmek", "pq"),
    ],
    "gcp-firestore-encryption": [
        ("Firestore database (default)", "pq"),
        ("Firestore database shop-cmek", "pq"),
    ],
    "gcp-alloydb-encryption": [
        ("AlloyDB cluster shop-alloydb", "pq"),
        ("AlloyDB cluster shop-alloydb-cmek", "pq"),
    ],
}.items():
    assert g[check] == expected, f"{check}: {g[check]} != {expected}"
assert all(f["status"] != "unknown" for f in gcp_online["findings"])
contacted = {c["host"] for c in gcp_online.get("contacted", [])}
for host in (
    "compute.googleapis.com",
    "storage.googleapis.com",
    "cloudkms.googleapis.com",
    "alloydb.googleapis.com",
):
    assert host in contacted, f"{host} not in {contacted}"
gcp_plan = load("gcp-plan")["runs"]
assert any("gcloud compute snapshots list" in r for r in gcp_plan), gcp_plan
assert any("gcloud alloydb clusters list" in r for r in gcp_plan), gcp_plan
gcp_out = (tmp / "gcp-redacted.out").read_text(encoding="utf-8")
for leak in (
    "shop-prod-4821",
    "shop-proxy",
    "legacy-compat",
    "34.120.10.20",
    "shop-assets",
    "bucket-key",
    "snapshot-key",
    "alloydb-key",
    "shop-alloydb",
):
    assert leak not in gcp_out, f"GCP redaction leaked {leak}"

azure_online = load("azure-online")
azure_offline = load("azure-offline")
assert azure_online["scope"] == "cloud-azure"
assert azure_online["asset"] == "00000000-1111-2222-3333-444444444444"
assert azure_online["labels"]["cloud"] == "azure"
assert azure_online.get("notes", []) == [], azure_online.get("notes")
assert rows(azure_online) == rows(azure_offline), (
    "Azure online replay and --from-json rows differ: "
    f"online-only={set(rows(azure_online)) - set(rows(azure_offline))} "
    f"offline-only={set(rows(azure_offline)) - set(rows(azure_online))}"
)
a = by_check(azure_online)
for check, expected in {
    "azure-afd-tls": [
        ("Front Door endpoint shop-fd-ep-abc123.z01.azurefd.net", "pq"),
        ("Front Door domain legacy.example.com", "not_pq"),
        ("Front Door domain shop.example.com", "pq"),
        ("Front Door domain strict.example.com", "pq"),
    ],
    "azure-appgw-policy": [
        ("Application Gateway shop-agw TLS policy", "unknown"),
        ("Application Gateway shop-agw SSL profile legacy-clients", "not_pq"),
        ("Application Gateway old-agw TLS policy", "not_pq"),
    ],
    "azure-appservice-tls": [
        ("Function app shop-jobs", "unknown"),
        ("App Service shop-web", "partial"),
        ("App Service shop-web-ase", "unknown"),
    ],
    "azure-keyvault-key": [
        ("Key Vault key shop-aes", "info"),
        ("Key Vault key shop-rsa", "not_pq"),
    ],
    "azure-redis-encryption": [
        ("Redis cache legacy-redis encryption", "not_pq"),
        ("Redis cache shop-redis encryption", "pq"),
    ],
    "azure-servicebus-encryption": [
        ("Service Bus namespace shop-bus encryption", "pq"),
        ("Service Bus namespace shop-bus-cmk encryption", "info"),
    ],
    "azure-acr-encryption": [
        ("Container registry shopacr encryption", "pq"),
        ("Container registry shopacr-cmk encryption", "info"),
    ],
}.items():
    assert a[check] == expected, f"{check}: {a[check]} != {expected}"
assert all(f["status"] != "unknown" for f in azure_online["findings"] if f["check"] not in ("azure-appgw-policy", "azure-appservice-tls"))
contacted = {c["host"] for c in azure_online.get("contacted", [])}
assert "management.azure.com" in contacted, contacted
azure_plan = load("azure-plan")["runs"]
assert any("az redis list" in r for r in azure_plan), azure_plan
assert any("az servicebus namespace list" in r for r in azure_plan), azure_plan
azure_out = (tmp / "azure-redacted.out").read_text(encoding="utf-8")
for leak in (
    "00000000-1111-2222-3333-444444444444",
    "shop-rg",
    "shop-kv",
    "shop-agw",
    "shop-data",
    "shop-rsa",
    "shop-redis",
    "legacy-redis",
    "shop-bus",
    "servicebus-key",
):
    assert leak not in azure_out, f"Azure redaction leaked {leak}"

print("gcp-azure-playground: replay verified (GCP 28 rows, Azure %d rows)" % len(azure_online["findings"]))
PY

run_emulators() {
  local port container endpoint buckets
  command -v docker >/dev/null 2>&1 || {
    [ "$EMULATORS" = "1" ] && die "EMULATORS=1 requires docker"
    echo "gcp-azure-playground: docker not found; skipping GCS emulator smoke" >&2
    return 0
  }
  if ! docker info >/dev/null 2>&1; then
    [ "$EMULATORS" = "1" ] && die "EMULATORS=1 requires a running Docker daemon"
    echo "gcp-azure-playground: Docker daemon unavailable; skipping GCS emulator smoke" >&2
    return 0
  fi
  port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')
  container="pq-doctor-fake-gcs-$$"
  endpoint="http://127.0.0.1:$port"
  if ! docker run -d --rm --name "$container" -p "127.0.0.1:$port:4443" \
    "$FAKE_GCS_IMAGE" -scheme http -public-host "127.0.0.1:$port" >/dev/null; then
    [ "$EMULATORS" = "1" ] && die "could not start $FAKE_GCS_IMAGE"
    echo "gcp-azure-playground: could not start $FAKE_GCS_IMAGE; skipping GCS emulator smoke" >&2
    return 0
  fi
  GCS_CONTAINER="$container"
  for _ in $(seq 1 60); do
    if curl -fsS -m 2 "$endpoint/storage/v1/b?project=playground" >/dev/null 2>&1; then
      break
    fi
    sleep 0.5
  done
  curl -fsS -m 2 "$endpoint/storage/v1/b?project=playground" >/dev/null ||
    die "fake-gcs-server did not start on $endpoint"
  curl -fsS -X POST "$endpoint/storage/v1/b?project=playground" \
    -H 'Content-Type: application/json' \
    -d '{"name":"shop-emulator"}' >/dev/null ||
    die "could not create bucket in fake-gcs-server"
  buckets="$TMP/gcs-emulator-buckets.json"
  curl -fsS "$endpoint/storage/v1/b?project=playground&alt=json" >"$TMP/gcs-emulator-list.json"
  TMP="$TMP" python3 - <<'PY'
import json, os
from pathlib import Path
raw = json.loads((Path(os.environ["TMP"]) / "gcs-emulator-list.json").read_text(encoding="utf-8"))
items = raw.get("items", [])
# `gcloud storage buckets list --format=json` prints the bucket items as a
# JSON array; normalize the emulator envelope the same way.
Path(os.environ["TMP"], "gcs-emulator-buckets.json").write_text(
    json.dumps(items, indent=2) + "\n", encoding="utf-8"
)
PY
  run_cloud gcp-emulator cloud gcp --from-json "$buckets" --json
  GCP_EMULATOR="$TMP/gcp-emulator.out" python3 - <<'PY'
import json, os
v = json.load(open(os.environ["GCP_EMULATOR"], encoding="utf-8"))
rows = [(f["check"], f["layer"], f["status"]) for f in v["findings"]]
assert ("gcp-bucket-encryption", "Cloud Storage bucket shop-emulator", "pq") in rows, rows
assert v.get("notes", []) == [], v.get("notes")
print("gcp-azure-playground: ok: GCS emulator bucket row verified")
PY
  docker rm -f "$container" >/dev/null 2>&1 || true
  GCS_CONTAINER=""
}

case "$EMULATORS" in
  0|false|no) echo "gcp-azure-playground: EMULATORS=$EMULATORS; skipping GCS emulator smoke" >&2 ;;
  auto|1|true|yes)
    echo "gcp-azure-playground: GCS emulator smoke ($EMULATORS)"
    run_emulators
    ;;
  *) die "unknown EMULATORS=$EMULATORS (use auto, 1 or 0)" ;;
esac

echo "gcp-azure-playground: ok: GCP/Azure contract replay verified"
