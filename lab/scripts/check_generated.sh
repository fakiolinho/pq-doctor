#!/usr/bin/env bash
# Fails if the committed lab/openapi.json or lab/postman.json differs from
# what the binary and the generator produce.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="${PQ_LAB_BIN:-$ROOT/target/debug/pq-lab}"
PYTHON="${PYTHON:-python3}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

"$BIN" openapi >"$tmp/openapi.json"
if ! diff -u "$ROOT/lab/openapi.json" "$tmp/openapi.json" >"$tmp/openapi.diff"; then
  echo "FAIL: lab/openapi.json differs from the generated document" >&2
  head -40 "$tmp/openapi.diff" >&2
  exit 1
fi
"$PYTHON" "$ROOT/lab/scripts/openapi_to_postman.py" "$ROOT/lab/openapi.json" >"$tmp/postman.json"
if ! diff -u "$ROOT/lab/postman.json" "$tmp/postman.json" >"$tmp/postman.diff"; then
  echo "FAIL: lab/postman.json differs from the generated collection" >&2
  head -40 "$tmp/postman.diff" >&2
  exit 1
fi
if ! "$PYTHON" "$ROOT/lab/scripts/check_no_leaks.py"; then
  echo "FAIL: public examples or generated specs contain developer/server paths" >&2
  exit 1
fi
# Hostname table in the OpenAPI description must match the shared data file.
"$PYTHON" - "$ROOT/lab/openapi.json" "$ROOT/lab/hostnames.json" <<'PY'
import json, sys
from pathlib import Path
openapi = json.loads(Path(sys.argv[1]).read_text())
shared = json.loads(Path(sys.argv[2]).read_text())
desc = openapi["info"]["description"]
for h in shared["hostnames"]:
    assert h["hostname"] in desc, f"hostname {h['hostname']} missing from OpenAPI description"
print("lab/openapi.json and lab/postman.json match; hostname table is in sync")
PY
