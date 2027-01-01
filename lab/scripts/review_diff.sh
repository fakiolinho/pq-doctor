#!/usr/bin/env bash
# Behaviour diff for a lab pull request. Builds the current branch and main,
# starts both locally on different ports, runs the capture_clients.sh client
# set (OpenSSL 3.5, pq-doctor, Go, Java) against every host, and writes one
# table: host, client, check, main result, branch result, same or different.
# It posts nothing. The table is an artifact; paste it into the PR description.
#
# Live mode (--live --expected <review-diff.json>):
#   runs the same one-worker client set against the live hostnames, max two
#   requests per second, compares with the reviewed branch column, and exits
#   nonzero on any difference. Used by the deploy job before keeping a release.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${REVIEW_DIFF_OUT:-$ROOT/lab-review-diff}"
MODE="local"
EXPECTED=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --live) MODE="live"; shift ;;
    --expected) EXPECTED="${2:?missing --expected file}"; shift 2 ;;
    --out) OUT="${2:?missing --out directory}"; shift 2 ;;
    -h|--help) sed -n '1,14p' "$0"; exit 0 ;;
    *) echo "error: unknown argument: $1" >&2; exit 2 ;;
  esac
done
mkdir -p "$OUT"

OPENSSL="${OPENSSL_BIN:-openssl}"
PYTHON="${PYTHON:-python3}"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/pq-review-diff.XXXXXX")"
PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do kill "$pid" 2>/dev/null || true; done
  if [ -n "${MAIN_SRC:-}" ]; then
    git -C "$ROOT" worktree remove --force "$MAIN_SRC" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

# Host order used by the review table. Each row is id, SNI, root file, groups.
HOSTS=(
  "base lab.postquantumindex.org public.pem X25519MLKEM768"
  "hello hello.lab.postquantumindex.org public.pem X25519MLKEM768"
  "pq-only pq-only.lab.postquantumindex.org public.pem X25519MLKEM768"
  "classical classical.lab.postquantumindex.org public.pem X25519"
  "p384-only p384-only.lab.postquantumindex.org public.pem X25519MLKEM768"
  "mldsa44 mldsa44.lab.postquantumindex.org mldsa44.pem X25519MLKEM768"
  "mldsa65 mldsa65.lab.postquantumindex.org mldsa65.pem X25519MLKEM768"
  "mldsa87 mldsa87.lab.postquantumindex.org mldsa87.pem SecP384r1MLKEM1024"
  "mixed mixed.lab.postquantumindex.org classical.pem X25519MLKEM768"
)

ensure_git_safe() {
  git config --global --add safe.directory "$1" >/dev/null 2>&1 || true
}

run_timeout() {
  if command -v timeout >/dev/null 2>&1; then
    timeout 35 "$@"
  else
    "$@"
  fi
}

require_tool() {
  command -v "$1" >/dev/null 2>&1 || { echo "error: required client tool not found: $1" >&2; exit 1; }
}

prepare_clients() {
  require_tool "$OPENSSL"
  require_tool go
  require_tool javac
  require_tool java
  go build -o "$TMP/labclient-go" "$ROOT/lab/clients/go/main.go"
  mkdir -p "$TMP/labclient-java"
  javac -d "$TMP/labclient-java" "$ROOT/lab/clients/java/LabClient.java"
}

build_side() { # <src-root> <out-bin-dir>
  local src="$1" out="$2"
  mkdir -p "$out"
  (cd "$src" && CARGO_TARGET_DIR="$ROOT/target" cargo build --locked -p pq-lab -p pq-doctor) >&2
  cp "$ROOT/target/debug/pq-lab" "$out/pq-lab"
  cp "$ROOT/target/debug/pq-doctor" "$out/pq-doctor"
}

build_local() {
  ensure_git_safe "$ROOT"
  echo "building branch..." >&2
  build_side "$ROOT" "$TMP/branch-bin"
  MAIN_REF="${REVIEW_MAIN_REF:-origin/main}"
  if ! git -C "$ROOT" rev-parse --verify "$MAIN_REF^{commit}" >/dev/null 2>&1; then
    MAIN_REF="main"
  fi
  echo "building main ($MAIN_REF)..." >&2
  MAIN_SRC="$TMP/main-src"
  git -C "$ROOT" worktree add --detach "$MAIN_SRC" "$MAIN_REF" >&2
  ensure_git_safe "$MAIN_SRC"
  build_side "$MAIN_SRC" "$TMP/main-bin"
  git -C "$ROOT" worktree remove --force "$MAIN_SRC" >/dev/null 2>&1 || true
  MAIN_SRC=""
}

make_config() { # <name> <port> <metrics-port> <out>
  local name="$1" port="$2" mport="$3" out="$4"
  mkdir -p "$TMP/state-$name"
  sed \
    -e "s|^listen = .*|listen = \"127.0.0.1:$port\"|" \
    -e "s|^metrics_listen = .*|metrics_listen = \"127.0.0.1:$mport\"|" \
    -e "s|^status_file = .*|status_file = \"$TMP/state-$name/status.json\"|" \
    -e "s|^counters_file = .*|counters_file = \"$TMP/state-$name/counters.json\"|" \
    "$ROOT/lab/.dev/config.toml" >"$out"
}

wait_port() { # <port>
  local port="$1"
  for _ in $(seq 1 60); do
    if "$PYTHON" -c "import socket,sys; s=socket.create_connection(('127.0.0.1', int(sys.argv[1])), .2); s.close()" "$port" 2>/dev/null; then
      return 0
    fi
    sleep 0.2
  done
  echo "error: server did not start on port $port" >&2
  return 1
}

start_local_servers() {
  OPENSSL_BIN="$OPENSSL" bash "$ROOT/lab/testca/dev-ca.sh" >/dev/null
  local branch_port="${REVIEW_BRANCH_PORT:-18443}"
  local main_port="${REVIEW_MAIN_PORT:-18444}"
  make_config branch "$branch_port" 19101 "$TMP/branch.toml"
  make_config main "$main_port" 19102 "$TMP/main.toml"
  "$TMP/branch-bin/pq-lab" --config "$TMP/branch.toml" >"$TMP/branch.log" 2>&1 &
  PIDS+=("$!")
  "$TMP/main-bin/pq-lab" --config "$TMP/main.toml" >"$TMP/main.log" 2>&1 &
  PIDS+=("$!")
  wait_port "$branch_port"
  wait_port "$main_port"
  BRANCH_PORT="$branch_port"
  MAIN_PORT="$main_port"
}

root_for() { # <mode> <root-file>
  local mode="$1" rootfile="$2"
  if [ "$mode" = "live" ]; then
    if [ "$rootfile" = "public.pem" ]; then
      echo "/etc/ssl/certs/ca-certificates.crt"
    else
      echo "$ROOT/lab/testca/roots/$rootfile"
    fi
  else
    echo "$ROOT/lab/.dev/ca/roots/$rootfile"
  fi
}

sleep_live() {
  if [ "$MODE" = "live" ]; then sleep 0.5; fi
}

run_clients() { # <side> <mode> <port> <raw-dir>
  local side="$1" mode="$2" port="$3" raw="$4"
  local connect_port="$port"
  if [ "$mode" = "live" ]; then connect_port=443; fi
  local raw_side="$raw/$side"
  mkdir -p "$raw_side/openssl" "$raw_side/pq-doctor" "$raw_side/go" "$raw_side/java"

  echo "[$side] openssl client..." >&2
  while read -r id sni rootfile groups; do
    local connect="$sni:$connect_port"
    if [ "$mode" != "live" ]; then connect="127.0.0.1:$connect_port"; fi
    local root; root="$(root_for "$mode" "$rootfile")"
    {
      printf 'GET /hello.json HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$sni"
    } | run_timeout "$OPENSSL" s_client -connect "$connect" -servername "$sni" \
        -CAfile "$root" -groups "$groups" -tls1_3 -quiet >"$raw_side/openssl/$id.txt" 2>&1 || true
    sleep_live
  done <<EOF
$(printf '%s\n' "${HOSTS[@]}")
EOF

  echo "[$side] pq-doctor client..." >&2
  local doctor="${PQ_DOCTOR_BIN:-}"
  if [ "$mode" != "live" ]; then doctor="$TMP/branch-bin/pq-doctor"; fi
  if [ -z "$doctor" ] || [ ! -e "$doctor" ]; then
    echo "error: pq-doctor client binary not found for $mode mode (set PQ_DOCTOR_BIN)" >&2
    exit 1
  fi
  if [ ! -x "$doctor" ]; then
    echo "error: pq-doctor client binary not executable for $mode mode: $doctor" >&2
    exit 1
  fi
  while read -r id sni rootfile groups; do
    local url="https://$sni:$connect_port"
    if [ "$mode" != "live" ]; then url="https://127.0.0.1:$connect_port"; fi
    if [ "$id" = "mldsa87" ]; then
      "$doctor" probe "$url" --sni "$sni" --profile cnsa2 --json >"$raw_side/pq-doctor/$id.txt" 2>&1 || true
    else
      "$doctor" probe "$url" --sni "$sni" --json >"$raw_side/pq-doctor/$id.txt" 2>&1 || true
    fi
    sleep_live
  done <<EOF
$(printf '%s\n' "${HOSTS[@]}")
EOF

  echo "[$side] go client..." >&2
  while read -r id sni rootfile groups; do
    local connect="$sni:$connect_port"
    if [ "$mode" != "live" ]; then connect="127.0.0.1:$connect_port"; fi
    local root; root="$(root_for "$mode" "$rootfile")"
    "$TMP/labclient-go" "$connect" "$sni" "$root" >"$raw_side/go/$id.txt" 2>&1 || true
    sleep_live
  done <<EOF
$(printf '%s\n' "${HOSTS[@]}")
EOF

  echo "[$side] java client..." >&2
  while read -r id sni rootfile groups; do
    local connect="$sni:$connect_port"
    if [ "$mode" != "live" ]; then connect="127.0.0.1:$connect_port"; fi
    local root; root="$(root_for "$mode" "$rootfile")"
    java -cp "$TMP/labclient-java" LabClient "$connect" "$sni" "$root" >"$raw_side/java/$id.txt" 2>/dev/null || true
    sleep_live
  done <<EOF
$(printf '%s\n' "${HOSTS[@]}")
EOF
}

prepare_clients

if [ "$MODE" = "local" ]; then
  build_local
  start_local_servers
  rm -rf "$OUT/raw"
  run_clients main local "$MAIN_PORT" "$OUT/raw"
  run_clients branch local "$BRANCH_PORT" "$OUT/raw"
  "$PYTHON" "$ROOT/lab/scripts/review_diff_table.py" local \
    --raw-main "$OUT/raw/main" --raw-branch "$OUT/raw/branch" --out "$OUT" \
    --main-ref "${REVIEW_MAIN_REF:-origin/main}" --branch-ref "$(git -C "$ROOT" rev-parse --abbrev-ref HEAD)"
  exit 0
fi

# Live mode: one worker, sequential requests, 0.5 s apart (at most 2/s).
if [ -z "$EXPECTED" ] || [ ! -f "$EXPECTED" ]; then
  echo "error: --live requires --expected <review-diff.json>" >&2
  exit 2
fi
rm -rf "$OUT/raw"
run_clients live live 443 "$OUT/raw"
"$PYTHON" "$ROOT/lab/scripts/review_diff_table.py" compare \
  --raw-live "$OUT/raw/live" --expected "$EXPECTED" --out "$OUT"
