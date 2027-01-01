#!/usr/bin/env bash
# Capture the per-hostname client handshakes under lab/examples/captures/:
# OpenSSL 3.5 s_client (Debian 13), pq-doctor, Go and Java, plus the expected
# failures (classical-only client to pq-only; Java to the ML-DSA hosts).
# Requires Docker (Debian 13, golang:1.28rc1, eclipse-temurin:26-jdk) and a
# local dev CA (lab/testca/dev-ca.sh). Starts its own pq-lab on 0.0.0.0:8443.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="${PQ_LAB_BIN:-$ROOT/target/debug/pq-lab}"
PQDOCTOR="${PQ_DOCTOR_BIN:-$ROOT/target/debug/pq-doctor}"
CONFIG="$ROOT/lab/.dev/config.toml"
CAPCONF="$ROOT/lab/.dev/capture-config.toml"
OUT="$ROOT/lab/examples/captures"
CA="$ROOT/lab/.dev/ca"
mkdir -p "$OUT/openssl" "$OUT/pq-doctor" "$OUT/go" "$OUT/java"

sed 's/^listen = .*/listen = "0.0.0.0:8443"/' "$CONFIG" >"$CAPCONF"
"$BIN" --config "$CAPCONF" >"$ROOT/lab/.dev/capture-clients.log" 2>&1 &
PID=$!
trap 'kill $PID 2>/dev/null || true' EXIT
sleep 1

HOSTS=(
  "base lab.postquantumindex.org public.pem X25519MLKEM768"
  "hello hello.lab.postquantumindex.org public.pem X25519MLKEM768"
  "pq-only pq-only.lab.postquantumindex.org public.pem X25519MLKEM768"
  "p384-only p384-only.lab.postquantumindex.org public.pem X25519MLKEM768"
  "classical classical.lab.postquantumindex.org public.pem X25519"
  "mldsa44 mldsa44.lab.postquantumindex.org mldsa44.pem X25519MLKEM768"
  "mldsa65 mldsa65.lab.postquantumindex.org mldsa65.pem X25519MLKEM768"
  "mldsa87 mldsa87.lab.postquantumindex.org mldsa87.pem SecP384r1MLKEM1024"
  "mixed mixed.lab.postquantumindex.org classical.pem X25519MLKEM768"
)

# OpenSSL 3.5 s_client in Debian 13
docker run --rm --add-host host.docker.internal:host-gateway \
  -v "$CA:/ca:ro" -v "$OUT/openssl:/out" debian:13 sh -c '
  set -e
  apt-get update -qq >/dev/null 2>&1
  apt-get install -y -qq openssl >/dev/null 2>&1
  openssl version > /out/version.txt
  while read -r id sni root groups; do
    {
      echo "# openssl s_client (OpenSSL 3.5, Debian 13) -> $sni"
      echo "# command: openssl s_client -connect host:8443 -servername $sni -CAfile roots/$root -groups $groups -tls1_3"
      echo | openssl s_client -connect host.docker.internal:8443 -servername "$sni" \
        -CAfile "/ca/roots/$root" -groups "$groups" -tls1_3 2>&1 \
        | grep -E "Protocol:|Cipher is |Negotiated TLS1.3 group|Peer signature type|Verify return code|alert|error" || true
    } > "/out/$id.txt"
  done <<EOF
base lab.postquantumindex.org public.pem X25519MLKEM768
hello hello.lab.postquantumindex.org public.pem X25519MLKEM768
pq-only pq-only.lab.postquantumindex.org public.pem X25519MLKEM768
p384-only p384-only.lab.postquantumindex.org public.pem X25519MLKEM768
classical classical.lab.postquantumindex.org public.pem X25519
mldsa44 mldsa44.lab.postquantumindex.org mldsa44.pem X25519MLKEM768
mldsa65 mldsa65.lab.postquantumindex.org mldsa65.pem X25519MLKEM768
mldsa87 mldsa87.lab.postquantumindex.org mldsa87.pem SecP384r1MLKEM1024
mixed mixed.lab.postquantumindex.org classical.pem X25519MLKEM768
EOF
  {
    echo "# expected failure: classical-only client against pq-only"
    echo "# command: openssl s_client -connect host:8443 -servername pq-only.lab.postquantumindex.org -CAfile roots/public.pem -groups X25519 -tls1_3"
    echo | openssl s_client -connect host.docker.internal:8443 \
      -servername pq-only.lab.postquantumindex.org -CAfile /ca/roots/public.pem \
      -groups X25519 -tls1_3 2>&1 | grep -E "alert|error" || true
  } > /out/pq-only-classical.txt
'

# pq-doctor probe (local binary, --sni hostname)
for row in "${HOSTS[@]}"; do
  read -r id sni root groups <<<"$row"
  extra=()
  if [ "$id" = "mldsa87" ]; then extra=(--profile cnsa2); fi
  if [ "$id" = "mldsa87" ]; then
    "$PQDOCTOR" probe https://127.0.0.1:8443 --sni "$sni" --profile cnsa2 --json >"$OUT/pq-doctor/$id.json" 2>"$OUT/pq-doctor/$id.err" || true
  else
    "$PQDOCTOR" probe https://127.0.0.1:8443 --sni "$sni" --json >"$OUT/pq-doctor/$id.json" 2>"$OUT/pq-doctor/$id.err" || true
  fi
  rm -f "$OUT/pq-doctor/$id.err"
done

# Go client
docker run --rm --add-host host.docker.internal:host-gateway \
  -v "$CA:/ca:ro" -v "$ROOT/lab/clients:/src:ro" -v "$OUT/go:/out" \
  -w /tmp golang:1.28rc1 sh -c '
  set -e
  go version > /out/version.txt
  go build -o /tmp/labclient /src/go/main.go
  while read -r id sni root groups; do
    /tmp/labclient host.docker.internal:8443 "$sni" "/ca/roots/$root" > "/out/$id.txt" 2>&1 || true
  done <<EOF
base lab.postquantumindex.org public.pem X25519MLKEM768
hello hello.lab.postquantumindex.org public.pem X25519MLKEM768
pq-only pq-only.lab.postquantumindex.org public.pem X25519MLKEM768
p384-only p384-only.lab.postquantumindex.org public.pem X25519MLKEM768
classical classical.lab.postquantumindex.org public.pem X25519
mldsa44 mldsa44.lab.postquantumindex.org mldsa44.pem X25519MLKEM768
mldsa65 mldsa65.lab.postquantumindex.org mldsa65.pem X25519MLKEM768
mldsa87 mldsa87.lab.postquantumindex.org mldsa87.pem SecP384r1MLKEM1024
mixed mixed.lab.postquantumindex.org classical.pem X25519MLKEM768
EOF
'

# Java client
docker run --rm --add-host host.docker.internal:host-gateway \
  -v "$CA:/ca:ro" -v "$ROOT/lab/clients:/src:ro" -v "$OUT/java:/out" \
  eclipse-temurin:26-jdk sh -c '
  set -e
  java -version > /out/version.txt 2>&1
  javac -d /tmp /src/java/LabClient.java
  while read -r id sni root groups; do
    java -cp /tmp LabClient host.docker.internal:8443 "$sni" "/ca/roots/$root" > "/out/$id.txt" 2>/dev/null || true
  done <<EOF
base lab.postquantumindex.org public.pem X25519MLKEM768
hello hello.lab.postquantumindex.org public.pem X25519MLKEM768
pq-only pq-only.lab.postquantumindex.org public.pem X25519MLKEM768
p384-only p384-only.lab.postquantumindex.org public.pem X25519MLKEM768
classical classical.lab.postquantumindex.org public.pem X25519
mldsa44 mldsa44.lab.postquantumindex.org mldsa44.pem X25519MLKEM768
mldsa65 mldsa65.lab.postquantumindex.org mldsa65.pem X25519MLKEM768
mldsa87 mldsa87.lab.postquantumindex.org mldsa87.pem SecP384r1MLKEM1024
mixed mixed.lab.postquantumindex.org classical.pem X25519MLKEM768
EOF
'

echo "captured client results under $OUT" >&2
