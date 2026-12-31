#!/usr/bin/env bash
# Generate the local development CA and all certificates pq-lab serves.
# One command: lab/testca/dev-ca.sh
# This CA is only for local runs. It is generated under lab/.dev/ (gitignored)
# and is never the production test CA committed under lab/testca/roots/.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${PQ_LAB_DEV_DIR:-$ROOT/lab/.dev}"
OPENSSL="${OPENSSL_BIN:-openssl}"
DOMAIN="lab.postquantumindex.org"

VERSION="$("$OPENSSL" version | awk '{print $2}')"
MAJOR_MINOR="$(printf '%s' "$VERSION" | awk -F. '{print $1"."$2}')"
if ! awk -v v="$MAJOR_MINOR" 'BEGIN { split(v,a,"."); exit !(a[1] > 3 || (a[1] == 3 && a[2] >= 5)) }'; then
  echo "error: OpenSSL 3.5+ is required (found $VERSION at $OPENSSL)" >&2
  echo "       set OPENSSL_BIN=/path/to/openssl-3.5-or-newer" >&2
  exit 1
fi

CA="$OUT/ca"
rm -rf "$CA"
mkdir -p "$CA/roots" "$CA/intermediates" "$CA/leaves"

NEW_KEY=()
case "$(uname -s)" in
  Darwin) NEW_KEY=(-traditional) ;;
esac

gen_key() { # <alg> <out>
  local alg="$1" out="$2"
  case "$alg" in
    ML-DSA-44|ML-DSA-65|ML-DSA-87)
      "$OPENSSL" genpkey -algorithm "$alg" -out "$out" >/dev/null 2>&1
      ;;
    EC-P256)
      "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$out" >/dev/null 2>&1
      ;;
    EC-P384)
      "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$out" >/dev/null 2>&1
      ;;
    *) echo "unknown key algorithm: $alg" >&2; exit 1 ;;
  esac
  chmod 600 "$out"
}

alg_subject() { # <alg>
  case "$1" in
    EC-P256) echo "EC P-256" ;;
    EC-P384) echo "EC P-384" ;;
    *) echo "$1" ;;
  esac
}

mkdir_ca() { # <name> <alg> <cn-label>
  local name="$1" alg="$2" label="$3"
  local dir="$CA/$name"
  mkdir -p "$dir"
  gen_key "$alg" "$dir/root.key"
  "$OPENSSL" req -new -x509 -key "$dir/root.key" -out "$CA/roots/$name.pem" -days 730 \
    -subj "/O=HelloWorld PC TEST/OU=$(alg_subject "$alg")/CN=PQ LAB TEST Root $label" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:2" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "nameConstraints=critical,permitted;DNS:$DOMAIN" \
    -addext "subjectKeyIdentifier=hash" \
    -addext "authorityKeyIdentifier=keyid:always" >/dev/null 2>&1

  gen_key "$alg" "$dir/int.key"
  "$OPENSSL" req -new -key "$dir/int.key" -out "$dir/int.csr" \
    -subj "/O=HelloWorld PC TEST/OU=$(alg_subject "$alg")/CN=PQ LAB TEST Intermediate $label" >/dev/null 2>&1
  cat >"$dir/int.ext" <<EOF
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
nameConstraints=critical,permitted;DNS:$DOMAIN
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF
  "$OPENSSL" x509 -req -in "$dir/int.csr" -CA "$CA/roots/$name.pem" -CAkey "$dir/root.key" \
    -CAcreateserial -out "$dir/int.pem" -days 730 -extfile "$dir/int.ext" >/dev/null 2>&1
  cp "$dir/int.pem" "$CA/intermediates/$name-int.pem"
  cp "$dir/int.key" "$CA/intermediates/$name-int.key"
  cp "$dir/int.pem" "$CA/intermediates/$name-int-full.pem"
  cat "$CA/roots/$name.pem" >>"$CA/intermediates/$name-int-full.pem"
  chmod 600 "$CA/intermediates/$name-int.key"
}

issue_leaf() { # <ca-name> <leaf-name> <leaf-alg> <san> <cn-host>
  local ca_name="$1" leaf_name="$2" leaf_alg="$3" san="$4" host="$5"
  local dir="$CA/leaves/$leaf_name"
  mkdir -p "$dir"
  gen_key "$leaf_alg" "$dir/privkey.pem"
  "$OPENSSL" req -new -key "$dir/privkey.pem" -out "$dir/leaf.csr" \
    -subj "/O=HelloWorld PC TEST/OU=$(alg_subject "$leaf_alg")/CN=TEST $host" >/dev/null 2>&1
  local san_line=""
  IFS=',' read -ra san_parts <<<"$san"
  for part in "${san_parts[@]}"; do
    san_line+="${san_line:+,}DNS:$part"
  done
  cat >"$dir/leaf.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=$san_line
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF
  "$OPENSSL" x509 -req -in "$dir/leaf.csr" -CA "$CA/intermediates/$ca_name-int.pem" \
    -CAkey "$CA/intermediates/$ca_name-int.key" -CAcreateserial -out "$dir/leaf.pem" \
    -days 30 -extfile "$dir/leaf.ext" >/dev/null 2>&1
  cat "$dir/leaf.pem" "$CA/intermediates/$ca_name-int.pem" >"$dir/fullchain.pem"
  rm -f "$dir/leaf.csr" "$dir/leaf.ext"
}

echo "generating dev CA with OpenSSL $VERSION" >&2
mkdir_ca public EC-P384 "Public Dev"
mkdir_ca mldsa44 ML-DSA-44 "ML-DSA-44"
mkdir_ca mldsa65 ML-DSA-65 "ML-DSA-65"
mkdir_ca mldsa87 ML-DSA-87 "ML-DSA-87"
mkdir_ca classical EC-P384 "Classical"

issue_leaf public public EC-P384 "$DOMAIN,*.$DOMAIN" "$DOMAIN"
issue_leaf mldsa44 mldsa44 ML-DSA-44 "mldsa44.$DOMAIN" "mldsa44.$DOMAIN"
issue_leaf mldsa65 mldsa65 ML-DSA-65 "mldsa65.$DOMAIN" "mldsa65.$DOMAIN"
issue_leaf mldsa87 mldsa87 ML-DSA-87 "mldsa87.$DOMAIN" "mldsa87.$DOMAIN"
issue_leaf classical mixed ML-DSA-65 "mixed.$DOMAIN" "mixed.$DOMAIN"

# fingerprints of every root, and the JSON /roots/ serves
python3 - "$CA/roots" "$CA/roots.json" "$OPENSSL" <<'PY'
import hashlib, json, subprocess, sys
from pathlib import Path
roots_dir, out, openssl = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
rows = []
for p in sorted(roots_dir.glob("*.pem")):
    der = subprocess.check_output([openssl, "x509", "-in", str(p), "-outform", "DER"])
    rows.append({
        "name": p.stem,
        "file": p.name,
        "sha256": hashlib.sha256(der).hexdigest(),
        "pem": p.read_text(),
    })
out.write_text(json.dumps({"roots": rows}, indent=2) + "\n")
PY

# write a ready-to-run local config
STATE="$OUT/state"
rm -rf "$STATE"
mkdir -p "$STATE/roots"
cp "$CA/roots/"*.pem "$STATE/roots/"
cp "$CA/roots.json" "$STATE/roots.json"
cat >"$OUT/config.toml" <<EOF
listen = "127.0.0.1:8443"
metrics_listen = "127.0.0.1:9101"
base_domain = "$DOMAIN"
public_cert = "$CA/leaves/public/fullchain.pem"
public_key = "$CA/leaves/public/privkey.pem"
mldsa44_cert = "$CA/leaves/mldsa44/fullchain.pem"
mldsa44_key = "$CA/leaves/mldsa44/privkey.pem"
mldsa65_cert = "$CA/leaves/mldsa65/fullchain.pem"
mldsa65_key = "$CA/leaves/mldsa65/privkey.pem"
mldsa87_cert = "$CA/leaves/mldsa87/fullchain.pem"
mldsa87_key = "$CA/leaves/mldsa87/privkey.pem"
mixed_cert = "$CA/leaves/mixed/fullchain.pem"
mixed_key = "$CA/leaves/mixed/privkey.pem"
roots_dir = "$STATE/roots"
status_file = "$STATE/status.json"
counters_file = "$STATE/counters.json"
EOF
echo "dev CA ready:" >&2
echo "  roots:  $CA/roots" >&2
echo "  config: $OUT/config.toml" >&2
echo "  run:    cargo run -p pq-lab -- --config $OUT/config.toml" >&2
