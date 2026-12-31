#!/usr/bin/env bash
# Production test CA, run ONCE by the owner on the owner's machine.
#   lab/testca/init-ca.sh [OUT_DIR]    (default: lab/testca/.ca, gitignored)
#
# Outputs:
#   OUT_DIR/roots/*.pem and roots.json  -> commit to lab/testca/roots/ (public)
#   OUT_DIR/offline/                    -> root private keys, keep offline, never on the server
#   OUT_DIR/server/intermediates/       -> intermediate certs + keys for the server
#
# Every root and intermediate carries a critical nameConstraints extension
# permitting only .lab.postquantumindex.org. Roots live 2 years, intermediates
# 1 year; leaves (issue-leaves.sh) live 30 days and are reissued weekly.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${1:-$ROOT/lab/testca/.ca}"
OPENSSL="${OPENSSL_BIN:-openssl}"
DOMAIN="lab.postquantumindex.org"
CONSTRAINT=".lab.postquantumindex.org"

VERSION="$("$OPENSSL" version | awk '{print $2}')"
MAJOR_MINOR="$(printf '%s' "$VERSION" | awk -F. '{print $1"."$2}')"
if ! awk -v v="$MAJOR_MINOR" 'BEGIN { split(v,a,"."); exit !(a[1] > 3 || (a[1] == 3 && a[2] >= 5)) }'; then
  echo "error: OpenSSL 3.5+ is required (found $VERSION at $OPENSSL)" >&2
  echo "       set OPENSSL_BIN=/path/to/openssl-3.5-or-newer" >&2
  exit 1
fi

rm -rf "$OUT"
mkdir -p "$OUT/roots" "$OUT/offline/roots" "$OUT/offline/root-certs" \
  "$OUT/server/intermediates" "$OUT/server/csr"

gen_key() { # <alg> <out>
  local alg="$1" out="$2"
  case "$alg" in
    ML-DSA-44|ML-DSA-65|ML-DSA-87)
      "$OPENSSL" genpkey -algorithm "$alg" -out "$out" >/dev/null 2>&1 ;;
    EC-P256)
      "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$out" >/dev/null 2>&1 ;;
    EC-P384)
      "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$out" >/dev/null 2>&1 ;;
    *) echo "unknown algorithm $alg" >&2; exit 1 ;;
  esac
  chmod 600 "$out"
}

alg_label() {
  case "$1" in
    EC-P256) echo "EC P-256" ;;
    EC-P384) echo "EC P-384" ;;
    *) echo "$1" ;;
  esac
}

make_ca() { # <name> <alg> <label>
  local name="$1" alg="$2" label="$3"
  local algname
  algname="$(alg_label "$alg")"
  gen_key "$alg" "$OUT/offline/roots/$name-root.key"
  "$OPENSSL" req -new -x509 \
    -key "$OUT/offline/roots/$name-root.key" \
    -out "$OUT/offline/root-certs/$name.pem" \
    -days 730 \
    -subj "/O=HelloWorld PC TEST/OU=$algname/CN=PQ LAB TEST Root $label" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:2" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "nameConstraints=critical,permitted;DNS:$CONSTRAINT" \
    -addext "subjectKeyIdentifier=hash" \
    -addext "authorityKeyIdentifier=keyid:always" >/dev/null 2>&1

  gen_key "$alg" "$OUT/server/intermediates/$name-int.key"
  "$OPENSSL" req -new \
    -key "$OUT/server/intermediates/$name-int.key" \
    -out "$OUT/server/csr/$name-int.csr" \
    -subj "/O=HelloWorld PC TEST/OU=$algname/CN=PQ LAB TEST Intermediate $label" >/dev/null 2>&1
  cat >"$OUT/server/csr/$name-int.ext" <<EOF
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
nameConstraints=critical,permitted;DNS:$CONSTRAINT
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF
  "$OPENSSL" x509 -req \
    -in "$OUT/server/csr/$name-int.csr" \
    -CA "$OUT/offline/root-certs/$name.pem" \
    -CAkey "$OUT/offline/roots/$name-root.key" \
    -CAcreateserial \
    -out "$OUT/server/intermediates/$name-int.pem" \
    -days 365 \
    -extfile "$OUT/server/csr/$name-int.ext" >/dev/null 2>&1
  cp "$OUT/offline/root-certs/$name.pem" "$OUT/roots/$name.pem"
  rm -f "$OUT/server/csr/$name-int.csr" "$OUT/server/csr/$name-int.ext"
}

echo "generating production test CA with OpenSSL $VERSION in $OUT" >&2
make_ca mldsa44 ML-DSA-44 "ML-DSA-44"
make_ca mldsa65 ML-DSA-65 "ML-DSA-65"
make_ca mldsa87 ML-DSA-87 "ML-DSA-87"
make_ca classical EC-P384 "Classical"

python3 - "$OUT/roots" "$OUT/roots.json" "$OPENSSL" <<'PY'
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

cat >"$OUT/README.txt" <<'EOF'
Root private keys + root certs: OUT/offline/ (keep offline, never on the server).
Public roots + fingerprints: OUT/roots/ and OUT/roots.json (commit to lab/testca/roots/).
Server bundle: OUT/server/intermediates/ (copy to /etc/pq-lab/testca on the server, root-only).
Leaves are issued on the server by lab/testca/issue-leaves.sh and renewed weekly.
EOF
echo "done; keep $OUT/offline offline and copy $OUT/server/intermediates to the server" >&2
