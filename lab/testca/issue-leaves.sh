#!/usr/bin/env bash
# Issue/reissue the 30-day leaves for mldsa44, mldsa65, mldsa87 and mixed.
# Runs on the server (or locally for a dev tree) using intermediate keys only.
#   lab/testca/issue-leaves.sh <intermediates-dir> <leaves-out-dir>
set -euo pipefail

INT_DIR="${1:?intermediates directory}"
OUT="${2:?leaves output directory}"
OPENSSL="${OPENSSL_BIN:-openssl}"
DOMAIN="lab.postquantumindex.org"

VERSION="$("$OPENSSL" version | awk '{print $2}')"
MAJOR_MINOR="$(printf '%s' "$VERSION" | awk -F. '{print $1"."$2}')"
if ! awk -v v="$MAJOR_MINOR" 'BEGIN { split(v,a,"."); exit !(a[1] > 3 || (a[1] == 3 && a[2] >= 5)) }'; then
  echo "error: OpenSSL 3.5+ is required (found $VERSION at $OPENSSL)" >&2
  exit 1
fi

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

issue() { # <ca-name> <leaf-name> <leaf-alg> <host>
  local ca="$1" leaf="$2" alg="$3" host="$4"
  local dir="$OUT/$leaf"
  local algname
  algname="$(alg_label "$alg")"
  mkdir -p "$dir"
  gen_key "$alg" "$dir/privkey.pem"
  "$OPENSSL" req -new -key "$dir/privkey.pem" -out "$dir/leaf.csr" \
    -subj "/O=HelloWorld PC TEST/OU=$algname/CN=TEST $host" >/dev/null 2>&1
  cat >"$dir/leaf.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:$host
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF
  "$OPENSSL" x509 -req -in "$dir/leaf.csr" \
    -CA "$INT_DIR/$ca-int.pem" -CAkey "$INT_DIR/$ca-int.key" \
    -CAserial "$dir/ca.srl" -CAcreateserial \
    -out "$dir/leaf.pem" -days 30 -extfile "$dir/leaf.ext" >/dev/null 2>&1
  cat "$dir/leaf.pem" "$INT_DIR/$ca-int.pem" >"$dir/fullchain.pem"
  rm -f "$dir/leaf.csr" "$dir/leaf.ext"
  if [ -n "${PQ_LAB_GROUP:-}" ] && getent group "$PQ_LAB_GROUP" >/dev/null 2>&1; then
    chgrp "$PQ_LAB_GROUP" "$dir" "$dir/privkey.pem" "$dir/leaf.pem" "$dir/fullchain.pem"
    chmod 0750 "$dir"
    chmod 0640 "$dir/privkey.pem"
    chmod 0644 "$dir/leaf.pem" "$dir/fullchain.pem"
  fi
}

issue mldsa44 mldsa44 ML-DSA-44 "mldsa44.$DOMAIN"
issue mldsa65 mldsa65 ML-DSA-65 "mldsa65.$DOMAIN"
issue mldsa87 mldsa87 ML-DSA-87 "mldsa87.$DOMAIN"
issue classical mixed ML-DSA-65 "mixed.$DOMAIN"
echo "issued leaves under $OUT (valid 30 days)" >&2
