#!/usr/bin/env bash
# Verify the test CA nameConstraints: a leaf for another domain signed by a
# test intermediate is rejected by OpenSSL and Go, while a lab leaf is accepted.
# Uses the local dev CA (lab/testca/dev-ca.sh) unless CA_DIR is set.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OPENSSL="${OPENSSL_BIN:-openssl}"
CA="${CA_DIR:-$ROOT/lab/.dev/ca}"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT

gen_leaf() { # <san> <out-prefix>
  local san="$1" out="$2"
  "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$out.key" >/dev/null 2>&1
  "$OPENSSL" req -new -key "$out.key" -out "$out.csr" -subj "/O=TEST/CN=$san" >/dev/null 2>&1
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\n' "$san" > "$out.ext"
  "$OPENSSL" x509 -req -in "$out.csr" -CA "$CA/intermediates/classical-int.pem" \
    -CAkey "$CA/intermediates/classical-int.key" -CAcreateserial -CAserial "$T/ca.srl" \
    -out "$out.pem" -days 3 -extfile "$out.ext" >/dev/null 2>&1
}

gen_leaf evil.example "$T/evil"
gen_leaf mixed.lab.postquantumindex.org "$T/good"

echo "# OpenSSL verify: leaf for evil.example signed by the test intermediate"
set +e
"$OPENSSL" verify -CAfile "$CA/roots/classical.pem" -untrusted "$CA/intermediates/classical-int.pem" \
  -verify_hostname evil.example "$T/evil.pem" 2>&1
echo "# OpenSSL verify: leaf for mixed.lab.postquantumindex.org (same intermediate)"
"$OPENSSL" verify -CAfile "$CA/roots/classical.pem" -untrusted "$CA/intermediates/classical-int.pem" \
  -verify_hostname mixed.lab.postquantumindex.org "$T/good.pem" 2>&1
set -e

if command -v docker >/dev/null 2>&1; then
  cat >"$T/verify.go" <<'EOF'
package main
import ("crypto/x509"; "encoding/pem"; "fmt"; "os")
func load(p string) *x509.Certificate {
 b, _ := os.ReadFile(p); blk, _ := pem.Decode(b); c, err := x509.ParseCertificate(blk.Bytes)
 if err != nil { panic(err) }; return c
}
func main() {
 root, inter := load(os.Args[1]), load(os.Args[2])
 for _, pair := range [][2]string{{os.Args[3], "evil.example"}, {os.Args[4], "mixed.lab.postquantumindex.org"}} {
  leaf := load(pair[0])
  roots := x509.NewCertPool(); roots.AddCert(root)
  inters := x509.NewCertPool(); inters.AddCert(inter)
  _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, DNSName: pair[1]})
  if err != nil { fmt.Printf("Go verify %s: REJECTED: %v\n", pair[1], err) } else { fmt.Printf("Go verify %s: OK\n", pair[1]) }
 }
}
EOF
  cp "$CA/roots/classical.pem" "$T/root.pem"
  cp "$CA/intermediates/classical-int.pem" "$T/int.pem"
  docker run --rm -v "$T:/t" -w /t golang:latest sh -c \
    'go run verify.go /t/root.pem /t/int.pem /t/evil.pem /t/good.pem' 2>&1
fi
