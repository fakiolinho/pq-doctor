---
title: "Go 1.27 omits ML-DSA from signature_algorithms_cert and fails against an OpenSSL 3.5.10 ML-DSA server"
description: "Captured ClientHello bytes show Go 1.27.5 offers ML-DSA-65 in signature_algorithms but omits it from signature_algorithms_cert. OpenSSL 3.5.10 stops before ServerHello; the same certificate completes with a Go 1.27.5 server and with curl."
published_at: "2026-12-30"
status: verified
featured: false
products: [go]
cases:
  - go/1.27/client/default/debian
  - go/1.27/client/default/alpine
verification: "Wire ClientHello capture for Go 1.27.5 and curl 8.24.0 on the same OpenSSL 3.5.10 server, plus a Go 1.27.5 server control with the same ML-DSA-65 certificate"
---

**Finding:** Go 1.27.5 offers ML-DSA-65 in the TLS 1.3 `signature_algorithms` extension but deliberately omits ML-DSA from `signature_algorithms_cert`. Against the OpenSSL 3.5.10 test server presenting an ML-DSA-65 certificate, the server stops after ClientHello before ServerHello with `no suitable signature algorithm`. curl 8.24.0 succeeds against the same server and certificate because its ClientHello does not send the narrower `signature_algorithms_cert` extension.

## Evidence

The same OpenSSL 3.5.10 `s_server` and the same ML-DSA-65 leaf certificate were used for both clients:

| Client | Result | Client output |
|---|---|---|
| Go 1.27.5 | exit 1 | `remote error: tls: handshake failure` |
| curl 8.24.0 | exit 0 | `kex=ML-DSA-65` |

The wire ClientHello records were captured with `tcpdump`:

- Go 1.27.5 ClientHello: 1570 bytes; `signature_algorithms` lists ML-DSA-44/65/87 (`0x0904`/`0x0905`/`0x0906`); `signature_algorithms_cert` is present and lists only classical algorithms.
- curl 8.24.0 ClientHello: 1558 bytes; `signature_algorithms` lists ML-DSA-44/65/87; `signature_algorithms_cert` is absent.

The Go 1.27.5 source comment in `crypto/tls/common.go` confirms the omission is deliberate:

```text
// Omit ML-DSA from signature_algorithms_cert in Go 1.27 to work
// around non-compliant middleboxes. See https://go.dev/issue/82536.
```

## Second implementation

The same Go 1.27.5 client completed the ML-DSA-65 handshake with a Go 1.27.5 `crypto/tls` server using the same certificate and key:

```text
Go client: exit 0, kex=ML-DSA-65
Curl control: exit 0, kex=ML-DSA-65
```

This shows that Go 1.27 supports ML-DSA certificate authentication, but has an interoperability gap with the OpenSSL 3.5.10 test server in this configuration. The index records both Go 1.27 rows as **Could not test** with manual review status `interop_gap`, not as a client refusal.

**Scope:** measured Go 1.27.5 (`golang:1.27` and `golang:1.27-alpine`) against OpenSSL 3.5.10 and Go 1.27.5 servers with the repository ML-DSA-65 test certificate on 2026-12-30. Other Go patch releases, other certificate chains and other TLS servers were not part of this check.

## Evidence links

- [ClientHello capture and interop record](/data/evidence/go-1.27-mldsa-clienthello.md)
- [Go raw ClientHello bytes](/data/evidence/go-1.27-mldsa-clienthello/go-1.27-debian-clienthello.hex)
- [curl raw ClientHello bytes](/data/evidence/go-1.27-mldsa-clienthello/curl-clienthello.hex)
- [Go server control transcript](/data/evidence/go-1.27-mldsa-clienthello/go-server-control.txt)
- [Go raw report: Alpine](/data/raw/2026-12-29/go-1.27-client-default-alpine.json)
- [Go raw report: Debian](/data/raw/2026-12-29/go-1.27-client-default-debian.json)
