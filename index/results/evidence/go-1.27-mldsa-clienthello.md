# Go 1.27 ML-DSA ClientHello interop check (2026-12-30)

The Harness failed the Go 1.27.5 client ML-DSA-65 certificate handshake against the OpenSSL 3.5.10 verification server. The client reported `remote error: tls: handshake failure`; the server log ended after the ClientHello with `no suitable signature algorithm` and sent no ServerHello.

## Same server, same certificate

Server: OpenSSL 3.5.10 `s_server`, TLS 1.3, ML-DSA-65 leaf certificate (`index/harness/tls/mldsa/leaf.crt` and `leaf.key`) with the CA in `index/harness/tls/mldsa/ca.crt`. Raw packet capture used a `tcpdump` sidecar on the server container network namespace.

| Client | Result | Client output |
|---|---|---|
| Go 1.27.5 (`golang:1.27`) | exit 1 | `Get "https://subject:8443/cdn-cgi/trace": remote error: tls: handshake failure` |
| curl 8.24.0 (`curlimages/curl:8.24.0`) | exit 0 | `kex=ML-DSA-65` |

## ClientHello bytes

Raw TLS records captured from the wire are saved beside this record:

- `go-1.27-mldsa-clienthello/go-1.27-debian-clienthello.hex` (1570 bytes)
- `go-1.27-mldsa-clienthello/curl-clienthello.hex` (1558 bytes)
- Parsed extension summaries: `go-1.27-debian-clienthello.json` and `curl-clienthello.json`

| Extension | Go 1.27.5 | curl 8.24.0 |
|---|---|---|
| `signature_algorithms` (13) | includes `0x0904`, `0x0905`, `0x0906` (ML-DSA-44/65/87) | includes `0x0904`, `0x0905`, `0x0906` |
| `signature_algorithms_cert` (50) | present, 12 classical schemes; omits `0x0904`/`0x0905`/`0x0906` | absent |
| Observed OpenSSL server result | `no suitable signature algorithm`, connection stops after ClientHello before ServerHello | ML-DSA-65 handshake and HTTP response succeed |

The Go 1.27.5 source in the official image states the deliberate behavior in `/usr/local/go/src/crypto/tls/common.go`:

```text
// Omit ML-DSA from signature_algorithms_cert in Go 1.27 to work
// around non-compliant middleboxes. See https://go.dev/issue/82536.
```

The source excerpt is saved at `go-1.27-mldsa-clienthello/go-1.27-source-excerpt.txt`.

## Second server implementation

The same Go 1.27.5 client completed the same ML-DSA-65 certificate handshake against a Go 1.27.5 `crypto/tls` server using the same `leaf.crt` and `leaf.key`:

```text
Go client exit: 0
Go client stdout: 'kex=ML-DSA-65\n'
Curl control exit: 0
Curl control stdout: 'kex=ML-DSA-65\n'
```

Transcript: `go-1.27-mldsa-clienthello/go-server-control.txt`.

## Mixed chain control

The same Go 1.27.5 client completed the handshake against the mixed chain (ML-DSA-65 leaf signed by a classical ECDSA P-256 CA) on the same OpenSSL 3.5.10 server. The mixed ClientHello bytes are saved in `go-1.27-mixed-clienthello.hex` and the run transcript in `go-1.27-mixed-run.txt`.

## Classification

This is an interop gap between Go 1.27.5 and OpenSSL 3.5.10 when the server presents an all-ML-DSA certificate chain. Go 1.27.5 offers ML-DSA-65 in `signature_algorithms` and completes the handshake with a Go 1.27.5 server. Its ClientHello omits ML-DSA from `signature_algorithms_cert`; OpenSSL 3.5.10 enforces that extension and stops before ServerHello with `no suitable signature algorithm`. A Go 1.27.5 server does not enforce that restriction and completes.

Both Go 1.27 rows are recorded as **Fails with some servers** (`interop_gap`), not as a client refusal. The raw ClientHello bytes, the server trace, the mixed-chain capture and the second-server transcript are the evidence.
