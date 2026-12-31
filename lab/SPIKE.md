# SPIKE: TLS stack for pq-lab (section 2)

**Result: option 1 passed — `tokio` + `openssl` (`tokio-openssl`) linked to
system OpenSSL 3.5+ on Debian 13.** Option 2 (rustls + aws-lc-rs) was not
needed and was not tried.

## Versions

| Component | Version |
|---|---|
| System OpenSSL (Debian 13 container) | OpenSSL 3.5.10 (1 Dec 2026), `libssl-dev` |
| System OpenSSL (local capture host) | OpenSSL 3.6.1 (Homebrew) |
| `openssl` crate | 0.10.83 |
| `openssl-sys` crate | 0.9.119 |
| `tokio-openssl` crate | 0.6.5 |
| `tokio` crate | 1.55.1 |
| `pq-doctor` (path dependency) | 0.65.4 |

## Throwaway server

`lab/examples/spike.rs` is the throwaway server. It is TLS 1.3 only and
selects a context by SNI read from the first TLS record with pq-doctor's
parser, then hands the untouched stream to OpenSSL:

```sh
# with lab/testca/dev-ca.sh generated dev certs
cargo run -p pq-lab --example spike -- --port 9443 \
  --public-cert lab/.dev/ca/leaves/public/fullchain.pem \
  --public-key lab/.dev/ca/leaves/public/privkey.pem \
  --mldsa65-cert lab/.dev/ca/leaves/mldsa65/fullchain.pem \
  --mldsa65-key lab/.dev/ca/leaves/mldsa65/privkey.pem \
  --mldsa87-cert lab/.dev/ca/leaves/mldsa87/fullchain.pem \
  --mldsa87-key lab/.dev/ca/leaves/mldsa87/privkey.pem
```

All three required behaviours were shown with captured handshakes:

### a. Classical chain, negotiates X25519MLKEM768

```
$ openssl s_client -connect 127.0.0.1:9443 -servername hello.lab.postquantumindex.org \
    -CAfile lab/.dev/ca/roots/public.pem -groups X25519MLKEM768 -tls1_3
Peer signature type: ecdsa_secp256r1_sha256
Negotiated TLS1.3 group: X25519MLKEM768
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Verify return code: 0 (ok)
```

### b. All ML-DSA-65 chain, CertificateVerify signed with ML-DSA-65

```
$ openssl s_client -connect 127.0.0.1:9443 -servername mldsa65.lab.postquantumindex.org \
    -CAfile lab/.dev/ca/roots/mldsa65.pem -groups X25519MLKEM768 -tls1_3
Peer signature type: mldsa65
Negotiated TLS1.3 group: X25519MLKEM768
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Verify return code: 0 (ok)
```

pq-doctor on the same handshake:

```
$ target/debug/pq-doctor probe https://127.0.0.1:9443 \
    --sni mldsa65.lab.postquantumindex.org --json
"status": "pq",
"detail": "TLS 1.3, negotiates X25519MLKEM768; cert ML-DSA-65 (PQ), expires in 29 days; chain: 2 certificates, links verified"
```

### c. Per-hostname certificate and group restrictions

```
# mldsa87 accepts only SecP384r1MLKEM1024 and MLKEM1024
$ openssl s_client -connect 127.0.0.1:9443 -servername mldsa87.lab.postquantumindex.org \
    -CAfile lab/.dev/ca/roots/mldsa87.pem -groups MLKEM1024 -tls1_3
Peer signature type: mldsa87
Negotiated TLS1.3 group: MLKEM1024
Verify return code: 0 (ok)

$ openssl s_client -connect 127.0.0.1:9443 -servername mldsa87.lab.postquantumindex.org \
    -CAfile lab/.dev/ca/roots/mldsa87.pem -groups X25519 -tls1_3
SSL alert number 40
```

Unknown or missing SNI receives a fatal `handshake_failure` (alert 40) and
never a default certificate:

```
$ openssl s_client -connect 127.0.0.1:9443 -servername nope.lab.postquantumindex.org -tls1_3
ssl/tls alert handshake failure ... SSL alert number 40
```

## APIs that were missing or surprising

- The safe `openssl` 0.10.83 API has no accessor for the negotiated TLS 1.3
  group (`SSL_get_negotiated_group`) and no accessor for the peer signature
  type (`SSL_get_peer_signature_type_nid`). Both are read without `unsafe`:
  the negotiated group, cipher suite and version come from parsing the
  plaintext ServerHello captured by the stream wrapper; the server's
  CertificateVerify scheme is pinned per endpoint with
  `set_sigalgs_list` to the single scheme matching the certificate key.
- OpenSSL's server group order did not override the client's key-share order
  in TLS 1.3 with `set_groups_list` alone, even with
  `CIPHER_SERVER_PREFERENCE`. The service enforces server preference by
  selecting the first allowed group the client supports from the parsed
  ClientHello and using a prebuilt single-group `SslContext` for that group.
  That also produces the HelloRetryRequest path (K3) when a hybrid is in
  `supported_groups` but only a classical key share was sent.
- Swapping `SslContext` from a `set_servername_callback` via
  `set_ssl_context` did not reliably apply the new context's group list; the
  service instead reads SNI from the first record before OpenSSL sees it
  (also required by section 6) and constructs `Ssl` with the chosen context.
- No unsafe code is needed in `lab/`; the only `unsafe` is inside the
  upstream crates. `lab/src/main.rs` has `#![forbid(unsafe_code)]`.

## Why not rustls

Option 1 did all three checks without unstable flags, so the spike stopped
there as specified. All OpenSSL calls are isolated in `lab/src/tls.rs`.
