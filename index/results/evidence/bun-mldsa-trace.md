# Bun 1.3 and 1.4 ML-DSA client trace (2026-12-29)

Each Bun client was run by hand against an OpenSSL 3.5.10 `s_server` test endpoint on the local
Docker host. The server used the repository ML-DSA-65 leaf certificate and key
(`index/harness/tls/mldsa/leaf.crt` and `leaf.key`). The control runs used the generated RSA test
CA and leaf (`subject`) with the same client command and the same server flags. The server used
`-tls1_3 -WWW -msg -trace`; the client ran:
`bun /harness/clients/bun/request.js https://subject:8443/cdn-cgi/trace`.

Raw files are saved under `index/results/evidence/bun-mldsa-trace/` in directories
`mldsa-bun-1.3.14`, `mldsa-bun-1.4.5`, `rsa-bun-1.3.14` and `rsa-bun-1.4.5`: `client.stdout`,
`client.stderr`, `client.exit` and `server.log`.

| Run | Certificate | Client exit | Client output | Server trace |
|---|---|---:|---|---|
| Bun 1.3.14 | ML-DSA-65 | 1 | `ConnectionRefused` | `ACCEPT`, `ClientHello, Length=508`, signature_algorithms lacks ML-DSA, `error:0A000076:SSL routines:tls_choose_sigalg:no suitable signature algorithm` |
| Bun 1.4.5 | ML-DSA-65 | 1 | `EPROTO` | `ACCEPT`, `ClientHello, Length=1489`, signature_algorithms lists ECDSA/RSA/Ed25519 only, `error:0A000076:SSL routines:tls_choose_sigalg:no suitable signature algorithm` |
| Bun 1.3.14 control | RSA | 0 | `kex=test` | `ACCEPT`, `ClientHello, Length=508`, handshake completed |
| Bun 1.4.5 control | RSA | 0 | `kex=test` | `ACCEPT`, `ClientHello, Length=1489`, handshake completed |

Bun 1.3 and 1.4 did send a ClientHello; the server was listening. Neither sent a TLS alert:
OpenSSL rejected the ClientHello with `no suitable signature algorithm`, and the clients exited 1.
The RSA controls passed on the same server and client command, so the harness is not broken. Under
the harness rule, no client alert means these rows stay `could not test` with the captured client
error and server trace as the reason.

The Bun 1.4.5 ClientHello `signature_algorithms` extension contained ecdsa_secp256r1_sha256,
rsa_pss_rsae_sha256, rsa_pkcs1_sha256, ecdsa_secp384r1_sha384, rsa_pss_rsae_sha384,
rsa_pkcs1_sha384, rsa_pss_rsae_sha512, rsa_pkcs1_sha512, ed25519, ecdsa_secp521r1_sha512 and
rsa_pkcs1_sha1; it did not list ML-DSA-65.
