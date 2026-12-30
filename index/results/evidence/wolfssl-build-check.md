# wolfSSL 5.9 build check (2026-12-29)

The default wolfSSL row uses Alpine's community wolfssl 5.9.4 package. Its APKBUILD configure
line (`https://gitlab.alpinelinux.org/alpine/aports/-/raw/master/community/wolfssl/APKBUILD`)
enables `--enable-curve25519`, `--enable-ed25519`, `--enable-wolfssh` and other options but does
not enable `--enable-mldsa` or `--enable-dilithium`. Upstream wolfSSL's `configure.ac` says
`--enable-mldsa` is disabled by default. Inside the default image, `wolfssl-config --version`
reports `5.9.4`; `--cflags` and `--flags` are empty.

The same `client.c` was run against RSA and ML-DSA test certificates served by OpenSSL 3.5.10:

| Build | Certificate | Client exit | Client output |
|---|---|---:|---|
| Default Alpine package 5.9.4 | RSA | 0 | empty stdout/stderr; handshake verified the response contained `kex=` |
| Default Alpine package 5.9.4 | ML-DSA-65 | 1 | `CA load failed` |
| Source build with `--enable-mldsa` | RSA | 0 | empty stdout/stderr; handshake verified the response contained `kex=` |
| Source build with `--enable-mldsa` | ML-DSA-65 | 0 | empty stdout/stderr; handshake verified the response contained `kex=` |

The RSA control passes with the same client code, CA path and server, so the default build's
failure is not a path or format error. It is the Alpine package build default: ML-DSA is not
compiled in.

The ML-DSA-enabled source build uses the Dockerfile flags:

```text
--disable-shared --enable-static --disable-opensslall --disable-opensslextra
--enable-aescbc-length-checks --enable-curve25519 --enable-ed25519 --enable-ed25519-stream
--disable-oldtls --enable-base64encode --enable-tlsx --enable-scrypt --enable-keygen
--enable-mlkem --enable-mldsa
```

Captured stdout, stderr, exit code and OpenSSL server logs are under
`index/results/evidence/wolfssl-build-check/` for both builds and both certificates.
