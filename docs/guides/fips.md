# FIPS 203 algorithm profile (`--profile fips`)

`--profile fips` applies a narrow, testable FIPS 203 rule to key exchange:

- A row is **PQ ready** only when a real handshake (or explicit configuration) shows a **final
  standardised ML-KEM** group such as `X25519MLKEM768`, `SecP256r1MLKEM768`,
  `SecP384r1MLKEM1024`, `MLKEM768` or `MLKEM1024`. Draft `Kyber` group names do not count.
- Rows inferred only from a version number are **unknown**, not ready: a library version does not
  show that a FIPS provider is active or that the listener enables ML-KEM.
- Classical-only and draft-Kyber rows are **not PQ ready**, with the reason and the usual fix.

```sh
pq-doctor probe api.example.com --profile fips
pq-doctor scan --profile fips --json -o host-fips.json
```

!!! warning "Not a FIPS 140-3 certification"
    This profile checks algorithm and group names only. It does not verify CMVP validation,
    a FIPS provider being active, module self-tests, approved symmetric algorithms or
    certificate signature algorithms. Use it as evidence of which key exchange was offered or
    configured, not as compliance.
