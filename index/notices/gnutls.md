---
report: configuration-limits-kafka-gnutls-java21
subject: "Alpine gnutls 3.8.14 does not list ML-KEM groups: is leancrypto support planned?"
products: [gnutls]
status: prepared
---
Hello Alpine Linux package maintainers,

The Post-Quantum Index measured the gnutls 3.8.14 package on Alpine Linux 3.25 (`alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e`). The group list printed by `gnutls-cli --list` has no ML-KEM entry, and `gnutls-cli --priority 'NORMAL:+X25519MLKEM768' --list` prints `Syntax error at: +X25519MLKEM768`.

Exact commands:

```text
gnutls-cli --version
gnutls-cli --list 2>&1 | grep '^Groups:'
gnutls-cli --priority 'NORMAL:+X25519MLKEM768' --list 2>&1 | grep -m1 -E 'Syntax error|Groups:'
```

Is enabling ML-KEM in the package planned, and is there a reason it's off?

Report with the raw report and fresh-VM transcript: https://postquantumindex.org/reports/configuration-limits-kafka-gnutls-java21/

Marios Fakiolas
Post-Quantum Index
