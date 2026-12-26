---
title: "Amazon Linux 2023 and CentOS Stream 9 block ML-KEM in the default crypto policy"
description: "Both distributions ship OpenSSL 3.5 with X25519MLKEM768, but their DEFAULT policy omits it."
published_at: "2026-12-26"
status: verified
products: [amazon-linux, centos-stream]
cases:
  - amazon-linux/2023/server/default/test-image
  - centos-stream/9/server/default/test-image
verification: "OpenSSL 3.6.1 s_client and s_server against each distribution's own OpenSSL"
---

**Claim:** Amazon Linux 2023 and CentOS Stream 9 ship an OpenSSL that supports the hybrid
`X25519MLKEM768` group, but their default system crypto policy does not offer it.

## What the index measured

| Distribution | Tested OpenSSL | Result | What pq-doctor reported |
|---|---|---|---|
| Amazon Linux 2023 | 3.5.8 | Not PQ ready | OpenSSL 3.5.8 supports X25519MLKEM768, but the crypto policy DEFAULT doesn't offer it |
| CentOS Stream 9 | 3.5.10 | Not PQ ready | OpenSSL 3.5.10 supports X25519MLKEM768, but the crypto policy DEFAULT doesn't offer it |

Both rows come from host scans of the pinned distribution images. The raw reports and exact
commands are linked under **Evidence** below.

## Independent verification

We reran the check with OpenSSL 3.6.1 `s_client`/`s_server`, independent of pq-doctor, against
each distribution's own OpenSSL build and policy files.

```text
# Amazon Linux 2023
OpenSSL 3.5.8 25 Aug 2026
POLICY: DEFAULT
Groups = *X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192

# default handshake
Peer Temp Key: X25519, 253 bits
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384

# client offering only X25519MLKEM768
ssl/tls alert handshake failure (SSL alert number 40)
Cipher is (NONE)

# server started with explicit -groups X25519MLKEM768, client offering only X25519MLKEM768
Negotiated TLS1.3 group: X25519MLKEM768
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
```

```text
# CentOS Stream 9
OpenSSL 3.5.10 1 Dec 2026
POLICY: DEFAULT
Groups = *X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192

# default handshake
Peer Temp Key: X25519, 253 bits
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384

# client offering only X25519MLKEM768
ssl/tls alert handshake failure (SSL alert number 40)
Cipher is (NONE)

# server started with explicit -groups X25519MLKEM768
Negotiated TLS1.3 group: X25519MLKEM768
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
```

## Why this matters

Upgrading the OpenSSL package is not enough on these images: the policy file removes ML-KEM from
the default group list. Programs that use the system policy get classical `X25519` unless the
policy or explicit group list is changed. The explicit-group handshake proves the shipped OpenSSL
binary supports the hybrid group.

**Scope:** verified on the pinned container images above with OpenSSL 3.6.1 as the independent
client/server. Other images or policy profiles were not tested in this report.
