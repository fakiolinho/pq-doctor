---
title: "Amazon Linux 2023, CentOS Stream 9 and Rocky Linux 9 leave ML-KEM off by default in the crypto policy"
featured: false
description: "They ship OpenSSL 3.5 with X25519MLKEM768, but their DEFAULT policy omits it; DEFAULT:PQ enables it."
published_at: "2026-12-26"
status: verified
products: [amazon-linux, centos-stream, rocky-linux]
cases:
  - amazon-linux/2023/server/default/test-image
  - centos-stream/9/server/default/test-image
  - rocky-linux/9/server/default/test-image
verification: "OpenSSL 3.6.1 s_client and s_server against each distribution's own OpenSSL"
---

This default is intentional and documented. This report measures it and verifies the fix.

**Claim:** Amazon Linux 2023, CentOS Stream 9 and Rocky Linux 9 ship an OpenSSL that supports the hybrid `X25519MLKEM768` group, but their default system crypto policy leaves it off by default.

First raised publicly in work item 66 by Asmit Desai.

## Maintainer answers

Both replies are dated 9 December.

**GitLab work item 66, Alexander Sosedkin (`@t184256`), maintainer** ([link](https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/work_items/66)):

> PQ is intentionally opt-in on 9 through PQ subpolicy because of stability/compatibility.

**Amazon Linux issue 1169, `szarkos`** ([link](https://github.com/amazonlinux/amazon-linux-2023/issues/1169)):

> This is intentional, please see the AL2023 documentation on how to enable PQ globally, it is very easy: https://docs.aws.amazon.com/linux/al2023/ug/crypto-policies-pq.html
>
> We may consider updating the default AL2023 posture in the future. Our latest version - Amazon Linux 2027 (Preview) - enables PQ by default.

The Amazon Linux reply links the [AL2023 post-quantum crypto-policies documentation](https://docs.aws.amazon.com/linux/al2023/ug/crypto-policies-pq.html).

## Intent

The default on the 9 line is intentional: the maintainer said PQ is intentionally opt-in on 9 through the PQ subpolicy because of stability/compatibility. CentOS Stream 10 and Rocky Linux 10 measured PQ ready by default when tested with OpenSSL 3.5.10. A related question about the EL9 default policy was filed in the upstream crypto-policies tracker: [redhat-crypto/fedora-crypto-policies#66](https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/work_items/66). It is closed, and the maintainer replied there. This report describes the measured default, not a defect.

## What the index measured

| Distribution | Tested OpenSSL (index fixture) | Result | What pq-doctor reported |
|---|---|---|---|
| Amazon Linux 2023 | 3.5.8 | Not PQ ready | OpenSSL 3.5.8 supports X25519MLKEM768, but the crypto policy DEFAULT doesn't offer it |
| CentOS Stream 9 | 3.5.10 | Not PQ ready | OpenSSL 3.5.10 supports X25519MLKEM768, but the crypto policy DEFAULT doesn't offer it |
| Rocky Linux 9 | 3.5.10 | Not PQ ready | OpenSSL 3.5.10 supports X25519MLKEM768, but the crypto policy DEFAULT doesn't offer it |

These rows come from host scans of the pinned distribution images. The raw reports and exact
commands are linked under **Evidence** below. The fresh-image rerun below measured Rocky Linux 9
with OpenSSL 3.5.9 before package installation and got the same result.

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
# Rocky Linux 9 (docker.io/rockylinux/rockylinux:9)
OpenSSL 3.5.9 29 Sep 2026
POLICY: DEFAULT
Groups = *X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192

# default handshake
Peer Temp Key: X25519, 253 bits
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384

# client offering only X25519MLKEM768
ssl/tls alert handshake failure (SSL alert number 40)
Cipher is (NONE)

# server started under DEFAULT:PQ, client offering only X25519MLKEM768
Negotiated TLS1.3 group: X25519MLKEM768
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
```

```text
# Red Hat UBI 9 (registry.access.redhat.com/ubi9/ubi:latest)
Red Hat Enterprise Linux 9.9 (Plow)
POLICY: DEFAULT
Groups = *X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192
default handshake: Peer Temp Key: X25519, 253 bits
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384

# client offering only X25519MLKEM768
ssl/tls alert handshake failure (SSL alert number 40)
Cipher is (NONE)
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

### Real EC2 instance: Amazon Linux 2023

We launched a temporary Amazon Linux 2023 instance from the latest AL2023 AMI
(`ami-03bb220679d2049ac`) and ruled out the container image as the cause:

```text
PRETTY_NAME="Amazon Linux 2023.12.20261219"
OpenSSL 3.5.8 25 Aug 2026 (Library: OpenSSL 3.5.8 25 Aug 2026)
POLICY=DEFAULT
Groups = *X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192

# OpenSSL 3.6.1 client from outside the instance
default: Peer Temp Key: X25519, 253 bits / TLSv1.3 / TLS_AES_256_GCM_SHA384
only X25519MLKEM768: ssl/tls alert handshake failure (SSL alert number 40); Cipher is (NONE)
```

### Documented fix: enable the shipped PQ policy

The RHEL-family images include a `PQ` crypto-policy subpolicy
(`/usr/share/crypto-policies/policies/modules/PQ.pmod`). Applying it is enough; no OpenSSL
upgrade or explicit server option is needed.

```text
$ update-crypto-policies --set DEFAULT:PQ
Setting system policy to DEFAULT:PQ
$ update-crypto-policies --show
DEFAULT:PQ
$ grep -i '^Groups' /etc/crypto-policies/back-ends/opensslcnf.config
Groups = *?X25519MLKEM768:?x25519_mlkem768:?SecP256r1MLKEM768:?p256_mlkem768:?SecP384r1MLKEM1024:?p384_mlkem1024/*X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192

# server started under DEFAULT:PQ, client offering only X25519MLKEM768
Negotiated TLS1.3 group: X25519MLKEM768
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
```

Verified with OpenSSL 3.6.1 against Amazon Linux 2023, CentOS Stream 9, Rocky Linux 9 and UBI 9.
On Amazon Linux 2023 the `update-crypto-policies` command is in the optional
`crypto-policies-scripts` package (`dnf install crypto-policies-scripts`); CentOS Stream 9,
Rocky Linux 9 and UBI 9 ship it.

### Fresh-VM rerun, 2026-12-29

A second verification ran on a fresh Ubuntu 24.04.5 AWS EC2 VM (`i-014b78c8d4c5a3b49`, Docker
29.1.3), with an isolated Docker network and a Debian 13 client container using the distribution's
OpenSSL 3.5.10 (`debian:13`, digest
`sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c`).

| Fresh image | Base digest | OpenSSL | Default result | With `DEFAULT:PQ` |
|---|---|---|---|---|
| `quay.io/centos/centos:stream9` | `sha256:b33c02027732769fe042ef2c4b9ae7ba3f60bd9c04cc4bc0bae4ab99b25c9da9` | 3.5.10 | X25519; alert 40 for X25519MLKEM768-only | X25519MLKEM768; revert restores X25519 |
| `docker.io/rockylinux/rockylinux:9` | `sha256:bb5755f96bec05ff26165e779ec843d7167544be9e50770508f307019a6d05c4` | 3.5.9 | X25519; alert 40 for X25519MLKEM768-only | X25519MLKEM768; revert restores X25519 |
| `quay.io/centos/centos:stream10` | `sha256:cd6f26541b81c79888f35ef10f0df31add383717774d84f3b73cec3d742f1a01` | 3.5.10 | X25519MLKEM768 | not needed |
| `docker.io/rockylinux/rockylinux:10` | `sha256:d24beedc58f79b9e0e9289fedaa4fcbcbe692b1438883a86f177fd7c51053ca8` | 3.5.10 | X25519MLKEM768 | not needed |
| `docker.io/library/debian:13` | `sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c` | 3.5.10 | X25519MLKEM768 | not needed |
| `docker.io/library/debian:12` | `sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6` | 3.0.22 | X25519; no ML-KEM; alert 40 for X25519MLKEM768-only | not applicable |

The same tests through nginx 1.20.1 on a fresh CentOS Stream 9 container gave X25519 under
`DEFAULT`, alert 40 for X25519MLKEM768-only, and X25519MLKEM768 after `DEFAULT:PQ` for both default
and restricted clients. On the 10 line and Debian 13, both minimal images lacked the `openssl` CLI;
installing it (`dnf install openssl`) provided OpenSSL 3.5.10 before the checks.

`pq-doctor` 0.64.0 (`ghcr.io/fakiolinho/pq-doctor:0.64.0`, digest
`sha256:0c39ae2774424d76fd5d03f75d4999fd5a907e44397650ae9d324194a0fc4aba`) reported `not_pq` with
X25519 for the CentOS Stream 9, Rocky Linux 9 and Debian 12 servers, and `pq` with
X25519MLKEM768 for the nginx server after `DEFAULT:PQ`, CentOS Stream 10, Rocky Linux 10 and
Debian 13. Every pq-doctor verdict agreed with the OpenSSL client results; there was no negotiated
group mismatch.

Differences from the index fixture are recorded here: the fresh Debian 13 tag resolved to
`sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c` instead of the pinned
fixture's `sha256:3cda3c…`, and index `platform_digest` values are built fixture image IDs rather
than upstream tag digests. The fresh Rocky Linux 9 base image had OpenSSL 3.5.9; the fixture
installed 3.5.10. Negotiated groups matched in every case. The phase record, sentence-to-step evidence map and
sign-off lines are in the [verification record](/data/evidence/default-crypto-policy-blocks-mlkem-verification.md);
the full command transcript is in the [verification transcript](/data/evidence/default-crypto-policy-blocks-mlkem-verification-transcript.md)
and the independent Steps 10-23 rerun is in the [rerun transcript](/data/evidence/default-crypto-policy-blocks-mlkem-verification-rerun.md).

## Why this matters

Upgrading the OpenSSL package is not enough on these images: the policy file removes ML-KEM from
the default group list. Programs that use the system policy get classical `X25519` unless the
policy or explicit group list is changed. The explicit-group handshake proves the shipped OpenSSL
binary supports the hybrid group, and `DEFAULT:PQ` is the documented, verified switch.

**Scope:** independent verification with OpenSSL 3.6.1 covered the pinned Amazon Linux 2023,
CentOS Stream 9, Rocky Linux 9 and Red Hat UBI 9 images. Other images or policy profiles were not
tested in this report.
