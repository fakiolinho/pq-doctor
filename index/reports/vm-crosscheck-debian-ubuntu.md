---
title: "EC2 VM cross-check: Debian 13 negotiates ML-KEM, Ubuntu 24.04 does not"
description: "Fresh Debian 13 and Ubuntu 24.04 cloud VMs confirm the container measurements with each distribution's own OpenSSL."
published_at: "2026-12-26"
status: verified
products: [debian, ubuntu]
cases:
  - debian/13/server/default/test-image
  - ubuntu/24.04/server/default/test-image
verification: "Temporary EC2 instances with each distribution's own OpenSSL s_server and local OpenSSL 3.6.1 s_client handshakes"
---

**Claim:** A fresh Debian 13 EC2 VM negotiates `X25519MLKEM768` by default with its own
OpenSSL 3.5.10, while a fresh Ubuntu 24.04 LTS EC2 VM with OpenSSL 3.0.13 negotiates classical
`X25519` and fails a client offering only `X25519MLKEM768`.

## What the index measured

| Distribution | Container result | Key exchange |
|---|---|---|
| Debian 13 (trixie) | PQ ready by default | X25519MLKEM768 |
| Ubuntu 24.04 LTS | Not PQ ready | none (OpenSSL 3.0.13 has no ML-KEM) |

## Independent verification

We launched temporary `t3.micro` EC2 instances from the latest public AMIs in `us-east-1`,
started `openssl s_server` with a self-signed certificate, and probed each from the local
OpenSSL 3.6.1 client. `scripts/ec2-vm-crosscheck.py` performed the launch, probe and cleanup.

```text
# Debian 13 EC2 VM
OS="Debian GNU/Linux 13 (trixie)"
OPENSSL=OpenSSL 3.5.10 1 Dec 2026
default handshake: Negotiated TLS1.3 group: X25519MLKEM768; New, TLSv1.3, TLS_AES_256_GCM_SHA384
client offering only X25519MLKEM768: Negotiated TLS1.3 group: X25519MLKEM768

# Ubuntu 24.04.5 LTS EC2 VM
OS="Ubuntu 24.04.5 LTS"
OPENSSL=OpenSSL 3.0.13 30 Jan 2024
default handshake: Peer Temp Key: X25519, 253 bits; New, TLSv1.3, TLS_AES_256_GCM_SHA384
client offering only X25519MLKEM768: alert handshake failure (SSL alert number 40); Cipher is (NONE)
```

## Why this matters

The container measurements for Debian 13 and Ubuntu 24.04 are not container quirks: the same
results occur on clean native VMs from each distribution's current public AMI. Earlier Amazon
Linux 2023 EC2 checks are in the default crypto-policy report.

**Scope:** one temporary EC2 instance per distribution in `us-east-1` using the public AMI at
run time; other regions, architectures and package variants were not tested.
