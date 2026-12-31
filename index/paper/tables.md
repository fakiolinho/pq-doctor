# Post-Quantum Index paper tables

_Snapshot: 2026-12-30 · sha256 `39c0c9e76c828e30eeca87633c7683ba7d2c61c9f7589abf35412c5880a3b3d0` · 30 December 2026 snapshot (package 1.1.3)_

## a. Cases, products and product versions

_Snapshot: 2026-12-30 · sha256 `39c0c9e76c828e30eeca87633c7683ba7d2c61c9f7589abf35412c5880a3b3d0` · 30 December 2026 snapshot (package 1.1.3)_

| Metric | Value |
|---|---|
| cases | 296 |
| products | 57 |
| product_versions | 220 |
| transport_cases | 292 |

## b. K1 by role (pass, fail, partly)

_Snapshot: 2026-12-30 · sha256 `39c0c9e76c828e30eeca87633c7683ba7d2c61c9f7589abf35412c5880a3b3d0` · 30 December 2026 snapshot (package 1.1.3)_

| Role | Pass | Fail | Partly |
|---|---|---|---|
| client | 93 | 33 | 0 |
| server | 108 | 57 | 1 |

## c. Negotiated key-exchange groups

_Snapshot: 2026-12-30 · sha256 `39c0c9e76c828e30eeca87633c7683ba7d2c61c9f7589abf35412c5880a3b3d0` · 30 December 2026 snapshot (package 1.1.3)_

| Negotiated group | Count |
|---|---|
| X25519MLKEM768 | 192 |
| X25519 | 36 |
| secp384r1 | 33 |
| (none) | 16 |
| secp256r1 | 9 |
| sntrup761x25519-sha512@openssh.com | 5 |
| MLKEM1024 | 2 |
| ecp256 | 1 |
| mlkem768x25519-sha256 | 1 |
| sntrup761x25519-sha512 | 1 |

## d. Clients passing K1 split by A1 and A2

_Snapshot: 2026-12-30 · sha256 `39c0c9e76c828e30eeca87633c7683ba7d2c61c9f7589abf35412c5880a3b3d0` · 30 December 2026 snapshot (package 1.1.3)_

| Scope | Clients | Complete | Offer no ML-DSA | Interop gap | Other |
|---|---|---|---|---|---|
| clients that pass K1 | 93 | 73 | 18 | 2 | 0 |
| all clients | 126 | 73 | 51 | 2 | 0 |

`complete` means A1 and A2 pass; `offer no ML-DSA` means A1 fails; `interop gap` means A2 is interop_gap.

## e. A4 for servers

_Snapshot: 2026-12-30 · sha256 `39c0c9e76c828e30eeca87633c7683ba7d2c61c9f7589abf35412c5880a3b3d0` · 30 December 2026 snapshot (package 1.1.3)_

| Result | Count |
|---|---|
| pass | 91 |
| fail | 68 |
| partly | 6 |
| not measured | 1 |
| other | 0 |

A4 table keeps the source server signature verdict breakdown (ready/pass, not_ready/fail, partial/partly, not_measured/not measured).

## f. TLS library counts

_Snapshot: 2026-12-30 · sha256 `39c0c9e76c828e30eeca87633c7683ba7d2c61c9f7589abf35412c5880a3b3d0` · 30 December 2026 snapshot (package 1.1.3)_

| TLS library | Count |
|---|---|
| OpenSSL | 213 |
| Go crypto/tls | 33 |
| SunJSSE | 11 |
| OpenSSH | 8 |
| Deno TLS stack | 7 |
| BoringSSL | 5 |
| (not recorded) | 4 |
| Bun TLS stack (BoringSSL) | 3 |
| Dart SDK TLS stack | 3 |
| rustls | 2 |
| wolfSSL | 2 |
| AWS-LC | 1 |
| GnuTLS | 1 |
| LibreSSL | 1 |
| WireGuard | 1 |
| strongSwan | 1 |

## g. Per check: applicable, pass, fail, not tested

_Snapshot: 2026-12-30 · sha256 `39c0c9e76c828e30eeca87633c7683ba7d2c61c9f7589abf35412c5880a3b3d0` · 30 December 2026 snapshot (package 1.1.3)_

| Check | Applicable | Pass | Fail | Not tested | Could not test | Interop gap |
|---|---|---|---|---|---|---|
| K1 | 292 | 201 | 91 | 0 | 0 | 0 |
| K2 | 292 | 0 | 0 | 292 | 0 | 0 |
| K3 | 292 | 0 | 0 | 292 | 0 | 0 |
| K4 | 292 | 5 | 5 | 282 | 0 | 0 |
| A1 | 126 | 75 | 51 | 0 | 0 | 0 |
| A2 | 126 | 73 | 51 | 0 | 0 | 2 |
| A3 | 126 | 75 | 51 | 0 | 0 | 0 |
| A4 | 166 | 96 | 69 | 0 | 1 | 0 |
| A5 | 292 | 0 | 0 | 292 | 0 | 0 |
| A6 | 292 | 0 | 0 | 292 | 0 | 0 |
| R1 | 133 | 67 | 8 | 58 | 0 | 0 |

Interop gaps are not counted as pass or fail: A2=2.

## h. Product versions whose default rows disagree across base images

_Snapshot: 2026-12-30 · sha256 `39c0c9e76c828e30eeca87633c7683ba7d2c61c9f7589abf35412c5880a3b3d0` · 30 December 2026 snapshot (package 1.1.3)_

| Product | Version | Image | Base OS | TLS library version | Verdict |
|---|---|---|---|---|---|
| dotnet | 10 | ubuntu2404 | Ubuntu 24.04.5 LTS | 3.0.13 | not_ready |
| dotnet | 10 | ubuntu2604 | Ubuntu 26.04.1 LTS | 3.5.5 | ready |
| mariadb | 12.3 | noble | Ubuntu 24.04.5 LTS | 3.0.13 | not_ready |
| mariadb | 12.3 | ubi10 | Red Hat Enterprise Linux 10.3 (Coughlan) | 3.5.10 | partial |
| mongodb | 8.3 | ubuntu2404 | Ubuntu 24.04.5 LTS | 3.0.13 | not_ready |
| mongodb | 8.3 | ubuntu2604 | Ubuntu 26.04.1 LTS | 3.5.5 | ready |
| php | 8.1 | alpine | Alpine Linux v3.21 | 3.3.5 | not_ready |
| php | 8.1 | debian-cli | Debian GNU/Linux 13 (trixie) | 3.5.4 | ready |

## i. Product lines where a newer version fails and an older one passes

_Snapshot: 2026-12-30 · sha256 `39c0c9e76c828e30eeca87633c7683ba7d2c61c9f7589abf35412c5880a3b3d0` · 30 December 2026 snapshot (package 1.1.3)_

| Product | Older ready | Newer not ready |
|---|---|---|
| java | 25 | 26 |
| node | 22 | 23 |

## j. Products where version and base image change together

_Snapshot: 2026-12-30 · sha256 `39c0c9e76c828e30eeca87633c7683ba7d2c61c9f7589abf35412c5880a3b3d0` · 30 December 2026 snapshot (package 1.1.3)_

| Product | Version | Base OS |
|---|---|---|
| alpine | 3.21 | Alpine Linux v3.21 |
| alpine | 3.22 | Alpine Linux v3.22 |
| alpine | 3.23 | Alpine Linux v3.23 |
| alpine | 3.24 | Alpine Linux v3.24 |
| alpine | 3.25 | Alpine Linux v3.25 |
| caddy | 2.9 | Alpine Linux v3.20 |
| caddy | 2.10 | Alpine Linux v3.22 |
| caddy | 2.11 | Alpine Linux v3.24 |
| centos-stream | 9 | CentOS Stream 9 |
| centos-stream | 10 | CentOS Stream 10 (Coughlan) |
| debian | 12 | Debian GNU/Linux 12 (bookworm) |
| debian | 13 | Debian GNU/Linux 13 (trixie) |
| fedora | 42 | Fedora Linux 42 (Container Image) |
| fedora | 43 | Fedora Linux 43 (Container Image) |
| fedora | 44 | Fedora Linux 44 (Container Image) |
| fedora | 45 | Fedora Linux 45 (Container Image) |
| openssh | 8.8 | Alpine Linux v3.15 |
| openssh | 9.0 | Alpine Linux v3.16 |
| openssh | 9.1 | Alpine Linux v3.17 |
| openssh | 9.3 | Alpine Linux v3.18 |
| openssh | 9.6 | Alpine Linux v3.19 |
| openssh | 9.7 | Alpine Linux v3.20 |
| openssh | 9.9 | Alpine Linux v3.21 |
| openssh | 10 | Alpine Linux v3.25 |
| opensuse-leap | 15.6 | openSUSE Leap 15.6 |
| opensuse-leap | 16.0 | openSUSE Leap 16.0 |
| opensuse-leap | 16.1 | openSUSE Leap 16.1 |
| rabbitmq | 4.3 | Ubuntu 24.04.5 LTS |
| rabbitmq | 4.4 | Ubuntu 26.04.1 LTS |
| rocky-linux | 8 | Rocky Linux 8.10 (Green Obsidian) |
| rocky-linux | 9 | Rocky Linux 9.9 (Blue Onyx) |
| rocky-linux | 10 | Rocky Linux 10.3 (Red Quartz) |
| ubuntu | 22.04 | Ubuntu 22.04.5 LTS |
| ubuntu | 24.04 | Ubuntu 24.04.5 LTS |
| ubuntu | 26.04 | Ubuntu 26.04.1 LTS |
| ubuntu | 26.10 | Ubuntu 26.10 |
