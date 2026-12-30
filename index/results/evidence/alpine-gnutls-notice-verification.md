# Alpine GnuTLS notice verification (2026-12-29)

This record checks the remaining prepared notice in `index/notices/gnutls.md`: first an
existing-report search on Alpine's aports tracker, then a fresh-VM reproduction with
`gnutls-cli`, then a sentence map to transcript steps. The notice remains `prepared` and was
not sent.

## Alpine aports tracker search

Searches used the public GitLab API for `alpine/aports` issues on 2026-12-29:

- `mlkem`: 0 results
- `ml-kem`: 0 results
- `post-quantum`: 1 result, `update to gnupg 2.5` (unrelated)
- `quantum`: 12 results, unrelated older issues
- `leancrypto`: 0 results
- `X25519MLKEM768`: 0 results
- `gnutls leancrypto`: 0 results
- `gnutls ML-KEM`: 0 results
- `gnutls`: 100 results scanned; no report of the Alpine gnutls 3.8.14 package being built without ML-KEM groups.

No existing Alpine aports issue matching the finding was found.

## Alpine GnuTLS APKBUILD check

Fetched `https://gitlab.alpinelinux.org/alpine/aports/-/raw/master/main/gnutls/APKBUILD` on
2026-12-29 (5123 bytes, 167 lines). Searches for `mldsa`, `ml-kem`, `mlkem`, `leancrypto`,
`quantum` and `dilithium` returned no matches. The `build()` function runs `./configure` with
`--build`, `--host`, `--prefix`, `--sysconfdir`, `--mandir`, `--infodir`, `$_enable_ktls`,
`--disable-openssl-compatibility`, `--disable-rpath`, `--disable-static` and
`--disable-valgrind-tests`; it has no ML-KEM or leancrypto option. The notice therefore asks
whether enabling ML-KEM is planned instead of asserting a reason the package maintainers have
not stated.

## Fresh VM reproduction transcript

Step 1: Launch a fresh Ubuntu 24.04.5 LTS VM (`ami-0effa751368f23f99`, instance
`i-03151355bcf1bdf00`, public IPv4 `54.242.37.161`). The VM was temporary and terminated after the
check.

```text
$ . /etc/os-release && echo "$PRETTY_NAME" && uname -a
Ubuntu 24.04.5 LTS
Linux ip-172-31-27-224 7.0.0-1021-aws #22~24.04.1-Ubuntu SMP PREEMPT Wed Dec  2 14:32:18 UTC 2026 x86_64 x86_64 x86_64 GNU/Linux
```

Step 2: Install Docker on the fresh VM.

```text
$ sudo apt-get update && sudo apt-get install -y docker.io
...
Processing triggers for man-db (2.12.0-4build2) ...
```

Step 3: Pull `alpine:3.25` and confirm the pinned digest matches
`index/harness/server-tls/gnutls/Dockerfile`.

```text
$ sudo docker pull alpine:3.25
...
Digest: sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
Status: Downloaded newer image for alpine:3.25

$ sudo docker image inspect alpine:3.25 --format "{{index .RepoDigests 0}}"
alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
```

Step 4: Install `gnutls` and `gnutls-utils` inside the pinned Alpine image and run the support
classification.

```text
$ sudo docker run --rm alpine:3.25 sh -c 'apk add --no-cache gnutls gnutls-utils >/dev/null 2>&1; echo GnuTLS=$(gnutls-cli --version | head -1); echo PACKAGE=$(apk info -v gnutls); gnutls-cli --list 2>&1 | grep "^Groups:"; gnutls-cli --priority "NORMAL:+X25519MLKEM768" --list 2>&1 | grep -m1 -E "Syntax error|Groups:"'
GnuTLS=gnutls-cli 3.8.14
PACKAGE=gnutls: TLS protocol implementation gnutls: https://www.gnutls.org/ gnutls: 2020 KiB
Groups: GROUP-SECP192R1, GROUP-SECP224R1, GROUP-SECP256R1, GROUP-SECP384R1, GROUP-SECP521R1, GROUP-X25519, GROUP-GC256B, GROUP-GC512A, GROUP-X448, GROUP-FFDHE2048, GROUP-FFDHE3072, GROUP-FFDHE4096, GROUP-FFDHE6144, GROUP-FFDHE8192
Syntax error at: +X25519MLKEM768
```

Step 5: Compare the observed output with the prepared notice sentence by sentence.

| Notice sentence | Transcript step | Match |
|---|---|---|
| The Post-Quantum Index measured the gnutls 3.8.14 package on Alpine Linux 3.25 (`alpine:3.25@sha256:deacde...`). | Step 3 pinned digest matches the Dockerfile; Step 4 `GnuTLS=gnutls-cli 3.8.14` and package output on the same image | Confirmed |
| The group list printed by `gnutls-cli --list` has no ML-KEM entry | Step 4 `Groups:` line lists only classical, ECC, X25519/X448 and FFDHE groups; no ML-KEM group appears | Confirmed |
| `gnutls-cli --priority 'NORMAL:+X25519MLKEM768' --list` prints `Syntax error at: +X25519MLKEM768` | Step 4 equivalent command with the same priority string prints `Syntax error at: +X25519MLKEM768` | Confirmed |
| Exact commands block (`gnutls-cli --version`, `--list`, priority `--list`) | Step 4 ran these commands in the fresh VM inside the pinned Alpine image | Confirmed |
| Is enabling ML-KEM in the package planned, and is there a reason it's off? | Question only; APKBUILD check above shows no ML-KEM option and found no stated reason | Kept as question, no claim |
| Report with the raw report and fresh-VM transcript: https://postquantumindex.org/reports/configuration-limits-kafka-gnutls-java21/ | Link check returned HTTP 200 on 2026-12-29; report links raw pq-doctor report and this record | Confirmed |
| Marios Fakiolas / Post-Quantum Index | Notice signature | Attribution only |

The fresh VM confirms the prepared Alpine packaging notice is ready to send after authorization.
