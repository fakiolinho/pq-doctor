# Fresh-VM verification record: crypto-policy report and lab self-check (2026-12-29)

This record covers the 2026-12-29 verification of the EL9 crypto-policy report, the fresh-VM reproduction of the findings, the public issue checks, the pq-doctor 0.64.0 lab self-check, the Phase 8 evidence map, the Phase 9 second agent rerun on a second VM and the Phase 9b manual rerun. All factual claims below point to the command transcript or to the published evidence files.

## Artifacts and environment

- Fresh VM 1: AWS EC2 `i-014b78c8d4c5a3b49`, `us-east-1`, Ubuntu 24.04.5 LTS, Docker 29.1.3, network `pqtest`; used for Phases 1 to 8.
- Fresh VM 2: AWS EC2 `i-0d9d1789ea3300b9e`, `us-east-1`, Ubuntu 24.04.5 LTS, Docker 29.1.3, network `pq9-replay`; used only for the Phase 9 second agent reread and rerun.
- Fresh VM 3: AWS EC2 `i-096e19ec8201d219b`, `us-east-1`, Ubuntu 24.04.5 LTS, Docker 29.1.3, network `pq9b`; used only for the Phase 9b manual rerun.
- Debian 13 client image: `debian:13`, digest `sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c`, OpenSSL 3.5.10 installed inside the container because the base image has no `openssl` CLI.
- CentOS Stream 9 image: `quay.io/centos/centos:stream9`, digest `sha256:b33c02027732769fe042ef2c4b9ae7ba3f60bd9c04cc4bc0bae4ab99b25c9da9`.
- Rocky Linux 9 image: `docker.io/rockylinux/rockylinux:9`, digest `sha256:bb5755f96bec05ff26165e779ec843d7167544be9e50770508f307019a6d05c4`.
- CentOS Stream 10 image: `quay.io/centos/centos:stream10`, digest `sha256:cd6f26541b81c79888f35ef10f0df31add383717774d84f3b73cec3d742f1a01`.
- Rocky Linux 10 image: `docker.io/rockylinux/rockylinux:10`, digest `sha256:d24beedc58f79b9e0e9289fedaa4fcbcbe692b1438883a86f177fd7c51053ca8`.
- Debian 12 image: `docker.io/library/debian:12`, digest `sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6`.
- pq-doctor 0.64.0 container: `ghcr.io/fakiolinho/pq-doctor:0.64.0`, digest `sha256:0c39ae2774424d76fd5d03f75d4999fd5a907e44397650ae9d324194a0fc4aba`; `cargo install pq-doctor` also installed 0.64.0 on fresh VM 1 (cargo/rustc 1.101.0).
- Dataset: `securagenai/pqc-tls-benchmark-dataset`, tag `v2.0.0`, commit `8c4238c7658fa6747f22ce30091e8d09c416dc22`.
- Lab image: `ghcr.io/securagenai/pqc-tls-lab:2.0.0`, digest `sha256:c90cf3190a5333b3e8a2484ca9752b024ec1839f228e0b49026c310a8cae7d2a`.
- Official self-check: answers file SHA-256 `c693fd07fba5627278486c63d28a98a14eb47b4ca157c8bc251678ddc9338a6f`, ground truth SHA-256 `12edabbc0af4f161ac77b56a3c79f05ec6a29e9c11ff620d7f8ea51c83347276`, report JSON SHA-256 `55a2f2085b1b53e24f3047e41057d8992ac6e8e76ffcc04b3b8105f20912b466`.
- Main command transcript: `default-crypto-policy-blocks-mlkem-verification-transcript.md` (SHA-256 `d10fdbe2c04596009cd75dc806ecac704aea0f256224f5d6772d6f3970d62da1`).
- Second agent rerun transcript and script: `default-crypto-policy-blocks-mlkem-verification-rerun.md` (SHA-256 `0b5f81bcaedaf81040f8683a2cd6960ae3fd0c2d06dacf6bb3af9bba29e556da`); script SHA-256 `685952c4122a79ed42be786b757be6a251fa73300b9273e514ac418664681bae`.
- Phase 9b manual rerun transcript: `default-crypto-policy-blocks-mlkem-verification-phase9b.md` (SHA-256 `94010cb621309a9e409c6f81472eec11b80eb110b7592c5da2833356b2c754ad`).

## Phase status

### Phase 0 - read first: done after authenticated read of work item 66

Amazon Linux issue 1169 is closed and has two comments. The maintainer reply from `szarkos` on 2026-12-09 says the default is intentional, links `https://docs.aws.amazon.com/linux/al2023/ug/crypto-policies-pq.html`, and says Amazon Linux 2027 (Preview) enables PQ by default. The AWS documentation URL returned HTTP 200. GitLab work item 66 was read after signing in to GitLab: maintainer Alexander Sosedkin (`@t184256`) wrote on 9 December: "PQ is intentionally opt-in on 9 through PQ subpolicy because of stability/compatibility." The work item is closed (`closed_at` 2026-12-09T12:57:37.808Z, `closed_by` `t184256`). No duplicate post was made because Amazon already has a public answer and GitLab 66 is already closed and answered.

Phase 0 sign-off: complete; see the Phase 0 source re-read block in the transcript.

### Phase 1 - fresh cloud VM and isolated client: done

Fresh Ubuntu 24.04.5 VM with Docker 29.1.3, isolated network `pqtest`, and a Debian 13 client container. The base Debian image had no `openssl` CLI; installing Debian's `openssl` package provided OpenSSL 3.5.10. Initial `apt-get` without `sudo` and the first `script` run are recorded as corrections in the transcript.

Phase 1 sign-off: complete; see Steps 5 to 8 in the transcript.

### Phase 2 - CentOS Stream 9 claim: done

`quay.io/centos/centos:stream9` (digest `sha256:b33c020...`) runs OpenSSL 3.5.10. `openssl list -kem-algorithms` lists `X25519MLKEM768`, but `update-crypto-policies --show` is `DEFAULT` and the `opensslcnf.config` `Groups` line does not include any ML-KEM group. A default TLS 1.3 handshake negotiated X25519. A client offering only `X25519MLKEM768` received TLS alert 40 (`handshake failure`). A client offering `X25519MLKEM768:X25519` negotiated X25519.

Phase 2 sign-off: complete; see Steps 10 to 19 in the transcript.

### Phase 3 - CentOS Stream 9 fix: done

`update-crypto-policies --set DEFAULT:PQ` set policy `DEFAULT:PQ` and added the hybrid groups to `opensslcnf.config`. After stopping the old server via `/proc` and restarting it, both the default client and the `X25519MLKEM768`-only client negotiated `X25519MLKEM768`. Reverting to `DEFAULT` and restarting returned the default handshake to X25519. The first restart attempts failed because `pkill` was absent and the old server kept port 8443; those corrections are preserved in the transcript and the final run is authoritative.

Phase 3 sign-off: complete; see Steps 20 to 24 in the transcript.

### Phase 4 - nginx on fresh CentOS Stream 9: done

A fresh CentOS Stream 9 container with nginx 1.20.1 and OpenSSL 3.5.10 gave the same outcomes as `s_server`: `DEFAULT` negotiated X25519, the `X25519MLKEM768`-only client received TLS alert 40, `DEFAULT:PQ` plus nginx restart negotiated X25519MLKEM768 for default and restricted clients, and the result agreed with Phase 2 and Phase 3.

Phase 4 sign-off: complete; see Step 26 in the transcript.

### Phase 5 - controls: done

- Rocky Linux 9 (digest `sha256:bb5755...`, OpenSSL 3.5.9): `DEFAULT` negotiated X25519 and refused the hybrid-only client with alert 40; `DEFAULT:PQ` negotiated X25519MLKEM768; reverting to `DEFAULT` restored X25519 (Step 28).
- CentOS Stream 10 and Rocky Linux 10: minimal images lacked the `openssl` CLI; after `dnf -y install openssl` both had OpenSSL 3.5.10 and negotiated X25519MLKEM768 by default (Steps 29a and 29b corrections).
- Debian 13 (OpenSSL 3.5.10): negotiated X25519MLKEM768 by default (Step 30).
- Debian 12 (OpenSSL 3.0.22): `openssl list -kem-algorithms` had no ML-KEM entry, default handshake negotiated X25519, and the hybrid-only client got alert 40 (Step 31).
- Amazon Linux 2023 was cut at Step 32 because Phase 0 found the public answer already in issue 1169; no new post was planned.

Phase 5 sign-off: complete; see Steps 28 to 32 and the Step 29 corrections in the transcript.

### Phase 6 - comparison with published data: done with recorded differences

pq-doctor 0.64.0 (container digest `sha256:0c39ae...`) was run against the seven live test servers. It reported `not_pq` with X25519 for CentOS Stream 9, Rocky Linux 9 and Debian 12, and `pq` with X25519MLKEM768 for the nginx server (under `DEFAULT:PQ`), CentOS Stream 10, Rocky Linux 10 and Debian 13. All seven agreed with the OpenSSL transcripts; there was no negotiated-group mismatch.

Digest and version differences recorded for the report:

- The fresh `debian:13` tag resolved to `sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c`; the index fixture pin recorded `sha256:3cda3c...`. This is tag drift in the base image, not a group-behaviour difference.
- Index `platform_digest` values are built fixture image IDs, not the upstream tag digests, because the harness builds fixture images from the pinned bases.
- The fresh Rocky Linux 9 base image had OpenSSL 3.5.9; the index fixture installed 3.5.10. Both measured the same default policy groups and negotiated groups.
- No other base digest or negotiated-group difference was found.

Phase 6 sign-off: complete; see Step 35 in the transcript and the Fresh-VM rerun section of the report.

### Phase 7 - author dataset reproduction and self-check: done

Fresh VM 1 installed cargo/rustc 1.101.0 and `cargo install pq-doctor` installed 0.64.0. The dataset was cloned at tag `v2.0.0` (commit `8c4238c7658fa6747f22ce30091e8d09c416dc22`) and the reusable lab was started from the published image digest `sha256:c90cf319...`. All 16 scored endpoints were probed with the pq-doctor 0.64.0 image in default mode and with `--profile cnsa2`, both with `--enumerate-groups` (32 raw reports). The answers JSON contains 144 explicit answers for 16 endpoints, and `tools/selfcheck_v2.py --format json --truth v2` reported:

- coverage: 16 of 16 endpoints, 144 of 144 accuracy cells, 144 accuracy rows supplied;
- strict: 144 correct, 0 wrong, 0 abstained, 0 descriptive only;
- lenient: 144 correct, 0 wrong, 0 abstained, 0 descriptive only;
- all 9 accuracy questions: 16 correct each;
- 48 behaviour cells remain unqueried (`missing`) and are outside this self-check.

The arXiv paper PDF was checked and lists the contact `research@securagen.ai` on page text line 8 (Phase 8 check block). The report, evidence JSON, raw probes, answers and self-check output were updated from 0.63.0 to 0.64.0; the author email draft and methodology were updated to 0.64.0. Corrections for missing `sudo`, insufficient 8 GB disk during rustup, 2 GB swap, and container file permissions are preserved in the transcript.

Phase 7 sign-off: complete; see Steps 36 onward and the Phase 7 blocks in the transcript.

### Phase 8 - sentence-by-sentence evidence mapping and link checks: done

The GitLab 66 comment draft and the author email were checked sentence by sentence against the transcript. Unsupported or overly broad claims were deleted or narrowed, and mutable tags were paired with exact digests. Link checks returned HTTP 200 for the report pages, dataset repository, arXiv abstract, DOI, Amazon issue, AWS documentation and GitLab work item. The paper PDF contact extracted as `research@securagen.ai`.

#### GitLab 66 prepared comment map (`index/notices/crypto-policies.md`)

| Sentence | Claim | Transcript evidence | Action |
|---|---|---|---|
| C1 | Fresh containers of CentOS Stream 9 (`sha256:b33c020...`) with OpenSSL 3.5.10 and Rocky Linux 9 (`sha256:bb5755...`) with OpenSSL 3.5.9 | Phase 2 Steps 10 to 12; Step 28 | Fixed: original "Both ship OpenSSL 3.5.10" was unsupported for fresh Rocky 9 and was replaced with the exact tested versions |
| C2 | Both OpenSSL builds list X25519MLKEM768 | Step 12 and Step 28 `openssl list -kem-algorithms` | Kept |
| C3 | DEFAULT policy leaves ML-KEM groups out of the default group list | Steps 12 to 13 and Step 28 `Groups` line | Kept |
| C4 | Debian 13 client (`sha256:db311a...`, OpenSSL 3.5.10) default handshake negotiated X25519 | Steps 8, 17 and 28 | Kept; added the client digest and version |
| C5 | Hybrid-only client received TLS alert 40 | Steps 18 and 28 | Kept |
| C6 | Client offering hybrid and classical negotiated X25519 | Steps 19 and 28 | Kept |
| C7 | With OpenSSL 3.5.10 installed in the minimal image, CentOS Stream 10 (`sha256:cd6f265...`) and Rocky Linux 10 (`sha256:d24beed...`) negotiated X25519MLKEM768 by default | Steps 29a and 29b corrections | Narrowed: wording now says OpenSSL 3.5.10 was installed, and digests were added |
| C8 | `update-crypto-policies --set DEFAULT:PQ` added hybrid groups to `opensslcnf.config` on the 9 line | Steps 21 to 22 and Step 28 | Kept |
| C9 | Default and restricted clients negotiated X25519MLKEM768 after `DEFAULT:PQ` | Steps 23 and 28 | Kept |
| C10 | Reverting to `DEFAULT` returned X25519 | Step 24 and Step 28 | Kept |
| C11 | Question: is this intentional for the 9 line and is a change planned? | Not a measurement claim | Kept as a question; no post made because issue 66 is closed |
| C12 | Report and transcript URL | Phase 8 link check returned 200 for the report; new transcript links are included in this signed snapshot and site build | Kept |

#### Author email map (`index/outreach/pqc-tls-lab-authors.md`)

| Sentence | Claim | Transcript evidence | Action |
|---|---|---|---|
| E1 | Ran pq-doctor 0.64.0 against dataset v2.0.0 at commit `8c4238c7658fa6747f22ce30091e8d09c416dc22` | Phase 7 clone, `git rev-parse HEAD`, `git describe --tags --exact-match`, pq-doctor image inspect | Kept; added commit |
| E2 | Used the dataset's own `selfcheck_v2.py` | Phase 7 command and notification output | Kept |
| E3 | 0.64.0 scored 144 correct, 0 wrong, 0 abstained across 16 endpoints and 144 accuracy cells | Phase 7 selfcheck report coverage and counts | Kept; version changed from 0.63.0 to 0.64.0 |
| E4 | Every raw probe report, answers file and official self-check output are published at the report URL | Repository evidence files; Phase 8 link check HTTP 200 | Kept; raw reports regenerated with 0.64.0 |
| E5 | Described as a self-check against ground truth, not part of authors' scored results or a certification | Official selfcheck notice string and report notice | Kept |
| E6 | 48 behaviour cells are not answered; 144 accuracy cells are scored | Report JSON has 144 explicit accuracy cells and 48 missing behaviour cells | Clarified with "the 144 accuracy cells are the ones scored" |
| E7 | Report records ghcr.io lab image digest, pq-doctor 0.64.0 image digest, dataset commit and official self-check hashes | Phase 7 and evidence JSON fields | Kept; digest wording corrected from "gc.io" to "ghcr.io" |
| E8 | No held-out endpoints were available | Dataset v2.0.0 has 16 scored endpoints and no held-out set was supplied; report limitation | Kept |
| E9 | Two questions about held-out endpoints and transcript/corrections review | Not factual claims; recipient contact verified as `research@securagen.ai` from the paper PDF | Kept; reworded question 2 |
| E10 | "The tool was revised between three runs against the same 16 endpoints" | Kept: disclosure against interest, supported by commit history: `f4c7f060` (88 correct, 56 abstained), `8b827e9c` (131 correct, 13 abstained), `f39004a0` (144 correct, 0 abstained) | Kept: disclosure against interest, supported by commit history |

#### Link and contact checks

The Phase 8 block in the transcript returned HTTP 200 for:

- `https://postquantumindex.org/reports/default-crypto-policy-blocks-mlkem/`
- `https://postquantumindex.org/reports/pqc-tls-lab-selfcheck/`
- `https://github.com/securagenai/pqc-tls-benchmark-dataset`
- `https://arxiv.org/abs/2612.05462`
- `https://doi.org/10.5281/zenodo.24372079`
- `https://github.com/amazonlinux/amazon-linux-2023/issues/1169`
- `https://docs.aws.amazon.com/linux/al2023/ug/crypto-policies-pq.html`
- `https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/work_items/66`

The arXiv PDF text contains `research@securagen.ai`. GitLab API state for work item 66 is `closed`, with `closed_at` 2026-12-09T12:57:37.808Z and `closed_by` `t184256`; the notes API is 401 unauthenticated, so no public comment body was retrievable.

Phase 8 sign-off: complete; no post was needed because work item 66 is closed and answered.

### Phase 9 - publish transcript and second agent rerun on a second VM: done

The main transcript and the rerun transcript are published in this evidence directory as Markdown files included in the signed snapshot. A second fresh-context agent read only the raw transcript and wrote a self-contained replay script for Steps 10-23 (CentOS Stream 9 default policy and `DEFAULT:PQ` fix). On a second fresh Ubuntu 24.04.5 VM with Docker 29.1.3, the script ran against fresh `debian:13` and `quay.io/centos/centos:stream9` containers and passed 38 of 38 assertions: matching digests, OpenSSL 3.5.10, DEFAULT group list without ML-KEM, X25519 default, alert 40 for hybrid-only, X25519 for combined offer, X25519MLKEM768 under `DEFAULT:PQ` for default and restricted clients, and X25519 again after reverting to `DEFAULT`.

The second agent noted these transcript ambiguities, which do not change the result: the raw log does not label Steps 10-23 explicitly; Phases 3 and 3b contain failed restart attempts; the exact `/proc` kill command text was not printed, only its output; `openssl s_client` returns exit 0 on the alert case, so assertions use output text; and the original `dpkg-query` line logged an empty package value. The rerun script handled all of these and still passed 38 assertions with 0 failures.

Phase 9 sign-off: complete; see `default-crypto-policy-blocks-mlkem-verification-rerun.md`.

### Phase 9b - manual rerun of Steps 10-23: done

Date: 2026-12-29. Executed by hand by DeepSeek V4.1 Flash 1214 (OpenCode assistant) on fresh Ubuntu 24.04.5 VM `i-096e19ec8201d219b` with Docker 29.1.3 and network `pq9b`, without the Phase 9 replay script. Fresh `debian:13` (`sha256:db311a...`) and `quay.io/centos/centos:stream9` (`sha256:b33c020...`) both ran OpenSSL 3.5.10. Under `DEFAULT`, the default handshake negotiated X25519, the hybrid-only client received TLS alert 40, and the combined `X25519MLKEM768:X25519` client chose X25519. Under `DEFAULT:PQ`, default and restricted clients negotiated X25519MLKEM768. Reverting to `DEFAULT` restored X25519. Transcript: `default-crypto-policy-blocks-mlkem-verification-phase9b.md`.

Phase 9b sign-off: complete; manual rerun recorded with date and name.

### Phase 10 - post and email: author email sent

The author email was sent to `research@securagen.ai` from the personal Gmail account `fakiolasmarios@gmail.com` on 2026-12-29 at 14:36 +0200. Message-ID: `<CANtOZduRWU-k=UFU4+i9MrRqVVH80uAy1b5qnjYzPTajsc_srw@mail.gmail.com>`. The record has `status: sent` and `notified_at: "2026-12-29"` in `index/outreach/pqc-tls-lab-authors.md`. GitLab work item 66 was answered and closed upstream, so no comment was posted there; the two answered-upstream notices were removed from `index/notices.yaml` along with their draft files.

Phase 10 sign-off: complete for the authorized author email; no GitLab comment was posted because the issue is closed and answered.
