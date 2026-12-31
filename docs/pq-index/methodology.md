---
description: How the Post-Quantum Index defines, measures, ages and disputes each verdict.
---

# Post-Quantum Index methodology

The Post-Quantum Index answers one question per measured artifact and test case: does this pinned image negotiate post-quantum key exchange out of the box, and if not, what documented change makes it ready?

## Principles

1. **Measured, never asserted.** A verdict is published only when a real test in CI produced it. Upstream documentation claims are stored as `asserted` and shown as **untested**; they are not measured verdicts.
2. **Reproducible.** Every entry names the exact image or package, its digest, the pq-doctor version, the date and the command. The raw pq-doctor JSON report is stored beside the result.
3. **Defaults first.** The headline describes the software as shipped. A second line shows what a documented setting achieves.
4. **Narrow claim.** “Ready” means transport key exchange: `X25519MLKEM768` in TLS 1.3, or `mlkem768x25519-sha256` / `sntrup761x25519` in SSH. Certificates and signatures are reported separately and never change the verdict.
5. **Not a security ranking.** The index states facts per product and does not score or rank vendors by security. The **Usage rank** column on the summary page is an editorial usage-frequency ordering used only to prioritize product coverage; it is not a readiness or security score.
6. **Fresh.** Every entry shows when it was last tested. An entry older than the configured `stale_days` (30 days) is marked stale automatically and keeps its verdict.

## What an entry is

The unit is one test case: **product**, **version**, **image variant**, **platform**, **role** (server or client) and **configuration** (default or one named, documented setting). The case key includes the variant (`nginx/1.31/server/default/debian`). Every result also records the image digest, base OS, TLS library name and version, the exact command that ran, and the evidence level. A version page collects its test cases.

Headlines describe the measured artifact, not the product in the abstract: for example, “The official nginx 1.31 Docker image negotiates post-quantum key exchange by default.” nginx inherits that behaviour from the OpenSSL build in its base image; the page explains the cause and how to check another build (`nginx -V`).

Verdicts are derived mechanically from one pq-doctor JSON row:

| Verdict | Shown as | Rule |
|---|---|---|
| `ready` | PQ ready | row status `pq`: hybrid ML-KEM negotiated or offered by default, or `sntrup761x25519` for SSH |
| `partial` | Partly PQ ready | row status `partial` |
| `not_ready` | Not PQ ready | row status `not_pq` |
| `unknown` | Could not test | row status `unknown`, or the test failed to start or timed out |
| `interop_gap` | Fails with some servers | client signature verdict: offers ML-DSA in `signature_algorithms`, completes with at least one server implementation and fails with another. It is neither ready nor not ready and is counted separately |

The headline per version is one of **PQ ready by default**, **PQ ready after configuration**, **Not PQ ready**, **Could not test** or **Untested**. Each result records the measured image variant, digest, base OS and TLS library version; a failure to pull, start or probe is **Could not test** and is never rendered as a verdict. The first ready version (by default and after configuration) is the lowest tested version with a ready result. For SSH a ready verdict reached through `sntrup761x25519` and not ML-KEM is shown by name.

### Measurement depth and the floor (measurement rules v2)

Readiness is not monotonic in version order (Java 27 is ready, 26 is not, 25 is ready; Node 24 ready, 23 not ready, 22 ready), so the index does not stop at the first not-ready line.

1. **Mandatory supported range.** Every version line still supported upstream on the run day is measured newest first. Support dates and their source link live in each product file under `support_dates` (and in `/data/eol.json`).
2. **Floor.** Below the supported range the index measures one line at a time until two consecutive measured lines are not ready and both rows show a capability cause (for example OpenSSL below 3.5 or Go below 1.24). A policy or configuration cause does not count toward the floor; keep going.
3. **Base images.** For base-image products the floor is tracked per base image, not per product version.
4. **Backport check.** For each line below the floor that upstream still patches under any programme, the upstream changelog is searched for ML-KEM or hybrid-group backports. The search and result are recorded in `index/results/evidence/<product>/floor-check.md`. If a backport exists, that line is measured.
5. **Labels.** Measured lines carry their measured verdict. Lines below the floor are labelled `not_measured_below_floor` in the compact data; they are never a red badge and never counted in totals. Unmeasured versions are never published as “not ready”.
6. **Remarks.** Every version table has a generated remark under it: the measured floor line, the two consecutive not-ready lines and capability cause, that older versions were not measured, and that their likely failure is an expectation, not a measurement. Where a newer line fails while an older line passes, the remark adds “Readiness is not in version order here: X is ready and Y, which is newer, is not.”
7. **Compact data.** `/data/v1/index.json` carries a per-product `floor` object: `line`, `cause`, `evidence_keys`, `backport_check`, `status` and per-base-image details.

Versions that are vendor long-term support (LTS) releases carry an **LTS** label on the version page, its version table, the search results and the overview entry. The product definition records measured LTS lines in `lts_versions`; it is a support-channel label only and does not change any verdict.

Evidence level is stored per test case: `negotiated` (a handshake ran and the group was read back), `configured` (read from configuration/version, with no handshake possible), `asserted` (upstream documentation only; shown as **untested** and not a published verdict), or `documented` (a vendor statement with a link to the vendor's own documentation). Documented rows appear only on the network appliances page, visibly apart from measured rows, and are never shown as measured verdicts. Mobile cases add `emulator` (Android Emulator), `simulator` (iOS Simulator) and `device` (a physical device); emulator and simulator rows are never presented as device results.

## Share of measured versions

Every product page and home row shows the share of measured versions that is PQ ready by default, PQ ready after configuration, not ready or unknown. When a source exposes per-version counts for every measured version, the page labels the figure as usage-weighted and shows the basis and capture date; weights and their provenance live in `index/usage/weights.json`, collected by `scripts/collect_usage.py`. For container images, product definitions declare their Docker Hub repository and the collector reads per-tag `pull_count` when the public API exposes it. When a source does not expose per-version counts, the page labels the figure as an equal-weighted share of measured versions rather than pretending it is exact usage. PyPI download counts are not used as weights for the Python Docker images because they cover every Python install, not the measured official images. Pulls and downloads are proxies for deployments, not counts of production servers, and they only rank measured versions, not unmeasured ones.

## Harness rules

The index reuses pq-doctor's end-to-end infrastructure and never invents a verdict by parsing version strings.

- **Host:** builds the distribution image with its own nginx, SSH server and PostgreSQL packages, starts the services, and runs `pq-doctor scan --json` inside.
- **server-tls / server-ssh:** starts the product's pinned official image with TLS/SSH enabled using a test CA-signed certificate and a second container runs `pq-doctor probe`.
- **client-tls:** the runtime's official image makes one HTTPS request to a reference server offering `X25519MLKEM768` first; the harness reads the group the server negotiated.
  When a client does not offer a hybrid ML-KEM group, the reference server falls back to `secp384r1`, so not-ready client rows show `secp384r1` instead of the `X25519` a current TLS 1.3 client would normally pick. That fallback is a property of the test server, not of the client; the client is Not PQ ready because it offered no ML-KEM group.

Common rules:

1. Two containers on a private network for every server test: subject and prober. Nothing is exposed to the internet and no public host is contacted.
2. One test CA and leaf certificate are generated per run: RSA-2048, subject `subject` with `localhost` and loopback SANs. It is classical on purpose for the key-exchange run, so only key exchange varies between cases; its expiry and hostname checks are labelled as harness noise and excluded from the verdict. A separate ML-DSA-65 test certificate is used for the signature measurement.
3. TLS is enabled with the smallest change: each product has one `enable-tls` file under `index/harness/server-tls/<id>/`. It may set certificate paths and turn TLS on; it may not set groups, curves, ciphers or protocol versions. Those belong to named configurations.
4. Images are pinned by digest at run time. The harness resolves the tag, records the digest and runs that digest.
5. The prober is the released pq-doctor binary named in `index/config.yaml`, never a build from `main`.
6. Timeouts: 120 seconds for a service to accept connections, 30 seconds for a probe. On timeout the case is `unknown` with the service log attached.
7. Host, server-tls, client-tls and server-ssh have a self test: one case known to be ready and one known to be not ready, asserted in CI on pull requests that touch `index/harness/`. Only these harnesses are part of the published dataset.

Fixtures apply package updates during the build before measurement. For example, Rocky Linux 9 stock ships OpenSSL 3.5.9 while the tested fixture installed 3.5.10. Each result records both the upstream base image digest (`base_image_digest`) and the tested fixture digest (`platform_digest`), and evidence cards show them as **Upstream image** and **Tested fixture**.

## Virtual machine cross-check

Container images can differ from installer and cloud images. The host harness results published here describe the tested container images and their recorded digests, not every cloud or installer image of the same version.

**Support status:** where the upstream lifecycle source (endoflife.date) exposes it, product pages and version tables show the version line's end-of-life/support date from `index/eol.json`. LTS badges are suppressed on lines recorded as end of life. The collected dates and source URLs are published in `/data/eol.json`.

**Field availability:** `tls_library_version` is the parsed version of the measured TLS/SSH library and is present on every result record. The other optional fields depend on the harness:

- `server-tls` (negotiated TLS report): `signature` is present when the probe reports a handshake signature, and `test_certificate` is true because the service uses the harness's ephemeral test certificate. The signature verdict comes from a separate start with an ML-DSA-65 test certificate.
- `server-ssh` (SSH key exchange): `signature` may be empty because the SSH probe reads the server's key-exchange offer and host-key list, not a negotiated handshake signature; `test_certificate` is true. The signature verdict uses the offered host-key algorithms.
- `client-tls` (outbound runtime): `signature` is omitted from the main key-exchange report because the reference server logs the negotiated group and the runtime's client command only reads the trace response; `test_certificate` is true. The signature verdict comes from a separate handshake against an ML-DSA-65 test certificate.
- `host` (local scan): `signature` is omitted and `test_certificate` is false because the main scan reads the local OpenSSL, configuration and policy state. Host TLS rows test the image's nginx with an ML-DSA-65 test certificate in a separate container start; WireGuard remains Not measured because it does not use certificates.

A configured row (host or library read from configuration/policy) has `evidence_level: configured`; a negotiated row has `evidence_level: negotiated`; a blockchain signing probe that signs a fixed test message is `evidence_level: protocol-defined`.

**Status:** container measurements are cross-checked on temporary EC2 VMs for Amazon Linux 2023, Debian 13 and Ubuntu 24.04. The results and raw transcripts are published in the verified reports. An automated comparison with the independent pqstatus dataset is also published and refreshed weekly by `.github/workflows/crosscheck.yml`, with the full machine-readable comparison under `/data/crosscheck/pqstatus.json`.

## Rolling releases and snapshot labels

Arch Linux and Wolfi are rolling releases without numbered version lines. Their pages and grids use `rolling` as the stable route but show the measured snapshot date in the version label, for example `rolling (snapshot 2026-12-27)`, so a verdict is tied to the image built on that date.

## Network appliances, sectors and deadlines

Network appliances (firewalls, VPN gateways and SD-WAN products from major vendors) cannot run in the index CI harness. They appear in a separate documented table linked from the overview, at evidence level `documented`, with a link to the vendor's own documentation for each claim. A documented row is never shown as a measured verdict. The submission process is at `/appliances/submit/`.

Sector pages (`/sectors/`) show the measured readiness of a typical stack built only from existing index rows for financial services, insurance, healthcare, government, critical infrastructure and manufacturing. Each sector page links the deadlines from `/deadlines/`, which lists the requirement, the primary source and the date the source was checked. Where no sector-specific official deadline was found, the page says so rather than inventing one.

The VPN category includes strongSwan through the existing `ike://` probe and WireGuard through the host `pq-doctor scan` configuration row. OpenVPN has no existing runtime probe in pq-doctor that reads its control-channel key exchange, so it is recorded as blocked rather than given an untested verdict.

## Self-check by the pq-doctor developers

`pq-doctor` is also checked by its developers against the public PQC TLS key-exchange lab dataset from Feretzakis and Papaspyridis (arXiv:2612.05462, dataset v2.0.0). All 16 endpoints run nginx with OpenSSL 3.5.7. Release 0.64.0 uses `--enumerate-groups` to probe each named TLS group and TLS 1.2 independently. After two revisions against the same 16 endpoints, with earlier runs of 88 correct and then 131 correct, it scored **144 correct, 0 wrong and 0 abstained** across the sixteen scored endpoints and 144 accuracy cells using the dataset's own self-check; the result was reproduced on a fresh Ubuntu 24.04 VM on 2026-12-29. The score shows agreement on known endpoints, not expected accuracy elsewhere. The answer mapping changed between runs, after earlier scores were known, and the ground truth was public throughout. The Post-Quantum Index harness does not use `--enumerate-groups`; this self-check uses that opt-in enumeration mode. The 48 behaviour cells (browser-like outcome, classical forced by HelloRetryRequest, retry behaviour) are not answered yet. Answers and reports from the first two runs are preserved under `selfcheck-run1/` and `selfcheck-run2/`; no held-out endpoints were available. This is a self-check by the pq-doctor developers against the dataset ground truth, not an independent third-party validation, not part of the authors' scored results and not a certification. Raw probe reports, answers and the official self-check output are published with the [self-check report](https://postquantumindex.org/reports/pqc-tls-lab-selfcheck/).

## Key exchange and signatures

Each index case has two separate measurements. The main verdict grades transport key exchange. The signature measurement records the presented authentication algorithms: the TLS leaf certificate public key and certificate signature, the TLS handshake signature, any non-PQ certificate in the presented chain, or the SSH host-key algorithms offered by the server. The signature verdict is shown separately from the key-exchange verdict because a deployment can negotiate hybrid ML-KEM while still presenting a classical certificate and signature.

Server-side TLS cases run a second start with an ML-DSA-65 test certificate and record whether the server serves an ML-DSA certificate: yes or no. Host-image cases test the image's nginx with an ML-DSA-65 test certificate. Cassandra loads a PKCS12 test keystore built from the ML-DSA-65 test certificate. SSH host keys remain the product's own offered algorithms. Client-side TLS cases run two certificate handshakes against an OpenSSL trace server: the all-ML-DSA chain (ML-DSA-65 leaf signed by an ML-DSA CA) and the mixed chain (the same ML-DSA-65 leaf signed by a classical ECDSA P-256 CA). Both are measured because a client can complete one certificate profile while failing another; the difference isolates support for a post-quantum leaf key from support for a post-quantum issuer signature. For each ClientHello the harness records the `signature_algorithms` list, whether ML-DSA-44, ML-DSA-65 or ML-DSA-87 is offered, the separate `signature_algorithms_cert` extension (a list, or `null` when the extension is absent; absent and empty are different), and the handshake stop point from the server trace. The list order in `signature_algorithms` is the client's preference: OpenSSL based clients list ML-DSA-65 first, while Go and rustls list ML-DSA-44 first. A third handshake against a server restricted to pure ML-KEM-1024 measures the CNSA 2.0 client profile. Protocols where the probe does not present a certificate, such as WireGuard, and IKEv2 authentication not exchanged by the probe remain **Not measured**. Every measured signature verdict links to the same raw pq-doctor report and signed receipt as the key-exchange result.

Client failure wording is split by the stop point from the server trace. When the server stops before ServerHello and the ClientHello offers ML-DSA, the detail is `Server found no common signature algorithm`; when the ClientHello offers no ML-DSA signature algorithm at all (for example Go 1.26), the detail stays the clearer `Client hello offers no ML-DSA signature algorithm`. A client alert after Certificate is `Client rejected the ML-DSA certificate: <alert>`; a client alert after CertificateVerify is `Client rejected the ML-DSA handshake signature: <alert>`. The old phrase `Cannot verify an ML-DSA certificate` is not used when the server never sent a certificate. A client that offers ML-DSA-65 and does not complete is never auto-classified **Not PQ ready**: it must be `interop_gap` with one completed and one failed handshake captured against different server implementations, or **Could not test** with a linked evidence folder. A client-side signature verdict of **Not PQ ready** requires captured refusal evidence, either a TLS alert or the ClientHello showing ML-DSA-65 is not offered together with the captured server error. Client rows report the offered `signature_algorithms` and `signature_algorithms_cert` lists so the evidence is the ClientHello itself, not only a pass or fail result.

## Mobile platforms and clients

Mobile cases measure the TLS clients shipped by Android and iOS and the networking libraries an app can bundle. The unit is an OS version (API level for Android, major version for iOS) or a pinned library release line. The evidence levels are `emulator` (Android Emulator), `simulator` (iOS Simulator) and `device` (one physical device). A matrix entry that fails to boot is **Could not test** with the boot log attached; it does not fail the whole run.

Mobile system images are identified by package and revision, not by a container registry digest. The result replaces `base_image_digest` with `platform_image_id`, formed from the fields measured for the image: API level, Android release, image flavor, ABI, system image path, security patch and Conscrypt module version on Android; iOS version, runtime build, Xcode version and simulator device type on iOS. Every mobile result also records the ClientHello fields (`supported_groups`, `key_share_groups`, `signature_algorithms`, `signature_algorithms_cert`, `alpn`), the library version, and the platform stack metadata. A mobile verdict without a captured ClientHello is rejected by validation; a refusal is only proven by a TLS alert or by the ClientHello itself.

`tls_stack_kind` is decided from evidence: run the same library on the oldest and newest OS version. If the offered groups change with the OS version, the label is `platform`. If the offered groups are identical across OS versions (they change only with the library version), the label is `bundled`. Both ClientHello captures are recorded as `tls_stack_evidence` (`oldest` and `newest`); validation rejects a label without both captures.

### Mobile limits

- Results come from emulator or simulator images unless marked `device`.
- Android devices receive Conscrypt updates through Google Play system updates. A real device on the same API level can run a newer module than the image measured. The module version measured is shown.
- Manufacturer builds (Samsung, Xiaomi and others) are not measured.
- The iOS Simulator runs on macOS. Rows are confirmed against one physical device per major version where a `device` row exists, and are unconfirmed otherwise.
- App level settings (pinned configurations, custom socket factories, minimum TLS versions) can change the result. Defaults only.
- The main transport rows grade key exchange, not certificates; signature rows describe client capability against a test certificate.

### Second check before publishing mobile verdicts

Before any emulator or simulator mobile row is published, one Android API level and one iOS version must have their ClientHello captured on the wire with tcpdump on the CI host and matched against the server trace, and one Android case and one iOS case must be repeated on a physical device and recorded as evidence level `device`. If device and emulator or simulator disagree, publication stops until the disagreement is understood. The weekly mobile workflow runs the emulator/simulator matrix and uploads boot metadata, server traces, pcaps and client JSON as artifacts. Under measurement rules v2, one Android and one iOS case must first be green with full section-B evidence; the attempt log records each run, failure and change. The device confirmation check in `index/harness/mobile/device/README.md` is a publishing gate, not an optional extra. Emulator and simulator rows are unconfirmed otherwise.

### What these results do not tell you

The index does not publish device population percentages in this phase. The mobile rows say what a measured system image and networking library default to on the test day; they do not tell you the share of users on each OS version, the behaviour of OEM builds, or how a particular app's pinned TLS settings change the result.

## Public endpoints

Public endpoints are live third-party services measured nightly by CI with pq-doctor, with additional region checks published under `/data/evidence/` when an operator or reviewer disputes a row. A row is labelled **Varies by edge** only when at least two completed handshakes negotiated different key-exchange groups. A location that cannot complete a handshake is recorded as an incomplete check, not as a different result, and does not by itself change the verdict.

## Blockchain transaction signatures

The Blockchain and cryptocurrency category measures the signature produced by a product's own signing code, not TLS key exchange. The signing harness starts the pinned official container with no network and runs the released `pq-doctor blockchain --probe <product> --json` binary inside it. The pq-doctor command generates a throwaway key, signs a fixed test message, verifies it and classifies the scheme; the index only stores the resulting report and presents the verdict. A product whose test signature is classical is Not PQ ready. This measures one signing path in the tested image; it does not audit consensus rules, wallet key custody, P2P transports or live transaction security. Node transport rows (Agave QUIC, Geth devp2p/RLPx and Bitcoin Core v2/BIP-324) are protocol-defined rows from the linked specifications with a checked date, not handshake measurements. The roadmap lists products planned for measurement without a verdict. The product requests page uses public usage rankings, currently DB-Engines Ranking for databases and W3Techs technology usage for web-facing software and services, to prioritize the candidate backlog toward top 500 coverage. A usage rank is not a readiness verdict or security score, and the captured ranking snapshot is published with the site data.

## Measurement rules v2: evidence required per row

Measurement rules v2 additionally require every newly published row (`methodology_version: "2"`) to carry all of the following. `scripts/index_ci.py validate` fails the build and names the missing item; existing rows keep `methodology_version: "1"` until re-measured and are listed in `index/results/evidence/gap-report-v2.md`.

- **B1 identity and provenance:** product, exact version, role, configuration, variant, image reference and digest, base image digest, base OS, TLS library and exact version, and the commands/outputs used to read each.
- **B2 run provenance:** full command line, harness commit, pq-doctor version, UTC timestamp, CI run URL and runner image.
- **B3 handshake capture:** raw and parsed ClientHello (`supported_groups`, `key_share_groups`, `signature_algorithms`, `signature_algorithms_cert`, `supported_versions`), ServerHello or HelloRetryRequest selected group/version, negotiated cipher suite, named alerts and a handshake pcap.
- **B4 key-exchange cases:** default hello, PQ-only hello, classical-only hello, and hybrid offered with only a classical key share (retry path).
- **B5 signature cases:** default classical chain, all ML-DSA chains at 44/65/87, mixed chain, and mutual TLS in both directions, each with chain PEM/fingerprints.
- **B6 two reference peers:** every client row runs against OpenSSL and a second stack (Go crypto/tls or BoringSSL); every server row is probed by pq-doctor and a second client. Disagreement is `interop_gap` with both readings shown.
- **B7 controls before each run:** positive PQ control, negative classical-only control and ML-DSA control; a failed control produces only a setup error, never rows.
- **B8 second tool:** pcap parsed by tshark or the independent OpenSSL trace parser, with group and signature readings matching pq-doctor.
- **B9 repetition:** three runs per case; disagreement is `unstable` and unpublished, with all three runs kept.
- **B10 refusal rule:** “not ready” needs a TLS alert or a hello without the algorithm, plus a completed classical handshake for servers; otherwise `could not test`.
- **B11 integrity:** each row lists its evidence files with SHA-256, and all are covered by the signed snapshot manifest and result receipt.
- **B12 versioning:** every row records `methodology_version`; v1 rows are re-measured, not relabelled.

## Mobile publishing gate

Mobile cases follow section B and additionally: version depth down to the floor (C1), `evidence_level` shown per row (C2), server-side ClientHello capture and pcap with the address used by the app (C3), recorded debug-CA trust (C4), one workflow-wide `PQ_DOCTOR_VERSION` with release check, macOS asset and shasum, native OpenSSL 3.5+ trace server with version check, and runner runtime-name confirmation (C5). Work proceeds one Android and one iOS case green with full B evidence before the matrix, with the attempt log in `index/results/evidence/mobile-attempt-log.md` (C6). The category is published only after one physical Android phone and one physical iPhone on current OS versions reproduce the platform result; the owner runs the device procedure in `index/harness/mobile/device/README.md`, the server capture is the evidence and the row is `evidence_level: device` (C7). If device and emulator differ, the emulator rows stay unpublished and the difference is written up (C8). Every mobile page carries the limits block and confirmed devices (C9). Mobile rows count in totals only once published (C10).

## Measurement profile checks

Every measured row carries the permanent eleven-check profile (`profile_version: "1.0"`): K1–K4 confidentiality, A1–A6 authentication and R1 clean failure. `index/profile/checks.yaml` defines each pass condition and required evidence, and `index/profile/MAPPING.md` records exactly which existing fields were used. A check without the required evidence is `not_tested`; it is never shown as a fail and never hidden. Levels 1 and 2 are computed from the applicable checks (`pass` only when all applicable checks pass, `fail` if any fails, otherwise `incomplete`), with no composite score. The per-check gap table is in `index/results/evidence/gap-report-v2.md`; the paper tables generated from the mapped 30 December 2026 snapshot are in `index/paper/tables.md` and `tables.json`.

## Automation and change control

`.github/workflows/index.yml` runs every Monday at 05:00 UTC and can be dispatched by hand with an optional product subset. Pull requests touching `index/` run only the cases of changed product definitions plus the harness self tests, and show results in the job summary without committing them.

- **plan:** validates every product file against the schema and expands cases into a matrix; duplicate case keys fail the run.
- **versions:** lists supported versions without a case using `versions_source`; it reports in the job summary and does not fail the run.
- **run:** one matrix job per case downloads and verifies the pinned pq-doctor release, runs the harness and uploads the raw report and result record.
- **collect:** merges results into `results/latest.json`, copies the run to `results/history/<date>.json`, stores raw reports and validates against the result schema. Failed or timed-out cases are written as `unknown` and never remove a published verdict: the previous verdict stays published, marked **last confirmed**.
- **diff:** lists changed verdicts, new cases and cases that became unknown.
- **propose:** opens a pull request `index: weekly run <date>` with the result files and those lists in the description. A verdict change adds the `verdict-change` label and a draft changelog entry whose `cause` is empty until a reviewer sets `software`, `tool` or `harness`. A check fails while a `cause` is empty.
- **stale:** marks cases older than `stale_days` in `index/config.yaml`.
- **weekly report:** every Tuesday at 06:00 UTC, `scripts/build_weekly_endpoint_report.py` regenerates `/reports/public-endpoints-readiness/` from the latest merged endpoint run and index results and opens a pull request for review.

If more than 20% of cases in a run are unknown, the workflow does not open a pull request; it opens an issue labelled `index-run-failed` with the logs.

A first “not ready” verdict for a product that has never been published is held for `notice_days` after notice to the product's listed maintainer or security-reporting contact. `notice_days: 0` means notice is sent at publication. Notice records live in `index/notices.yaml`, and prepared notice drafts for verified reports are published at `/notices/` and `/data/notices.json`; records stay marked prepared until a maintainer sends them.

The published `/data/` dataset is covered by a deterministic snapshot manifest signed with Ed25519 and ML-DSA-65. Public keys, signatures and the standalone verifier are published under `/data/signed/`; the verifier checks every file SHA-256, the aggregate tree hash and both signatures with OpenSSL 3.5+. Each measured result also has a signed receipt under `/data/signed/results/` binding the result JSON to its raw pq-doctor report hash; `verify_index_snapshot.py --result <slug>` verifies one receipt. Verified reports publish their independent-verification transcripts under `/data/evidence/`, which are included in the same signed snapshot. The FIPS 203 profile (`--profile fips`) checks final ML-KEM algorithm names and evidence only, not CMVP validation, and the index publishes FIPS results when the harness runs a binary that supports that profile.

When an index pull request is merged to `main`, the docs site is rebuilt and deployed from `main` without a release, and the standalone Compass-themed index site is deployed to `postquantumindex.org` from the same index data; `postquantumindex.com` redirects to it with a 301. Release runs still build the docs from the release tag.

## Publishing and limits

- Results are measurements of third-party software using official container images and defaults. They describe the tested day, image digest and configuration; they are not a statement about every deployment of that product.
- Browsers, CDNs, managed cloud services, hardware security modules and any verdict on signatures or PKI are out of scope for version 1. Mobile platforms and clients are measured separately under the mobile rules above; usage share by OS version, OEM builds, React Native, Ktor, Alamofire, gRPC, push notification transports, app store binaries, mTLS from mobile clients and stack-checker support for Gradle and Podfile are listed in requests and out of this phase. For blockchain products, only the measured signing probe is in scope; wallet key custody, consensus rules, P2P transports and live transaction security are not.
- A product that is built but not yet verified stays out of the public pages; `published: false` hides a definition.
- The generated pages are rebuilt from `index/results/latest.json`; no generated page is committed.

## Editorial rules and disputes

1. **Notice before a first “not ready”.** Before a product first appears with a “not ready” verdict, its listed maintainer or security-reporting contact receives the result, the raw report and the command to reproduce it. A reply is published if they send one.
2. **Wording.** Say “not PQ ready by default in version X, tested on <date>”. Never “insecure”, “vulnerable” or “broken”. Classical key exchange is not a vulnerability today.
3. **Disputes.** Use the [Index dispute issue template](https://github.com/fakiolinho/pq-doctor/issues/new?template=6_index_dispute.yml). It asks for the product, case, expected result and a reproduction. Disputes are answered before any new product is added. If the index was wrong, the correction is recorded in the changelog with `cause: harness` or `cause: tool`.
4. **Corrections stay visible.** A corrected verdict keeps its history entry. Nothing is silently edited.
5. **No paid placement, no exceptions for partners.** Hammer Control is a HelloWorld product and, like other HelloWorld products, uses the same harness if listed.
6. **Sponsor slot.** Every page carries one labelled sponsor slot: “Sponsor Hammer Control: check your own fleet”. Hammer Control is a HelloWorld product. It funds the index and has no say in verdicts, measurements, product selection, rankings or editorial decisions.
7. **Names and logos.** Products are named in plain text. Vendor logos are not used.

## Data licence

The results are published under **CC BY 4.0** with the attribution line “Post-Quantum Index, pq-doctor and HelloWorld PC”. The code stays MIT-licensed. Download the data and citation text on the [Data page](data.md).
