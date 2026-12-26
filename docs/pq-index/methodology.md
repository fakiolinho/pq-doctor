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
5. **No ranking.** The index states facts per product. It does not score or order vendors. The summary page only counts headline outcomes and lists the five questions to ask a vendor.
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
| `unknown` | Could not judge | row status `unknown`, or the test failed to start or timed out |

The headline per version is one of **PQ ready by default**, **PQ ready after configuration**, **Not PQ ready**, **Could not test** or **Untested**. Each result records the measured image variant, digest, base OS and TLS library version; a failure to pull, start or probe is **Could not test** and is never rendered as a verdict. The first ready version (by default and after configuration) is the lowest tested version with a ready result; the version history walks from the latest release backwards until the first version that does not negotiate PQ key exchange, and stops there. When every published release line measured is ready, the list continues to the oldest published line measured. For SSH a ready verdict reached through `sntrup761x25519` and not ML-KEM is shown by name.

Versions that are vendor long-term support (LTS) releases carry an **LTS** label on the version page, its version table, the search results and the overview entry. The product definition records measured LTS lines in `lts_versions`; it is a support-channel label only and does not change any verdict.

Evidence level is stored per test case: `negotiated` (a handshake ran and the group was read back), `configured` (read from configuration/version, with no handshake possible), or `asserted` (upstream documentation only; shown as **untested** and not a published verdict).

## Usage-weighted share

Every product page and home row shows the share of measured-version usage that is PQ ready by default, PQ ready after configuration, not ready or unknown. Weights and their provenance live in `index/usage/weights.json`, collected by `scripts/collect_usage.py` with the source URL and capture date. For Python, weights come from PyPI download statistics by Python minor version (`pypistats`, package `pip`). For container images, product definitions declare their Docker Hub repository and the collector reads per-tag `pull_count` when the public API exposes it. When a source does not expose per-version counts, the page labels the figure as an equal-weighted share of measured versions rather than pretending it is exact usage. Pulls and downloads are proxies for deployments, not counts of production servers, and they only rank measured versions—not unmeasured ones.

## Harness rules

The index reuses pq-doctor's end-to-end infrastructure and never invents a verdict by parsing version strings.

- **Host:** builds the distribution image with its own nginx, SSH server and PostgreSQL packages, starts the services, and runs `pq-doctor scan --json` inside.
- **server-tls / server-ssh:** starts the product's pinned official image with TLS/SSH enabled using a test CA-signed certificate and a second container runs `pq-doctor probe`.
- **client-tls:** the runtime's official image makes one HTTPS request to a reference server offering `X25519MLKEM768` first; the harness reads the group the server negotiated.
- **os-runner:** runs `pq-doctor scan --json` directly on the runner (FreeBSD in the release VM).
- **cluster:** creates a kind cluster, installs the component with defaults, and runs `pq-doctor k8s --json` / `pq-doctor mesh --json`.

Common rules:

1. Two containers on a private network for every server test: subject and prober. Nothing is exposed to the internet and no public host is contacted.
2. One test CA and leaf certificate are generated per run: RSA-2048, subject `subject` with `localhost` and loopback SANs. It is classical on purpose, so only key exchange varies between cases; its expiry and hostname checks are labelled as harness noise and excluded from the verdict.
3. TLS is enabled with the smallest change: each product has one `enable-tls` file under `index/harness/server-tls/<id>/`. It may set certificate paths and turn TLS on; it may not set groups, curves, ciphers or protocol versions. Those belong to named configurations.
4. Images are pinned by digest at run time. The harness resolves the tag, records the digest and runs that digest.
5. The prober is the released pq-doctor binary named in `index/config.yaml`, never a build from `main`.
6. Timeouts: 120 seconds for a service to accept connections, 30 seconds for a probe. On timeout the case is `unknown` with the service log attached.
7. Host, server-tls, client-tls and server-ssh have a self test: one case known to be ready and one known to be not ready, asserted in CI on pull requests that touch `index/harness/`. The os-runner and cluster harnesses are scaffolded; their self tests are the remaining harness work.

## Virtual machine cross-check

Container images can differ from installer and cloud images. The host harness results published here describe the tested container images and their recorded digests, not every cloud or installer image of the same version.

**Status:** container-only validation so far. A cloud VM cross-check for Ubuntu 24.04, Debian 13 and Amazon Linux 2023 is planned; differences found there will be recorded here and in the changelog.

## Automation and change control

`.github/workflows/index.yml` runs every Monday at 05:00 UTC and can be dispatched by hand with an optional product subset. Pull requests touching `index/` run only the cases of changed product definitions plus the harness self tests, and show results in the job summary without committing them.

- **plan:** validates every product file against the schema and expands cases into a matrix; duplicate case keys fail the run.
- **versions:** lists supported versions without a case using `versions_source`; it reports in the job summary and does not fail the run.
- **run:** one matrix job per case downloads and verifies the pinned pq-doctor release, runs the harness and uploads the raw report and result record.
- **collect:** merges results into `results/latest.json`, copies the run to `results/history/<date>.json`, stores raw reports and validates against the result schema. Failed or timed-out cases are written as `unknown` and never remove a published verdict: the previous verdict stays published, marked **last confirmed**.
- **diff:** lists changed verdicts, new cases and cases that became unknown.
- **propose:** opens a pull request `index: weekly run <date>` with the result files and those lists in the description. A verdict change adds the `verdict-change` label and a draft changelog entry whose `cause` is empty until a reviewer sets `software`, `tool` or `harness`. A check fails while a `cause` is empty.
- **stale:** marks cases older than `stale_days` in `index/config.yaml`.

If more than 20% of cases in a run are unknown, the workflow does not open a pull request; it opens an issue labelled `index-run-failed` with the logs.

A first “not ready” verdict for a product that has never been published is held for `notice_days` after notice to the product's security contact. `notice_days: 0` means notice is sent at publication. Notice records live in `index/notices.yaml`.

The published `/data/` dataset is covered by a deterministic snapshot manifest signed with Ed25519 and ML-DSA-65. Public keys, signatures and the standalone verifier are published under `/data/signed/`; the verifier checks every file SHA-256, the aggregate tree hash and both signatures with OpenSSL 3.5+. Verified reports publish their independent-verification transcripts under `/data/evidence/`, which are included in the same signed snapshot.

When an index pull request is merged to `main`, the docs site is rebuilt and deployed from `main` without a release, and the standalone Compass-themed index site is deployed to `postquantumindex.org` from the same index data; `postquantumindex.com` redirects to it with a 301. Release runs still build the docs from the release tag.

## Publishing and limits

- Results are measurements of third-party software using official container images and defaults. They describe the tested day, image digest and configuration; they are not a statement about every deployment of that product.
- Browsers, CDNs, managed cloud services, mobile operating systems, hardware security modules and any verdict on signatures or PKI are out of scope for version 1.
- A product that is built but not yet verified stays out of the public pages; `published: false` hides a definition.
- The generated pages are rebuilt from `index/results/latest.json`; no generated page is committed.

## Editorial rules and disputes

1. **Notice before a first “not ready”.** Before a product first appears with a “not ready” verdict, its security or maintainer contact receives the result, the raw report and the command to reproduce it. A reply is published if they send one.
2. **Wording.** Say “not PQ ready by default in version X, tested on <date>”. Never “insecure”, “vulnerable” or “broken”. Classical key exchange is not a vulnerability today.
3. **Disputes.** Use the [Index dispute issue template](https://github.com/fakiolinho/pq-doctor/issues/new?template=6_index_dispute.yml). It asks for the product, case, expected result and a reproduction. Disputes are answered before any new product is added. If the index was wrong, the correction is recorded in the changelog with `cause: harness` or `cause: tool`.
4. **Corrections stay visible.** A corrected verdict keeps its history entry. Nothing is silently edited.
5. **No paid placement, no exceptions for partners.** Hammer Control and HelloWorld products use the same harness if listed.
6. **Sponsor slot.** Every page carries one labelled sponsor slot: “Sponsor: Hammer Control — check your own fleet”. It stays outside verdict cards and does not affect measurements.
7. **Names and logos.** Products are named in plain text. Vendor logos are not used.

## Data licence

The results are published under **CC BY 4.0** with the attribution line “Post-Quantum Index, pq-doctor and HelloWorld PC”. The code stays MIT-licensed. Download the data and citation text on the [Data page](data.md).
