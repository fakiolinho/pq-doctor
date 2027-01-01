# PQ LAB runbook (owner)

These are the owner steps. Nothing in this repository creates cloud
accounts, DNS records or payment methods. No secrets live in the repository.

## 1. Create the Hetzner Cloud VM

- One small shared-vCPU cloud server, **Debian 13**, with **IPv4 and IPv6**,
  in an **EU** location.
- Add the owner's SSH key (no passwords).
- Hetzner firewall (and the host firewall if you add one):
  - **443/tcp** open to all (`0.0.0.0/0`, `::/0`);
  - **22/tcp** limited to the owner's address;
  - nothing else open.
- Do not install a database, panel or reverse proxy: `pq-lab` binds 443
  directly and terminates TLS itself.

## 2. DNS

Create DNS-only records pointing at the server's IPv4 (A) and IPv6 (AAAA):

| Name | Type | Value |
|---|---|---|
| `lab.postquantumindex.org` | A and AAAA | server IPv4 / IPv6 |
| `*.lab.postquantumindex.org` | A and AAAA | server IPv4 / IPv6 |

If the zone is behind a proxy (Cloudflare and similar), these must be
**DNS-only** (grey cloud), **not proxied**. A proxy would answer the TLS
handshake and the service would test the proxy instead of `pq-lab`.

## 3. DNS API token for certificate issuance

Create a DNS API token scoped to **that one zone only** with permission to
edit DNS records (for Cloudflare: `Zone → DNS → Edit` on
`postquantumindex.org`). Do **not** commit it. On the server it will live
root-only at `/etc/pq-lab/cloudflare.ini`:

```ini
dns_cloudflare_api_token = <token>
```

After the first deploy (step 5) set permissions:

```sh
install -m 600 -o root -g root /dev/null /etc/pq-lab/cloudflare.ini
# edit /etc/pq-lab/cloudflare.ini and paste the token, or scp it root-only
```

If you use a different DNS provider, install its certbot DNS plugin in
`lab/deploy/provision.sh` and adjust the plugin flag in
`lab/deploy/issue-public-cert.sh`; keep the same `--cert-name pq-lab-public`
and deploy hook.

## 4. Generate the test CA locally and keep root keys offline

On the owner's machine (OpenSSL 3.5+):

```sh
OPENSSL_BIN=/path/to/openssl-3.5-or-newer lab/testca/init-ca.sh lab/testca/.ca
```

This creates:

- `lab/testca/.ca/offline/` — **root private keys and root certs. Keep these
  offline. Never copy them to the server or commit them.** `lab/testca/.ca/`
  is gitignored.
- `lab/testca/.ca/roots/*.pem` and `roots.json` — public roots and
  fingerprints. Copy/commit them to `lab/testca/roots/` and
  `lab/testca/roots.json` if they changed (the repository already carries the
  current roots).
- `lab/testca/.ca/server/intermediates/` — intermediate certs and keys. Only
  this directory goes to the server (`/etc/pq-lab/testca`), root-readable and
  group `pq-lab` readable.

Root SHA-256 values in `roots.json` are over the DER-encoded certificate (not
the PEM text); reproduce one with
`openssl x509 -in <file>.pem -outform DER | openssl dgst -sha256 -r`. The
landing page, `/roots/`, direct `/roots/<name>.pem` and repository values are
tested to agree (`lab/scripts/test_roots.py`). Roots are valid 2 years,
intermediates 1 year, leaves 30 days. Every root
and intermediate has a critical nameConstraints extension permitting only
`.lab.postquantumindex.org` (production CA). The owner's machine's dev CA
created by `lab/testca/dev-ca.sh` is separate and is never the production CA.

## 5. Pull request review cycle and deploying updates

No change under `lab/` reaches `main`, and so production, without a pull
request review. Open lab pull requests from a branch named `lab/<topic>`
(for example `lab/p384-cert` or `lab/review-cycle`) and use the lab pull
request template (`.github/PULL_REQUEST_TEMPLATE/lab.md`). Add
`?template=lab.md` to the pull request URL when opening it. The owner merges
lab pull requests; agents never merge them and never push `lab/` changes
directly to `main`.

### Required checks on every lab pull request

All of these must pass before merge:

- `cargo build -p pq-doctor -p pq-lab --locked`, `cargo test -p pq-lab --locked`,
  `cargo test -p pq-doctor --lib --locked`, `cargo clippy -p pq-lab
  --all-targets --locked -- -D warnings` and `cargo fmt --all --check`
- `lab/scripts/contract_test.py` against the local build
- `lab/scripts/hygiene_test.py`, `lab/scripts/check_no_leaks.py`,
  `lab/scripts/check_deploy_hygiene.py`, `lab/scripts/check_generated.sh` and
  `lab/scripts/check_tag_guards.py`
- `lab/scripts/test_check_lab_pr_gate.py` (PR-only gate unit tests)
- `lab/scripts/nameconstraints_test.sh`
- OpenAPI and Postman regenerated and unchanged
- the `Lab behaviour diff (review artifact)` job: `lab/scripts/review_diff.sh`
  builds the branch and current `main`, starts both on different local ports,
  runs the `capture_clients.sh` client set (OpenSSL, pq-doctor, Go, Java)
  against every hostname, and uploads `review-diff.md` / `review-diff.json` as
  the `lab-review-diff` artifact. Paste the table into the pull request
  template. Every `different` row needs one line of explanation in the change
  note, or the pull request is not ready.

The `pr-policy` job checks that the pull request branch starts with `lab/`.
On `push` to `main`, the `Lab PR-only gate` job checks every commit in the
pushed range that touches `lab/` and refuses any commit that is not
associated with a merged pull request. It fails closed if the GitHub API
cannot answer. The `deploy` job does not run when that gate fails.

### Owner branch protection settings

This repository does not change branch protection or repository settings.
Set these in GitHub for `main`:

- Require a pull request before merging; require at least 0 approvals if the
  owner merges their own lab pull requests (or 1 if a second reviewer is
  available); dismiss stale approvals when new commits are pushed.
- Require status checks to pass before merging and require branches to be up
  to date before merging. Required checks:
  - `Tag guard and generated files`
  - `Lab PR policy`
  - `Lab tests (Debian 13, OpenSSL 3.5)`
  - `Lab behaviour diff (review artifact)`
- Do not allow bypassing the above settings; disallow force pushes to `main`.
- Leave direct pushes to `main` allowed: measurement runs push data to `main`.
  The `Lab PR-only gate` enforces the `lab/` rule on those pushes.
- Recommended production protection: in the GitHub environment
  `lab-production`, enable a required reviewer (the owner) so the deploy job
  waits for approval. This is an environment setting, not branch protection.
- Optional: restrict allowed merge methods to merge commits; the PR-only gate
  uses the GitHub API to accept any merged pull request commit as well.

The behavior table is an artifact, not a posted result; nothing is posted.

### Deploying on merge

Every merged lab pull request that touches `lab/` runs the `Lab` workflow:
guard, PR-only gate, Debian 13 tests, release build, then the `deploy` job.
The deploy job runs over SSH through the GitHub `lab-production` environment
using the repository secrets `PQ_LAB_SSH_KEY`, `PQ_LAB_KNOWN_HOSTS` and
`HCLOUD_TOKEN`. It temporarily adds the runner IPv4 to the Hetzner SSH
firewall, reissues the public certificate on P-384 when the live leaf key is
smaller than 384 bits, installs the staged bundle with
`lab/deploy/provision.sh`, verifies `/readyz` and the `/version` commit, and
keeps the previous binary, hostnames and roots as a backup.

At the start of the deploy step, if `/var/lib/pq-lab/deploy-backup` already
exists, the deploy stops and reports that a previous deploy was never verified.
It does not overwrite that backup. Recover manually as described below before
deploying again.

The release artifact also contains `pq-doctor-linux-x86_64` for the
post-deploy verification client, but the server bundle stages only `pq-lab`.
`lab/deploy/provision.sh` does not install `pq-doctor` on the server; the
verification step mounts the release artifact at `/dist` and runs
`pq-doctor` from there.

After install, the deploy job runs the same one-worker client set against the
live hostnames at most two requests per second (`lab/scripts/review_diff.sh
--live`), compares it with the reviewed branch column from the pull request's
`lab-review-diff` artifact, and rolls back to the previous release and fails
if any row differs. It restores the firewall even on failure.

#### What rollback restores and what it does not

Rollback restores exactly these three items from
`/var/lib/pq-lab/deploy-backup` and restarts `pq-lab.service`:

- `/usr/local/bin/pq-lab`
- `/etc/pq-lab/hostnames.json`
- `/etc/pq-lab/roots/`

Rollback does not restore:

- certificates: the public certificate under `/etc/pq-lab/public/` (including
  a P-384 reissue done earlier in the same deploy) and the test CA
  intermediates/leaves under `/etc/pq-lab/testca/` and `/etc/pq-lab/leaves/`
- systemd units under `/etc/systemd/system/` or any `daemon-reload`
- deploy scripts under `/usr/local/sbin/` and `/usr/local/lib/pq-lab/`
- `/etc/pq-lab/config.toml` (provisioning only installs it when absent)
- packages installed by `provision.sh`
- `/var/lib/pq-lab/status.json` and `/var/lib/pq-lab/counters.json`

If a deploy changed units, deploy scripts, certificates or packages and must
be fully reverted, restore those files from the previous release bundle or
the owner's backup in addition to running the rollback above.

#### Manual recovery from a leftover deploy backup

A leftover `/var/lib/pq-lab/deploy-backup` means a deploy was interrupted or
both verification and rollback failed. Inspect the service and live hosts
first. To roll back manually to the backup:

```sh
B=/var/lib/pq-lab/deploy-backup
install -m 0755 -o root -g root "$B/pq-lab" /usr/local/bin/pq-lab
install -m 0644 -o root -g root "$B/hostnames.json" /etc/pq-lab/hostnames.json
rm -rf /etc/pq-lab/roots
cp -a "$B/roots" /etc/pq-lab/roots
systemctl restart pq-lab.service
```

Verify `/readyz` and `/version`, and check the live hosts. If the current
release is actually good, verify it the same way instead. Only after the
service is in a known-good state, remove the backup with
`rm -rf /var/lib/pq-lab/deploy-backup` so the next deploy can proceed.

##### Empty backup folder after a failed bundle verification

The deploy verifies the bundle checksum before creating
`/var/lib/pq-lab/deploy-backup`. An older deploy that failed checksum
verification could leave an **empty** backup folder; the live service was not
touched. Confirm the folder is empty and the service is healthy, then remove
just that empty folder on the server:

```sh
ssh root@46.62.168.183 'set -e
test -d /var/lib/pq-lab/deploy-backup
test -z "$(find /var/lib/pq-lab/deploy-backup -mindepth 1 -print -quit)"
rmdir /var/lib/pq-lab/deploy-backup
curl -fsS https://lab.postquantumindex.org/readyz >/dev/null
curl -fsS https://lab.postquantumindex.org/version'
```

If `find` prints anything, do **not** delete it: follow the manual rollback
steps above first, then remove the backup only after `/readyz` and `/version`
confirm the service is in a known-good state.

The deploy job uses the release artifact built in the same workflow run, so
the live `/version` commit always matches the merged `main` commit. The
workflow takes roughly the CI build/test time (a few minutes), then the live
service switches within seconds after live verification.

### Owner setup once

The repository already expects these repository secrets and the GitHub
environment `lab-production`:

- `PQ_LAB_SSH_KEY` and `PQ_LAB_KNOWN_HOSTS` for root SSH to the server.
- `HCLOUD_TOKEN` for the temporary SSH firewall allow (optional; if unset the
  workflow relies on the existing SSH allowlist).
- `/etc/pq-lab/cloudflare.ini` on the server for certbot DNS-01 when the
  public certificate needs reissuing on P-384.

The server must have OpenSSL 3.5+, `provision.sh`-installed units, the test
CA intermediates under `/etc/pq-lab/testca/`, and the public certificate
under `/etc/pq-lab/public/`. The first deploy can be done by pushing to
`main` (the workflow reissues the public certificate if needed) or by running
the manual bundle steps below.

### Manual bundle fallback (owner)

If the workflow or GitHub Actions is unavailable, build the Debian 13 binary
and stage the same files the deploy job stages:

```sh
STAGE="$(mktemp -d)"
install -m 0755 pq-lab-linux-x86_64 "$STAGE/pq-lab"
cp lab/hostnames.json lab/config.example.toml "$STAGE/"
mkdir -p "$STAGE/roots" && cp lab/testca/roots/*.pem "$STAGE/roots/"
cp lab/deploy/provision.sh lab/deploy/certbot-deploy.sh \
   lab/deploy/issue-public-cert.sh "$STAGE/"
cp lab/testca/issue-leaves.sh "$STAGE/"
cp lab/scripts/self-probe.py lab/scripts/self-probe.sh \
   lab/scripts/renew-leaves.sh "$STAGE/"
cp lab/deploy/pq-lab.service lab/deploy/pq-lab-selfprobe.service \
   lab/deploy/pq-lab-selfprobe.timer lab/deploy/pq-lab-leaves.service \
   lab/deploy/pq-lab-leaves.timer "$STAGE/"
tar -czf pq-lab-bundle.tgz -C "$STAGE" .
```

Transfer the bundle through the owner's normal server access, unpack it into
a staging directory, run `provision.sh` with that directory as its argument,
and verify `/readyz` and `/version`. If the public leaf is still P-256, run
`/usr/local/sbin/pq-lab-issue-public-cert.sh` first; it uses
`/etc/pq-lab/cloudflare.ini` and writes the P-384 certificate to
`/etc/pq-lab/public/`.

### First-deploy bootstrap

1. Provision the server with a build using the workflow or manual bundle.
2. Copy only the intermediate bundle from the offline CA output to
   `/etc/pq-lab/testca/` through the owner's normal server access, then set
   ownership to `root:pq-lab`, directory `750` and files `640`.
3. Issue the public certificate and the first test leaves:

   ```sh
   /usr/local/sbin/pq-lab-issue-public-cert.sh
   PQ_LAB_GROUP=pq-lab /usr/local/lib/pq-lab/issue-leaves.sh /etc/pq-lab/testca /etc/pq-lab/leaves
   ```

   The public certificate is copied by the certbot deploy hook to
   `/etc/pq-lab/public/fullchain.pem` and `/etc/pq-lab/public/privkey.pem`
   (root:pq-lab, 0644/0640). `/etc/pq-lab/config.toml` is installed from
   `config.example.toml` with the paths for these files, the leaves, roots
   and `/var/lib/pq-lab/{status,counters}.json`.
4. Start and enable the service and timers:

   ```sh
   systemctl enable --now pq-lab.service
   systemctl enable --now pq-lab-selfprobe.timer pq-lab-leaves.timer
   systemctl status pq-lab --no-pager
   ```
5. Verify from outside:

   ```sh
   curl -sS https://lab.postquantumindex.org/healthz
   curl -sS https://lab.postquantumindex.org/readyz | jq .
   curl -sS https://lab.postquantumindex.org/status | jq .
   curl -sS https://lab.postquantumindex.org/roots/ | jq '.roots[].name'
   curl -sS https://lab.postquantumindex.org/version | jq .
   ```

   `/readyz` must be `{"ready":true,...}` and `/version` must report the
   expected full 40-character `commit` that exists on `main`.

### Optional pull-deploy fallback

The signed pull-deploy updater files remain in `lab/deploy/` for a future
tag-based fallback: `lab/deploy/setup-updater.sh` installs the timer, public
key and root helper; `pq-lab-updater.timer` checks `lab-releases` every 15
minutes and installs newer `lab-v<semver>` tags after signature and checksum
verification. It is not required for push-to-main deploys.

### Releasing a tag

1. Bump `lab/Cargo.toml` (`version`) and `Cargo.lock` on `main`.
2. Commit on `main`, push, and create **one new** tag `lab-v<semver>` pointing
   at that commit on `main`. Never move or recreate an existing tag. In
   particular `lab-v0.1.0` stays at `e63cedf1`; it is not an ancestor of
   `main` and must not be reused.
3. The `Lab` workflow guard checks that the tag matches `lab/Cargo.toml` and
   that the tagged commit is an ancestor of `main`; it fails otherwise. Tag
   builds still produce the signed artifact on `lab-releases` when
   `PQ_LAB_SIGNING_KEY` is configured. Push-to-main deploys do not depend on
   a tag.

## 6. Certificate renewal

- **Public certificate (Let's Encrypt):** `certbot.timer` renews it. The
  deploy hook `/usr/local/sbin/pq-lab-certbot-deploy.sh` copies the renewed
  files into `/etc/pq-lab/public` and sends SIGHUP. The service reloads
  certificates without dropping open connections and also notices changed
  certificate/key files every 15 seconds. Check with
  `systemctl list-timers certbot.timer` and `certbot certificates`.

### Public leaf on P-384 (reissue and reload)

The public certificate must use an ECDSA key on secp384r1 for the base and
wildcard names. `lab/deploy/issue-public-cert.sh` passes `--key-type ecdsa
--elliptic-curve secp384r1`; to reissue an existing P-256 certificate on the
server as root:

```sh
certbot certonly --force-renewal --non-interactive --agree-tos --dns-cloudflare \
  --key-type ecdsa --elliptic-curve secp384r1 \
  --dns-cloudflare-credentials /etc/pq-lab/cloudflare.ini \
  --dns-cloudflare-propagation-seconds 30 \
  --cert-name pq-lab-public \
  -d lab.postquantumindex.org -d '*.lab.postquantumindex.org' \
  --deploy-hook /usr/local/sbin/pq-lab-certbot-deploy.sh
/usr/local/sbin/pq-lab-certbot-deploy.sh || \
  RENEWED_LINEAGE=/etc/letsencrypt/live/pq-lab-public /usr/local/sbin/pq-lab-certbot-deploy.sh
systemctl kill -s HUP pq-lab.service
```

The deploy hook copies the renewed files and sends SIGHUP; the explicit HUP is
safe if the service was not active during the hook. Verify from outside:

```sh
curl -sS https://lab.postquantumindex.org/status | jq '.endpoints[] | select(.endpoint=="base" or .endpoint=="hello" or .endpoint=="pq-only" or .endpoint=="p384-only" or .endpoint=="classical") | {endpoint, detail:.state.detail}'
curl -sS https://lab.postquantumindex.org/readyz | jq .
```

`/status` must show `sig=ecdsa_secp384r1_sha384` on base, hello, pq-only,
p384-only and classical. `/readyz` includes `public_leaf_key` and returns 503
if any public leaf key is under 384 bits.
- **Test CA leaves:** `pq-lab-leaves.timer` runs weekly and reissues 30-day
  leaves with the server's intermediate keys, then sends SIGHUP. No root key
  is needed on the server.

### Alerting when leaf reissue fails

- `/readyz` returns **503** as soon as any leaf in a served chain has **7 days
  or fewer** remaining (detail names the host, e.g. `mldsa65 expires in 6
  days`).
- Where it is monitored: the nightly **Public endpoints** workflow
  (`.github/workflows/endpoints.yml`, 04:00 UTC) runs `lab/scripts/nightly_probe.py`,
  which probes every hostname with pq-doctor **and** fetches
  `https://lab.postquantumindex.org/readyz`; a probe failure or non-ready
  `/readyz` opens or comments on a GitHub issue labelled **`lab-endpoints`**.
  Make sure GitHub notifications are enabled for issues on this repository so
  the owner sees it (GitHub emails/notifications for `lab-endpoints`).
- On the host, `journalctl -u pq-lab-leaves.service` and
  `systemctl status pq-lab-leaves.timer` show the weekly run; the self-probe
  timer writes `/status` every 5 minutes (last probe time and per-endpoint
  results), which you can also check at
  `https://lab.postquantumindex.org/status`.

### Reissue leaves by hand

```sh
# on the server as root
PQ_LAB_GROUP=pq-lab /usr/local/lib/pq-lab/issue-leaves.sh /etc/pq-lab/testca /etc/pq-lab/leaves
systemctl kill -s HUP pq-lab.service
# verify
curl -sS https://lab.postquantumindex.org/readyz | jq .
ls -l /etc/pq-lab/leaves/*/fullchain.pem
journalctl -u pq-lab -n 20 --no-pager | grep -i reload || true
```

`systemctl start pq-lab-leaves.service` runs the same script via the timer
unit. If the reissue script fails, fix permissions on `/etc/pq-lab/testca`,
`/etc/pq-lab/leaves` or disk space, then run the commands above and re-check
`/readyz`.

## 7. Rotating test intermediates

Intermediates live 1 year. When you need to rotate one (or all):

1. On the owner's machine, with the offline root keys from step 4, generate a
   new intermediate key/CSR and sign it with the root using the same
   extensions (critical `nameConstraints`, critical `basicConstraints
   CA:TRUE,pathlen:0`, critical `keyUsage keyCertSign,cRLSign`). For example
   for ML-DSA-65:

   ```sh
   cd lab/testca/.ca
   openssl genpkey -algorithm ML-DSA-65 -out new-int.key
   openssl req -new -key new-int.key -out new-int.csr \
     -subj "/O=HelloWorld PC TEST/OU=ML-DSA-65/CN=PQ LAB TEST Intermediate ML-DSA-65"
   cat > new-int.ext <<'EOF'
   basicConstraints=critical,CA:TRUE,pathlen:0
   keyUsage=critical,keyCertSign,cRLSign
   nameConstraints=critical,permitted;DNS:.lab.postquantumindex.org
   subjectKeyIdentifier=hash
   authorityKeyIdentifier=keyid,issuer
   EOF
   openssl x509 -req -in new-int.csr -CA offline/root-certs/mldsa65.pem \
     -CAkey offline/roots/mldsa65-root.key -CAcreateserial \
     -out new-int.pem -days 365 -extfile new-int.ext
   ```
2. Copy the new `new-int.pem` (as `mldsa65-int.pem`) and `new-int.key` (as
   `mldsa65-int.key`) to `/etc/pq-lab/testca/` on the server, permissions
   0640 root:pq-lab.
3. Reissue leaves now: `systemctl start pq-lab-leaves.service` (or run the
   issue script as root). The service reloads automatically; open connections
   finish with their old certificates.
4. If a root itself is rotated, commit the new root to `lab/testca/roots/`
   (remove the old one only after clients move), redeploy so `/roots/` serves
   it, and announce the change in `lab/CHANGELOG.md`.

## 8. When /readyz is red

`curl -sS https://lab.postquantumindex.org/readyz | jq .` lists the checks:

- `certificates` — a certificate failed to load, expires in 7 days or
  fewer, or the last reload failed (the detail names it). On the server:
  - `journalctl -u pq-lab -n 100 --no-pager` for `certificate reload failed`;
  - `ls -l /etc/pq-lab/public /etc/pq-lab/leaves/*` — private keys must be
    readable by group `pq-lab`, certs valid;
  - public cert: `certbot certificates`, `systemctl status certbot.timer`,
    `journalctl -u certbot`;
  - test leaves: `systemctl start pq-lab-leaves.service`, then
    `ls -l /etc/pq-lab/leaves/*/fullchain.pem`;
  - after fixing files: `systemctl kill -s HUP pq-lab.service` or wait 15 s.
- `public_leaf_key` — a public leaf certificate key is under 384 bits (for
  example a P-256 certbot certificate): reissue with `--key-type ecdsa
  --elliptic-curve secp384r1` as above, reload, and check `/status` shows
  `sig=ecdsa_secp384r1_sha384`.
- `tls_library` — the linked OpenSSL is below 3.5 or the version check
  failed: `pq-lab --version`, `openssl version`; Debian 13 provides OpenSSL
  3.5. Update packages or rebuild against 3.5+.
- `counters` — `/var/lib/pq-lab/counters.json` is not writable: check
  ownership (`pq-lab:pq-lab`) and disk space with `df -h /var/lib/pq-lab`.

Other checks:

- `systemctl status pq-lab --no-pager`, `journalctl -u pq-lab -f`.
- Metrics are loopback-only: `curl -sS http://127.0.0.1:9101/metrics | head`.
- Self-probe timer: `systemctl status pq-lab-selfprobe.timer`,
  `cat /var/lib/pq-lab/status.json`.
- External nightly probe failures open a GitHub issue labelled
  `lab-endpoints`. Fix the endpoint or the client stack, then re-run
  `gh workflow run endpoints.yml`.

## 9. Privacy check

After a load test (for example 1,000 connections), verify no runtime file
contains a visitor address:

```sh
grep -R -n -E '([0-9]{1,3}\.){3}[0-9]{1,3}' /var/lib/pq-lab || true
journalctl -u pq-lab --since today | grep -E '([0-9]{1,3}\.){3}[0-9]{1,3}' || true
```

Only the aggregate counters file and self-probe status file live in
`/var/lib/pq-lab`; neither stores addresses. The rate limiter holds addresses
in memory only and never logs them.

## 10. Local development

See [README.md](README.md): `lab/testca/dev-ca.sh` generates a separate dev
CA and config in one command. Never copy the dev CA to the server.
