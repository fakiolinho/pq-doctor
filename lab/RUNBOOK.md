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

## 5. First deploy and updates

There is no push/SSH deploy workflow and CI needs no cloud token or SSH key.
On a `lab-v<semver>` tag the `Lab` workflow builds the Debian 13 binary,
`SHA256SUMS` and an Ed25519 signature (`SHA256SUMS.sig`), and publishes them
to the public `lab-releases` branch (not a GitHub Release, crate, image or
DOI). The server pulls and verifies release artifacts itself.

### Owner steps once: signing key and pull-deploy timer

The repository does not create keys, accounts or timers; the owner does these
steps on their own machine and on the server.

1. On the owner's machine generate an Ed25519 release signing keypair:

   ```sh
   openssl genpkey -algorithm Ed25519 -out pq-lab-release-signing.key
   openssl pkey -in pq-lab-release-signing.key -pubout -out pq-lab-release-signing.pub.pem
   ```

   Keep the private key offline and outside the repository and server. Add its
   full PEM contents (including newlines) as the GitHub repository secret
   `PQ_LAB_SIGNING_KEY` (Settings → Secrets and variables → Actions → New
   repository secret). No environment, cloud token, SSH key, server IP or
   firewall ID is needed. The public key is installed on the server below.

2. Cut a release tag from a commit on `main` that matches `lab/Cargo.toml`
   (see **Releasing** below). Wait for the `Lab` workflow to pass; it signs
   `SHA256SUMS` with `PQ_LAB_SIGNING_KEY` and pushes the binary, checksums,
   signature, `TAG` and `COMMIT` to the `lab-releases` branch.

3. Install the pull-deploy timer and the public key on the server as root
   (after the first deploy in **First-deploy bootstrap** has a healthy
   service). Copy the repository's `lab/deploy/` directory to the server
   (preserving its path, for example `/tmp/pq-lab/lab/deploy/`) and copy
   `pq-lab-release-signing.pub.pem` there. Run, setting the releases URL
   yourself — it has **no default** and the script fails if it is unset:

   ```sh
   export PQ_LAB_RELEASES_URL=https://raw.githubusercontent.com/<owner>/<repo>/lab-releases
   sudo /tmp/pq-lab/lab/deploy/setup-updater.sh /tmp/pq-lab-release-signing.pub.pem
   ```

   `setup-updater.sh` creates the unprivileged `pq-lab-updater` user, installs
   the public key as `/etc/pq-lab/release-signing.pub.pem`, installs the
   unprivileged updater and the single root-owned helper
   `/usr/local/sbin/pq-lab-install`, adds one sudoers rule for that helper,
   and enables `pq-lab-updater.timer` (every 15 minutes). Check with
   `systemctl status pq-lab-updater.timer` and
   `systemctl list-timers pq-lab-updater.timer`.

4. Until the owner installs the timer and public key, the owner deploys by
   hand: download the signed release files for the tag from `lab-releases`,
   verify the signature and checksum locally with the public key, and install
   the binary with the manual bundle steps below (or run
   `systemctl start pq-lab-updater.service` once the timer is installed).
   No repository workflow or agent does this for the owner.

### What the pull updater and helper do

`pq-lab-updater.timer` runs `pq-lab-updater.service` as the unprivileged
`pq-lab-updater` user. It reads `PQ_LAB_RELEASES_URL`, `PQ_LAB_PUBLIC_KEY` and
`PQ_LAB_STATE_DIR` from `/etc/pq-lab/updater.env` (all required, no
defaults), fetches `index.json`, chooses the newest `lab-v<semver>` newer than
the installed tag, downloads the staged files, verifies `SHA256SUMS.sig` with
the public key and the binary's SHA-256 against `SHA256SUMS`, then asks the
root-owned helper via `sudo -n /usr/local/sbin/pq-lab-install` to install.

`pq-lab-install` accepts only a staged directory under
`/var/lib/pq-lab-updater/staging/<tag>` with regular, non-symlinked files. It
copies them into a root-only directory, re-verifies the Ed25519 signature and
checksum itself, installs the binary, restarts `pq-lab.service`, and waits up
to 60 s for `/readyz` to report `ready: true` and `/version` to report the
installed tag and full commit. If either check stays red, it restores the
previous binary, tag and commit and restarts the old service. The helper never
accepts a path or file outside that staging area, and the signing private key
is never on the server.

### Manual bundle for the first deploy (owner, before the timer exists)

The first deploy still needs the configuration, public roots, systemd units,
certificates and test leaves. On the owner's machine, from a checkout of the
release commit and with the verified `pq-lab-linux-x86_64` binary:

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

Transfer the bundle to the server through the owner's normal server access
(provider console or the owner's own SSH session; no shared deploy key or CI
secret is used), unpack it into a staging directory, and run
`provision.sh` with that directory as its argument. `provision.sh` fails if
OpenSSL is below 3.5, creates the `pq-lab` user and `/etc/pq-lab`, installs
the binary/roots/units/scripts and the self-probe and leaf-renewal timers.

### First-deploy bootstrap

1. Provision the server with a tagged binary using the manual bundle above
   (or the pull updater once the owner has installed it).
2. Copy only the intermediate bundle from the offline CA output to
   `/etc/pq-lab/testca/` through the owner's normal server access, then on the
   server set its ownership and permissions to `root:pq-lab`, directory `750`
   and files `640`.
3. On the server issue the public certificate and the first test leaves:

   ```sh
   /usr/local/sbin/pq-lab-issue-public-cert.sh    # certbot DNS-01, base + wildcard
   PQ_LAB_GROUP=pq-lab /usr/local/lib/pq-lab/issue-leaves.sh /etc/pq-lab/testca /etc/pq-lab/leaves
   ```

   The public certificate is copied by the certbot deploy hook to
   `/etc/pq-lab/public/fullchain.pem` and `/etc/pq-lab/public/privkey.pem`
   (root:pq-lab, 0644/0640). `/etc/pq-lab/config.toml` was installed from
   `config.example.toml` with the paths for these files, the leaves, roots
   and `/var/lib/pq-lab/{status,counters}.json`.
4. Start and enable the service and timers on the server:

   ```sh
   systemctl enable --now pq-lab.service
   systemctl enable --now pq-lab-selfprobe.timer pq-lab-leaves.timer
   systemctl status pq-lab --no-pager
   ```

5. Install the pull-deploy timer and public key as described above (owner
   step). Until then, deploy updates by hand.
6. Verify from outside:

   ```sh
   curl -sS https://lab.postquantumindex.org/healthz
   curl -sS https://lab.postquantumindex.org/readyz | jq .
   curl -sS https://lab.postquantumindex.org/status | jq .
   curl -sS https://lab.postquantumindex.org/roots/ | jq '.roots[].name'
   curl -sS https://lab.postquantumindex.org/version | jq .
   ```

   `/readyz` must be `{"ready":true,...}` and `/version` must report the
   expected `tag` and the full 40-character `commit` that exists on `main`
   (`git merge-base --is-ancestor <commit> origin/main`). Run the
   `Public endpoints` workflow by hand once (`gh workflow run endpoints.yml`)
   to check the external pq-doctor probes and that `/status` shows the
   self-probe result after five minutes.

### Releasing a new tag

1. Bump `lab/Cargo.toml` (`version`) and `Cargo.lock` on `main`.
2. Commit on `main`, push, and create **one new** tag `lab-v<semver>` pointing
   at that commit on `main`. Never move or recreate an existing tag. In
   particular `lab-v0.1.0` stays at `e63cedf1`; it is not an ancestor of
   `main` and must not be reused. `lab-v0.1.1` is cut from a commit on `main`.
3. The `Lab` workflow guard checks that the tag matches `lab/Cargo.toml` and
   that the tagged commit is an ancestor of `main`; it fails otherwise. The
   release job signs `SHA256SUMS`, publishes the artifact to `lab-releases`,
   and embeds the full tagged commit in `/version`.
4. The server timer pulls the newer tag within 15 minutes. Until the owner
   installs the timer, the owner deploys the signed artifact by hand.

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
