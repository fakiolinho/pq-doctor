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

Roots are valid 2 years, intermediates 1 year, leaves 30 days. Every root
and intermediate has a critical nameConstraints extension permitting only
`.lab.postquantumindex.org` (production CA). The owner's machine's dev CA
created by `lab/testca/dev-ca.sh` is separate and is never the production CA.

## 5. First deploy

### GitHub Action: Deploy Lab

The `Deploy Lab` workflow (`.github/workflows/lab-deploy.yml`) deploys
pq-lab to the production VM so routine releases do not need a manual SSH
session. It runs on push to `main` when `lab/**` or the shared pq-doctor
crate (`src/**`, `Cargo.toml`, `Cargo.lock`) changes, and on
`workflow_dispatch`. It builds `pq-lab-linux-x86_64` and `SHA256SUMS` in a
Debian 13 container (OpenSSL 3.5), temporarily adds the runner's public
IPv4 as an extra `/32` on Hetzner firewall `12547155` port 22, runs
`lab/deploy/deploy.sh` over SSH with a pinned host key, checks
`https://lab.postquantumindex.org/readyz`, and always restores the original
firewall rules. The owner SSH allowlist (`69.195.178.190/32` through
`69.195.178.203/32`) and the public 443 rule stay in place. GitHub's
published Actions IP ranges are not added to the firewall.

The workflow `env` block sets `PQ_LAB_HOST=46.62.168.183` and
`HCLOUD_FIREWALL_ID=12547155`. Configure these repository secrets once
(**Settings → Secrets and variables → Actions**):

- `HCLOUD_TOKEN` — Hetzner Cloud API token that can read firewall
  `12547155` and call `set_rules`.
- `PQ_LAB_SSH_KEY` — dedicated ed25519 private key for `root` on the VM
  (whole file, including newlines).
- `PQ_LAB_KNOWN_HOSTS` — pinned host key, from
  `ssh-keyscan -t ed25519 46.62.168.183` (verify the fingerprint out of
  band). Do not use `StrictHostKeyChecking=accept-new`.

Generate the deploy key on a trusted machine and install only the public
half on the server:

```sh
ssh-keygen -t ed25519 -f pq-lab-deploy -C "pq-lab-github-deploy" -N ""
# paste pq-lab-deploy.pub as a new line in /root/.ssh/authorized_keys
ssh-keyscan -t ed25519 46.62.168.183
```

Store `pq-lab-deploy` as `PQ_LAB_SSH_KEY` and the `ssh-keyscan` output as
`PQ_LAB_KNOWN_HOSTS`. Keep the owner's personal SSH key off GitHub.

A concurrency group serialises deploys so two jobs cannot race on the
firewall. After the service is bootstrapped (certificates, leaves, systemd
enabled), a merge to `main` is enough. `workflow_dispatch` is available
from **Actions → Deploy Lab**. The job fails if `/readyz` does not report
`"ready": true`. The first bootstrap of a new VM still uses the manual
path below, because `/readyz` stays red until the certificates exist.

If the restore step fails, SSH from GitHub may stay open to that runner
`/32`. Recover immediately:

1. In the Hetzner Cloud Console open firewall `12547155`, or use the API
   `POST /v1/firewalls/12547155/actions/set_rules` with the full original
   rule set.
2. On the inbound TCP 22 rule, keep only
   `69.195.178.190/32` … `69.195.178.203/32`. Remove any leftover runner
   `/32`.
3. Leave inbound TCP 443 open to `0.0.0.0/0` (and `::/0` if it was already
   present). Do not add GitHub Actions IP ranges.
4. Confirm the owner can still SSH from an allowlisted address, then re-run
   **Deploy Lab** after the firewall matches the original rules.

The older manual path (`lab/deploy/deploy.sh`, below) still works from an
allowlisted address.

### What deploy.sh does (both paths)

`deploy.sh` verifies the checksum locally and on the server, uploads the
binary, `hostnames.json`, public roots, config example, systemd units and
scripts, then runs `provision.sh` on the server. `provision.sh`:
- fails if OpenSSL is below 3.5;
- installs unattended-upgrades (`20auto-upgrades`), openssl, certbot and
  the Cloudflare DNS plugin;
- creates the dedicated `pq-lab` system user and `/etc/pq-lab`,
  `/var/lib/pq-lab`;
- installs systemd units with `NoNewPrivileges`, `ProtectSystem=strict`,
  `PrivateTmp`, `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` and
  `Restart=always`;
- installs the self-probe and leaf-renewal timers.

Manual fallback from the repository root:

```sh
lab/deploy/deploy.sh root@<server-ip> <path>/pq-lab-linux-x86_64 <path>/SHA256SUMS
```

### First-deploy bootstrap

1. Run the manual command above (or `Deploy Lab` after `/readyz` can
   succeed) to provision the server and install the binary/config/roots/units.
2. Copy only the intermediate bundle to the server:

   ```sh
   scp lab/testca/.ca/server/intermediates/* root@<server>:/etc/pq-lab/testca/
   ssh root@<server> 'chown -R root:pq-lab /etc/pq-lab/testca && chmod 750 /etc/pq-lab/testca && chmod 640 /etc/pq-lab/testca/*'
   ```

3. On the server, issue the public certificate and the first test leaves:

   ```sh
   ssh root@<server>
   /usr/local/sbin/pq-lab-issue-public-cert.sh    # certbot DNS-01, base + wildcard
   PQ_LAB_GROUP=pq-lab /usr/local/lib/pq-lab/issue-leaves.sh /etc/pq-lab/testca /etc/pq-lab/leaves
   ```

   The public certificate is copied by the certbot deploy hook to
   `/etc/pq-lab/public/fullchain.pem` and `/etc/pq-lab/public/privkey.pem`
   (root:pq-lab, 0644/0640). `/etc/pq-lab/config.toml` was installed from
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
   ```

   `/readyz` must be `{"ready":true,...}`. Run the `Public endpoints`
   workflow by hand once (`gh workflow run endpoints.yml`) to check the
   external pq-doctor probes and that `/status` shows the self-probe result
   after five minutes.

## 6. Certificate renewal

- **Public certificate (Let's Encrypt):** `certbot.timer` renews it. The
  deploy hook `/usr/local/sbin/pq-lab-certbot-deploy.sh` copies the renewed
  files into `/etc/pq-lab/public` and sends SIGHUP. The service reloads
  certificates without dropping open connections and also notices changed
  certificate/key files every 15 seconds. Check with
  `systemctl list-timers certbot.timer` and `certbot certificates`.
- **Test CA leaves:** `pq-lab-leaves.timer` runs weekly and reissues 30-day
  leaves with the server's intermediate keys, then sends SIGHUP. No root key
  is needed on the server.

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
