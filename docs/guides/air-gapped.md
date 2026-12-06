# Air-gapped and regulated networks

pq-doctor is offline by default: without `--online` it contacts nothing but the machine it runs on and the targets you name. Air-gapped mode goes further. It is a policy enforced in the code, not a flag you have to remember: nothing but this machine is contacted, whatever the other flags say, and every run ends with a line that says what was contacted.

## Turn it on

Any of these turns air-gapped mode on. The first one found wins.

| Where | How | Who it binds |
|---|---|---|
| Machine-wide config | `network = "off"` in `/etc/pq-doctor/config.toml` (Linux, macOS) or `%ProgramData%\pq-doctor\config.toml` (Windows) | Every user and every run on the machine. No flag or variable can turn it off |
| Environment | `PQ_DOCTOR_NETWORK=off` | Runs that inherit the variable (a CI job, a shell profile) |
| Flag | `--airgapped` | That run |

```bash
sudo mkdir -p /etc/pq-doctor
printf 'network = "off"\n' | sudo tee /etc/pq-doctor/config.toml
sudo chmod 644 /etc/pq-doctor/config.toml   # readable by everyone, writable by root
```

The config file is a tiny subset of TOML: `key = "value"` lines and `#` comments. It knows two keys, `network` (`"off"` or `"on"`) and `trace_url` (see [below](#a-trace-server-inside-the-network)); other keys are ignored. A `network` value other than `off` or `on` is an error, and so is a `PQ_DOCTOR_NETWORK` value other than `off`, `on` or empty: pq-doctor stops (exit 1) rather than guess. A config file that exists but can't be read turns air-gapped mode on, with a note.

pq-doctor sends no telemetry and checks for no updates, in any mode. There is nothing to turn off.

## What it refuses

One gate in the code (`src/net.rs`) sees every outbound TCP connection and every program pq-doctor starts to reach the network. Air-gapped, it lets through only loopback (`127.0.0.0/8`, `::1`, `localhost`) and this host's own addresses, written as literal IPs. Names other than `localhost` are never looked up, so no DNS query leaves the machine either.

| Asked for | Air-gapped |
|---|---|
| `--online` | An error (exit 1), naming where air-gap came from |
| `scan`, `heal` | Run as usual: they connect only to `127.0.0.1`. Outbound rows are inferred from library versions, unless the [trace URL](#a-trace-server-inside-the-network) is on this machine |
| `probe` with a target elsewhere | Refused before any lookup or connection (exit 1). `probe 127.0.0.1:5432` and `probe localhost:443` still work |
| `scan --domain <name>` | Refused before the scan starts (exit 1) |
| `k8s` | Refused (exit 1): the API server and the Services it lists are elsewhere |
| `pcap --probe` | Refused (exit 1). `pcap` without `--probe` reads the capture and contacts nothing |
| `docker` | Runs against the local daemon; never pulls (so the image must be local, or use `--binary`). The scans inside containers run air-gapped too (`PQ_DOCTOR_NETWORK=off` is passed in). A daemon on another machine (`DOCKER_HOST=tcp://...`, `ssh://...`, or a remote context) is refused |
| Outbound checks (curl, PHP, Node.js, Python, Ruby, HTTPie, wget, Homebrew, git, nvm, PowerShell) | No request is made; the runtimes are still asked for their TLS library version |
| gh's API handshake | Not made |
| `logs`, `app`, `heal --from`, `verify`, `completions`, `man` | Unchanged: they never contact anything |
| Report identity (`hostname`, `os`, `machine_id`) | Read locally (`/etc/machine-id`, `ioreg`, the registry), never through the network: unaffected |

A refusal looks like this:

```
$ PQ_DOCTOR_NETWORK=off pq-doctor probe example.com
pq-doctor: air-gapped by PQ_DOCTOR_NETWORK=off: refusing to contact example.com:443 (probe). Air-gapped runs connect only to this machine (loopback and its own addresses, as literal IPs or localhost) and look up no names; nothing was contacted
Contacted: nothing outside this machine (air-gapped by PQ_DOCTOR_NETWORK=off)
$ echo $?
1
```

`--plan` shows the policy and marks what would be refused, without doing anything:

```
$ pq-doctor --airgapped probe example.com 127.0.0.1:8443 --plan
...
Connects to other hosts (egress)
  - REFUSED (air-gapped): example.com:443/tcp: TLS handshake
  - 127.0.0.1:8443/tcp: TLS handshake
...
Network policy
  - air-gapped by --airgapped: nothing but this machine (loopback and its own addresses) is contacted and no name is looked up; a command whose targets are elsewhere stops with an error before any connection
```

## What a run contacted

Every audit run ends with one line on stderr saying what it contacted outside this machine (connections to this machine aren't listed):

```
Contacted: nothing outside this machine
Contacted: pq.cloudflareresearch.com:443 (outbound checks), api.github.com:443 (gh API handshake)
Contacted: db.internal:5432 (probe), 10.0.0.5:22 (probe)
```

The same list is in `--json` output as a top-level `contacted` array, `[{"host", "port", "why"}]`, left out when nothing was contacted. Both come from the gate itself, so they list every contact the run made, not what it intended to make. `docker` adds what each container's scan contacted, with "from container <name>" in `why`.

## A trace server inside the network

The outbound checks find out what a client really negotiates by fetching a trace page that echoes the key-exchange group back (`kex=X25519MLKEM768`). By default that's Cloudflare's `https://pq.cloudflareresearch.com/cdn-cgi/trace`. Inside a closed network, run your own:

```bash
pq-doctor trace-server --listen 10.0.0.7:8443 --cert trace.crt --key trace.key
```

`trace-server` answers `GET /cdn-cgi/trace` over HTTPS in Cloudflare's format (`key=value` lines including `kex=`, `tls=`, `http=`, `ip=`, `uag=`), offering X25519MLKEM768 first and then X25519, P-256 and P-384, so each client's `kex=` shows what that client can do. It is the only part of pq-doctor that listens, and only on the address you give it (default `127.0.0.1:8443`). It serves nothing else, keeps no state, logs one line per request on stderr, and runs until stopped.

Point the outbound checks at it with `--trace-url`, or for every run on a machine with `trace_url` in the config file:

```bash
pq-doctor scan --online --trace-url https://trace.internal:8443/cdn-cgi/trace
```

```toml
# /etc/pq-doctor/config.toml
trace_url = "https://trace.internal:8443/cdn-cgi/trace"
```

A trace URL elsewhere on the network is still outside contact, so it needs `--online`, and air-gapped runs refuse it. A trace URL on this machine (`https://127.0.0.1:8443/...`) needs neither, so an air-gapped machine can test its own clients against a trace server running on itself:

```bash
pq-doctor trace-server --cert-out /tmp/trace.pem &
SSL_CERT_FILE=/tmp/trace.pem NODE_EXTRA_CA_CERTS=/tmp/trace.pem \
  pq-doctor scan --airgapped --trace-url https://127.0.0.1:8443/cdn-cgi/trace
```

```
  x curl outbound               not PQ         negotiated X25519, classical (LibreSSL 3.3.6)
  + HTTPie outbound             post-quantum   HTTPie 3.2.4: negotiated X25519MLKEM768 (OpenSSL 3.6.1)
  + Homebrew (brew)             post-quantum   downloads and API calls negotiate ML-KEM
  Outbound rows made one request each to https://127.0.0.1:8443/cdn-cgi/trace.
Contacted: nothing outside this machine (air-gapped by --airgapped)
```

### Its certificate

The clients the outbound checks run (curl, Python, Node.js, ...) verify the server's certificate like any HTTPS request, so they have to trust it. pq-doctor adds no option to skip that.

- **For a server other machines use:** give it a certificate from your internal CA with `--cert` and `--key` (PEM). Clients that already trust the CA need nothing else.
- **For a quick test:** without `--cert`/`--key`, `trace-server` generates a self-signed certificate at start for `localhost`, `127.0.0.1`, `::1`, the listen address and any `--name`. It prints the certificate's SHA-256 fingerprint, and writes the certificate (public, no key) to `--cert-out <file>` or prints it on stdout. Then either add it to the system trust store, or set `SSL_CERT_FILE=<file>` (OpenSSL, LibreSSL, curl, Python, Ruby, PHP) and `NODE_EXTRA_CA_CERTS=<file>` (Node.js) for the scan. A new certificate is generated at every start.

Clients that don't trust the certificate fail their request, and their rows fall back to the library version, as without a trace URL.

## Offline install

Bring pq-doctor in through your usual transfer process, and verify it on the inside without network access.

### Binaries and packages

On a connected machine, download the release files for your platforms, `SHA256SUMS`, the attestation bundle for each file and Sigstore's trusted root:

```bash
V=0.15.0
mkdir pq-doctor-$V && cd pq-doctor-$V
gh release download v$V --repo fakiolinho/pq-doctor \
  --pattern 'pq-doctor-x86_64-unknown-linux-musl.tar.gz' \
  --pattern 'pq-doctor_amd64.deb' --pattern 'SHA256SUMS'
for f in *.tar.gz *.deb; do
  gh attestation download "$f" --repo fakiolinho/pq-doctor   # writes sha256:<digest>.jsonl
done
gh attestation trusted-root > trusted_root.jsonl
```

Copy the directory across. Inside, with no network:

```bash
sha256sum --check --ignore-missing SHA256SUMS
for f in *.tar.gz *.deb; do
  gh attestation verify "$f" --repo fakiolinho/pq-doctor \
    --bundle "sha256:$(sha256sum "$f" | cut -d' ' -f1).jsonl" \
    --custom-trusted-root trusted_root.jsonl
done
```

Then install as usual: unpack the `.tar.gz` (the binary, completions and man page) or `dpkg -i`/`rpm -i` the package. To mirror releases for many machines, put the same files on an internal web server; `install.sh` takes the version with `PQ_DOCTOR_VERSION`, but downloads from GitHub, so copy the binary yourself on air-gapped hosts. See [Verify a download](../getting-started/verify.md) for what the signatures prove.

### Container image

Mirror the image into an internal registry from a connected machine, and verify it there:

```bash
V=0.15.0
cosign verify ghcr.io/fakiolinho/pq-doctor:$V \
  --certificate-identity-regexp '^https://github.com/fakiolinho/pq-doctor/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
# Copies the image with its signatures and attestations:
cosign copy ghcr.io/fakiolinho/pq-doctor:$V registry.internal/pq-doctor:$V
```

Without cosign, `docker pull`, `docker tag` and `docker push` copy the image alone:

```bash
docker pull ghcr.io/fakiolinho/pq-doctor:$V
docker tag ghcr.io/fakiolinho/pq-doctor:$V registry.internal/pq-doctor:$V
docker push registry.internal/pq-doctor:$V
```

For hosts with no registry at all, `docker save ghcr.io/fakiolinho/pq-doctor:$V -o pq-doctor-$V.tar` and `docker load -i pq-doctor-$V.tar` move the image as a file.

### `pq-doctor docker` without a pull

`docker` copies a static Linux pq-doctor into each container. Air-gapped it never pulls, so give it the binary one of these ways:

- `--image registry.internal/pq-doctor:0.15.0`, with the image already pulled from your internal registry (or loaded with `docker load`);
- `--binary ./pq-doctor`, the static binary from the release `pq-doctor-<arch>-unknown-linux-musl.tar.gz`, verified as above.

```bash
pq-doctor docker --airgapped --binary ./pq-doctor
```

See [Docker](docker.md) for the rest of `docker`'s options, and [Security, network and privileges](../reference/security.md) for every read, connection and privilege per command.
