# Troubleshooting

## A row says unknown "connecting to ...: timed out"

pq-doctor couldn't reach the port. Check the address, firewalls, security groups and, in Kubernetes, NetworkPolicies. Raise `--timeout` for slow links.

## "nginx config: config not readable"

`nginx -T` usually needs root to read the full configuration. The other rows are complete without it. To include the config, run `sudo pq-doctor scan`, or on Linux grant only `CAP_DAC_READ_SEARCH` (see [Security, network and privileges](reference/security.md#granting-only-the-capabilities-linux)).

## Outbound rows say "inferred" or unknown

- By default (offline), outbound rows come from library versions. Add `--online` for a real test.
- If the request failed (no internet, a proxy, a firewall), the row falls back to the version. Allow HTTPS to `pq.cloudflareresearch.com`, or accept the inferred result.
- unknown for LibreSSL or BoringSSL means the version alone doesn't tell. The live test does.

## The Java row says unknown

That is deliberate: pq-doctor won't call a JVM post-quantum when it can't see a setting that could turn ML-KEM off. The detail says which:

- **An unreadable `-jar` or classpath jar**: pq-doctor opens jars read-only to look for Bouncy Castle, Conscrypt, wolfJSSE or OpenJSSE; if the jar cannot be read, the row is unknown rather than guessing.
- **A third-party provider (Bouncy Castle, Conscrypt, wolfJSSE)**: check its version and ML-KEM support; pq-doctor can't infer what it offers.
- **`could not be read`**: run with `sudo`, or fix the file's permissions (another user's `java.security`, a relative `-Djava.security.properties`, an `@argfile`).
- **`environment not read`**: on macOS and Windows pq-doctor doesn't read another process's JVM environment, so `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS` or `JDK_JAVA_OPTIONS` could restrict it ([#146](https://github.com/fakiolinho/pq-doctor/issues/146)).

A JDK 25.0.5+ or JDK 25.0.5+ or 27+ service with none of these caveats is post-quantum (JDK 26 is not ML-KEM ready). An older JDK needs JDK 25.0.5+ or JDK 25.0.5+ or 27+, or a provider.

## A runtime has OpenSSL 3.5 but negotiated X25519

Something removed ML-KEM: a RHEL crypto policy, an `openssl.cnf` `Groups` line, or the app's own TLS options. `pq-doctor heal` lists where to look.

## `pq-doctor k8s`: "not running inside a Kubernetes pod"

Discovery uses the pod's service account. Run it as the CronJob or Job from the [Kubernetes guide](guides/kubernetes.md), or feed it `kubectl` output with `--services-json` / `--ingresses-json` / `--gateways-json`.

## `pq-doctor k8s`: "HTTP 403: services is forbidden"

The ClusterRole or ClusterRoleBinding is missing. Apply `deploy/k8s/pq-doctor.yaml`, which grants `list` on Services, Ingresses and Gateway API resources.

## Pod stuck with "container has runAsNonRoot and image has non-numeric user"

You built your own image from an old Dockerfile. Current images run as UID 65532, and the manifest sets `runAsUser: 65532`.

## Homebrew: "Your Command Line Tools (CLT) does not support macOS ..."

Homebrew refuses to install any formula, even a prebuilt one like pq-doctor, while the Command Line Tools are older than your macOS. Update them in **System Settings → General → Software Update**. If no update is offered, reinstall them:

```bash
sudo rm -rf /Library/Developer/CommandLineTools
sudo xcode-select --install
```

If full Xcode is installed and current, pointing at it also works: `sudo xcode-select -s /Applications/Xcode.app`. Or skip Homebrew and use the install script: `curl -sSfL https://fakiolinho.github.io/pq-doctor/install.sh | sh`.

## Homebrew installs an old version

Your local tap is cached. Run `brew update && brew upgrade pq-doctor`. The tap itself updates within a few hours of each release.

## Windows: "VCRUNTIME140.dll was not found"

pq-doctor 0.8.0 and earlier need the Visual C++ Redistributable, which fresh Windows installs, Server Core and minimal containers don't have. Later releases link the C runtime into `pq-doctor.exe` and don't need it. Upgrade, or install the redistributable:

```powershell
winget install Microsoft.VCRedist.2015+.x64   # arm64: Microsoft.VCRedist.2015+.arm64
```

## `rpm -i` says "does not verify: no signature"

New Fedora and RHEL releases refuse unsigned packages with plain `rpm`. Install with dnf instead, which accepts local packages: `sudo dnf install ./pq-doctor-*.rpm`. Integrity is covered by `SHA256SUMS` and build provenance (see [Verify a download](getting-started/verify.md)).

## `pq-doctor docker`: a container shows "couldn't copy pq-doctor into the container"

The container has a read-only root filesystem. Probe its services from another container on the same network instead (`docker run --network ... ghcr.io/fakiolinho/pq-doctor probe ...`).

## `pq-doctor docker`: "can't reach the Docker daemon"

Your user can't talk to Docker. On Linux, run it with `sudo` or add yourself to the `docker` group. On macOS, start Docker Desktop (or your runtime) first.

## Rocky, Alma or RHEL 9 has OpenSSL 3.5 but everything is classical

That's the system crypto policy: EL9's `DEFAULT` leaves ML-KEM out of the groups every OpenSSL program offers. pq-doctor shows a **System crypto policy** row. Fix it with `sudo update-crypto-policies --set DEFAULT:PQ` and restart services. EL10's `DEFAULT` already includes ML-KEM.

## My Mac shows many classical rows

The workstation rows list every installed runtime version (often old nvm Nodes and pyenv Pythons) and macOS's built-in LibreSSL tools. Your browsers and macOS's own TLS are usually post-quantum already. Clean up old versions and use Homebrew's `openssl` and `curl`; `pq-doctor heal` has the commands. See [macOS and developer laptops](platforms/macos.md).

## A server I know supports ML-KEM shows not PQ ready

Check with OpenSSL 3.5+:

```bash
openssl s_client -groups X25519MLKEM768 -connect host:443 </dev/null 2>&1 | grep -i "negotiated\|group"
```

If OpenSSL agrees with you and pq-doctor doesn't, that's a bug, and a security-relevant one. Please report it privately, as described in [SECURITY.md](https://github.com/fakiolinho/pq-doctor/blob/main/SECURITY.md).
