# Troubleshooting

## A row says unknown "connecting to ...: timed out"

pq-doctor couldn't reach the port. Check the address, firewalls, security groups and, in Kubernetes, NetworkPolicies. Raise `--timeout` for slow links.

## "nginx config: config not readable"

`nginx -T` needs root to read the full configuration. Run `sudo pq-doctor`.

## Outbound rows say "inferred" or unknown

- With `--offline`, outbound rows come from library versions. Drop the flag for a real test.
- If the request failed (no internet, a proxy, a firewall), the row falls back to the version. Allow HTTPS to `pq.cloudflareresearch.com`, or accept the inferred result.
- unknown for LibreSSL or BoringSSL means the version alone doesn't tell. The live test does.

## A runtime has OpenSSL 3.5 but negotiated X25519

Something removed ML-KEM: a RHEL crypto policy, an `openssl.cnf` `Groups` line, or the app's own TLS options. `pq-doctor heal` lists where to look.

## `pq-doctor k8s`: "not running inside a Kubernetes pod"

Discovery uses the pod's service account. Run it as the CronJob or Job from the [Kubernetes guide](guides/kubernetes.md), or feed it `kubectl` output with `--services-json` / `--ingresses-json`.

## `pq-doctor k8s`: "HTTP 403: services is forbidden"

The ClusterRole or ClusterRoleBinding is missing. Apply `deploy/k8s/pq-doctor.yaml`, which grants `list` on Services and Ingresses.

## Pod stuck with "container has runAsNonRoot and image has non-numeric user"

You built your own image from an old Dockerfile. Current images run as UID 65532, and the manifest sets `runAsUser: 65532`.

## A server I know supports ML-KEM shows not PQ

Check with OpenSSL 3.5+:

```bash
openssl s_client -groups X25519MLKEM768 -connect host:443 </dev/null 2>&1 | grep -i "negotiated\|group"
```

If OpenSSL agrees with you and pq-doctor doesn't, that's a bug, and a security-relevant one. Please report it privately, as described in [SECURITY.md](https://github.com/fakiolinho/pq-doctor/blob/main/SECURITY.md).
