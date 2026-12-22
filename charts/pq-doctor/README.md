# pq-doctor

[pq-doctor](https://fakiolinho.github.io/pq-doctor/) checks whether each layer negotiates hybrid ML-KEM key exchange (X25519MLKEM768). In Kubernetes, `pq-doctor k8s` lists every Service, Ingress, Gateway API listener and OpenShift Route through the API, with read-only RBAC. Then it handshakes with each port that looks like TLS, SSH or a database, from inside the cluster.

```bash
helm install pq-doctor oci://ghcr.io/fakiolinho/charts/pq-doctor --version 0.38.0 \
  -n pq-doctor --create-namespace
kubectl -n pq-doctor create job --from=cronjob/pq-doctor pq-doctor-now
kubectl -n pq-doctor logs job/pq-doctor-now
```

| Values | Installs |
|---|---|
| defaults | A weekly CronJob and a ClusterRole that can only list Services, Ingresses and Gateway API resources, and get namespace `kube-system` |
| `mode: namespaced` | Roles in the audited namespaces only, nothing cluster-wide |
| `openshift: true` | No fixed UID or GID (restricted-v2 SCC), and `list` on Routes |
| `mesh.enabled: true` | The service-mesh audit, with its own ClusterRole bound in the mesh namespaces only |
| `mode: daemonset` | A scan of every node, from the node's network with its `/etc` read-only (needs a namespace that allows Privileged) |
| `push.enabled: true` | Sends each report to a fleet server, with the token from a Secret |

Every pod runs as non-root with a read-only root filesystem, all capabilities dropped and seccomp `RuntimeDefault`.

- Values: [values.yaml](https://github.com/fakiolinho/pq-doctor/blob/main/charts/pq-doctor/values.yaml)
- Guide: [Kubernetes](https://fakiolinho.github.io/pq-doctor/guides/kubernetes/#install-with-helm)
- The chart is signed with cosign (keyless) by the release workflow. The guide has the `cosign verify` command.
