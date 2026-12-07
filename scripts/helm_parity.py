"""Check the Helm chart's rendered modes against the raw manifests in deploy/k8s.

Usage: helm_parity.py <dir>

<dir> holds JSON arrays of Kubernetes objects (yq's conversion of the YAML):
raw-<name>.json for each deploy/k8s/pq-doctor-<name>.yaml and
chart-<mode>.json for each mode rendered by scripts/helm_check.sh.

The chart must grant the same RBAC, run the same arguments, schedule and
resources, and set the same securityContext as the manifest it replaces.
Standard library only, so it runs anywhere python3 does.
"""
import json
import os
import sys

DIR = sys.argv[1]
failures = []


def load(name):
    with open(os.path.join(DIR, name + ".json")) as f:
        docs = json.load(f)
    return [d for d in docs if isinstance(d, dict) and d.get("kind")]


def one(docs, kind, name_suffix=""):
    found = [d for d in docs if d["kind"] == kind and d["metadata"]["name"].endswith(name_suffix)]
    if len(found) != 1:
        raise AssertionError(f"expected one {kind} *{name_suffix}, found {len(found)}")
    return found[0]


def norm_rules(rules):
    # Order of rules and of the lists inside a rule doesn't change what's granted.
    out = []
    for r in rules:
        out.append(json.dumps({k: sorted(v) for k, v in sorted(r.items())}, sort_keys=True))
    return sorted(out)


def check(label, got, want):
    if got != want:
        failures.append(f"{label}:\n    chart:    {json.dumps(got, sort_keys=True)}\n    manifest: {json.dumps(want, sort_keys=True)}")
    else:
        print(f"ok  {label}")


def pod_spec(cronjob):
    return cronjob["spec"]["jobTemplate"]["spec"]["template"]["spec"]


def compare_cronjob(label, chart_cj, raw_cj, args=True):
    c, r = pod_spec(chart_cj), pod_spec(raw_cj)
    check(f"{label}: schedule", chart_cj["spec"]["schedule"], raw_cj["spec"]["schedule"])
    check(f"{label}: concurrencyPolicy", chart_cj["spec"].get("concurrencyPolicy"), raw_cj["spec"].get("concurrencyPolicy"))
    for k in ("backoffLimit", "ttlSecondsAfterFinished"):
        check(f"{label}: {k}", chart_cj["spec"]["jobTemplate"]["spec"].get(k), raw_cj["spec"]["jobTemplate"]["spec"].get(k))
    check(f"{label}: restartPolicy", c.get("restartPolicy"), r.get("restartPolicy"))
    check(f"{label}: pod securityContext", c.get("securityContext"), r.get("securityContext"))
    check(f"{label}: service account token mounted", c.get("automountServiceAccountToken", True), r.get("automountServiceAccountToken", True))
    cc, rc = c["containers"], r["containers"]
    check(f"{label}: containers", len(cc), len(rc))
    check(f"{label}: container securityContext", cc[0].get("securityContext"), rc[0].get("securityContext"))
    check(f"{label}: resources", cc[0].get("resources"), rc[0].get("resources"))
    if args:
        check(f"{label}: args", cc[0].get("args"), rc[0].get("args"))
    for k in ("hostNetwork", "hostPID", "hostIPC"):
        check(f"{label}: {k}", c.get(k), r.get(k))


def all_containers(spec):
    return spec.get("initContainers", []) + spec.get("containers", [])


def hardened(label, spec, pod_sc):
    """Every container: the manifests' securityContext; the pod: theirs."""
    check(f"{label}: pod securityContext", spec.get("securityContext"), pod_sc)
    for c in all_containers(spec):
        check(f"{label}: {c['name']} securityContext", c.get("securityContext"), {
            "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"]},
        })
        if c.get("securityContext", {}).get("privileged"):
            failures.append(f"{label}: {c['name']} is privileged")


try:
    raw_cluster = load("raw-cluster")
    raw_ns = load("raw-namespaced")
    raw_os = load("raw-openshift")
    raw_mesh = load("raw-mesh")
    raw_ds = load("raw-daemonset")

    # cluster: deploy/k8s/pq-doctor.yaml
    ch = load("chart-cluster")
    check("cluster: ClusterRole rules", norm_rules(one(ch, "ClusterRole")["rules"]), norm_rules(one(raw_cluster, "ClusterRole")["rules"]))
    crb = one(ch, "ClusterRoleBinding")
    check("cluster: ClusterRoleBinding subject", [(s["kind"], s["name"], s["namespace"]) for s in crb["subjects"]], [("ServiceAccount", "pq-doctor", "pq-doctor")])
    check("cluster: no namespaced Role", [d["kind"] for d in ch if d["kind"] in ("Role", "RoleBinding")], [])
    compare_cronjob("cluster", one(ch, "CronJob"), one(raw_cluster, "CronJob"))

    # namespaced: deploy/k8s/pq-doctor-namespaced.yaml
    ch = load("chart-namespaced")
    check("namespaced: no cluster-scoped RBAC", [d["kind"] for d in ch if d["kind"].startswith("Cluster")], [])
    check("namespaced: Role rules", norm_rules(one(ch, "Role")["rules"]), norm_rules(one(raw_ns, "Role")["rules"]))
    check("namespaced: Role in the release namespace", one(ch, "Role")["metadata"]["namespace"], "pq-doctor")
    compare_cronjob("namespaced", one(ch, "CronJob"), one(raw_ns, "CronJob"))

    # openshift: deploy/k8s/pq-doctor-openshift.yaml
    ch = load("chart-openshift")
    check("openshift: ClusterRole rules", norm_rules(one(ch, "ClusterRole")["rules"]), norm_rules(one(raw_os, "ClusterRole")["rules"]))
    compare_cronjob("openshift", one(ch, "CronJob"), one(raw_os, "CronJob"))
    for d in ch:
        sc = (pod_spec(d) if d["kind"] == "CronJob" else d["spec"] if d["kind"] == "Pod" else {}).get("securityContext", {})
        if "runAsUser" in sc or "runAsGroup" in sc:
            failures.append(f"openshift: {d['kind']} {d['metadata']['name']} fixes a UID/GID")

    # mesh: deploy/k8s/pq-doctor.yaml + pq-doctor-mesh.yaml
    ch = load("chart-mesh")
    check("mesh: default ClusterRole not widened", norm_rules([r for d in ch if d["kind"] == "ClusterRole" and d["metadata"]["name"] == "pq-doctor" for r in d["rules"]]), norm_rules(one(raw_cluster, "ClusterRole")["rules"]))
    check("mesh: mesh ClusterRole rules", norm_rules(one(ch, "ClusterRole", "-mesh")["rules"]), norm_rules(one(raw_mesh, "ClusterRole")["rules"]))
    check("mesh: no ClusterRoleBinding for the mesh role", [d["metadata"]["name"] for d in ch if d["kind"] == "ClusterRoleBinding" and d["roleRef"]["name"].endswith("-mesh")], [])
    rb = lambda docs: sorted((d["metadata"]["namespace"], d["roleRef"]["kind"], d["roleRef"]["name"], d["subjects"][0]["name"], d["subjects"][0]["namespace"]) for d in docs if d["kind"] == "RoleBinding")
    check("mesh: RoleBindings (namespace, role, subject)", rb(ch), rb(raw_mesh))
    compare_cronjob("mesh", one(ch, "CronJob", "-mesh"), one(raw_mesh, "CronJob"))

    # daemonset: deploy/k8s/pq-doctor-daemonset.yaml
    ch = load("chart-daemonset")
    check("daemonset: no RBAC", [d["kind"] for d in ch if "Role" in d["kind"]], [])
    check("daemonset: ServiceAccount token", one(ch, "ServiceAccount").get("automountServiceAccountToken"), one(raw_ds, "ServiceAccount").get("automountServiceAccountToken"))
    c, r = one(ch, "DaemonSet")["spec"]["template"]["spec"], one(raw_ds, "DaemonSet")["spec"]["template"]["spec"]
    for k in ("automountServiceAccountToken", "hostNetwork", "dnsPolicy", "securityContext", "tolerations", "volumes", "hostPID", "hostIPC"):
        check(f"daemonset: {k}", c.get(k), r.get(k))
    for kind in ("initContainers", "containers"):
        check(f"daemonset: {kind}", [x["name"] for x in c[kind]], [x["name"] for x in r[kind]])
        for cx, rx in zip(c[kind], r[kind]):
            for k in ("args", "env", "securityContext", "volumeMounts", "resources"):
                check(f"daemonset: {cx['name']} {k}", cx.get(k), rx.get(k))
    check("daemonset: pause image", c["containers"][0]["image"], r["containers"][0]["image"])

    # push: a CronJob that writes the report and a container that sends it.
    for mode in ("push", "daemonset-push"):
        ch = load(f"chart-{mode}")
        text = json.dumps(ch)
        pod_sc = one(raw_cluster, "CronJob")["spec"]["jobTemplate"]["spec"]["template"]["spec"]["securityContext"]
        specs = [(d["kind"] + " " + d["metadata"]["name"], pod_spec(d) if d["kind"] == "CronJob" else d["spec"]["template"]["spec"]) for d in ch if d["kind"] in ("CronJob", "DaemonSet")]
        for name, spec in specs:
            hardened(f"{mode}: {name}", spec, pod_sc)
            pushers = [x for x in all_containers(spec) if (x.get("args") or [""])[0] == "push"]
            check(f"{mode}: {name}: one container pushes", len(pushers), 1)
            env = {e["name"]: e for e in pushers[0].get("env", [])}
            tok = env.get("PQ_DOCTOR_TOKEN", {})
            check(f"{mode}: {name}: token from a Secret only", sorted(tok.get("valueFrom", {}).keys()) + (["value"] if "value" in tok else []), ["secretKeyRef"])
            if mode == "push":
                scanner = spec["initContainers"][0]
                check(f"{mode}: {name}: report written to the emptyDir", scanner["args"][1:4], ["--json", "--output", "/reports/report.json"])
                check(f"{mode}: {name}: push reads it", pushers[0]["args"][-2:], ["--file", "/reports/report.json"])
                check(f"{mode}: {name}: scanner has no token", "env" in scanner, False)
        # The test pod never gets the token.
        test = [d for d in ch if d["kind"] == "Pod"]
        check(f"{mode}: test pod has no token", "PQ_DOCTOR_TOKEN" in json.dumps(test), False)
except (AssertionError, KeyError, IndexError) as e:
    failures.append(f"structure: {type(e).__name__}: {e}")

if failures:
    print("\nParity failures:")
    for f in failures:
        print("  " + f)
    sys.exit(1)
print("\nThe chart matches deploy/k8s in RBAC, arguments, schedule, resources and securityContext.")
