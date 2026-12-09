#!/usr/bin/env python3
"""Print the krew plugin manifest for a release.

    python3 scripts/krew_manifest.py 0.19.0 dist/SHA256SUMS > pq-doctor.krew.yaml

The release workflow attaches the output to each GitHub release. It is the
file submitted to kubernetes-sigs/krew-index (plugins/pq-doctor.yaml). krew
links the binary as `kubectl-pq_doctor`; run under that name, pq-doctor
behaves as `pq-doctor cluster` (src/cluster.rs).
"""
import sys

REPO = "https://github.com/fakiolinho/pq-doctor"

# krew's os/arch -> the release archive (Cargo target triple).
PLATFORMS = [
    ("linux", "amd64", "pq-doctor-x86_64-unknown-linux-musl.tar.gz", "pq-doctor"),
    ("linux", "arm64", "pq-doctor-aarch64-unknown-linux-musl.tar.gz", "pq-doctor"),
    ("darwin", "amd64", "pq-doctor-x86_64-apple-darwin.tar.gz", "pq-doctor"),
    ("darwin", "arm64", "pq-doctor-aarch64-apple-darwin.tar.gz", "pq-doctor"),
    ("windows", "amd64", "pq-doctor-x86_64-pc-windows-msvc.zip", "pq-doctor.exe"),
    ("windows", "arm64", "pq-doctor-aarch64-pc-windows-msvc.zip", "pq-doctor.exe"),
]

DESCRIPTION = """\
    Checks which Services, Ingresses and OpenShift Routes in a cluster
    negotiate post-quantum key exchange (hybrid ML-KEM, such as
    X25519MLKEM768), the protection against "harvest now, decrypt later".

    ClusterIP services can't be reached from a laptop, so the plugin runs
    the audit in the cluster: it creates a short-lived Job with a read-only
    ClusterRole (list Services, Ingresses and Routes; get the kube-system
    namespace), prints the Job's report here, and removes what it created.
    Each row gets a verdict and a fix; --profile cnsa2 judges against NSA's
    CNSA 2.0 (ML-KEM-1024), and --strict fails a CI job when anything isn't
    ready. Reports: table, JSON, HTML, Markdown, SARIF.

    Run `kubectl pq-doctor --plan` first to see everything it would create
    and contact, without doing it.
"""

CAVEATS = """\
    This plugin creates, for the length of a run, a ServiceAccount, a
    ClusterRole and ClusterRoleBinding (read-only) and a Job running
    ghcr.io/fakiolinho/pq-doctor, labelled
    app.kubernetes.io/managed-by=pq-doctor-cluster, and removes them after.
    Your kubectl user needs permission to create them.

      kubectl pq-doctor --plan        # what it would do, without doing it
      kubectl pq-doctor               # audit the current context's cluster
      kubectl pq-doctor --cleanup     # remove what an interrupted run left

    Where the cluster can't pull from ghcr.io, pass --image with a copy in
    your registry. Docs: https://fakiolinho.github.io/pq-doctor/guides/kubernetes/
"""


def sums(path):
    out = {}
    with open(path) as f:
        for line in f:
            parts = line.split()
            if len(parts) == 2:
                digest, name = parts
                out[name.lstrip("*")] = digest
    return out


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: krew_manifest.py VERSION SHA256SUMS")
    version, path = sys.argv[1].lstrip("v"), sys.argv[2]
    s = sums(path)
    missing = [a for _, _, a, _ in PLATFORMS if a not in s]
    if missing:
        sys.exit(f"krew_manifest.py: not in {path}: {', '.join(missing)}")
    lines = [
        "apiVersion: krew.googlecontainertools.github.com/v1alpha2",
        "kind: Plugin",
        "metadata:",
        "  name: pq-doctor",
        "spec:",
        f"  version: v{version}",
        "  homepage: https://fakiolinho.github.io/pq-doctor/",
        "  shortDescription: Find services that aren't post-quantum yet",
        "  description: |",
        DESCRIPTION.rstrip("\n"),
        "  caveats: |",
        CAVEATS.rstrip("\n"),
        "  platforms:",
    ]
    for os_, arch, archive, binary in PLATFORMS:
        lines += [
            "    - selector:",
            "        matchLabels:",
            f"          os: {os_}",
            f"          arch: {arch}",
            f"      uri: {REPO}/releases/download/v{version}/{archive}",
            f"      sha256: {s[archive]}",
            f"      bin: {binary}",
            "      files:",
            f"        - from: {binary}",
            "          to: .",
            "        - from: LICENSE",
            "          to: .",
        ]
    print("\n".join(lines))


if __name__ == "__main__":
    main()
