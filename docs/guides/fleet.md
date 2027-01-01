# Scan a fleet

To see a whole estate, run `pq-doctor scan --json` on every machine, from inside each network, collect the reports in one place, and combine them with `pq-doctor merge`:

```bash
pq-doctor merge reports/                       # a directory: every *.json under it
pq-doctor merge reports/ --group-by label:env  # grouped by an --asset-label
pq-doctor merge reports/ --format html -o fleet.html
```

```
pq-doctor · fleet · 3 assets from 3 reports

    ASSET                       SCOPE  COVERAGE  NOT PQ  PARTLY  UNKNOWN  WORST
  env=ci (1 asset)
    pq-doctor-heal-plan:ubuntu  image        0%       3       0        0  not PQ ready
  env=dev (2 assets)
    local-ports                 probe        0%       0       0        4  unknown
    web-01                      host        54%      11       3        0  not PQ ready

  Fix first
   1. LibreSSL 3.3.6 has no ML-KEM
      Upgrade: needs LibreSSL 4.3+ or OpenSSL 3.5+ · web-01 · 5 rows
   2. OpenSSL 3.0.13 has no ML-KEM
      Upgrade: needs OpenSSL 3.5+ · pq-doctor-heal-plan:ubuntu · 3 rows
   3. No encryption at all: the service accepts plaintext
      Turn TLS on, then make it post-quantum · web-01 · 3 rows
   ...

  Fleet: 3 assets · 17 of 38 judged rows PQ ready (44%)
  17 PQ ready · 3 partly ready · 14 not PQ ready · 4 unknown · 3 info
```

`merge` reads only the files you give it and contacts nothing. Any report works, not just `scan`: `probe`, `k8s`, `swarm`, `nomad`, `ecs`, `mesh`, `image`, `docker` and the rest. The recipes below are ways to get `scan --json` onto every machine with the tools each cloud already has, and the reports into a bucket.

!!! warning "Examples, not tested end to end"
    Every recipe here is marked **tested: no (examples)**. The commands and file formats were checked against each vendor's documentation (linked in each section) on 2026-12-06, but none was run against a real account. Read them, adapt the names, and try them on a few machines first.

## Merging reports

`pq-doctor merge <REPORTS...|DIR|->` reads:

- **Files**, as given.
- **Directories**: every `*.json` and `*.ndjson` file under them, recursively, in name order. Links to directories are not followed.
- **`-`**: stdin.

A file (or stdin) can hold one report or several in a row: NDJSON, `cat *.json`, or the output of `kubectl logs`. pq-doctor's own `Contacted: ...` line, which `kubectl logs` mixes in from stderr, is passed over.

Every document must be a pq-doctor report: `"tool": "pq-doctor"` and `schema_version` 1.x. Anything else is skipped with a warning on stderr that names the file (and line) and says why:

```
pq-doctor: skipped reports/broken.json: not JSON (EOF while parsing a value at line 1 column 21)
pq-doctor: skipped reports/future.json: schema_version 2.0: this pq-doctor reads 1.x reports
pq-doctor: skipped reports/other.json: not a pq-doctor report (no "tool": "pq-doctor"; save reports with --json)
```

If nothing readable is left, `merge` exits 1.

**The newest report per asset and scope.** When the same `asset` and `scope` appear more than once, only the newest report (by `generated_at_unix`) is kept, so a bucket that collects a report a day merges to the current state. `--all` keeps every one.

**Groups.** `--group-by` sorts and groups the table, the HTML report and the Markdown:

| `--group-by` | Groups |
|---|---|
| `asset` (default) | One per asset |
| `label:<KEY>` | By an `--asset-label` value, e.g. `label:env` or `label:account`. Assets without that label are grouped as `<KEY> not set` |
| `os` | By the OS of host audits. A report's `os` is the machine that made it, which is the asset only for `scan`, so every other scope is grouped as `not a host audit` |
| `scope` | By command: `host`, `probe`, `k8s`, ... |

**What to fix first.** `merge` groups the rows that aren't ready by cause, so one fix shows once with every row it covers. Most red rows on a machine share a cause: a TLS library too old for ML-KEM, named with its version in the rows ("LibreSSL 3.3.6 has no ML-KEM": curl, Ruby, git and the system library all at once). The other causes are services with no TLS at all, servers configured with classical groups only, and old runtime versions left installed. Rows that fit none of these are grouped by their own fix. Causes are ordered by how many assets they touch, then how many rows.

**Outputs.** Every `--format` works:

- `table`: a line per asset, what to fix first (grouped by cause, below), and the totals.
- `json`: the fleet report: the same envelope as every command, with `scope` `fleet`, an `assets` list, and every row tagged with its `asset` ([JSON output](../reference/json.md#fleet-reports-merge)).
- `html`: the [HTML report](html-report.md), fleet-shaped: how many assets need action, what to fix first by cause (each opens to its rows and steps), the assets worst first (click one to see its rows), then the rows grouped as `--group-by` says, showing only those that need action until you press **Show all rows**.
- `markdown`: the totals, the assets table and what to fix first, by cause.
- `sarif`: every row that isn't PQ ready, each under its own asset.
- `--cbom`: one CycloneDX CBOM of every report's components.

`--strict` and `--min-coverage` judge the fleet's totals, with the [same exit status](../reference/cli.md#exit-status) as every other command. Coverage is counted over every row with a verdict, from every asset: a `logs` report counts its rows here, not connections. `--redact` turns asset names, host names and addresses into pseudonyms, as it does for one report ([Redacted reports](../reference/security.md#redacted-reports)). Use the same `--redact-key` and the names stay stable from one merge to the next.

## Name every report

`merge` files reports under their `asset`, and `--group-by label:<KEY>` groups by their labels. Set both when you scan:

```bash
pq-doctor scan --json --asset web-01 --asset-label env=prod --asset-label region=eu-west-1 -o web-01.json
```

The recipes below use the cloud's own instance id or VM name as the asset, and account, project, subscription, region or zone as labels. They read these from the instance metadata service, so the machine needs no credentials to do so.

## AWS: Systems Manager Run Command

**Tested: no (examples).** Files: [`deploy/aws/ssm-pq-doctor.json`](https://github.com/fakiolinho/pq-doctor/blob/main/deploy/aws/ssm-pq-doctor.json), [`iam-instance-pq-doctor-reports.json`](https://github.com/fakiolinho/pq-doctor/blob/main/deploy/aws/iam-instance-pq-doctor-reports.json), [`iam-operator-pq-doctor.json`](https://github.com/fakiolinho/pq-doctor/blob/main/deploy/aws/iam-operator-pq-doctor.json).

The document is a schema 2.2 Command document with one `aws:runShellScript` step. On each instance it:

1. Reads the account id, region and instance id from the instance identity document (IMDSv2).
2. Downloads the pinned release for the instance's architecture and checks it against the release's `SHA256SUMS`.
3. Runs `pq-doctor scan --json --asset <instance-id> --asset-label account=… --asset-label region=… --asset-label instance=…`.
4. Uploads the report to `s3://BUCKET/PREFIX/<account>/<region>/<instance>-<UTC time>.json` with `aws s3 cp`.

Its parameters (`Version`, `Bucket`, `Prefix`) are checked against an `allowedPattern` before they reach the shell.

What the instances need:

- The SSM Agent, and the `AmazonSSMManagedInstanceCore` managed policy on their instance role.
- The AWS CLI. Amazon Linux has it; on other AMIs, install it or change the upload line.
- `curl`, `tar` and `sha256sum`.
- Outbound HTTPS to `github.com`, where the release is downloaded (or mirror the release and change `BASE`), and to S3.

`AmazonSSMManagedInstanceCore` has no S3 permissions. Add [`iam-instance-pq-doctor-reports.json`](https://github.com/fakiolinho/pq-doctor/blob/main/deploy/aws/iam-instance-pq-doctor-reports.json), which allows only `s3:PutObject` on `arn:aws:s3:::BUCKET/pq-doctor/*`. That's enough for `aws s3 cp`, multipart uploads included. Instances can't read, list or delete reports.

```bash
aws ssm create-document --name pq-doctor-scan --document-type Command \
    --document-format JSON --content file://deploy/aws/ssm-pq-doctor.json

aws ssm send-command --document-name pq-doctor-scan \
    --targets "Key=tag:pq-doctor,Values=scan" \
    --parameters '{"Bucket":["my-pq-doctor-reports"],"Prefix":["pq-doctor"],"Version":["0.65.5"]}' \
    --max-concurrency 10% --max-errors 5% \
    --comment "pq-doctor fleet scan"

aws s3 sync s3://my-pq-doctor-reports/pq-doctor/ reports/
pq-doctor merge reports/ --group-by label:account
```

The operator who runs it needs [`iam-operator-pq-doctor.json`](https://github.com/fakiolinho/pq-doctor/blob/main/deploy/aws/iam-operator-pq-doctor.json):

- `ssm:SendCommand` on the document, and on instances whose tag `pq-doctor` is `scan` (the `ssm:resourceTag/<key>` condition).
- `ssm:ListCommands`, `ssm:ListCommandInvocations` and `ssm:GetCommandInvocation` to follow the command.
- Read and list access to the report prefix.

Replace `REGION`, `ACCOUNT` and `BUCKET`. AWS's documentation notes that if a policy uses *global* condition keys for `SendCommand`, it must also include `aws:ViaAWSService`. This one uses only the SSM key.

`--max-concurrency` defaults to 50 and `--max-errors` to 0 (stop after the first failure), so set both for a fleet. The command's `--timeout-seconds` is how long a command may wait to *start*. The document's own `timeoutSeconds` (900) limits the run.

Sources:

- [`aws:runShellScript` and the 2.2 schema](https://docs.aws.amazon.com/systems-manager/latest/userguide/documents-command-ssm-plugin-reference.html)
- [document parameters](https://docs.aws.amazon.com/systems-manager/latest/userguide/documents-syntax-data-elements-parameters.html)
- [`create-document`](https://docs.aws.amazon.com/cli/latest/reference/ssm/create-document.html)
- [`send-command`](https://docs.aws.amazon.com/cli/latest/reference/ssm/send-command.html)
- [restricting Run Command by tags](https://docs.aws.amazon.com/systems-manager/latest/userguide/run-command-setting-up.html)
- [Systems Manager actions and condition keys](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awssystemsmanager.html)
- [S3 actions (multipart uploads are `s3:PutObject`)](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazons3.html)
- [AmazonSSMManagedInstanceCore](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonSSMManagedInstanceCore.html)
- [instance identity document](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/retrieve-iid.html)
- [`aws s3 cp`](https://docs.aws.amazon.com/cli/latest/reference/s3/cp.html)

## GCP: VM Manager (OS Config)

**Tested: no (examples).** File: [`deploy/gcp/os-policy-pq-doctor.yaml`](https://github.com/fakiolinho/pq-doctor/blob/main/deploy/gcp/os-policy-pq-doctor.yaml).

An OS policy assignment, in `ENFORCEMENT` mode, with one `exec` resource. It runs on every VM labelled `pq-doctor=scan`. Label only Linux VMs: the script is POSIX sh.

- **validate** exits 100 ("in the desired state") if this run's marker file exists, and 101 otherwise. VM Manager checks policies every 60 minutes, so without the marker every VM would rescan and upload every hour. To scan again, change `RUN_ID` and update the assignment.
- **enforce** does the scan:
    1. Reads the project, zone and VM name from the metadata server.
    2. Installs the pinned release, checked against `SHA256SUMS`.
    3. Runs `pq-doctor scan --json --asset <vm> --asset-label project=… --asset-label zone=…`.
    4. Uploads to `gs://BUCKET/pq-doctor/<project>/<zone>/<vm>-<UTC time>.json`.
    5. Writes the marker and exits 100.

The upload is the Cloud Storage JSON API's single-request upload, with an access token for the VM's service account from the metadata server. It needs only `storage.objects.create`, so the service account needs only `roles/storage.objectCreator` on the bucket: it can't read, list, overwrite or delete reports. `gcloud storage cp` would also work, but Google's documentation says the CLI needs `storage.objects.get` and `storage.objects.list` as well.

```bash
gcloud services enable osconfig.googleapis.com
gcloud compute project-info add-metadata --metadata=enable-osconfig=TRUE
gcloud storage buckets add-iam-policy-binding gs://my-pq-doctor-reports \
    --member=serviceAccount:VM_SA@PROJECT.iam.gserviceaccount.com \
    --role=roles/storage.objectCreator
gcloud compute instances add-labels VM_NAME --zone=ZONE --labels=pq-doctor=scan

gcloud compute os-config os-policy-assignments create pq-doctor-scan \
    --location=ZONE --file=deploy/gcp/os-policy-pq-doctor.yaml

gcloud storage cp -r gs://my-pq-doctor-reports/pq-doctor reports/
pq-doctor merge reports/ --group-by label:zone
```

Things to know:

- `--location` is a zone, so create one assignment per zone.
- VMs need the OS Config agent (on Google's images since 2020) and an attached service account.
- Their access scopes must allow writing to Cloud Storage: the default is read-only. The `cloud-platform` scope, with IAM deciding, is Google's recommendation. Changing scopes means stopping the VM.
- Creating assignments needs `roles/osconfig.osPolicyAssignmentAdmin`. Anyone with it can run code on the VMs it targets, so treat it like SSH access.
- An inline script may be at most 32 KiB.

Sources:

- [OS policies and the assignment format](https://docs.cloud.google.com/compute/docs/os-configuration-management/working-with-os-policies)
- [`ExecResource` exit codes](https://docs.cloud.google.com/compute/docs/osconfig/rest/Shared.Types/OSPolicy)
- [creating an assignment](https://docs.cloud.google.com/compute/docs/os-configuration-management/create-os-policy-assignment)
- [the 60-minute check](https://docs.cloud.google.com/compute/docs/os-configuration-management)
- [setting up VM Manager](https://docs.cloud.google.com/compute/docs/manage-os)
- [Cloud Storage roles](https://docs.cloud.google.com/storage/docs/access-control/iam-roles)
- [uploading objects](https://docs.cloud.google.com/storage/docs/uploading-objects)
- [access scopes](https://docs.cloud.google.com/compute/docs/access/service-accounts)
- [metadata server](https://docs.cloud.google.com/compute/docs/metadata/querying-metadata)

## Azure: Run Command

**Tested: no (examples).** File: [`deploy/azure/pq-doctor-run-command.sh`](https://github.com/fakiolinho/pq-doctor/blob/main/deploy/azure/pq-doctor-run-command.sh).

`az vm run-command invoke` runs the script on a VM as root. Run Command passes its parameters to a Linux script as `$1 $2 $3`: the version, the storage account and the container. The script:

1. Reads the subscription, resource group, region and VM name from the Instance Metadata Service.
2. Installs the pinned release, checked against `SHA256SUMS`.
3. Runs `pq-doctor scan --json --asset <vm> --asset-label subscription=… --asset-label resource-group=… --asset-label location=…`.
4. Signs in as the VM's managed identity (`az login --identity`).
5. Uploads the report with `az storage blob upload --auth-mode login`.

Run Command returns only the last 4,096 bytes of output, which is why the report goes to Blob Storage rather than back through the command.

```bash
# The VM's managed identity may write blobs in one container.
az role assignment create --assignee PRINCIPAL_ID --role "Storage Blob Data Contributor" \
    --scope "/subscriptions/SUB/resourceGroups/RG/providers/Microsoft.Storage/storageAccounts/ACCOUNT/blobServices/default/containers/pq-doctor"

az vm run-command invoke -g RG -n VM --command-id RunShellScript \
    --scripts @deploy/azure/pq-doctor-run-command.sh \
    --parameters 0.65.5 ACCOUNT pq-doctor

# Several VMs: --ids takes a space-separated list of resource ids.
az vm run-command invoke --command-id RunShellScript \
    --ids $(az vm list -g RG --query "[].id" -o tsv) \
    --scripts @deploy/azure/pq-doctor-run-command.sh --parameters 0.65.5 ACCOUNT pq-doctor

az storage blob download-batch --auth-mode login --account-name ACCOUNT -s pq-doctor -d reports/
pq-doctor merge reports/ --group-by label:subscription
```

What the VMs need:

- The Azure CLI, `curl`, `tar` and `sha256sum`. Without the Azure CLI, `azcopy login --identity` and `azcopy copy` can do the upload instead.
- A managed identity.

How narrow the permissions can get:

- **The VMs.** No built-in role is narrower than "Storage Blob Data Contributor". Scope it to the one container. A custom role with only `Microsoft.Storage/storageAccounts/blobServices/containers/blobs/add/action` would be create-only; that was not tested.
- **The operator.** The operator needs `Microsoft.Compute/virtualMachines/runCommand/action`, which "Virtual Machine Contributor" includes. For anything narrower, write a custom role. Microsoft's pages disagree on the permission's name: `runCommand/action` is the one `invoke` uses; `runCommands/write` is for managed Run Commands (`az vm run-command create`).

Limits from Microsoft's documentation:

- One script at a time per VM.
- At most 90 minutes per script.
- A script can't be cancelled.
- The VM needs outbound HTTPS to report back.

Behaviour of `invoke` with several `--ids` (parallelism, output shape) was not verified.

Sources:

- [`az vm run-command`](https://learn.microsoft.com/en-us/cli/azure/vm/run-command)
- [Action Run Command on Linux, limits and permissions](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/run-command)
- [managed Run Command](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/run-command-managed)
- [sign in with a managed identity](https://learn.microsoft.com/en-us/cli/azure/authenticate-azure-cli-managed-identity)
- [`az storage blob`](https://learn.microsoft.com/en-us/cli/azure/storage/blob)
- [assigning a data role to a container](https://learn.microsoft.com/en-us/azure/storage/blobs/assign-azure-role-data-access)
- [Blob permissions](https://learn.microsoft.com/en-us/rest/api/storageservices/authorize-with-azure-active-directory)
- [compute permissions](https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/compute)
- [Instance Metadata Service](https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service)
- [`azcopy login`](https://github.com/Azure/azure-storage-azcopy/wiki/azcopy_login)

## Kubernetes nodes

**Tested: no (examples).** File: [`deploy/k8s/pq-doctor-daemonset.yaml`](https://github.com/fakiolinho/pq-doctor/blob/main/deploy/k8s/pq-doctor-daemonset.yaml), or the Helm chart with `mode: daemonset` (below).

For the cluster's Services, Ingresses and Gateway API listeners, use [`pq-doctor k8s`](kubernetes.md). This DaemonSet is for the nodes themselves.

The DaemonSet runs `pq-doctor scan --json --config-root /host --asset <node name>` once on every node, control-plane nodes included. The scan is an init container, so it runs once; a pause container keeps the pod and its log. It is designed for least privilege:

- **Not privileged.** No `hostPID`, no capabilities, non-root (65532), a read-only root filesystem, no service-account token.
- **`hostNetwork: true`.** The pod uses the node's network namespace, so the scan's local handshakes to `127.0.0.1` reach the node's own SSH, HTTPS and database ports. `dnsPolicy: ClusterFirstWithHostNet` keeps cluster DNS.
- **The node's `/etc`, read-only**, at `/host/etc`.

Because of `hostNetwork` and the `hostPath` mount, the namespace has to allow the Privileged Pod Security Standard: Baseline forbids both. The manifest labels its own namespace `pod-security.kubernetes.io/enforce: privileged` for that reason. A read-only mount is not recursively read-only on Linux unless you also set `recursiveReadOnly: Enabled`, which needs kernel 5.12+ and runtime support.

**What it sees, honestly:**

| Part of the scan | From this pod |
|---|---|
| Handshakes to local ports (SSH, HTTPS, PostgreSQL, MySQL, Redis, SMTP, RDP and the rest `scan` tries on `127.0.0.1`) | **The node's**: the node's network namespace |
| System crypto policy (RHEL, Fedora, Rocky, Alma, Oracle) | **The node's**: read from `/host/etc` via `--config-root` |
| Asterisk, FreeSWITCH and Kamailio configs | **The node's**, via `--config-root` |
| Listening sockets (`/proc/net/tcp`) | The node's sockets, but without `hostPID` pq-doctor can't see which process owns them, so it can't judge their TLS library |
| TLS libraries, `openssl`, nginx, Apache, runtimes, developer tools | **The container's**, not the node's: the image is distroless, so these rows are mostly absent. They say nothing about the node |
| `machine_id` | Left out (inside a pod) |

So this DaemonSet answers: "do the node's own listening services negotiate ML-KEM, and does its crypto policy allow it?" To audit a node's packages and libraries, run `scan` on the node itself with the AWS, GCP or Azure recipe above, which covers managed node groups too.

Collect the reports from the logs and merge them:

```bash
kubectl apply -f deploy/k8s/pq-doctor-daemonset.yaml
mkdir -p reports
for p in $(kubectl -n pq-doctor-nodes get pods -l app=pq-doctor-node -o name); do
    kubectl -n pq-doctor-nodes logs "$p" -c scan > "reports/${p#pod/}.json"
done
pq-doctor merge reports/

# Scan again later:
kubectl -n pq-doctor-nodes rollout restart daemonset/pq-doctor-node
```

### With Helm

The [Helm chart](kubernetes.md#install-with-helm) installs the same DaemonSet (same securityContext, `hostNetwork`, read-only `/etc`, no service-account token) with `mode: daemonset`. Helm doesn't label the namespace it creates, so allow the Privileged Pod Security Standard yourself:

```bash
kubectl create namespace pq-doctor-nodes
kubectl label namespace pq-doctor-nodes pod-security.kubernetes.io/enforce=privileged
helm install nodes oci://ghcr.io/fakiolinho/charts/pq-doctor --version 0.65.5 \
  -n pq-doctor-nodes --set mode=daemonset
```

The pods are labelled `app.kubernetes.io/instance=nodes,app.kubernetes.io/component=node`; collect them with that selector instead of `app=pq-doctor-node`, and restart `daemonset/nodes-pq-doctor-node`. `daemonset.tolerations: []` scans workers only; `assetLabels` adds labels to every node's report (`kind=k8s-node` is always there).

Instead of collecting logs, each node can push its own report to a fleet server (the [push guide](push.md)): the init container runs `pq-doctor push <url> --config-root /host --asset <node name>`, which scans the node the same way, with the token from a Secret.

```bash
kubectl -n pq-doctor-nodes create secret generic pq-doctor-push --from-literal=token=...
helm install nodes oci://ghcr.io/fakiolinho/charts/pq-doctor --version 0.65.5 -n pq-doctor-nodes \
  --set mode=daemonset --set push.enabled=true \
  --set push.url=https://control.example/api/v1/reports --set push.tokenSecret.name=pq-doctor-push
```

`kubectl logs` mixes stderr into the output. `merge` passes over pq-doctor's `Contacted:` line, so the files merge as they are.

Instead of `kubectl logs`, the init container can [`push`](push.md) each report to a fleet server. Replace its `args` with `push https://… --config-root /host --asset $(NODE_NAME)`, set `PQ_DOCTOR_TOKEN` from a Secret (`valueFrom.secretKeyRef`), and allow egress to that one URL.

Sources:

- [`hostNetwork` and `dnsPolicy`](https://kubernetes.io/docs/reference/kubernetes-api/core/pod-v1/)
- [DNS for host-network pods](https://kubernetes.io/docs/concepts/services-networking/dns-pod-service/)
- [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- [Pod Security Admission labels](https://kubernetes.io/docs/concepts/security/pod-security-admission/)
- [hostPath](https://kubernetes.io/docs/reference/storage/volume-types/)
- [read-only mounts](https://kubernetes.io/docs/concepts/storage/volumes/)
- [DaemonSet tolerations](https://kubernetes.io/docs/concepts/workloads/controllers/daemonset/)
- [node name from the downward API](https://kubernetes.io/docs/tasks/inject-data-application/environment-variable-expose-pod-information/)

## Without a cloud agent

Anything that runs a command on every machine and copies a file back works the same way: Ansible, Salt, `ssh` in a loop, a cron job writing to a shared directory. Have it run `pq-doctor scan --json --asset … --asset-label … -o <name>.json`, collect the files in one directory, then run `pq-doctor merge` on it. To keep the reports in a server instead of a bucket, use [`pq-doctor push`](push.md).
