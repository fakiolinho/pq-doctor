#!/bin/sh
# pq-doctor fleet scan with Azure Run Command: install a pinned pq-doctor
# release (checked against SHA256SUMS), run `pq-doctor scan --json` on this
# VM and upload the report to Blob Storage with the VM's managed identity.
# Needs curl, tar, sha256sum and the Azure CLI on the VM. See
# docs/guides/fleet.md.
#
#   az vm run-command invoke -g RG -n VM --command-id RunShellScript \
#       --scripts @deploy/azure/pq-doctor-run-command.sh \
#       --parameters 0.18.0 STORAGE_ACCOUNT CONTAINER
#
# Run Command passes the parameters as $1 $2 $3. Tested: no (example).
set -eu
VERSION=${1:?version}
ACCOUNT=${2:?storage account}
CONTAINER=${3:?container}
case "$VERSION$ACCOUNT$CONTAINER" in *[!A-Za-z0-9.-]*)
    echo "unexpected characters in the parameters" >&2
    exit 1
    ;;
esac
# Subscription, resource group, region and VM name from the Instance Metadata Service.
imds() {
    curl -fsS -H Metadata:true --noproxy '*' \
        "http://169.254.169.254/metadata/instance/compute/$1?api-version=2021-02-01&format=text"
}
SUB=$(imds subscriptionId)
RG=$(imds resourceGroupName)
LOCATION=$(imds location)
NAME=$(imds name)
case "$(uname -m)" in
x86_64 | amd64) ARCH=x86_64 ;;
aarch64 | arm64) ARCH=aarch64 ;;
*) exit 1 ;;
esac
FILE="pq-doctor-$ARCH-unknown-linux-musl.tar.gz"
BASE="https://github.com/fakiolinho/pq-doctor/releases/download/v$VERSION"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
curl -fsSL --proto '=https' -o "$WORK/$FILE" "$BASE/$FILE"
curl -fsSL --proto '=https' -o "$WORK/SHA256SUMS" "$BASE/SHA256SUMS"
(cd "$WORK" && grep " $FILE\$" SHA256SUMS | sha256sum -c -)
tar -xzf "$WORK/$FILE" -C "$WORK"
"$WORK/pq-doctor" scan --json --asset "$NAME" \
    --asset-label "subscription=$SUB" --asset-label "resource-group=$RG" \
    --asset-label "location=$LOCATION" -o "$WORK/report.json"
# Run Command returns only the last 4,096 bytes of output: the report goes to
# Blob Storage instead, signed in as the VM's managed identity.
export AZURE_CONFIG_DIR="$WORK/az"
az login --identity --output none
BLOB="pq-doctor/$SUB/$RG/$NAME-$(date -u +%Y%m%dT%H%M%SZ).json"
az storage blob upload --auth-mode login --account-name "$ACCOUNT" \
    --container-name "$CONTAINER" --name "$BLOB" --file "$WORK/report.json" --output none
echo "uploaded $BLOB"
