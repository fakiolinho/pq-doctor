# Docker Desktop extension

A local Docker Desktop extension for `pq-doctor`: scan this host, audit a source repository (all supported stacks) and probe an endpoint from the Docker Desktop sidebar.

It ships the signed `pq-doctor` release binaries as host executables (macOS, Linux and Windows, amd64/arm64). The default UI flow is read-only and offline; `--online` is opt-in in the host scan, and the host binary never receives credentials.

## Install

The extension image is published on Docker Hub. Docker Desktop blocks unlisted extensions when **Settings → Extensions → Allow only extensions distributed through the Docker Marketplace** is enabled; turn that off to install the preview.

```sh
docker extension install fakiolinho/pq-doctor-extension:0.49.0
```

Share link: <https://open.docker.com/extensions/marketplace?extensionId=fakiolinho/pq-doctor-extension&tag=0.49.0>

Open Docker Desktop → **Extensions → pq-doctor**.

## Build

```sh
docker-extension/scripts/fetch-binaries.sh
# or pin a release: PQ_DOCTOR_VERSION=0.49.0 docker-extension/scripts/fetch-binaries.sh

docker build -t fakiolinho/pq-doctor-extension:0.49.0 docker-extension
docker extension validate docker-extension/metadata.json
docker extension install fakiolinho/pq-doctor-extension:0.49.0
```

`host/bin/` is generated (gitignored) by `scripts/fetch-binaries.sh`; it downloads the release archives from the matching GitHub release.

## Update

```sh
docker-extension/scripts/fetch-binaries.sh
docker build -t fakiolinho/pq-doctor-extension:0.49.0 docker-extension
docker extension update fakiolinho/pq-doctor-extension:0.49.0
```

## Publish and share

Public Extensions Marketplace submissions are currently paused by Docker. Until they reopen, publish the multi-arch image and generate a share link:

```sh
docker buildx build --push --platform=linux/amd64,linux/arm64 \
  -t fakiolinho/pq-doctor-extension:0.49.0 docker-extension
docker extension share fakiolinho/pq-doctor-extension:0.49.0
```

The extension is part of the pq-doctor repository; the CLI remains MIT and useful without Docker Desktop.
