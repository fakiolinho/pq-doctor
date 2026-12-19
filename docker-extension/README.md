# Docker Desktop extension

A local Docker Desktop extension for `pq-doctor`: scan this host, audit a Laravel/PHP repository and probe an endpoint from the Docker Desktop sidebar.

It ships the signed `pq-doctor` release binaries as host executables (macOS, Linux and Windows, amd64/arm64). The default UI flow is read-only and offline; `--online` is opt-in in the host scan, and the host binary never receives credentials.

## Build

```sh
docker-extension/scripts/fetch-binaries.sh
# or pin a release: PQ_DOCTOR_VERSION=0.24.0 docker-extension/scripts/fetch-binaries.sh

docker build -t fakiolinho/pq-doctor-extension:0.24.0 docker-extension
docker extension validate docker-extension/metadata.json
docker extension install fakiolinho/pq-doctor-extension:0.24.0
```

Open Docker Desktop → **Extensions → pq-doctor**.

`host/bin/` is generated (gitignored) by `scripts/fetch-binaries.sh`; it downloads the release archives from the matching GitHub release.

## Update

```sh
docker-extension/scripts/fetch-binaries.sh
docker build -t fakiolinho/pq-doctor-extension:0.24.0 docker-extension
docker extension update fakiolinho/pq-doctor-extension:0.24.0
```

## Share

Public Extensions Marketplace submissions are currently paused by Docker. Until they reopen, install locally or share the extension image:

```sh
docker extension share fakiolinho/pq-doctor-extension:0.24.0
```

The extension is part of the pq-doctor repository; the CLI remains MIT and useful without Docker Desktop.
