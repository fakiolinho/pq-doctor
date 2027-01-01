# Shared-state audit — profile 1.1 fast pass

Audit of everything two fast-pass worker threads could potentially touch.  Fixes below are in harness commit `612dd00a7` (and the client-mount isolation in `5884d48c`).

## Host paths

| Path | Shared? | Proof per worker / fix |
|---|---|---|
| `$TMP/pq-profile-v2-*` lab temp dir | No | `tempfile.TemporaryDirectory()` created per `DockerLab`; each worker owns one lab. |
| `<lab tmp>/client-run/` | No | Per-lab; mounted only at `/harness/run` of that worker's client container. Holds host-observed `stdout.txt`/`stderr.txt`. |
| `<lab tmp>/client-tls/` | No | Per-lab staging dir. It is **not mounted** into persistent client containers; files are uploaded with `docker cp` into container-local `/harness/tls` per handshake. Fixes the host-mount race. |
| `<lab tmp>/server-logs/<container>.log` | No | Per-lab directory and per-worker container names; only the owning worker reads its log offsets. |
| `<lab tmp>/proxy/attempts/<attempt_id>.log` | No | Per-worker proxy mount; attempt ids are UUIDs; only that worker's proxy writes and that worker reads/deletes its own attempt log. |
| `PQ_PROFILE_CACHE_DIR/reference_server-<hash>` | Yes (read-only) | Built once during preparation (`prepare_images`) before workers; first-build path guarded by process lock + `fcntl.flock` + atomic `os.replace`. Workers read the completed binary only. |
| `PQ_PROFILE_CACHE_DIR/attempt_proxy-<hash>` | Yes (read-only) | Same guarded atomic build as above; prepared before workers. |
| `PQ_PROFILE_CACHE_DIR/go-keys/<digest>-<name>` | Yes (content-addressed) | Fix: conversion build/rename is now serialized with `_cache_build_guard` (thread lock + `fcntl.flock`) and written via temp file + `os.replace`; readers never see a partial file. |
| `PQ_PROFILE_CACHE_DIR/fast-clients/` | Yes (read-only after prep) | `prebuild_clients` runs in the main thread pool before workers; each slug is `sha256(image digest + client script hash)`, unique per client artifact. Workers mount it read-only at `/pq-cache`. |
| `PQ_PROFILE_CACHE_DIR/calibration/<pid>-<index>-<uuid>` | No | UUID suffix per calibration task; directory removed after calibration. |
| `index/harness/{clients,tls,v2}` in repo | Yes (read-only) | Source/fixture files; harness never writes them. TLS fixtures are copied into each lab's temp dir. |
| `index/results/overlays/profile-1.1/fast-pass/<run_id>/evidence/.../<slug>` | No | Each row is assigned to one worker; its slug directory is written only by that worker. Retry evidence lives in separate `retry-N-evidence` roots. |
| `.../<run_id>/timings/<slug>.json` | No | One file per row, written by the row's worker only. |
| `.../<run_id>/servers/worker-<id>.json`, `labs/worker-<id>/` | No | Indexed by worker id. |
| `.../<run_id>/errors.jsonl` | Yes (append-only) | Appends guarded by `threading.Lock`; each line is a complete JSON object. |
| `.../<run_id>/summary.json`, `resource-summary.json`, `start-limits.json`, `health-gate-report.json`, `controls/` | No (main only) | Written by the main thread / sampler only. |
| Git index/commits | Main only | Batch commits now stage only completed row paths/timings plus run metadata; final commit happens only after health gate and overlay refresh pass. |

## Container names and networks

| Item | Scope / proof |
|---|---|
| Client container `pq-worker<worker_id>-client-<n>` | Worker id is unique (0..workers-1) in the container name; one persistent client per worker lab. Stale cleanup filters `name=pq-worker<id>-`. |
| Proxy container `pq-worker<worker_id>-proxy-1` | Per worker; fixed `--network pq-worker-<worker_id>`. |
| Reference servers `pq-worker<worker_id>-srv-<peer>-<n>` | Per worker and per server config hash cache; names include worker id and per-lab counter. |
| Network `pq-worker-<worker_id>` | Created at `DockerLab` start and removed at close; one per worker. Docker network address-pool test ensures enough isolated networks. |
| Calibration containers `pq-cal-<pid>-<uuid>` | Unique UUID per calibration task; no shared names/network. |
| Control containers `pq-v2-<pid>-...` | Controls run sequentially in the main process before workers; no concurrent workers. |
| Ports | All reference servers/proxy listen on `:8443` inside each worker's own Docker network; **no host ports are published**. Worker networks isolate identical container ports. |

## Environment variables

| Variable | Scope / proof |
|---|---|
| `PQ_HARNESS_COMMIT`, `PQ_PROFILE_CONTROLS_ROOT`, `PQ_PROFILE_AS_OF`, `PQ_PROFILE_CACHE_DIR` | Set before workers and read-only during the pass. |
| `CLIENT_PHASE`, `CLIENT_PERSISTENT`, `CLIENT_COMMAND_OVERRIDES`, `CLIENT_EXTRA_MOUNTS`, timing counters | Python `threading.local()` state; each worker row sets its own limits/command/mounts. |
| `PQ_CLIENT_CERT`, `PQ_CLIENT_KEY`, `SSL_CERT_FILE`, `PQ_INDEX_CA`, etc. | Passed per `docker exec -e ...` invocation, not global container environment; each attempt gets its own values. |
| Proxy `CONFIG_FILE` / `ATTEMPTS_DIR` | Set per proxy container to that worker's container-local config and worker-specific host attempts directory. |

## Temp files and container-local paths

| Path | Scope / proof |
|---|---|
| `PQ_PROFILE_CACHE_DIR/.cache-build.lock` | Shared advisory lock file only; never contains evidence. |
| `pq-go-server-*`, `pq-go-proxy-*`, `pq-go-key-*` temp dirs | UUID/random temp directories per build; cleaned in `finally`. |
| `/tmp/pq-client-phase-*` (non-persistent controls only) | Created inside the owning lab's temp dir, unique per attempt. |
| Container-local `/tmp/pq-proxy/current.json` | Written atomically inside each worker's own proxy container via `docker exec -i`; never shared across workers. |
| Container-local `/harness/tls/*` | Per persistent client container; replaced per handshake via `docker cp`; no host bind mount. |
| `/harness/run/*` | Per-worker bind mount from that lab's unique `client-run` dir. |
| Old `/tmp/pq-hosts` and host `client-tls` mount race | Removed for fast-pass persistent clients: `--add-host subject:<worker proxy IP>` is set at container creation, and TLS files are uploaded container-locally. |

## Committed isolation test

`scripts/test_profile_shared_state.py` runs two worker labs concurrently on the
same row (`node/22/client/default/alpine`, K2/OpenSSL) for **20 rounds**; in
each round the two workers use different certificate fixtures (`mldsa44` and
`mldsa87`, alternating assignment). Each round runs 2 attempts per worker (80
attempts total). Every attempt asserts:

- its own attempt id is in client capture and server log;
- proxy connection marker is present;
- its own fixture leaf DER hex appears in the server's TLS `Certificate` trace;
- the other fixture's leaf DER hex does not appear;
- client stdout contains `kex=reference` and result is `pass`.

Result: **20/20 rounds, 80/80 attempts passed** with only their own fixture.
