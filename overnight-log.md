# Profile 1.1 overnight run log

Started: 2027-01-01T01:54:14Z. Provisional measurements only; frozen snapshot 1.1.7 and latest.json are not edited.

- 2027-01-01T01:54:14Z **Q2** started: 20 products, 126 client-tls rows, workers=6.
- 2027-01-01T01:54:15Z **Q2** product `aws-lc`: 0/1 rows measured; failures: `aws-lc/5.14/client/default/alpine` (pq-doctor/scripts/measure_profile_checks.py", line 892, in <module>     raise SystemExit(main())   File "/Users/marios/Development/pq-doctor/scripts/measure_pro) (1/126 rows in queue).
- 2027-01-01T01:54:19Z **Q2** product `boringssl`: 0/1 rows measured; failures: `boringssl/f24cd3c/client/default/source` (r/scripts/measure_profile_checks.py", line 892, in <module>     raise SystemExit(main())   File "/Users/marios/Development/pq-doctor/scripts/measure_profile_che) (2/126 rows in queue).
- 2027-01-01T01:56:17Z **Q2** started: 20 products, 126 client-tls rows, workers=6.
- 2027-01-01T01:56:17Z **Q2** product `aws-lc`: 1/1 rows measured (1/126 rows in queue).
- 2027-01-01T01:59:21Z **Q2** product `boringssl`: 1/1 rows measured (2/126 rows in queue).
- 2027-01-01T02:00:11Z **Q2** product `bun`: 3/3 rows measured (5/126 rows in queue).
- 2027-01-01T02:03:10Z **Q2** product `curl`: 12/12 rows measured (17/126 rows in queue).
- 2027-01-01T02:05:21Z **Q2** product `dart`: 3/3 rows measured (20/126 rows in queue).
- 2027-01-01T02:06:37Z **Q2** started: 20 products, 126 client-tls rows, workers=6.
- 2027-01-01T02:06:37Z **Q2** product `aws-lc`: 1/1 rows measured (1/126 rows in queue).
- 2027-01-01T02:06:41Z **Q2** product `boringssl`: 1/1 rows measured (2/126 rows in queue).
- 2027-01-01T02:06:45Z **Q2** product `bun`: 3/3 rows measured (5/126 rows in queue).
- 2027-01-01T02:06:49Z **Q2** product `curl`: 12/12 rows measured (17/126 rows in queue).
- 2027-01-01T02:06:52Z **Q2** product `dart`: 3/3 rows measured (20/126 rows in queue).
- 2027-01-01T02:09:25Z **Q2** product `deno`: 7/7 rows measured (27/126 rows in queue).
- 2027-01-01T02:14:29Z **Q2** product `dotnet`: 0/4 rows measured; failures: `dotnet/10/client/default/ubuntu2604` (timeout after 300s); `dotnet/10/client/default/ubuntu2404` (timeout after 300s); `dotnet/8/client/default/debian12` (timeout after 300s); `dotnet/11/client/default/ubuntu2604` (timeout after 300s) (31/126 rows in queue).
- 2027-01-01T02:16:57Z **Q2** product `elixir`: 5/5 rows measured (36/126 rows in queue).
- 2027-01-01T02:20:22Z **Q2** product `erlang`: 4/4 rows measured (40/126 rows in queue).
- 2027-01-01T02:30:27Z **Q2** product `go`: 0/10 rows measured; failures: `go/1.23/client/default/alpine` (timeout after 300s); `go/1.23/client/default/debian` (timeout after 300s); `go/1.24/client/default/alpine` (timeout after 300s); `go/1.24/client/default/debian` (timeout after 300s); `go/1.25/client/default/alpine` (timeout after 300s); `go/1.25/client/default/debian` (timeout after 300s); `go/1.26/client/default/debian` (timeout after 300s); `go/1.27/client/default/debian` (timeout after 300s); `go/1.26/client/default/alpine` (timeout after 300s); `go/1.27/client/default/alpine` (timeout after 300s) (50/126 rows in queue).
- 2027-01-01T02:33:23Z **Q2** product `java`: 5/5 rows measured (55/126 rows in queue).
- 2027-01-01T02:34:15Z **Q2** product `libressl`: 1/1 rows measured (56/126 rows in queue).
- 2027-01-01T02:37:21Z **Q2** product `node`: 5/12 rows measured; failures: `node/23/client/default/debian` (g fs layer 4c4eb3d16508: Pulling fs layer d72f002c9e69: Pulling fs layer 6bef7e99dc3e: Pulling fs layer 280bbe393e78: Waiting 1f4f297e4f69: Waiting b58ee5cb7152); `node/20/client/default/debian` (8f963a2bbd53: Pulling fs layer 444403cccfb4: Waiting 78dea6468cd9: Pulling fs layer 8f963a2bbd53: Waiting 6260d7010302: Pulling fs layer 78dea6468cd9: Waiting 0); `node/20/client/default/alpine` ({proc.stdout}\n{proc.stderr}") RuntimeError: command failed (125): docker run -d --rm --name pq-v2-38010-A6-all_mldsa_65-openssl-27 --network pq-v2-38010 --netw); `node/22/client/default/debian` (raise RuntimeError(f"command failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}") RuntimeError: command failed (125): docker run -d --rm ); `node/22/client/default/alpine` ({proc.stdout}\n{proc.stderr}") RuntimeError: command failed (125): docker run -d --rm --name pq-v2-38011-A6-all_mldsa_65-openssl-25 --network pq-v2-38011 --netw); `node/25/client/default/debian` (fs layer c3c18b8997d4: Waiting 0ae744dd7679: Waiting 1fbcdab72702: Waiting a00f98bed96e: Waiting dd67413db6dd: Waiting c3daebbc198b: Waiting 35c669ec0346: Waiti); `node/26/client/default/debian` (e RuntimeError(f"command failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}") RuntimeError: command failed (1): docker pull docker.io/lib) (68/126 rows in queue).
