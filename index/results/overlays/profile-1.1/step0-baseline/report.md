# Step 0 baseline — old harness timing and cells

15-row sample: Node, Bun, Java, Go (1.27 and 1.23/no-hybrid), .NET 10, Dart 3.12, OpenSSL 3.5, rustls, Python 3.12, PHP 8.4, Ruby 3.4, Perl 5.42, LibreSSL 4.4, wolfSSL 5.9.

Baseline cells are archived under `cells/`; raw client/server captures under `captures/`; per-row phase timing JSON under `timings/`.

## Three largest measured costs

| Rank | Category | Seconds (sum over sample) | Share |
|---:|---|---:|---:|
| 1 | handshake | 7359.6 | 56.5% |
| 2 | server_start | 3966.4 | 30.4% |
| 3 | build_pull | 648.4 | 5.0% |

Instrumented total 13029.1 s. Other categories: controls 501.1 s, server_stop 355.5 s, wait 119.2 s, server_logs 45.7 s, cleanup 17.1 s, setup 16.1 s.

Git on old per-product flow measured separately: overlay refresh 1.544 s, git add 0.034 s, commit 0.153 s, push 2.292 s = ~4.0 s per product (not top three).

## Per-row, per-phase seconds

### `node/22/client/default/alpine`
- Phase R (K2/K3/A5 + C4/C6): process wall total 209.15 s; Phase A (A6/A3): process wall total 247.8 s
  - Phase R v2-R.json: {'handshake': 107.77, 'server_start': 86.51, 'controls': 6.15, 'server_stop': 3.77, 'wait': 2.47, 'server_logs': 0.97, 'cleanup': 0.13, 'setup': 0.09, 'build_pull': 0.08}
  - Phase R p11-R.json: {'handshake': 98.06, 'server_start': 76.69, 'controls': 6.03, 'server_stop': 3.72, 'wait': 2.22, 'server_logs': 0.84, 'cleanup': 0.62, 'setup': 0.24, 'build_pull': 0.1}
  - Phase A v2-A.json: {'handshake': 121.81, 'server_start': 104.43, 'server_stop': 9.03, 'controls': 6.79, 'wait': 2.8, 'server_logs': 1.17, 'setup': 0.31, 'cleanup': 0.22, 'build_pull': 0.03}
  - Phase A p11-A.json: {'handshake': 51.63, 'server_start': 41.98, 'controls': 6.8, 'server_stop': 3.2, 'wait': 0.94, 'server_logs': 0.43, 'setup': 0.4, 'cleanup': 0.22, 'build_pull': 0.03}

### `bun/1.4/client/default/debian`
- Phase R (K2/K3/A5 + C4/C6): process wall total 238.36 s; Phase A (A6/A3): process wall total 259.87 s
  - Phase R v2-R.json: {'handshake': 108.6, 'server_start': 88.93, 'build_pull': 20.42, 'controls': 8.99, 'server_stop': 5.53, 'wait': 3.08, 'server_logs': 1.02, 'cleanup': 0.31, 'setup': 0.29}
  - Phase R p11-R.json: {'handshake': 103.46, 'server_start': 82.99, 'build_pull': 20.45, 'controls': 8.98, 'server_stop': 4.35, 'wait': 2.73, 'server_logs': 0.8, 'cleanup': 0.41, 'setup': 0.28}
  - Phase A v2-A.json: {'handshake': 124.64, 'server_start': 106.93, 'controls': 12.77, 'server_stop': 9.3, 'wait': 2.87, 'server_logs': 1.26, 'cleanup': 0.3, 'setup': 0.22, 'build_pull': 0.07}
  - Phase A p11-A.json: {'handshake': 50.78, 'server_start': 39.59, 'controls': 12.8, 'server_stop': 3.57, 'wait': 0.99, 'server_logs': 0.46, 'cleanup': 0.27, 'setup': 0.22, 'build_pull': 0.09}

### `java/25/client/default/temurin-jdk`
- Phase R (K2/K3/A5 + C4/C6): process wall total 257.51 s; Phase A (A6/A3): process wall total 301.47 s
  - Phase R v2-R.json: {'handshake': 79.25, 'server_start': 45.77, 'build_pull': 32.65, 'controls': 7.63, 'wait': 1.88, 'server_stop': 1.34, 'server_logs': 0.53, 'cleanup': 0.11, 'setup': 0.09}
  - Phase R p11-R.json: {'handshake': 133.32, 'server_start': 74.43, 'build_pull': 32.79, 'controls': 7.52, 'server_stop': 3.97, 'wait': 1.92, 'server_logs': 0.82, 'cleanup': 0.61, 'setup': 0.26}
  - Phase A v2-A.json: {'handshake': 168.13, 'server_start': 107.35, 'controls': 9.92, 'server_stop': 9.54, 'wait': 2.83, 'server_logs': 1.37, 'setup': 0.35, 'cleanup': 0.26, 'build_pull': 0.07}
  - Phase A p11-A.json: {'handshake': 59.81, 'server_start': 32.51, 'controls': 9.94, 'server_stop': 3.43, 'wait': 0.93, 'server_logs': 0.36, 'cleanup': 0.28, 'setup': 0.21, 'build_pull': 0.06}

### `go/1.27/client/default/alpine`
- Phase R (K2/K3/A5 + C4/C6): process wall total 439.18 s; Phase A (A6/A3): process wall total 556.89 s
  - Phase R v2-R.json: {'handshake': 285.64, 'server_start': 95.39, 'build_pull': 36.62, 'controls': 7.98, 'server_stop': 7.76, 'wait': 3.01, 'server_logs': 1.14, 'cleanup': 0.25, 'setup': 0.07}
  - Phase R p11-R.json: {'handshake': 216.44, 'server_start': 54.66, 'build_pull': 36.69, 'controls': 7.96, 'server_stop': 4.01, 'wait': 2.12, 'server_logs': 0.64, 'cleanup': 0.44, 'setup': 0.1}
  - Phase A v2-A.json: {'handshake': 413.73, 'server_start': 120.66, 'server_stop': 9.46, 'controls': 6.49, 'wait': 3.54, 'server_logs': 1.3, 'cleanup': 0.22, 'setup': 0.19, 'build_pull': 0.03}
  - Phase A p11-A.json: {'handshake': 131.35, 'server_start': 37.6, 'controls': 6.48, 'server_stop': 3.89, 'wait': 0.89, 'server_logs': 0.67, 'cleanup': 0.29, 'setup': 0.18, 'build_pull': 0.03}

### `go/1.23/client/default/alpine`
- Phase R (K2/K3/A5 + C4/C6): process wall total 432.58 s; Phase A (A6/A3): process wall total 377.42 s
  - Phase R v2-R.json: {'handshake': 270.34, 'server_start': 124.5, 'build_pull': 16.94, 'server_stop': 8.71, 'controls': 6.91, 'wait': 2.18, 'server_logs': 1.37, 'cleanup': 0.23, 'setup': 0.15}
  - Phase R p11-R.json: {'handshake': 270.06, 'server_start': 104.5, 'build_pull': 16.99, 'server_stop': 7.22, 'controls': 6.79, 'wait': 2.17, 'server_logs': 0.85, 'cleanup': 0.35, 'setup': 0.24}
  - Phase A v2-A.json: {'handshake': 258.29, 'server_start': 94.13, 'server_stop': 9.79, 'controls': 8.53, 'wait': 3.02, 'server_logs': 1.3, 'setup': 0.75, 'cleanup': 0.21, 'build_pull': 0.08}
  - Phase A p11-A.json: {'handshake': 101.04, 'server_start': 40.04, 'controls': 8.51, 'server_stop': 3.26, 'wait': 0.94, 'setup': 0.66, 'server_logs': 0.49, 'cleanup': 0.25, 'build_pull': 0.08}

### `dotnet/10/client/default/ubuntu2604`
- Phase R (K2/K3/A5 + C4/C6): process wall total 655.91 s; Phase A (A6/A3): process wall total 564.36 s
  - Phase R v2-R.json: {'handshake': 273.37, 'build_pull': 143.08, 'server_start': 59.98, 'controls': 12.54, 'server_stop': 4.65, 'wait': 1.18, 'server_logs': 0.63, 'cleanup': 0.2, 'setup': 0.1}
  - Phase R p11-R.json: {'handshake': 396.76, 'build_pull': 143.21, 'server_start': 88.72, 'controls': 12.47, 'server_stop': 8.78, 'wait': 2.16, 'server_logs': 0.8, 'cleanup': 0.43, 'setup': 0.36}
  - Phase A v2-A.json: {'handshake': 459.26, 'server_start': 81.56, 'server_stop': 9.15, 'controls': 8.0, 'wait': 3.03, 'server_logs': 1.1, 'setup': 0.66, 'cleanup': 0.24, 'build_pull': 0.07}
  - Phase A p11-A.json: {'handshake': 173.61, 'server_start': 32.02, 'controls': 7.99, 'server_stop': 3.48, 'wait': 0.95, 'setup': 0.45, 'server_logs': 0.4, 'cleanup': 0.29, 'build_pull': 0.04}

### `dart/3.12/client/default/debian`
- Phase R (K2/K3/A5 + C4/C6): process wall total 474.6 s; Phase A (A6/A3): process wall total 264.57 s
  - Phase R v2-R.json: {'handshake': 235.48, 'server_start': 124.28, 'build_pull': 34.41, 'server_stop': 8.2, 'controls': 6.41, 'wait': 2.47, 'server_logs': 1.03, 'cleanup': 0.4, 'setup': 0.26}
  - Phase R p11-R.json: {'handshake': 310.63, 'server_start': 110.01, 'build_pull': 34.45, 'server_stop': 7.54, 'controls': 6.41, 'wait': 2.01, 'server_logs': 0.9, 'cleanup': 0.45, 'setup': 0.44}
  - Phase A v2-A.json: {'handshake': 134.63, 'server_start': 103.58, 'controls': 10.95, 'server_stop': 9.61, 'wait': 2.75, 'server_logs': 1.05, 'cleanup': 0.43, 'setup': 0.37, 'build_pull': 0.03}
  - Phase A p11-A.json: {'handshake': 40.21, 'server_start': 34.83, 'controls': 10.92, 'server_stop': 3.25, 'wait': 0.84, 'server_logs': 0.36, 'setup': 0.33, 'cleanup': 0.2, 'build_pull': 0.03}

### `openssl/3.5/client/default/alpine`
- Phase R (K2/K3/A5 + C4/C6): process wall total 195.12 s; Phase A (A6/A3): process wall total 238.23 s
  - Phase R v2-R.json: {'server_start': 88.47, 'handshake': 83.26, 'controls': 11.96, 'server_stop': 6.92, 'wait': 2.18, 'server_logs': 0.87, 'cleanup': 0.19, 'setup': 0.18, 'build_pull': 0.02}
  - Phase R p11-R.json: {'server_start': 78.57, 'handshake': 75.25, 'controls': 11.97, 'server_stop': 6.28, 'wait': 1.95, 'server_logs': 0.73, 'cleanup': 0.55, 'setup': 0.44, 'build_pull': 0.09}
  - Phase A v2-A.json: {'handshake': 122.53, 'server_start': 93.19, 'server_stop': 9.82, 'controls': 6.59, 'wait': 2.89, 'server_logs': 1.26, 'setup': 0.39, 'cleanup': 0.22, 'build_pull': 0.03}
  - Phase A p11-A.json: {'handshake': 50.91, 'server_start': 33.14, 'controls': 6.54, 'server_stop': 3.83, 'wait': 1.01, 'setup': 0.46, 'server_logs': 0.32, 'cleanup': 0.22, 'build_pull': 0.03}

### `rust/0.23/client/default/rustls-test`
- Phase R (K2/K3/A5 + C4/C6): process wall total 155.95 s; Phase A (A6/A3): process wall total 209.44 s
  - Phase R v2-R.json: {'handshake': 48.9, 'server_start': 32.0, 'controls': 7.89, 'server_stop': 3.65, 'build_pull': 3.45, 'wait': 1.24, 'server_logs': 0.44, 'cleanup': 0.22, 'setup': 0.2}
  - Phase R p11-R.json: {'handshake': 79.26, 'server_start': 54.5, 'controls': 7.91, 'server_stop': 5.64, 'build_pull': 3.48, 'wait': 1.94, 'server_logs': 0.74, 'cleanup': 0.43, 'setup': 0.37}
  - Phase A v2-A.json: {'handshake': 108.38, 'server_start': 79.46, 'server_stop': 8.64, 'controls': 7.57, 'wait': 2.72, 'server_logs': 1.02, 'cleanup': 0.22, 'setup': 0.22, 'build_pull': 0.03}
  - Phase A p11-A.json: {'handshake': 37.14, 'server_start': 24.74, 'controls': 7.58, 'server_stop': 3.44, 'wait': 0.92, 'server_logs': 0.31, 'setup': 0.23, 'cleanup': 0.22, 'build_pull': 0.03}

### `python/3.12/client/default/alpine`
- Phase R (K2/K3/A5 + C4/C6): process wall total 163.94 s; Phase A (A6/A3): process wall total 213.05 s
  - Phase R v2-R.json: {'handshake': 79.5, 'server_start': 61.05, 'controls': 7.32, 'server_stop': 6.43, 'build_pull': 5.16, 'wait': 2.03, 'server_logs': 0.9, 'cleanup': 0.26, 'setup': 0.2}
  - Phase R p11-R.json: {'handshake': 74.39, 'server_start': 56.27, 'controls': 7.08, 'server_stop': 6.01, 'build_pull': 5.2, 'wait': 1.89, 'server_logs': 0.77, 'setup': 0.49, 'cleanup': 0.42}
  - Phase A v2-A.json: {'handshake': 103.53, 'server_start': 84.77, 'controls': 9.99, 'server_stop': 8.8, 'wait': 2.81, 'server_logs': 1.21, 'setup': 0.34, 'cleanup': 0.25, 'build_pull': 0.04}
  - Phase A p11-A.json: {'handshake': 35.59, 'server_start': 28.2, 'controls': 10.08, 'server_stop': 3.17, 'wait': 0.98, 'server_logs': 0.32, 'cleanup': 0.29, 'setup': 0.28, 'build_pull': 0.06}

### `php/8.4/client/default/alpine`
- Phase R (K2/K3/A5 + C4/C6): process wall total 166.35 s; Phase A (A6/A3): process wall total 204.87 s
  - Phase R v2-R.json: {'handshake': 69.83, 'server_start': 64.67, 'build_pull': 11.3, 'controls': 9.58, 'server_stop': 6.46, 'wait': 2.13, 'server_logs': 0.95, 'cleanup': 0.23, 'setup': 0.21}
  - Phase R p11-R.json: {'handshake': 64.34, 'server_start': 57.78, 'build_pull': 11.36, 'controls': 9.58, 'server_stop': 5.99, 'wait': 2.01, 'server_logs': 0.83, 'cleanup': 0.41, 'setup': 0.28}
  - Phase A v2-A.json: {'handshake': 103.61, 'server_start': 80.2, 'server_stop': 8.64, 'controls': 7.1, 'wait': 2.85, 'server_logs': 0.88, 'cleanup': 0.24, 'setup': 0.2, 'build_pull': 0.03}
  - Phase A p11-A.json: {'handshake': 35.13, 'server_start': 27.91, 'controls': 7.13, 'server_stop': 3.13, 'wait': 0.91, 'cleanup': 0.29, 'server_logs': 0.28, 'setup': 0.19, 'build_pull': 0.03}

### `ruby/3.4/client/default/alpine`
- Phase R (K2/K3/A5 + C4/C6): process wall total 161.23 s; Phase A (A6/A3): process wall total 188.08 s
  - Phase R v2-R.json: {'handshake': 72.09, 'server_start': 61.25, 'build_pull': 9.03, 'controls': 8.67, 'server_stop': 6.04, 'wait': 2.02, 'server_logs': 0.75, 'cleanup': 0.19, 'setup': 0.18}
  - Phase R p11-R.json: {'handshake': 65.84, 'server_start': 60.51, 'build_pull': 9.07, 'controls': 8.69, 'server_stop': 5.63, 'wait': 1.72, 'server_logs': 0.73, 'cleanup': 0.41, 'setup': 0.18}
  - Phase A v2-A.json: {'handshake': 92.78, 'server_start': 73.44, 'server_stop': 8.41, 'controls': 8.18, 'wait': 2.81, 'server_logs': 0.88, 'setup': 0.24, 'cleanup': 0.22, 'build_pull': 0.04}
  - Phase A p11-A.json: {'handshake': 32.08, 'server_start': 25.06, 'controls': 8.21, 'server_stop': 2.88, 'wait': 1.05, 'server_logs': 0.31, 'setup': 0.24, 'cleanup': 0.11, 'build_pull': 0.04}

### `perl/5.42/client/default/debian-trixie`
- Phase R (K2/K3/A5 + C4/C6): process wall total 150.86 s; Phase A (A6/A3): process wall total 184.15 s
  - Phase R v2-R.json: {'handshake': 67.44, 'server_start': 60.56, 'controls': 7.33, 'build_pull': 5.86, 'server_stop': 5.62, 'wait': 1.96, 'server_logs': 0.69, 'cleanup': 0.2, 'setup': 0.19}
  - Phase R p11-R.json: {'handshake': 64.83, 'server_start': 54.84, 'controls': 7.48, 'build_pull': 5.89, 'server_stop': 5.03, 'wait': 1.84, 'server_logs': 0.66, 'cleanup': 0.42, 'setup': 0.34}
  - Phase A v2-A.json: {'handshake': 91.33, 'server_start': 71.93, 'controls': 8.09, 'server_stop': 7.8, 'wait': 2.66, 'server_logs': 0.84, 'cleanup': 0.21, 'setup': 0.16, 'build_pull': 0.04}
  - Phase A p11-A.json: {'handshake': 34.09, 'server_start': 26.8, 'controls': 8.1, 'server_stop': 2.55, 'wait': 0.89, 'server_logs': 0.3, 'cleanup': 0.21, 'setup': 0.18, 'build_pull': 0.04}

### `libressl/4.4/client/default/alpine`
- Phase R (K2/K3/A5 + C4/C6): process wall total 143.14 s; Phase A (A6/A3): process wall total 175.64 s
  - Phase R v2-R.json: {'handshake': 69.3, 'server_start': 52.45, 'controls': 8.29, 'server_stop': 6.07, 'build_pull': 3.14, 'wait': 2.09, 'server_logs': 0.63, 'setup': 0.13, 'cleanup': 0.11}
  - Phase R p11-R.json: {'handshake': 65.04, 'server_start': 49.43, 'controls': 8.35, 'server_stop': 5.88, 'build_pull': 3.16, 'wait': 1.9, 'server_logs': 0.65, 'cleanup': 0.45, 'setup': 0.27}
  - Phase A v2-A.json: {'handshake': 85.98, 'server_start': 70.25, 'server_stop': 7.41, 'controls': 7.09, 'wait': 2.65, 'server_logs': 0.84, 'setup': 0.19, 'cleanup': 0.13, 'build_pull': 0.03}
  - Phase A p11-A.json: {'handshake': 31.91, 'server_start': 25.32, 'controls': 7.11, 'server_stop': 3.22, 'wait': 0.89, 'server_logs': 0.28, 'cleanup': 0.21, 'setup': 0.2, 'build_pull': 0.03}

### `wolfssl/5.9/client/default/alpine`
- Phase R (K2/K3/A5 + C4/C6): process wall total 142.12 s; Phase A (A6/A3): process wall total 164.01 s
  - Phase R v2-R.json: {'handshake': 66.81, 'server_start': 56.35, 'controls': 7.43, 'server_stop': 6.74, 'wait': 1.97, 'build_pull': 0.96, 'server_logs': 0.62, 'cleanup': 0.22, 'setup': 0.21}
  - Phase R p11-R.json: {'handshake': 61.78, 'server_start': 51.96, 'controls': 7.49, 'server_stop': 6.25, 'wait': 1.91, 'build_pull': 1.01, 'server_logs': 0.55, 'cleanup': 0.45, 'setup': 0.33}
  - Phase A v2-A.json: {'handshake': 80.75, 'server_start': 64.47, 'controls': 7.51, 'server_stop': 6.73, 'wait': 2.58, 'server_logs': 0.82, 'cleanup': 0.1, 'setup': 0.06, 'build_pull': 0.03}
  - Phase A p11-A.json: {'handshake': 27.92, 'server_start': 22.29, 'controls': 7.53, 'server_stop': 2.87, 'wait': 0.84, 'server_logs': 0.26, 'cleanup': 0.2, 'setup': 0.07, 'build_pull': 0.04}

## Capture recovery note

All 15 rows have old-harness captures archived under `captures/`. Three rows (`node/22/client/default/alpine`, `go/1.23/client/default/alpine`, `openssl/3.5/client/default/alpine`) had their working evidence overwritten by the smoke run and were re-captured with the old harness at commit `6838097a` in an isolated worktree; their baseline cells remain the archived Step 0 cells.
