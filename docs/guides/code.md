# Check source code (Laravel/PHP)

`pq-doctor code` audits a repository's source code for post-quantum gaps that live in the code rather than on a running host. The first supported stack is **Laravel / PHP**.

It is read-only and offline: it reads PHP, `composer.json`/`composer.lock` and OpenSSL config files, never runs PHP, changes nothing, and contacts no network. Files under `vendor/`, `node_modules/`, `storage/`, build output and `tests/` are skipped; `.env` files are never read.

```bash
pq-doctor code .                  # table
pq-doctor code . --fix            # with fix steps
pq-doctor code . --diff           # unified diff of safe fixes (does not write)
pq-doctor code . --write          # apply safe fixes, then re-scan
pq-doctor code . --json          # report (scope: code)
pq-doctor code . --format sarif  # for code scanning, with real file/line locations
pq-doctor code . --strict        # CI gate: exit 2 on a code-level blocker
```

`code` walks up from the path to the repository root (`composer.json` or `.git`), so it works from a subdirectory such as `app/Http`.

### Safe fixes

`--diff` prints a unified diff and `--write` applies the mechanical ones after checking the line still matches the scan:

- `config/database.php`: change the PostgreSQL `sslmode` default from `disable` / `allow` / `prefer` to `verify-full`.
- `openssl*.cnf`: put `X25519MLKEM768` first in a `Groups` or `Curves` line that omits ML-KEM.

PHP protocol pins and runtime upgrades are left as printed fix steps; they need human judgment. `--write` changes only files under the scanned repository, never `.env`, and refuses if a line changed since the scan. `--diff` cannot be combined with `--json` or `--cbom`.

In GitHub Actions:

```yaml
      - uses: fakiolinho/pq-doctor@v0.23.0
        with:
          command: code
          args: . --strict --format sarif -o pq-code.sarif
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: pq-code.sarif
          category: pq-doctor-code
```

`PATH` defaults to `.`; pass a repository directory to scan elsewhere. `--asset <name>` names the report, e.g. `pq-doctor code ~/src/control-plane --asset control-plane`.

## What it checks

| Check | Status | What it looks at |
|---|---|---|
| `code-pq-crypto` | info | Post-quantum crypto use in code: `ML-DSA-65` signing/verification (`mldsa65_sign`, `mldsa65_verify`, `mldsa65_seed_keypair`) and ML-KEM calls, plus `paragonie/pqcrypto_compat` in Composer. This is a note, not a key-exchange verdict. |
| `code-php-tls` | not PQ ready | Hard-coded PHP TLS pins that prevent TLS 1.3 or hybrid ML-KEM: `STREAM_CRYPTO_METHOD_TLSv1_2_*` / TLS 1.1 / 1.0 / SSLv3, `CURLOPT_SSLVERSION` pinned below TLS 1.3, or `CURLOPT_SSL_EC_CURVES` without `X25519MLKEM768`. |
| `code-openssl-conf` | not PQ ready | An `openssl*.cnf` in the source tree whose `Groups`/`Curves` override leaves ML-KEM out. |
| `code-laravel-db` | unknown / not PQ ready | Laravel's PostgreSQL `sslmode` in `config/database.php`. `disable` is not PQ ready (plaintext); `prefer`/`allow` is unknown because it permits plaintext fallback; `require`/`verify-*` is unknown until the real endpoint is probed. |
| `code-php-runtime` | unknown | PHP/Laravel version constraints and outbound HTTP call sites (`Http::`, Guzzle, `curl_init`). PHP's OpenSSL decides outbound HTTPS, mail and database TLS, so source code alone cannot prove ML-KEM; upgrade the runtime (OpenSSL 3.5+) and confirm with `pq-doctor scan` or `pq-doctor probe`. |

## Laravel example

```text
pq-doctor · code · 3 layers checked

  i Post-quantum crypto use           info          Uses ML-DSA-65 in 10 PHP location(s) via
                                                    paragonie/pqcrypto_compat v0.4.0. ...
  ? Database TLS config (PostgreSQL)  unknown       PostgreSQL sslmode defaults to prefer ...
  ? PHP runtime TLS                   unknown       Laravel v13.46.0 (PHP ^8.3); 12 outbound
                                                    HTTP call site(s) use Laravel Http::/Guzzle/curl ...

  2 unknown · 1 info · 0 of 2 layers PQ ready (0%)
```

A code report is **source evidence**: it finds pins, defaults and dependencies, not what a running server negotiates. Pair it with `pq-doctor scan` in the runtime/container and `pq-doctor probe` against the real endpoints.

## What it does not do

- It does not execute PHP, load Composer autoloaders, or read `.env` secrets.
- It does not inspect vendor code or generated caches; upgrade/scan the runtime for those.
- It does not cover Laravel's application-level encryption choices such as `config/app.php` `cipher` (symmetric encryption is a different migration from key exchange).
- It does not yet support other frameworks or languages; more parsers can be added behind the same `code` command.
