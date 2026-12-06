# JSON output

Every command except `logs` prints the same shape with `--json` (or `--format json`, the same thing; add `-o report.json` to write it to a file). `logs --json` has [its own shape](#logs-json):

```json
{
  "tool": "pq-doctor",
  "version": "0.10.0",
  "generated_at_unix": 1796489003,
  "scope": "probe",
  "coverage": { "pq": 0, "partial": 0, "not_pq": 1, "unknown": 0, "total": 1, "percent": 0 },
  "findings": [
    {
      "layer": "tls github.com:443",
      "status": "not_pq",
      "detail": "TLS 1.3, only classical (X25519): server refused every PQ group (handshake_failure); auth ECDSA_NISTP256_SHA256 (classical)",
      "check": "tls",
      "fix": {
        "summary": "This TLS endpoint only negotiates classical key exchange.",
        "steps": [
          { "text": "The server's TLS stack decides. Upgrade it to one that offers ML-KEM: ..." },
          { "text": "If it's nginx, make sure the groups include a PQ hybrid:", "code": "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;" }
        ],
        "verify": "pq-doctor probe github.com:443"
      }
    }
  ]
}
```

| Field | Type | Meaning |
|---|---|---|
| `tool` | string | Always `pq-doctor` |
| `version` | string | pq-doctor version |
| `generated_at_unix` | integer | When the report was made (Unix seconds) |
| `scope` | string | The command that made the report: `host` (`scan`), `probe`, `docker`, `k8s`, `pcap`, `app` or `heal`. `logs` appears only in `--cbom` output. |
| `coverage` | object | How much of what was judged is post-quantum: `pq`, `partial`, `not_pq` and `unknown` row counts, their `total` (info rows are left out), and `percent`, `pq` out of `total` as an integer rounded down (99.6 is 99). `percent` is `null` when `total` is 0 (nothing to judge). A count, not a weighted score: see [Why coverage and not a score](../concepts/how-it-works.md#why-coverage-and-not-a-score) |
| `findings[].layer` | string | Row label, e.g. `nginx config`, `svc shop/db:5432` |
| `findings[].status` | string | `pq`, `partial`, `not_pq`, `unknown` or `info` (a note, not a verdict, including local-only services; never fails `--strict`) |
| `findings[].detail` | string | What was seen |
| `findings[].check` | string | Which check made the row. Host audit (`scan`): `system-openssl`, `homebrew-openssl`, `crypto-policy`, `https-local`, `nginx`, `apache`, `ssh-server`, `ssh-client`, `outbound-curl`, `outbound-httpie`, `outbound-wget`, `outbound-brew`, `outbound-php`, `outbound-ruby`, `outbound-node`, `outbound-python`, `java`, `cloudflared`, `tailscale`, `postgres`, `mysql`, `mssql`, `cockroachdb`, `nats`, `redis`, `smtp`, `services`, `asterisk-sip`, `asterisk-media`, `freeswitch-sip`, `freeswitch-media`, `kamailio-sip`, `inside-outside`, and `maybe-tls:<service>` for Oracle TCPS, Kafka, RabbitMQ, etcd and Vault. Developer machines: `versions-node`, `versions-python`, `versions-ruby`, `versions-php`, `versions-java`, `go-cli`, `browser`, `macos-tls`, `vpn`, `ssh-keys`, `docker-hint`. Windows: `schannel`, `rdp`. `probe` and `k8s`: `tls`, `ssh`, `postgres`, `mysql`, `mssql`, `cockroachdb`, `yugabytedb`, `nats`, `redis`, `smtp`, `rdp`, `ingress`, and `maybe-tls:<service>` for services that may run without TLS (`maybe-tls:oracle`, `maybe-tls:kafka`, `maybe-tls:mongodb`, ...). `docker`: `docker`, plus the host-audit checks of each container. `pcap`: `pcap`. `app`: `app`. The [findings glossary](findings.md) explains each one. |
| `findings[].section` | string, optional | `scan` reports only: the part of the host audit the row is shown in. `machine` (This machine), `outbound`, `services` (Databases and services), `developer-tools`, `outside` (`--domain` rows) or `other`. Findings stay in scan order; the table sorts each section red first. |
| `findings[].fix` | object, optional | Present when the row needs fixing |
| `findings[].items` | array, optional | What a summary row is made of (each installed version, each container, each listening process, each captured connection): `name`, `status` (optional), `detail`. `-v` shows them in the table. |
| `findings[].evidence` | object, optional | What the handshake showed: `protocol` (`tls`/`ssh`), `endpoint`, `version`, `key_exchange`, `pq_key_exchange`, `signature`, `cert`, `ssh_kex`, `ssh_host_keys` |
| `evidence.cert` | object, optional | `subject`, `issuer`, `key_algorithm`, `key_size`, `curve`, `signature_algorithm`, `not_before_unix`, `not_after_unix`, `sha256`, `pq` |
| `fix.summary` | string | Why it matters |
| `fix.steps[]` | array | `text`, and optionally `code` (commands or config) |
| `fix.verify` | string, optional | Command that confirms the fix |

`heal --json` adds one field, `actions`: the plan as `heal` prints it, ranked and grouped.

```json
"actions": [
  {
    "number": 1,
    "priority": "first",
    "title": "Upgrade Ubuntu 24.04 to 26.04 LTS",
    "fixes": ["System OpenSSL", "HTTPS on this box (:443)", "nginx config", "curl outbound", "PHP outbound (curl ext)"],
    "steps": [{ "text": "Upgrade Ubuntu 24.04 to 26.04 LTS. ...", "code": "sudo do-release-upgrade" }],
    "verify": "openssl version   # 3.5.0 or newer\nsudo pq-doctor scan",
    "sudo": true
  }
]
```

| Field | Type | Meaning |
|---|---|---|
| `actions[].number` | integer | Its number in the plan, from 1 (the order to work in) |
| `actions[].priority` | string | `first`, `then` or `optional` ([how it's ranked](../guides/heal.md#how-the-plan-is-ordered-and-grouped)) |
| `actions[].title` | string | One line: what to do |
| `actions[].fixes` | array | The `layer` of each row this action fixes; every row with a `fix` is in exactly one action |
| `actions[].steps[]` | array | Every step of those rows, each once: `text`, and optionally `code` |
| `actions[].verify` | string, optional | One check for the whole action |
| `actions[].sudo` | boolean | Some command runs with `sudo` |

`heal --from` accepts any report in this shape, including ones from older versions without `check` or `fix`, and `heal --json` output itself.

## `logs --json`

```json
{
  "lines": 182330,
  "with_group": 182330,
  "pq": 166656,
  "groups": { "P-256": 2114, "X25519": 13560, "X25519MLKEM768": 166656 },
  "coverage": { "pq": 166656, "partial": 0, "not_pq": 15674, "unknown": 0, "total": 182330, "percent": 91 }
}
```

`coverage` here counts connections, not rows: `pq` out of `with_group`, rounded down, `null` when no line had a group.

Field names and status values are stable within a minor version. Changes are listed in the [changelog](https://github.com/fakiolinho/pq-doctor/blob/main/CHANGELOG.md).
