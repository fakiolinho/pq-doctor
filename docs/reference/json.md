# JSON output

Every command except `logs` prints the same shape with `--json`:

```json
{
  "tool": "pq-doctor",
  "version": "0.6.0",
  "generated_at_unix": 1796489003,
  "scope": "probe",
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
| `scope` | string | `host`, `probe`, `docker`, `k8s`, `logs` or `heal` |
| `findings[].layer` | string | Row label, e.g. `nginx config`, `svc shop/db:5432` |
| `findings[].status` | string | `pq`, `partial`, `not_pq`, `unknown` or `info` (a note, not a verdict) |
| `findings[].detail` | string | What was seen |
| `findings[].check` | string | Which check made the row: `system-openssl`, `https-local`, `nginx`, `ssh-server`, `ssh-client`, `outbound-curl`, `outbound-php`, `outbound-ruby`, `outbound-node`, `outbound-python`, `java`, `cloudflared`, `tailscale`, `postgres`, `mysql`, `redis`, `smtp`, `tls`, `ssh`, `ingress`, `maybe-tls:<service>`, `docker`, `asterisk-sip`, `asterisk-media`, `freeswitch-sip`, `freeswitch-media`, `kamailio-sip`, `crypto-policy`, `homebrew-openssl`, `versions-node`, `versions-python`, `versions-ruby`, `versions-php`, `go-cli`, `browser`, `macos-tls`, `vpn`, `ssh-keys`, `docker-hint`, `inside-outside`, `schannel`, `rdp`. The [findings glossary](findings.md) explains each one. |
| `findings[].fix` | object, optional | Present when the row needs fixing |
| `findings[].items` | array, optional | What a summary row is made of (each installed version, each container): `name`, `status` (optional), `detail`. `-v` shows them in the table. |
| `findings[].evidence` | object, optional | What the handshake showed: `protocol` (`tls`/`ssh`), `endpoint`, `version`, `key_exchange`, `pq_key_exchange`, `signature`, `cert`, `ssh_kex`, `ssh_host_keys` |
| `evidence.cert` | object, optional | `subject`, `issuer`, `key_algorithm`, `key_size`, `curve`, `signature_algorithm`, `not_before_unix`, `not_after_unix`, `sha256`, `pq` |
| `fix.summary` | string | Why it matters |
| `fix.steps[]` | array | `text`, and optionally `code` (commands or config) |
| `fix.verify` | string, optional | Command that confirms the fix |

`heal --from` accepts any report in this shape, including ones from older versions without `check` or `fix`.

## `logs --json`

```json
{
  "lines": 182330,
  "with_group": 182330,
  "pq": 166656,
  "groups": { "P-256": 2114, "X25519": 13560, "X25519MLKEM768": 166656 }
}
```

Field names and status values are stable within a minor version. Changes are listed in the [changelog](https://github.com/fakiolinho/pq-doctor/blob/main/CHANGELOG.md).
