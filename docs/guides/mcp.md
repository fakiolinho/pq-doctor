# MCP server for AI agents

There are two Model Context Protocol (MCP) ways to use the index and pq-doctor:

## Hosted remote MCP: Post-Quantum Index

`https://postquantumindex.org/mcp` is a stateless **Streamable HTTP** MCP
endpoint (JSON-RPC 2.0, no API key, read-only, CORS enabled). It serves the
published Post-Quantum Index dataset directly, so an assistant can query
measured verdicts without installing anything.

```json
{
  "mcpServers": {
    "postquantum-index": {
      "type": "http",
      "url": "https://postquantumindex.org/mcp"
    }
  }
}
```

| Tool | What it does |
|---|---|
| `pq_index_search` | Search products and versions by name, category, verdict, key exchange or configuration; returns compact matching products/versions with evidence URLs |
| `pq_index_lookup` | Look up a product and optional version line; returns the verdict, key exchange, variant states, every measured case with evidence and signed receipt links, and related verified reports |
| `pq_index_catalog` | Return the full catalog: every product with latest verdict and version lines, verified report metadata, dataset counts and machine-readable endpoints; optional `category` filter |
| `pq_index_reports` | List verified reports, or return one report with its Markdown body and metadata when `slug` is given |

Machine-readable metadata is at [postquantumindex.org/mcp.json](https://postquantumindex.org/mcp.json);
the same catalog is available as JSON at [data/v1/index.json](https://postquantumindex.org/data/v1/index.json)
and [data/reports.json](https://postquantumindex.org/data/reports.json).

## Local stdio MCP: pq-doctor

`pq-doctor mcp` runs a small **stdio Model Context Protocol (MCP)** server.
It lets an AI assistant audit code, a workstation or named endpoints, query
the public Post-Quantum Index and verify signed evidence packs, without giving
the assistant a shell.

```bash
pq-doctor mcp
```

The server speaks newline-delimited JSON-RPC 2.0 on stdin/stdout. It is
read-only and does not print a banner or logs to stdout. Each tool call runs
the same `pq-doctor` binary with `--json` and no child stdin, so the normal
network gate, air-gap policy, limits, redaction and report formats apply.

## Local and remote tools

| Tool | What it does |
|---|---|
| `pq_doctor_info` | Version, docs, scope and the tool list. Read-only, no process is started |
| `pq_doctor_scan` | Audit this machine from the inside (`scan`). Offline unless `online: true`; optional `profile`, `asset`, `verbose`, `redact` |
| `pq_doctor_probe` | Probe explicitly named targets (`probe`). Contacts only the `targets` in the call; optional `timeout`, `profile`, `asset`, `redact` |
| `pq_doctor_code` | Audit source code and deployment/IaC configs (`code`). Read-only; never applies `--write` |
| `pq_doctor_keys` | Inventory certificate and SSH public-key files (`keys`), grading key/signature algorithms. Read-only; optional `paths`, `redact` |
| `pq_doctor_signatures` | Grade live TLS certificate/handshake signatures and SSH host-key algorithms (`signatures`). Contacts only the `targets` in the call; optional `sni`, `timeout`, `asset`, `redact` |
| `pq_doctor_index` | Query the public Post-Quantum Index for a product and optional version line; returns the same JSON as `pq-doctor index --json` with evidence and signed receipt links. Optional `source` URL or local file |
| `pq_doctor_verify` | Verify a signed evidence or attestation pack offline (`verify --json`). Optional `key`, `assessor_key`, `transparency`, `transparency_key`, `policy`, and opt-in `live: true` network re-check |
| `pq_doctor_verify_report` | Verify a signed `--json` report (`verify-report --json`) and optional signer `key` |

Tool results are MCP text content containing the JSON document produced by the
matching CLI command. A `verified: false` verdict from `verify` or
`verify-report` is a **normal** result (`isError: false`): check the JSON's
`verified` and `problems` fields. A usage error, unreadable file or crash is a
tool error (`isError: true`).

## Configure a client

Add a **stdio** MCP server with the command `pq-doctor` and argument `mcp`.
For example, in a generic MCP client JSON configuration:

```json
{
  "mcpServers": {
    "pq-doctor": {
      "command": "pq-doctor",
      "args": ["mcp"]
    }
  }
}
```

No API key or OAuth is needed. The server exposes no write tools and never
requests signing keys.

For a server configured as an AI tool (Claude, Cursor, Codex, VS Code,
OpenCode, etc.), use that client's normal MCP configuration form:

- **Command:** `pq-doctor` (or the full path to the binary)
- **Arguments:** `mcp`
- **Transport:** stdio
- **Environment:** optional `PQ_DOCTOR_NETWORK=off` to force air-gapped mode for every tool call

## Example prompts

```text
Audit this machine for post-quantum readiness and tell me what to fix first.
Audit the repository in ./app for TLS pins and database TLS gaps.
Verify ./acme-attestation.zip against policy.json and tell me every problem.
Probe https://api.example.com:443 and ssh://git.example.com for ML-KEM support.
Grade the live certificate and SSH host-key signatures on those endpoints, and tell me what is still classical.
Look up nginx 1.31 in the Post-Quantum Index and show the evidence and signed receipt links.
Search the index for Java versions that negotiate X25519MLKEM768.
```

## Scope

`pq-doctor` grades the negotiated transport key exchange (hybrid ML-KEM) with
`scan`/`probe`, live certificate/handshake signatures and SSH host keys with
`signatures`, certificate and SSH key files with `keys`, and source-level
classical public-key crypto API/JWT use, data-at-rest symmetric encryption,
key-custody and code-signing/notarization references with `code` (as
source/config evidence). Certificate-chain trust-anchor and revocation
validation, client certificates, signing private keys and signed-artifact
verification, keystore contents, deployed KMS/HSM key specs, hardware modules,
application runtime keys and deployed data-at-rest settings are **not
verified** and remain explicit limitations. (`pq_doctor_signatures`
checks the presented chain's links, signatures, validity and hostname without
a trust-anchor lookup.) `pq_doctor_info` returns the same scope statement
the CLI docs use, so an assistant can be explicit about the limits.

The MCP server is deliberately small: tools only, no resources, prompts or
write operations. It runs one request at a time and closes when stdin closes.
