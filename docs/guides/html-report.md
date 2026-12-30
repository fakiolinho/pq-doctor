# Share an HTML report

```bash
pq-doctor scan --format html -o report.html
```

`--format html` turns any run into one HTML file you can open in a browser, attach to a ticket, or email. It works for every command: `scan`, `probe`, `docker`, `k8s`, `pcap`, `app` and `heal`.

```bash
pq-doctor probe --file endpoints.txt --format html -o endpoints.html
pq-doctor pcap capture.pcapng --format html -o capture.html
pq-doctor heal --format html -o plan.html
pq-doctor heal --from saved.json --format html -o plan.html   # a report saved with --json
```

With `-o`, pq-doctor prints `Wrote report.html` on stderr (and, on a terminal, the command to open it). Without `-o` the HTML goes to stdout, so `> report.html` works too. `--strict` and `--min-coverage` exit codes are the same as for the table.

## What it shows

- **Header**: what was checked (host audit, probe, capture, ...), the command line, the host name for a scan, the pq-doctor version and when it ran.
- **Verdict**: one line ("11 of 31 judged rows are not PQ ready. 3 more are partly ready."), the coverage under it ("17 of 31 judged rows PQ ready (54%)", see [Coverage](../concepts/how-it-works.md#coverage)), a tile per status with its count, and a bar showing the mix. Status labels and colours match the terminal: PQ ready green, partly ready yellow, not PQ ready red, unknown magenta, info cyan.
- **Fix first**: the rows that are not PQ ready (then partly ready) that have a fix, each linking to its step in the plan.
- **Tables by section**: TLS libraries, web servers, SSH, outbound runtimes, databases, tunnels, containers, and so on. Each row has a status badge; verdicts inferred from versions rather than tested with a handshake carry a small *inferred* marker.
- **Expandable rows**: click a row to see its items (what `-v` lists: each installed runtime version, each container), the handshake evidence (protocol, key exchange, signature, certificate key, issuer, expiry, SHA-256; SSH key exchanges and host keys), the fix with copyable commands and the command that checks it, and a link to the row's entry in the [findings glossary](../reference/findings.md).
- **Fix plan**: every row with a fix, numbered, as a to-do list (the checkboxes are for you; they aren't saved). A step that already appeared is shown as "Same as step 1a above", like in the terminal. For `heal`, the plan comes first.
- **Footer**: what pq-doctor contacted (the endpoints it connected to, and for a scan with `--online` the one request per runtime to `pq.cloudflareresearch.com`), and the same caveats as under the table.
- Captures and fix plans that come with a summary (connection totals, grouped actions) show it under the verdict.

## Finding your way around

- **Filter by status**: the chips above the tables (not PQ ready, partly ready, ...). Pick several to combine them.
- **Search**: matches layer names, details, check ids, item names (runtime versions, containers) and endpoints.
- **Expand all / Collapse all** opens every row.
- **Light and dark**: follows your system; the button at the top right switches (remembered in the browser).
- **Export**: the toolbar's buttons save the report as **PDF** (opens the print dialog; choose Save as PDF), **JSON** (the same data as `--format json`), **Markdown** (a summary and a table to paste into a ticket, wiki or PR; the same as `--format markdown`) or **CSV** (for a spreadsheet, with each row's stable `id` first; cells that start with `=`, `+`, `-` or `@` are prefixed with `'` so they can't run as formulas). Everything happens in the browser: nothing is uploaded.
- **Print or save as PDF**: printing expands every row, hides the controls, and always uses the light theme.

Everything is readable with JavaScript turned off: rows still expand (they're plain `<details>` elements); only the filters, search, copy buttons and theme switch need it.

## Private and self-contained

The report is a single file with nothing to fetch:

- The stylesheet (compiled ahead of time with Tailwind CSS v4) and a small script are embedded. No CDN, no web fonts (it uses your system's fonts), no images from anywhere, no analytics.
- A strict Content-Security-Policy in the file allows only that embedded style and script (by their SHA-256 hashes) and blocks every other request, so opening the report makes **no network requests**. Links to the docs are plain links: nothing is loaded until you click one.
- Everything in it comes from the run: server names, SNI, banners, certificate subjects, app manifest values. All of it is escaped, so a hostile server name or capture can't inject markup or script into the report.

What it contains is what the table shows: host and service names, versions, paths of installed runtimes, endpoints and certificate details. Review it before sharing outside your organisation, as you would the `--json` output.

## In CI

Keep the report as a build artifact next to the gate:

```yaml
- run: pq-doctor probe --file endpoints.txt --format html -o pq-report.html --strict
- uses: actions/upload-artifact@v7
  if: always()
  with:
    name: pq-report
    path: pq-report.html
```

`--strict` still fails the job when a row is not PQ ready; the report is written first.
