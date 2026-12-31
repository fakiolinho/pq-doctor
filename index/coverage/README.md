# The 100-product coverage list

`100-products.yaml` is the repo copy of the workbook
`Post-Quantum Index the 100 products.xlsx`, sheet `The 100`. It records all
100 rows with their workbook rank, category, status, expected TLS stack,
selection reason, popularity evidence and verification flag.

Current counts:

- **54 measured** existing products — linked to `index/results/latest.json`
  and the existing product definitions.
- **8 defined, not measured** mobile products — linked to the existing
  unpublished mobile definitions (`android-platform`, `android-webview`,
  `okhttp`, `cronet`, `flutter-android`, `ios-platform`, `ios-network-fw`,
  `flutter-ios`).
- **38 new** products — assigned stable ids and a harness plan, with
  `measurement_status: not_tested`, **no verdict**, and all eleven profile
  checks required before publication.

The list is **working**, not frozen: 37 workbook rows still say `To verify` for
their popularity evidence. Rule 8 requires checking each of those against its
source before freezing. No claim is made that the workbook's popularity figures
have been re-verified here.

## Evidence rule for new products

A new product is added only as a definition first. Its result is published only
after a real test produces the measurement-rules-v2 evidence:

- **B1–B12**: identity and read-command provenance; full run provenance; raw
  and parsed ClientHello/ServerHello/HRR, cipher, named alerts and pcap;
  default/PQ-only/classical-only/retry key-exchange cases; default classical,
  all-ML-DSA-44/65/87, mixed and mutual-TLS signature cases; two reference
  peers; positive/negative/ML-DSA controls; independent trace/pcap parse;
  three repetitions; refusal evidence; evidence-file SHA-256 list; and
  `methodology_version: "2"`.
- **Profile checks**: all eleven `K1–K4`, `A1–A6`, `R1` are recorded, with
  `pass`, `fail`, `not_tested`, `not_applicable`, `could_not_test` or
  `interop_gap`; a missing handshake is `not_tested`, never `fail`.
- **Signed receipts**: result JSON bound to its raw report, signed with
  Ed25519 and ML-DSA-65, and included in the signed snapshot manifest.
- **Version depth and floor**: supported lines newest first, then down to the
  capability floor with the backport check; lines below the floor are
  `not_measured_below_floor`, never a red badge.
- **Text/context**: product `cause`, `summary`, `tls_stack_kind`,
  `tls_library` and check command are required; the site shows the evidence
  level and limits, and no composite score.

Until those conditions are met, the new rows stay in this manifest as
`not_tested` and do not appear as measured verdicts in the site or data/v1.
`scripts/check_coverage_100.py` enforces the counts, existing-product linkage,
absence of invented results for new rows, and the report parity.
