#!/usr/bin/env python3
"""Rebuild the npm and PyPI data package sources from the current index."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import index_lib as lib  # noqa: E402

VERSION = "1.1.7"


def main() -> int:
    data = lib.current_data_v1()
    data_text = json.dumps(data, indent=2, sort_keys=False) + "\n"
    npm = ROOT / "packages" / "npm"
    npm.mkdir(parents=True, exist_ok=True)
    (npm / "index.json").write_text(data_text, encoding="utf-8")
    (npm / "package.json").write_text(json.dumps({
        "name": "postquantumindex-data",
        "version": VERSION,
        "description": "Compact Post-Quantum Index verdict data (schema postquantumindex.verdicts v1)",
        "license": "CC-BY-4.0",
        "main": "index.js",
        "types": "index.d.ts",
        "files": ["index.json", "index.js", "index.d.ts", "README.md", "CHANGELOG.md", "CITATION.cff"],
        "repository": {"type": "git", "url": "https://github.com/fakiolinho/pq-doctor.git"},
        "homepage": "https://postquantumindex.org/developers/",
        "citation": "https://postquantumindex.org/data/CITATION.cff",
    }, indent=2) + "\n", encoding="utf-8")
    citation = (ROOT / "index" / "CITATION.cff").read_text(encoding="utf-8")
    (npm / "CITATION.cff").write_text(citation, encoding="utf-8")
    (npm / "index.js").write_text(
        'const data = require("./index.json");\n'
        'module.exports = {\n'
        '  ...data,\n'
        '  find(id) { return data.products.find((p) => p.id === id) || null; },\n'
        '  get(id, version) {\n'
        '    const product = data.products.find((p) => p.id === id);\n'
        '    if (!product) return null;\n'
        '    return product.versions.find((v) => v.version === String(version)) || null;\n'
        '  },\n'
        '};\n', encoding="utf-8")
    (npm / "index.d.ts").write_text(
        'export type SignatureVerdict = "ready" | "partial" | "not_ready" | "unknown" | "interop_gap" | "not_measured";\n'
        'export type SignatureVerdicts = { [key in SignatureVerdict]: number };\n'
        'export type StopPoint = "before_client_hello" | "before_server_hello" | "after_certificate" | "after_certificate_verify" | "completed" | "unknown";\n'
        'export type VersionState = "ready" | "after_config" | "not_ready" | "depends_on_base" | "unknown" | "not_measured_below_floor";\n'
        'export interface IndexVariant { variant?: string; base_os: string; tls_library?: string; tls_library_version: string; state: "ready" | "after_config" | "partial" | "not_ready" | "unknown"; case_key?: string | null; evidence_url?: string | null; }\n'
        'export interface SignatureChainResult { signature_verdict: SignatureVerdict; signature_detail: string; stop_point?: StopPoint; certificate_key?: string; certificate_signature?: string; }\n'
        'export type CheckResult = "pass" | "fail" | "not_tested" | "not_applicable" | "could_not_test" | "interop_gap";\n'
        'export interface IndexCheck { result: CheckResult; evidence: string[]; peers: Array<{ stack: string; result: string }>; repeats: number; controls_passed: boolean | null; }\n'
        'export type ProfileLevel = "pass" | "fail" | "incomplete" | "not_evaluated";\n'
        'export interface ProfileLevels { "1": ProfileLevel; "2": ProfileLevel; }\n'
        'export interface IndexCase { key: string; version: string; role: string; config: string; variant: string; verdict: string; key_exchange: string; signature: string; signature_verdict: SignatureVerdict; signature_detail: string; signature_algorithms: string[]; mldsa_signature_algorithms: string[]; signature_algorithms_cert: string[] | null; mldsa_signature_algorithms_cert: string[] | null; signature_mldsa_chain?: SignatureChainResult | null; signature_mixed_chain?: SignatureChainResult | null; certificate_key: string; certificate_signature: string; tls_library: string; tls_library_version: string; evidence_level: string; profile_version: string; checks: Record<string, IndexCheck>; levels: ProfileLevels; higher_parameter_sets: CheckResult | null; base_image_digest: string; cnsa2_verdict: string; fips_verdict: string; test_certificate: boolean; url: string; receipt_url: string; }\n'
        'export interface IndexVersion { version: string; lts: boolean; state: VersionState; headline: string; key_exchange: string; signature_verdict: SignatureVerdict; variants: IndexVariant[]; url: string; last_tested: string | null; }\n'
        'export interface IndexFloor { line: string | null; cause: string | null; evidence_keys: string[]; backport_check: string; status?: "established" | "not_established"; base_images?: Record<string, unknown>; }\n'
        'export interface IndexProduct { id: string; name: string; category: string; line_depth: number; deciding_component: string; url: string; usage: Record<string, unknown>; floor: IndexFloor; versions: IndexVersion[]; cases: IndexCase[]; }\n'
        'export interface IndexData { schema: "postquantumindex.verdicts"; schema_version: string; profile_version: string; generated_at: string; pq_doctor_version: string; signature_verdicts: SignatureVerdicts; signature_case_verdicts: SignatureVerdicts; products: IndexProduct[]; }\n'
        'declare const index: IndexData & { find(id: string): IndexProduct | null; get(id: string, version: string | number): IndexVersion | null; };\n'
        'export = index;\n', encoding="utf-8")
    (npm / "README.md").write_text(
        "# postquantumindex-data\n\nCompact verdict data for the [Post-Quantum Index](https://postquantumindex.org/developers/). Published on npm.\n\n"
        "```sh\nnpm install postquantumindex-data\n```\n\n"
        "## CommonJS\n\n"
        "```js\nconst index = require('postquantumindex-data');\nconsole.log(index.get('nginx', '1.31'));\n```\n\n"
        "## ES modules (ES6)\n\n"
        "```js\nimport index from 'postquantumindex-data';\nconsole.log(index.get('nginx', '1.31'));\n```\n\n"
        "Schema: `postquantumindex.verdicts` version `1.3`. License: CC BY 4.0.\n", encoding="utf-8")
    (npm / "CHANGELOG.md").write_text(
        "# Changelog\n\n## Unreleased schema 1.3 (not published)\n\n"
        "- Data schema `postquantumindex.verdicts` version `1.3`: profile level values include `not_evaluated` and each case carries `higher_parameter_sets` (K4, reported separately from levels).\n",
        encoding="utf-8",
    )

    pypi = ROOT / "packages" / "pypi"
    pkg = pypi / "pq_index_data"
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "data.json").write_text(data_text, encoding="utf-8")
    (pkg / "__init__.py").write_text(
        '"""Compact Post-Quantum Index verdict data."""\n'
        'from __future__ import annotations\n'
        'import json\n'
        'from pathlib import Path\n'
        'from typing import Any, Literal, TypedDict\n\n'
        '__version__ = "' + VERSION + '"\n'
        'SignatureVerdict = Literal["ready", "partial", "not_ready", "unknown", "interop_gap", "not_measured"]\n'
        'CheckResult = Literal["pass", "fail", "not_tested", "not_applicable", "could_not_test", "interop_gap"]\n'
        'ProfileLevel = Literal["pass", "fail", "incomplete", "not_evaluated"]\n'
        'VersionState = Literal["ready", "after_config", "not_ready", "depends_on_base", "unknown", "not_measured_below_floor"]\n'
        'StopPoint = Literal["before_client_hello", "before_server_hello", "after_certificate", "after_certificate_verify", "completed", "unknown"]\n\n'
        'class SignatureChainResult(TypedDict, total=False):\n'
        '    signature_verdict: SignatureVerdict\n'
        '    signature_detail: str\n'
        '    stop_point: StopPoint\n'
        '    certificate_key: str\n'
        '    certificate_signature: str\n\n'
        'class IndexCase(TypedDict, total=False):\n'
        '    key: str\n'
        '    version: str\n'
        '    role: str\n'
        '    config: str\n'
        '    variant: str\n'
        '    verdict: str\n'
        '    key_exchange: str\n'
        '    signature: str\n'
        '    signature_verdict: SignatureVerdict\n'
        '    signature_detail: str\n'
        '    signature_algorithms: list[str]\n'
        '    mldsa_signature_algorithms: list[str]\n'
        '    signature_algorithms_cert: list[str] | None\n'
        '    mldsa_signature_algorithms_cert: list[str] | None\n'
        '    signature_mldsa_chain: SignatureChainResult | None\n'
        '    signature_mixed_chain: SignatureChainResult | None\n'
        '    certificate_key: str\n'
        '    certificate_signature: str\n'
        '    profile_version: str\n'
        '    checks: dict[str, dict[str, Any]]\n'
        '    levels: dict[str, ProfileLevel]\n'
        '    higher_parameter_sets: CheckResult | None\n\n'
        'class IndexVariant(TypedDict, total=False):\n'
        '    variant: str\n'
        '    base_os: str\n'
        '    tls_library: str\n'
        '    tls_library_version: str\n'
        '    state: str\n'
        '    case_key: str | None\n'
        '    evidence_url: str | None\n\n'
        'class IndexVersion(TypedDict, total=False):\n'
        '    version: str\n'
        '    lts: bool\n'
        '    state: VersionState\n'
        '    headline: str\n'
        '    key_exchange: str\n'
        '    signature_verdict: SignatureVerdict\n'
        '    variants: list[IndexVariant]\n'
        '    url: str\n'
        '    last_tested: str | None\n\n'
        'class IndexProduct(TypedDict, total=False):\n'
        '    id: str\n'
        '    name: str\n'
        '    category: str\n'
        '    line_depth: int\n'
        '    deciding_component: str\n'
        '    url: str\n'
        '    usage: dict[str, Any]\n'
        '    floor: dict[str, Any]\n'
        '    versions: list[IndexVersion]\n'
        '    cases: list[IndexCase]\n\n'
        'class IndexData(TypedDict, total=False):\n'
        '    schema: str\n'
        '    schema_version: str\n'
        '    profile_version: str\n'
        '    generated_at: str\n'
        '    pq_doctor_version: str\n'
        '    signature_verdicts: dict[SignatureVerdict, int]\n'
        '    signature_case_verdicts: dict[SignatureVerdict, int]\n'
        '    products: list[IndexProduct]\n\n'
        '_DATA: IndexData = json.loads(Path(__file__).with_name("data.json").read_text(encoding="utf-8"))\n\n'
        'def all_products() -> list[IndexProduct]:\n'
        '    return _DATA["products"]\n\n'
        'def find(product_id: str) -> IndexProduct | None:\n'
        '    return next((p for p in _DATA["products"] if p["id"] == product_id), None)\n\n'
        'def get(product_id: str, version: str | None = None) -> IndexVersion | None:\n'
        '    product = find(product_id)\n'
        '    if not product:\n'
        '        return None\n'
        '    if version is None:\n'
        '        return product["versions"][0] if product["versions"] else None\n'
        '    return next((v for v in product["versions"] if v["version"] == str(version)), None)\n', encoding="utf-8")
    (pkg / "py.typed").write_text("", encoding="utf-8")
    cli = pypi / "pq_index_data" / "cli.py"
    cli.write_text(
        '"""CLI: pq-index-query PRODUCT [VERSION]."""\n'
        'import argparse, json, sys\n'
        'from . import find, get\n\n'
        'def main():\n'
        '    ap = argparse.ArgumentParser(description="Query the compact Post-Quantum Index dataset")\n'
        '    ap.add_argument("product")\n'
        '    ap.add_argument("version", nargs="?")\n'
        '    args = ap.parse_args()\n'
        '    if args.version:\n'
        '        row = get(args.product, args.version)\n'
        '    else:\n'
        '        row = find(args.product)\n'
        '    if row is None:\n'
        '        print(f"not found: {args.product} {args.version or \'\'}", file=sys.stderr)\n'
        '        return 1\n'
        '    print(json.dumps(row, indent=2))\n'
        '    return 0\n', encoding="utf-8")
    (pypi / "pyproject.toml").write_text(
        '[build-system]\nrequires = ["setuptools>=68"]\nbuild-backend = "setuptools.build_meta"\n\n'
        '[project]\nname = "postquantumindex-data"\nversion = "' + VERSION + '"\n'
        'description = "Compact Post-Quantum Index verdict data (schema postquantumindex.verdicts v1)"\n'
        'readme = "README.md"\nrequires-python = ">=3.9"\nlicense = {text = "CC-BY-4.0"}\n'
        'dependencies = []\n'
        '[project.urls]\nHomepage = "https://postquantumindex.org/developers/"\n'
        'Citation = "https://postquantumindex.org/data/CITATION.cff"\n'
        'Repository = "https://github.com/fakiolinho/pq-doctor"\n'
        '[project.scripts]\npq-index-query = "pq_index_data.cli:main"\n\n'
        '[tool.setuptools]\npackages = ["pq_index_data"]\n\n'
        '[tool.setuptools.package-data]\npq_index_data = ["data.json", "py.typed", "CITATION.cff"]\n', encoding="utf-8")
    (pypi / "CITATION.cff").write_text(citation, encoding="utf-8")
    (pkg / "CITATION.cff").write_text(citation, encoding="utf-8")
    (pypi / "README.md").write_text(
        "# postquantumindex-data\n\nCompact verdict data for the [Post-Quantum Index](https://postquantumindex.org/developers/). Published on PyPI.\n\n"
        "```sh\npip install postquantumindex-data\n```\n\n"
        "```sh\npython -c \"from pq_index_data import get; print(get('python', '3.15'))\"\npq-index-query python 3.15\n```\n\n"
        "Schema: `postquantumindex.verdicts` version `1.3`. License: CC BY 4.0.\n", encoding="utf-8")
    (pypi / "CHANGELOG.md").write_text(
        "# Changelog\n\n## Unreleased schema 1.3 (not published)\n\n"
        "- Data schema `postquantumindex.verdicts` version `1.3`: profile level values include `not_evaluated` and each case carries `higher_parameter_sets` (K4, reported separately from levels).\n",
        encoding="utf-8",
    )
    print(f"wrote packages/npm and packages/pypi with {len(data['products'])} products")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
