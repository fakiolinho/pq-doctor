#!/usr/bin/env python3
"""Rebuild the npm and PyPI data package sources from the current index."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import index_lib as lib  # noqa: E402

VERSION = "1.0.9"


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
        "files": ["index.json", "index.js", "README.md"],
        "repository": {"type": "git", "url": "https://github.com/fakiolinho/pq-doctor.git"},
        "homepage": "https://postquantumindex.org/developers/",
    }, indent=2) + "\n", encoding="utf-8")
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
    (npm / "README.md").write_text(
        "# postquantumindex-data\n\nCompact verdict data for the [Post-Quantum Index](https://postquantumindex.org/developers/). Published on npm.\n\n"
        "```sh\nnpm install postquantumindex-data\n```\n\n"
        "```js\nconst index = require('postquantumindex-data');\nconsole.log(index.get('nginx', '1.31'));\n```\n\n"
        "Schema: `postquantumindex.verdicts` version `1.0`. License: CC BY 4.0.\n", encoding="utf-8")

    pypi = ROOT / "packages" / "pypi"
    pkg = pypi / "pq_index_data"
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "data.json").write_text(data_text, encoding="utf-8")
    (pkg / "__init__.py").write_text(
        '"""Compact Post-Quantum Index verdict data."""\n'
        'from __future__ import annotations\n'
        'import json\n'
        'from pathlib import Path\n\n'
        '__version__ = "' + VERSION + '"\n'
        '_DATA = json.loads(Path(__file__).with_name("data.json").read_text(encoding="utf-8"))\n\n'
        'def all_products():\n'
        '    return _DATA["products"]\n\n'
        'def find(product_id: str):\n'
        '    return next((p for p in _DATA["products"] if p["id"] == product_id), None)\n\n'
        'def get(product_id: str, version: str | None = None):\n'
        '    product = find(product_id)\n'
        '    if not product:\n'
        '        return None\n'
        '    if version is None:\n'
        '        return product["versions"][0] if product["versions"] else None\n'
        '    return next((v for v in product["versions"] if v["version"] == str(version)), None)\n', encoding="utf-8")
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
        '[project.scripts]\npq-index-query = "pq_index_data.cli:main"\n\n'
        '[tool.setuptools]\npackages = ["pq_index_data"]\n\n'
        '[tool.setuptools.package-data]\npq_index_data = ["data.json"]\n', encoding="utf-8")
    (pypi / "README.md").write_text(
        "# postquantumindex-data\n\nCompact verdict data for the [Post-Quantum Index](https://postquantumindex.org/developers/). Published on PyPI.\n\n"
        "```sh\npip install postquantumindex-data\n```\n\n"
        "```sh\npython -c \"from pq_index_data import get; print(get('python', '3.15'))\"\npq-index-query python 3.15\n```\n\n"
        "Schema: `postquantumindex.verdicts` version `1.0`. License: CC BY 4.0.\n", encoding="utf-8")
    print(f"wrote packages/npm and packages/pypi with {len(data['products'])} products")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
