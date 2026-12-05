"""Validate a pq-doctor --cbom document against the CycloneDX schema.

Usage: python scripts/validate_cbom.py <schema-dir> <cbom.json>
<schema-dir> holds bom-1.6.schema.json, spdx.schema.json and jsf-0.82.schema.json.
"""
import json, sys, pathlib
from jsonschema import Draft7Validator
from referencing import Registry, Resource
d = pathlib.Path(sys.argv[1])
schemas = {p.name: json.loads(p.read_text()) for p in d.glob("*.json")}
reg = Registry()
for name, s in schemas.items():
    res = Resource.from_contents(s, default_specification=__import__("referencing.jsonschema", fromlist=["DRAFT7"]).DRAFT7)
    reg = reg.with_resource(name, res)
    if "$id" in s:
        reg = reg.with_resource(s["$id"], res)
bom = json.loads(pathlib.Path(sys.argv[2]).read_text())
v = Draft7Validator(schemas["bom-1.6.schema.json"], registry=reg)
errs = sorted(v.iter_errors(bom), key=lambda e: list(e.path))
for e in errs[:10]:
    print("INVALID:", "/".join(map(str, e.path)), "-", e.message[:200])
print("valid" if not errs else f"{len(errs)} errors")
sys.exit(1 if errs else 0)
