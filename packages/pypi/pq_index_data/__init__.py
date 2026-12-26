"""Compact Post-Quantum Index verdict data."""
from __future__ import annotations
import json
from pathlib import Path

__version__ = "1.0.0"
_DATA = json.loads(Path(__file__).with_name("data.json").read_text(encoding="utf-8"))

def all_products():
    return _DATA["products"]

def find(product_id: str):
    return next((p for p in _DATA["products"] if p["id"] == product_id), None)

def get(product_id: str, version: str | None = None):
    product = find(product_id)
    if not product:
        return None
    if version is None:
        return product["versions"][0] if product["versions"] else None
    return next((v for v in product["versions"] if v["version"] == str(version)), None)
