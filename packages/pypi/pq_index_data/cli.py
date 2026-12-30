"""CLI: pq-index-query PRODUCT [VERSION]."""
import argparse, json, sys
from . import find, get

def main():
    ap = argparse.ArgumentParser(description="Query the compact Post-Quantum Index dataset")
    ap.add_argument("product")
    ap.add_argument("version", nargs="?")
    args = ap.parse_args()
    if args.version:
        row = get(args.product, args.version)
    else:
        row = find(args.product)
    if row is None:
        print(f"not found: {args.product} {args.version or ''}", file=sys.stderr)
        return 1
    print(json.dumps(row, indent=2))
    return 0
