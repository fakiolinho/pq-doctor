#!/usr/bin/env python3
"""Check the generated HTTP docs and run the live examples marked in the
guide, comparing their exit status, stderr and JSON schema."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import generate_http_docs as docs  # noqa: E402


def schema_check(stdout: str) -> None:
    import jsonschema

    schema = json.loads((ROOT / "docs/reference/report.schema.json").read_text(encoding="utf-8"))
    doc = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": "#/$defs/http",
        "$defs": schema["$defs"],
    }
    value = json.loads(stdout)
    errors = [f"{e.message} at {list(e.absolute_path)}" for e in jsonschema.Draft202012Validator(doc).iter_errors(value)]
    if errors:
        raise SystemExit("http JSON schema failed:\n  " + "\n  ".join(errors))


def examples(text: str):
    pattern = re.compile(
        r"<!-- http-live-example:(.*?)-->\s*```bash\n(.*?)```", re.S
    )
    for meta, block in pattern.findall(text):
        yield meta.strip(), block.strip()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", default=str(ROOT / "target/debug/pq-doctor"))
    parser.add_argument("--live", action="store_true", help="run live documentation examples against real hosts (opt-in)")
    parser.add_argument("--skip-live", action="store_true")
    args = parser.parse_args()
    if args.skip_live or not args.live:
        subprocess.run([sys.executable, str(ROOT / "scripts/generate_http_docs.py"), "--check"], check=True)
        test_source = (ROOT / "tests/http.rs").read_text(encoding="utf-8")
        for path in [docs.REFERENCE, docs.GUIDE]:
            for test_name in re.findall(r"<!-- http-local-example:\s*(.*?)\s*-->", path.read_text(encoding="utf-8")):
                if f"fn {test_name}(" not in test_source:
                    raise SystemExit(f"{path.name}: local example test {test_name} is missing")
        print("live HTTP docs examples skipped (pass --live to run them)")
        return 0
    binary = Path(args.bin).resolve()
    env = dict(os.environ)
    env["PATH"] = f"{binary.parent}:{env.get('PATH', '')}"
    env.setdefault("NO_COLOR", "1")
    test_source = (ROOT / "tests/http.rs").read_text(encoding="utf-8")
    for path in [docs.REFERENCE, docs.GUIDE]:
        text = path.read_text(encoding="utf-8")
        for test_name in re.findall(r"<!-- http-local-example:\s*(.*?)\s*-->", text):
            if f"fn {test_name}(" not in test_source:
                raise SystemExit(f"{path.name}: local example test {test_name} is missing")
            print(f"ok [{path.name}] local test: {test_name}")
        for meta, block in examples(text):
            opts = dict(
                part.strip().split("=", 1)
                for part in meta.split(";")
                if "=" in part
            )
            proc = subprocess.run(
                ["bash", "-c", block],
                text=True,
                capture_output=True,
                env=env,
                cwd=ROOT,
            )
            want = int(opts.get("exit", "0"))
            if proc.returncode != want:
                raise SystemExit(
                    f"{path.name}: example exited {proc.returncode}, wanted {want}\n"
                    f"$ {block}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
                )
            for needle in filter(None, (s.strip() for s in opts.get("stderr_contains", "").split("|"))):
                if needle not in proc.stderr:
                    raise SystemExit(
                        f"{path.name}: example stderr missing {needle!r}\n$ {block}\n{proc.stderr}"
                    )
            if opts.get("json_schema") == "http":
                schema_check(proc.stdout)
            print(f"ok [{path.name}] exit={proc.returncode}: {block.splitlines()[0]}")
            if proc.stderr.strip():
                for line in proc.stderr.strip().splitlines():
                    print(f"    stderr: {line}")
            if proc.stdout.strip().startswith("{"):
                print("    stdout: valid http JSON")
    subprocess.run([sys.executable, str(ROOT / "scripts/generate_http_docs.py"), "--check"], check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
