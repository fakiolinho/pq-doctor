#!/usr/bin/env python3
"""The committed Step 8 report must agree with the committed overlay cells."""
from __future__ import annotations

import json
import re
import sys
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import profile_1_1_overlay as overlay  # noqa: E402

CHECKS = ("K2", "K3", "A5", "A6", "A3", "C4", "C6")


class Step8ReportConsistencyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.report_path = ROOT / "overnight-step8-report.md"
        self.assertIsFile(self.report_path)
        self.report = self.report_path.read_text(encoding="utf-8")
        self.cases: dict[str, dict] = {}
        for path in sorted((ROOT / "index/results/overlays/profile-1.1/cases").glob("*.json")):
            self.cases.update(json.loads(path.read_text(encoding="utf-8")).get("cases") or {})
        meta = json.loads((ROOT / "index/results/overlays/profile-1.1/step0-baseline/run-metadata.json").read_text())
        self.sample_rows = list(meta["sample_rows"])

    def assertIsFile(self, path: Path) -> None:
        if not path.is_file():
            self.fail(f"missing report file {path}")

    def test_result_count_table_matches_overlay(self) -> None:
        section = self.report.split("## Result counts per check on the 15-row sample", 1)
        self.assertEqual(len(section), 2, "result count section missing from report")
        table = section[1].split("## 23-cell sources", 1)[0]
        parsed = {}
        for line in table.splitlines():
            m = re.match(r"^\|\s*([A-Z0-9]+)\s*\|\s*(\{.*\})\s*\|\s*(\{.*\})\s*\|$", line)
            if m:
                parsed[m.group(1)] = (json.loads(m.group(2)), json.loads(m.group(3)))
        self.assertEqual(set(parsed), set(CHECKS), "report result-count table checks incomplete")
        for cid in CHECKS:
            actual = Counter(
                str((((self.cases.get(key) or {}).get("checks") or {}).get(cid) or {}).get("result") or "")
                for key in self.sample_rows
            )
            expected = {name: count for name, count in sorted(actual.items()) if count}
            self.assertEqual(parsed[cid][1], expected, f"report new counts for {cid} disagree with overlay")

    def test_source_table_and_overall_overlay_match(self) -> None:
        section = self.report.split("## 23-cell sources", 1)
        self.assertEqual(len(section), 2, "23-cell sources section missing from report")
        text = section[1]
        parsed_rows = {}
        for line in text.splitlines():
            m = re.match(r"^\|\s*`([^`]+)`\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*([^|]+)\|", line)
            if m:
                parsed_rows[m.group(1)] = (int(m.group(2)), int(m.group(3)), m.group(4).strip())
        self.assertEqual(set(parsed_rows), set(self.sample_rows), "report source table rows disagree with sample")
        for key in self.sample_rows:
            checks = (self.cases.get(key) or {}).get("checks") or {}
            from_pass = sum(1 for p in checks.values() if isinstance(p, dict) and isinstance(p.get("cell_provenance"), dict))
            from_baseline = len(checks) - from_pass
            self.assertEqual(parsed_rows[key][:2], (from_pass, from_baseline), f"source counts disagree for {key}")
        actual_pass = sum(
            1 for item in self.cases.values() for p in (item.get("checks") or {}).values()
            if isinstance(p, dict) and isinstance(p.get("cell_provenance"), dict)
        )
        actual_baseline = sum(len(item.get("checks") or {}) for item in self.cases.values()) - actual_pass
        m = re.search(r"Overall overlay:\s*\*\*(\d+) cells from this pass,\s*(\d+) from baseline evidence across (\d+) rows\*\*", text)
        self.assertIsNotNone(m, "overall overlay line missing from report")
        self.assertEqual((int(m.group(1)), int(m.group(2)), int(m.group(3))), (actual_pass, actual_baseline, len(self.cases)))

    def test_consistency_gate_block_matches_overlay(self) -> None:
        section = self.report.split("## Consistency gates", 1)
        self.assertEqual(len(section), 2, "consistency gates section missing from report")
        m = re.search(r"```?(?:json)?\s*(\{.*?\})\s*```?", section[1], re.S)
        self.assertIsNotNone(m, "consistency gate JSON missing from report")
        # The report contains a bare JSON block after the heading.
        start = section[1].find("{")
        end = section[1].find("}", start)
        self.assertGreaterEqual(start, 0)
        # Find the complete balanced object.
        depth = 0
        end_idx = None
        for idx in range(start, len(section[1])):
            ch = section[1][idx]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end_idx = idx + 1
                    break
        self.assertIsNotNone(end_idx, "unterminated consistency gate JSON")
        reported = json.loads(section[1][start:end_idx])
        latest = json.loads((ROOT / "index/results/latest.json").read_text(encoding="utf-8"))
        violations = overlay.consistency_gate_violations(self.cases, latest.get("results") or [])
        actual = {name: len(items) for name, items in violations.items()}
        self.assertEqual(reported, actual, "report consistency gates disagree with overlay")

    def test_report_has_no_blocked_differences(self) -> None:
        self.assertIn("- Unclassified differences (block new harness): **0**.", self.report)


if __name__ == "__main__":
    unittest.main()
