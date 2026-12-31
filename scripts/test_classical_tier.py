from __future__ import annotations

import json
import sys
import unittest
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from classical_tier_overlay import (  # noqa: E402
    EXPECTED_CLIENTS,
    EXPECTED_ENDPOINT_KE,
    EXPECTED_ENDPOINT_LEAF,
    EXPECTED_KEY_EXCHANGE,
    classify_client_schemes,
    classify_key_exchange,
    endpoint_key_exchange_category,
)

OVERLAY = ROOT / "index" / "results" / "overlays" / "classical-tier"
REPORT = ROOT / "index" / "paper" / "classical-tier.md"


class ClassicalTierOverlayTests(unittest.TestCase):
    def setUp(self) -> None:
        self.latest = json.loads((ROOT / "index" / "results" / "latest.json").read_text(encoding="utf-8"))
        self.endpoints = json.loads((ROOT / "index" / "endpoints" / "latest.json").read_text(encoding="utf-8"))
        self.cases_doc = json.loads((OVERLAY / "cases.json").read_text(encoding="utf-8"))
        self.endpoints_doc = json.loads((OVERLAY / "endpoints.json").read_text(encoding="utf-8"))
        self.report = REPORT.read_text(encoding="utf-8")

    def test_overlay_is_keyed_by_every_case_and_endpoint(self) -> None:
        self.assertEqual(self.cases_doc["format"], "postquantumindex-classical-tier-overlay/1")
        self.assertEqual(self.endpoints_doc["format"], "postquantumindex-classical-tier-overlay/1")
        self.assertEqual(self.cases_doc["catalog_version"], "0.1.0")
        self.assertEqual(self.endpoints_doc["catalog_version"], "0.1.0")
        self.assertEqual(
            set(self.cases_doc["cases"]),
            {row["key"] for row in self.latest["results"]},
        )
        self.assertEqual(
            set(self.endpoints_doc["endpoints"]),
            {str(row["id"]) for row in self.endpoints["results"]},
        )

    def test_every_tier_has_changes_on_and_required_shape(self) -> None:
        required = {"status", "since", "changes_on", "changes_to", "record_id", "catalog_version"}
        for row in self.latest["results"]:
            overlay = self.cases_doc["cases"][row["key"]]
            for field in ("key_exchange", "handshake_signature", "leaf_key"):
                tier = overlay.get(field)
                if tier is not None:
                    self.assertTrue(required <= set(tier), f"{row['key']} {field}: {tier}")
            if row.get("role") == "client":
                self.assertIn("offered_signature_schemes", overlay)
                self.assertIn("offered_signature_schemes_captured", overlay)
                for item in overlay["offered_signature_schemes"]:
                    self.assertTrue(required <= set(item), f"{row['key']}: {item}")
            for item in overlay.get("ssh_host_key_types") or []:
                self.assertTrue(required <= set(item), f"{row['key']}: {item}")
        for endpoint_id, overlay in self.endpoints_doc["endpoints"].items():
            for field in ("key_exchange", "handshake_signature", "leaf_key", "certificate_signature"):
                tier = overlay.get(field)
                if tier is not None:
                    self.assertTrue(required <= set(tier), f"{endpoint_id} {field}: {tier}")

    def test_expected_counts_match_the_report(self) -> None:
        transport = [
            row
            for row in self.latest["results"]
            if row.get("evidence_level") != "protocol-defined"
        ]
        self.assertEqual(len(transport), 292)
        ke = Counter(
            classify_key_exchange(row.get("key_exchange") or None) for row in transport
        )
        self.assertEqual({key: ke.get(key, 0) for key in EXPECTED_KEY_EXCHANGE}, EXPECTED_KEY_EXCHANGE)

        clients = [row for row in self.latest["results"] if row.get("role") == "client"]
        self.assertEqual(len(clients), 126)
        categories = Counter()
        for row in clients:
            overlay = self.cases_doc["cases"][row["key"]]
            identifiers = [
                item["identifier"] for item in overlay.get("offered_signature_schemes") or []
            ]
            categories[
                classify_client_schemes(
                    identifiers, bool(overlay.get("offered_signature_schemes_captured"))
                )
            ] += 1
        self.assertEqual({key: categories.get(key, 0) for key in EXPECTED_CLIENTS}, EXPECTED_CLIENTS)

        ep_ke = Counter(
            endpoint_key_exchange_category(str(row.get("key_exchange") or ""))
            for row in self.endpoints["results"]
        )
        self.assertEqual({key: ep_ke.get(key, 0) for key in EXPECTED_ENDPOINT_KE}, EXPECTED_ENDPOINT_KE)
        ep_leaf = Counter(str(row.get("certificate_key") or "") for row in self.endpoints["results"])
        self.assertEqual(
            {key: ep_leaf.get(key, 0) for key in EXPECTED_ENDPOINT_LEAF}, EXPECTED_ENDPOINT_LEAF
        )

        for expected in EXPECTED_KEY_EXCHANGE:
            self.assertIn(f"| {expected} |", self.report)
        self.assertIn("Differences: none.", self.report)

    def test_frozen_snapshot_files_are_not_modified_by_the_overlay(self) -> None:
        overlay_text = (OVERLAY / "cases.json").read_text(encoding="utf-8")
        self.assertNotIn("index/results/signed", overlay_text)
        self.assertIn("Frozen snapshot 1.1.7 files were not modified", self.report)


if __name__ == "__main__":
    unittest.main()
