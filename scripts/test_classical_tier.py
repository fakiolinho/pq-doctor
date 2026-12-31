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
    DEFAULT_DATES,
    EXPECTED_CLIENTS,
    EXPECTED_ENDPOINT_KE,
    EXPECTED_ENDPOINT_LEAF,
    EXPECTED_ENDPOINT_P256_CA,
    EXPECTED_KEY_EXCHANGE,
    EXPECTED_KEY_EXCHANGE_TIER,
    classify_client_schemes,
    classify_key_exchange,
    classify_key_exchange_tier,
    endpoint_key_exchange_category,
)

OVERLAY = ROOT / "index" / "results" / "overlays" / "classical-tier"
REPORT = ROOT / "index" / "paper" / "classical-tier.md"


class ClassicalTierOverlayTests(unittest.TestCase):
    def setUp(self) -> None:
        self.latest = json.loads((ROOT / "index" / "results" / "latest.json").read_text(encoding="utf-8"))
        self.endpoints = json.loads((ROOT / "index" / "endpoints" / "latest.json").read_text(encoding="utf-8"))
        self.cases_doc = json.loads(
            (OVERLAY / "2026-12-31" / "cases.json").read_text(encoding="utf-8")
        )
        self.endpoints_doc = json.loads(
            (OVERLAY / "2026-12-31" / "endpoints.json").read_text(encoding="utf-8")
        )
        self.overlay_index = json.loads((OVERLAY / "index.json").read_text(encoding="utf-8"))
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
        required = {"status", "changes_on", "changes_to", "record_id", "catalog_version"}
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

    def test_all_four_overlay_dates_are_present(self) -> None:
        self.assertEqual(self.overlay_index["dates"], DEFAULT_DATES)
        for date_value in DEFAULT_DATES:
            directory = OVERLAY / date_value
            self.assertTrue((directory / "cases.json").is_file(), date_value)
            self.assertTrue((directory / "endpoints.json").is_file(), date_value)
            cases_doc = json.loads((directory / "cases.json").read_text(encoding="utf-8"))
            self.assertEqual(cases_doc["as_of"], date_value)
            self.assertEqual(cases_doc["catalog_version"], "0.1.0")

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
        ke_tier = Counter()
        for row in transport:
            overlay = self.cases_doc["cases"][row["key"]]
            ke_tier[
                classify_key_exchange_tier(
                    row.get("key_exchange") or None, overlay.get("key_exchange")
                )
            ] += 1
        self.assertEqual(
            {key: ke_tier.get(key, 0) for key in EXPECTED_KEY_EXCHANGE_TIER},
            EXPECTED_KEY_EXCHANGE_TIER,
        )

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
        for expected in EXPECTED_KEY_EXCHANGE_TIER:
            self.assertIn(f"| {expected} |", self.report)
        self.assertIn("Differences: none.", self.report)

    def test_chains_and_p256_ca_are_recorded(self) -> None:
        p256_true = []
        for endpoint_id, overlay in self.endpoints_doc["endpoints"].items():
            self.assertIn("chain", overlay)
            self.assertIn("p256_ca_in_chain", overlay)
            self.assertIn(overlay["p256_ca_in_chain"], {"true", "false", "not_determined"})
            self.assertTrue(overlay.get("chain"))
            for cert in overlay["chain"]:
                self.assertIn("subject", cert)
                self.assertIn("key_type", cert)
                self.assertIn("is_ca", cert)
                self.assertIn("tier", cert)
                self.assertIn("changes_on", cert["tier"])
            if overlay["p256_ca_in_chain"] == "true":
                p256_true.append(endpoint_id)
        self.assertEqual(len(p256_true), EXPECTED_ENDPOINT_P256_CA)
        self.assertEqual(set(p256_true), {"openai", "anthropic", "nodejs"})
        self.assertIn("| openai | WE1 | 2026-12-31 |", self.report)

        chain_rows = 0
        for row in self.latest["results"]:
            overlay = self.cases_doc["cases"][row["key"]]
            self.assertIn("chain", overlay)
            self.assertIn("p256_ca_in_chain", overlay)
            if overlay.get("chain"):
                chain_rows += 1
                for cert in overlay["chain"]:
                    for key in ("subject", "key_type", "is_ca", "tier"):
                        self.assertIn(key, cert)
        self.assertEqual(chain_rows, 156)

    def test_frozen_snapshot_files_are_not_modified_by_the_overlay(self) -> None:
        overlay_text = (OVERLAY / "2026-12-31" / "cases.json").read_text(encoding="utf-8")
        self.assertNotIn("index/results/signed", overlay_text)
        self.assertIn("Frozen snapshot 1.1.7 files were not modified", self.report)


if __name__ == "__main__":
    unittest.main()
