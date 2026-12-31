from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import update_nist_catalog as updater  # noqa: E402

NIST = ROOT / "data" / "nist"


class NistCatalogTests(unittest.TestCase):
    def catalog_dir(self) -> Path:
        versions = updater.existing_versions(NIST)
        self.assertTrue(versions, "no vendored NIST catalog")
        return versions[-1]

    def test_source_hashes_and_metadata_match_vendored_files(self):
        directory = self.catalog_dir()
        source = json.loads((directory / "SOURCE.json").read_text(encoding="utf-8"))
        catalog = json.loads((directory / "crypto-status.json").read_text(encoding="utf-8"))

        self.assertEqual(source["dataset_version"], catalog["dataset"]["version"])
        self.assertEqual(source["schema_version"], catalog["schema_version"])
        self.assertTrue(source["retrieved_at"].endswith("Z"))
        self.assertEqual([entry["name"] for entry in source["files"]], updater.FILES)
        for entry in source["files"]:
            data = (directory / entry["name"]).read_bytes()
            self.assertEqual(entry["sha256"], hashlib.sha256(data).hexdigest(), entry["name"])
            self.assertTrue(entry["url"].startswith("https://csrc.nist.gov/"))

    def test_catalog_json_validates_against_vendored_schema(self):
        import jsonschema

        directory = self.catalog_dir()
        catalog = json.loads((directory / "crypto-status.json").read_text(encoding="utf-8"))
        schema = json.loads(
            (directory / "crypto-status.schema.json").read_text(encoding="utf-8")
        )
        jsonschema.validate(instance=catalog, schema=schema)
        self.assertEqual(catalog["schema_version"], "0.3.0")
        self.assertEqual(catalog["dataset"]["version"], "0.1.0")
        self.assertEqual(len(catalog["records"]), 78)

    def test_update_script_creates_versioned_dir_and_refuses_overwrite(self):
        source_dir = self.catalog_dir()
        payloads = {name: (source_dir / name).read_bytes() for name in updater.FILES}

        def fake_fetch(url: str) -> bytes:
            return payloads[url.rsplit("/", 1)[-1]]

        with tempfile.TemporaryDirectory() as tmp:
            data_root = Path(tmp) / "nist"
            destination = updater.write_versioned_catalog(
                data_root,
                "https://example.test/data/",
                datetime(2027, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
                fetch=fake_fetch,
            )
            self.assertEqual(destination.name, "0.1.0")
            for name in updater.FILES:
                self.assertEqual((destination / name).read_bytes(), payloads[name])
            source = json.loads((destination / "SOURCE.json").read_text(encoding="utf-8"))
            self.assertEqual(source["retrieved_at"], "2027-01-02T03:04:05Z")

            before = {name: (destination / name).read_bytes() for name in updater.FILES}
            with self.assertRaises(SystemExit):
                updater.write_versioned_catalog(
                    data_root,
                    "https://example.test/data/",
                    datetime(2027, 1, 3, tzinfo=timezone.utc),
                    fetch=fake_fetch,
                )
            for name in updater.FILES:
                self.assertEqual((destination / name).read_bytes(), before[name])

    def test_status_timeline_diff_reports_changes(self):
        old = {
            "records": [
                {"id": "ecdsa", "status": [{"uses": ["sign"], "timeline": [{"status": "acceptable"}]}]},
                {"id": "removed", "status": []},
            ]
        }
        new = {
            "records": [
                {"id": "ecdsa", "status": [{"uses": ["sign"], "timeline": [{"status": "disallowed"}]}]},
                {"id": "added", "status": []},
            ]
        }
        lines = "\n".join(updater.diff_status_timelines(old, new))
        self.assertIn("Added records: added", lines)
        self.assertIn("Removed records: removed", lines)
        self.assertIn("Changed status timelines (1):", lines)
        self.assertIn("ecdsa:", lines)
        self.assertIn("acceptable", lines)
        self.assertIn("disallowed", lines)


if __name__ == "__main__":
    unittest.main()
