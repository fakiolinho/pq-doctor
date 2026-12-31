from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
NIST = ROOT / "data" / "nist"
MAPPING = NIST / "mapping.yaml"

MAPPING_METADATA = {"format", "catalog_version", "catalog_schema_version", "unmapped"}
IDENTIFIER_FIELDS = {
    "key_exchange",
    "cnsa2_key_exchange",
    "fips_key_exchange",
    "signature",
    "signature_default",
    "signature_mldsa",
    "certificate_key",
    "certificate_signature",
    "ssh_host_keys",
    "signature_algorithms",
    "signature_algorithms_cert",
    "mldsa_signature_algorithms",
    "mldsa_signature_algorithms_cert",
}
CHAIN_FIELDS = {"signature_mixed_chain", "signature_mldsa_chain"}
CHAIN_IDENTIFIER_FIELDS = {"certificate_key", "certificate_signature", "signature"}

X25519_NOTE = (
    "Not a NIST-approved key agreement. Listed for inventory in the NSA advisory "
    "(curves other than P-384 or P-521)."
)


def latest_catalog() -> tuple[dict, Path]:
    dirs = sorted(
        (p for p in NIST.iterdir() if p.is_dir() and (p / "crypto-status.json").is_file()),
        key=lambda p: tuple(int(x) if x.isdigit() else 0 for x in p.name.replace("-", ".").split(".")),
    )
    directory = dirs[-1]
    return json.loads((directory / "crypto-status.json").read_text(encoding="utf-8")), directory


def load_mapping() -> dict:
    return yaml.safe_load(MAPPING.read_text(encoding="utf-8"))


def mapping_sections(mapping: dict) -> dict[str, dict]:
    return {
        name: entries
        for name, entries in mapping.items()
        if name not in MAPPING_METADATA and isinstance(entries, dict)
    }


def mapped_identifiers(mapping: dict) -> dict[str, tuple[str, str, dict]]:
    index: dict[str, tuple[str, str, dict]] = {}
    for section, entries in mapping_sections(mapping).items():
        for key, entry in entries.items():
            for identifier in entry.get("identifiers") or []:
                index.setdefault(str(identifier), (section, key, entry))
    return index


def unmapped_identifiers(mapping: dict) -> dict[str, str]:
    result: dict[str, str] = {}
    for item in mapping.get("unmapped") or []:
        result[str(item["identifier"])] = str(item.get("reason") or "")
    return result


def collect_identifier_values(value, found: set[str]) -> None:
    if isinstance(value, list):
        for item in value:
            collect_identifier_values(item, found)
    elif isinstance(value, dict):
        for key in CHAIN_IDENTIFIER_FIELDS:
            if key in value:
                collect_identifier_values(value[key], found)
    elif isinstance(value, str) and value not in ("", "None"):
        found.add(value)


def identifiers_in_document(path: Path) -> set[str]:
    document = json.loads(path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for row in document.get("results") or []:
        for field in IDENTIFIER_FIELDS:
            if field in row:
                collect_identifier_values(row[field], found)
        for field in CHAIN_FIELDS:
            value = row.get(field)
            if isinstance(value, dict):
                collect_identifier_values(value, found)
            elif isinstance(value, list):
                for item in value:
                    collect_identifier_values(item, found)
    return found


class NistMappingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.catalog, self.catalog_dir = latest_catalog()
        self.mapping = load_mapping()
        self.records = {record["id"]: record for record in self.catalog["records"]}

    def test_mapping_header_and_catalog_version(self) -> None:
        source = json.loads((self.catalog_dir / "SOURCE.json").read_text(encoding="utf-8"))
        self.assertEqual(self.mapping["format"], "postquantumindex-nist-mapping/1")
        self.assertEqual(self.mapping["catalog_version"], source["dataset_version"])
        self.assertEqual(self.mapping["catalog_schema_version"], source["schema_version"])

    def test_mapping_entries_point_to_existing_records_and_valid_parameters(self) -> None:
        all_parameter_ids = {item["id"] for item in self.catalog["parameters"]}
        valid_parameter_sets = {
            item["id"]: {str(v["value"]) for v in item.get("values") or []}
            for item in self.catalog["parameters"]
            if item.get("kind") == "named"
        }
        sections = mapping_sections(self.mapping)
        self.assertTrue(sections)
        for section, entries in sections.items():
            seen_in_section: set[str] = set()
            for key, entry in entries.items():
                identifiers = entry.get("identifiers")
                self.assertIsInstance(identifiers, list, f"{section}/{key}")
                self.assertTrue(identifiers, f"{section}/{key}")
                self.assertEqual(len(identifiers), len(set(identifiers)), f"{section}/{key}")
                overlap = seen_in_section & set(identifiers)
                self.assertFalse(overlap, f"{section}: duplicate identifiers {sorted(overlap)}")
                seen_in_section.update(identifiers)
                record_id = entry.get("record_id")
                record_ids = entry.get("record_ids")
                if record_ids is not None:
                    self.assertTrue(record_ids, f"{section}/{key}")
                    for rid in record_ids:
                        self.assertIn(rid, self.records, f"{section}/{key}")
                    self.assertIsNone(record_id, f"{section}/{key}")
                elif entry.get("tier") is None:
                    self.assertIn(record_id, self.records, f"{section}/{key}")
                else:
                    self.assertEqual(entry["tier"], "not_in_nist_catalog", f"{section}/{key}")
                for parameter, value in (entry.get("parameters") or {}).items():
                    self.assertIn(parameter, all_parameter_ids, f"{section}/{key}")
                    if parameter not in valid_parameter_sets:
                        continue
                    values = value if isinstance(value, list) else [value]
                    for item in values:
                        if isinstance(item, dict):
                            continue
                        self.assertIn(str(item), valid_parameter_sets[parameter], f"{section}/{key}")

    def test_special_cases_match_the_work_order(self) -> None:
        tls_groups = self.mapping["tls_named_groups"]
        for key in ("x25519-alone", "x448-alone"):
            entry = tls_groups[key]
            self.assertEqual(entry["tier"], "not_in_nist_catalog")
            self.assertEqual(entry["note"], X25519_NOTE)
            self.assertIn("X25519" if key.startswith("x25519") else "X448", entry["identifiers"])

        hybrid = tls_groups["x25519mlkem768"]
        self.assertEqual(hybrid["record_id"], "ml-kem")
        self.assertEqual(hybrid["parameters"], {"parameter_set": "ML-KEM-768"})
        self.assertEqual(hybrid["classical_component"]["identifier"], "X25519")
        self.assertEqual(hybrid["classical_component"]["tier"], "not_in_nist_catalog")
        self.assertIn("composite", hybrid["note"])

        for key, curve in (("secp256r1mlkem768", "P-256"), ("secp384r1mlkem1024", "P-384")):
            entry = tls_groups[key]
            self.assertEqual(entry["record_id"], "ml-kem")
            self.assertEqual(entry["classical_component"]["record_id"], "ecdh")
            self.assertEqual(entry["classical_component"]["parameters"], {"curve": curve})
            self.assertIn("composite", entry["note"])

        sntrup = self.mapping["ssh_kex_methods"]["sntrup761"]
        self.assertEqual(sntrup["tier"], "not_in_nist_catalog")
        self.assertIn("sntrup761x25519-sha512", sntrup["identifiers"])
        self.assertIn("sntrup761x25519-sha512@openssh.com", sntrup["identifiers"])

        dual = self.mapping["ssh_host_key_types"]["ssh-mldsa44-ed25519"]
        self.assertEqual(dual["record_id"], "ml-dsa")
        self.assertEqual(dual["parameters"], {"parameter_set": "ML-DSA-44"})
        self.assertEqual(dual["classical_component"]["record_id"], "eddsa")
        self.assertEqual(dual["classical_component"]["parameters"], {"curve": "edwards25519"})
        self.assertIn("dual signature", dual["note"])

    def test_required_cover_lists_are_mapped(self) -> None:
        mapped = mapped_identifiers(self.mapping)
        required = [
            "23", "24", "25", "29", "256", "257", "258", "259", "260",
            "512", "513", "514",
            "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
            "0x0403", "0x0503", "0x0603", "0x0807", "0x0808",
            "rsa_pss_rsae_sha256", "rsa_pss_pss_sha512",
            "rsa_pkcs1_sha256", "rsa_pkcs1_sha512",
            "0x0904", "0x0905", "0x0906",
            "ecdsa_secp256r1_sha256", "ed25519", "ed448",
            "EC P-256", "EC P-384", "RSA-2048", "ecdsa-with-SHA256",
            "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521", "rsa-sha2-256", "rsa-sha2-512",
            "ssh-dss", "ssh-mldsa44-ed25519", "mlkem768x25519-sha256",
            "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
            "1", "2", "5", "14", "15", "16", "17", "18",
            "19", "20", "21", "22", "23", "24", "35", "36", "37",
        ]
        for value in range(0x0911, 0x091D):
            required.append(f"0x{value:04x}")
        missing = [identifier for identifier in required if identifier not in mapped]
        self.assertEqual(missing, [], f"required identifiers missing: {missing}")

        # JOSE and COSE identifiers from the catalog must all be covered.
        jose = {
            str(item["value"])
            for record in self.catalog["records"]
            for item in ((record.get("identifiers") or {}).get("iana") or [])
            if item.get("registry") == "jose-alg"
        }
        cose = {
            str(item["value"])
            for record in self.catalog["records"]
            for item in ((record.get("identifiers") or {}).get("iana") or [])
            if item.get("registry") == "cose-alg"
        }
        self.assertFalse(jose - set(mapped))
        self.assertFalse(cose - set(mapped))

        # Catalog OID and CycloneDX identifier blocks are carried in the mapping.
        oids = {
            str(item["value"])
            for record in self.catalog["records"]
            for item in ((record.get("identifiers") or {}).get("oid") or [])
        }
        cdx = {
            str(item["name"])
            for record in self.catalog["records"]
            for item in ((record.get("identifiers") or {}).get("cyclonedx") or [])
        }
        self.assertFalse(oids - set(mapped))
        self.assertFalse(cdx - set(mapped))

    def test_every_identifier_in_latest_results_and_endpoints_is_mapped_or_explicitly_unmapped(self) -> None:
        mapped = mapped_identifiers(self.mapping)
        unmapped = unmapped_identifiers(self.mapping)
        for path in (ROOT / "index" / "results" / "latest.json", ROOT / "index" / "endpoints" / "latest.json"):
            identifiers = identifiers_in_document(path)
            self.assertTrue(identifiers, f"no identifiers read from {path}")
            silent_misses = sorted(
                identifier
                for identifier in identifiers
                if identifier not in mapped and identifier not in unmapped
            )
            self.assertEqual(silent_misses, [], f"{path.relative_to(ROOT)}: silent misses {silent_misses}")
            for identifier in identifiers:
                if identifier in unmapped:
                    self.assertTrue(unmapped[identifier].strip(), f"{identifier} has no reason")

    def test_unmapped_entries_have_reasons_and_do_not_duplicate_mapped_keys(self) -> None:
        mapped = mapped_identifiers(self.mapping)
        unmapped = self.mapping.get("unmapped")
        self.assertIsInstance(unmapped, list)
        self.assertTrue(unmapped)
        seen: set[str] = set()
        for item in unmapped:
            identifier = str(item["identifier"])
            reason = str(item.get("reason") or "")
            self.assertTrue(reason.strip(), identifier)
            self.assertNotIn(identifier, seen)
            self.assertNotIn(identifier, mapped)
            seen.add(identifier)

    def test_hand_written_entries_carry_a_comment(self) -> None:
        text = MAPPING.read_text(encoding="utf-8")
        self.assertIn("# hand-written:", text)
        # Every hand-written comment cites either a catalog record or an explicit absence.
        for match in re.finditer(r"# hand-written:(.*)", text):
            comment = match.group(1)
            self.assertTrue(
                "catalog record" in comment
                or "catalog OID" in comment
                or "special case" in comment,
                comment,
            )


if __name__ == "__main__":
    unittest.main()
