from __future__ import annotations

import json
import re
import unittest
from datetime import date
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
KYBER_NOTE = "pre-standard Kyber, not ML-KEM (FIPS 203)"

# Namespace each structured field belongs to, for namespace-aware lookup.
FIELD_NAMESPACES = {
    "key_exchange": ("tls_named_groups", "ssh_kex_methods", "ike_groups"),
    "cnsa2_key_exchange": ("tls_named_groups", "ssh_kex_methods", "ike_groups"),
    "fips_key_exchange": ("tls_named_groups", "ssh_kex_methods", "ike_groups"),
    "signature": ("handshake_signature_algorithms",),
    "signature_default": ("handshake_signature_algorithms",),
    "signature_mldsa": ("handshake_signature_algorithms",),
    "certificate_key": ("certificate_key_types",),
    "certificate_signature": ("certificate_signature_algorithms",),
    "ssh_host_keys": ("ssh_host_key_types",),
    "signature_algorithms": ("tls_signature_schemes",),
    "signature_algorithms_cert": ("tls_signature_schemes",),
    "mldsa_signature_algorithms": ("tls_signature_schemes",),
    "mldsa_signature_algorithms_cert": ("tls_signature_schemes",),
}

STATUS_RANK = {"acceptable": 0, "deprecated": 1, "legacy_use": 2, "disallowed": 3}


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
        name: section
        for name, section in mapping.items()
        if name not in MAPPING_METADATA and isinstance(section, dict)
    }


def lookup(mapping: dict, namespace: str, identifier: str) -> dict | None:
    """Lookup by (namespace, identifier) only; there is no global identifier lookup."""
    section = mapping[namespace]
    for entry in section["entries"].values():
        if str(identifier) in [str(x) for x in entry.get("identifiers") or []]:
            return entry
    for rule in section.get("rules") or []:
        match = re.fullmatch(str(rule["pattern"]), str(identifier))
        if not match:
            continue
        value = str(rule["value"])
        for index, group in enumerate(match.groups(), start=1):
            value = value.replace(f"${index}", group)
        if value.isdigit():
            value = int(value)
        return {
            "identifiers": [str(identifier)],
            "record_id": rule["record_id"],
            "parameters": {rule["parameter"]: value},
            "requires": [],
            "rule": rule,
        }
    return None


def unmapped_identifiers(mapping: dict) -> dict[str, dict]:
    return {
        str(item["identifier"]): item
        for item in mapping.get("unmapped") or []
    }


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


def catalog_status_from_row(record: dict, use: str, as_of: date, supplied: dict) -> str | None:
    for row in record.get("status") or []:
        if use not in (row.get("uses") or []):
            continue
        row_params = row.get("parameters") or {}
        matched = True
        for key, constraint in row_params.items():
            if key not in supplied:
                matched = False
                break
            value = supplied[key]
            if isinstance(constraint, dict):
                if "gte" in constraint and int(value) < int(constraint["gte"]):
                    matched = False
                if "lt" in constraint and int(value) >= int(constraint["lt"]):
                    matched = False
            elif isinstance(constraint, list):
                if str(value) not in [str(x) for x in constraint]:
                    matched = False
            elif value != constraint:
                matched = False
            if not matched:
                break
        if not matched:
            continue
        for step in row.get("timeline") or []:
            if "from" in step and as_of < date.fromisoformat(step["from"]):
                continue
            if "until" in step and as_of > date.fromisoformat(step["until"]):
                continue
            return step["status"]
    return None


def combined_status(entry: dict, use: str, as_of: date, supplied: dict, records: dict) -> str:
    algorithm_status = catalog_status_from_row(
        records[entry["record_id"]], use, as_of, supplied
    )
    statuses = []
    if algorithm_status is not None:
        statuses.append(algorithm_status)
    for hash_id in entry.get("with") or []:
        hash_status = catalog_status_from_row(records[hash_id], use, as_of, {})
        if hash_status is not None:
            statuses.append(hash_status)
    if not statuses:
        return "not_determined"
    return max(statuses, key=lambda status: STATUS_RANK[status])


def rust_strings_between(path: Path, start_marker: str, end_marker: str) -> list[str]:
    text = path.read_text(encoding="utf-8")
    start = text.index(start_marker)
    end = text.index(end_marker, start)
    return re.findall(r'"([^"]+)"', text[start:end])


class NistMappingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.catalog, self.catalog_dir = latest_catalog()
        self.mapping = load_mapping()
        self.records = {record["id"]: record for record in self.catalog["records"]}
        self.unmapped = unmapped_identifiers(self.mapping)

    def lookup(self, namespace: str, identifier: str) -> dict | None:
        return lookup(self.mapping, namespace, identifier)

    def assert_known(self, namespaces: tuple[str, ...], identifier: str, context: str) -> None:
        if identifier in self.unmapped:
            return
        if any(self.lookup(namespace, identifier) for namespace in namespaces):
            return
        self.fail(f"{context}: identifier {identifier!r} is neither mapped in {namespaces} nor unmapped")

    def test_mapping_header_and_catalog_version(self) -> None:
        source = json.loads((self.catalog_dir / "SOURCE.json").read_text(encoding="utf-8"))
        self.assertEqual(self.mapping["format"], "postquantumindex-nist-mapping/2")
        self.assertEqual(self.mapping["catalog_version"], source["dataset_version"])
        self.assertEqual(self.mapping["catalog_schema_version"], source["schema_version"])
        header = MAPPING.read_text(encoding="utf-8")[:4000]
        self.assertIn("Lookup is by (namespace, identifier)", header)
        self.assertIn("default_use", header)
        self.assertIn("a peer could not newly sign with this from <date>", header)
        self.assertIn("worse of the algorithm status and the hash status", header)
        self.assertIn("not_determined", header)

    def test_each_section_has_default_use_and_valid_entries(self) -> None:
        allowed_uses = {
            "sign", "verify", "ke-initiate", "ke-recompute", "key-establish",
            "mac-generate", "encrypt", "wrap", "derive", "generate",
        }
        all_parameter_ids = {item["id"] for item in self.catalog["parameters"]}
        valid_parameter_sets = {
            item["id"]: {str(v["value"]) for v in item.get("values") or []}
            for item in self.catalog["parameters"]
            if item.get("kind") == "named"
        }
        for section_name, section in mapping_sections(self.mapping).items():
            if section_name in {"catalog_oids", "catalog_cyclonedx"}:
                self.assertIsNone(section.get("default_use"), section_name)
            else:
                self.assertIn(section.get("default_use"), allowed_uses, section_name)
            entries = section.get("entries")
            self.assertIsInstance(entries, dict, section_name)
            self.assertTrue(entries, section_name)
            seen_in_section: set[str] = set()
            for key, entry in entries.items():
                identifiers = entry.get("identifiers")
                self.assertIsInstance(identifiers, list, f"{section_name}/{key}")
                self.assertTrue(identifiers, f"{section_name}/{key}")
                self.assertEqual(len(identifiers), len(set(identifiers)), f"{section_name}/{key}")
                overlap = seen_in_section & set(identifiers)
                self.assertFalse(overlap, f"{section_name}: duplicate identifiers {sorted(overlap)}")
                seen_in_section.update(identifiers)

                record_id = entry.get("record_id")
                record_ids = entry.get("record_ids")
                if record_ids is not None:
                    self.assertTrue(record_ids, f"{section_name}/{key}")
                    for rid in record_ids:
                        self.assertIn(rid, self.records, f"{section_name}/{key}")
                    self.assertIsNone(record_id, f"{section_name}/{key}")
                elif entry.get("tier") is None:
                    self.assertIn(record_id, self.records, f"{section_name}/{key}")
                else:
                    self.assertEqual(entry["tier"], "not_in_nist_catalog", f"{section_name}/{key}")
                if entry.get("use"):
                    self.assertIn(entry["use"], allowed_uses, f"{section_name}/{key}")
                for parameter, value in (entry.get("parameters") or {}).items():
                    self.assertIn(parameter, all_parameter_ids, f"{section_name}/{key}")
                    if parameter not in valid_parameter_sets:
                        continue
                    values = value if isinstance(value, list) else [value]
                    for item in values:
                        if isinstance(item, dict):
                            continue
                        self.assertIn(str(item), valid_parameter_sets[parameter], f"{section_name}/{key}")
                for hash_id in entry.get("with") or []:
                    self.assertIn(hash_id, self.records, f"{section_name}/{key}")
                    self.assertEqual(
                        self.records[hash_id].get("function"),
                        "hash",
                        f"{section_name}/{key}: with entry {hash_id} is not a hash record",
                    )

    def test_missing_status_parameters_are_declared_in_requires(self) -> None:
        for section_name, section in mapping_sections(self.mapping).items():
            for key, entry in section["entries"].items():
                rid = entry.get("record_id")
                params = entry.get("parameters") or {}
                requires = set(entry.get("requires") or [])
                if rid in {"ecdh", "ecdsa", "eddsa"} and "curve" not in params:
                    self.assertIn("curve", requires, f"{section_name}/{key}")
                if rid in {
                    "rsassa-pss", "rsassa-pkcs1-v1_5", "rsa-oaep", "rsa-kas", "rsa-ke-nonconforming",
                } and "modulus_bits" not in params:
                    self.assertIn("modulus_bits", requires, f"{section_name}/{key}")
                if rid in {"ffdh", "ffmqv"} and "p_bits" not in params:
                    self.assertIn("p_bits", requires, f"{section_name}/{key}")
                if requires:
                    for parameter in requires:
                        self.assertNotIn(parameter, params, f"{section_name}/{key}")

        checks = [
            ("tls_signature_schemes", "rsa_pss_rsae_sha256", "modulus_bits"),
            ("tls_signature_schemes", "rsa_pkcs1_sha1", "modulus_bits"),
            ("tls_signature_schemes", "ecdsa_sha1", "curve"),
            ("tls_signature_schemes", "ecdsa-with-not-a-real-id", None),
            ("certificate_key_types", "EC", "curve"),
            ("certificate_key_types", "RSA", "modulus_bits"),
            ("certificate_signature_algorithms", "ECDSA (DER)", "curve"),
            ("certificate_signature_algorithms", "ecdsa-with-SHA256", "curve"),
            ("certificate_signature_algorithms", "ecdsa-with-SHA384", "curve"),
            ("certificate_signature_algorithms", "sha256WithRSAEncryption", "modulus_bits"),
            ("certificate_signature_algorithms", "RSASSA-PSS", "modulus_bits"),
            ("handshake_signature_algorithms", "RSA_PSS_SHA256", "modulus_bits"),
            ("handshake_signature_algorithms", "ECDSA_NISTP256_SHA256", None),
            ("ssh_host_key_types", "rsa-sha2-256", "modulus_bits"),
            ("ssh_host_key_types", "rsa-sha2-512", "modulus_bits"),
            ("ssh_host_key_types", "ssh-rsa", "modulus_bits"),
            ("ssh_kex_methods", "diffie-hellman-group-exchange-sha256", "p_bits"),
            ("jose_algorithms", "EdDSA", "curve"),
            ("jose_algorithms", "ECDH-ES", "curve"),
            ("jose_algorithms", "RSA-OAEP", "modulus_bits"),
        ]
        for namespace, identifier, required in checks:
            entry = self.lookup(namespace, identifier)
            if required is None:
                if identifier == "ecdsa-with-not-a-real-id":
                    self.assertIsNone(entry)
                else:
                    self.assertIsNotNone(entry, f"{namespace}/{identifier}")
                    self.assertNotIn("curve", entry.get("requires") or [], f"{namespace}/{identifier}")
                    self.assertNotIn("modulus_bits", entry.get("requires") or [], f"{namespace}/{identifier}")
                continue
            self.assertIsNotNone(entry, f"{namespace}/{identifier}")
            self.assertIn(required, entry.get("requires") or [], f"{namespace}/{identifier}")

    def test_review_fixes_a1_a3_and_section_default_use(self) -> None:
        group1 = self.lookup("ssh_kex_methods", "diffie-hellman-group1-sha1")
        self.assertIsNotNone(group1)
        self.assertEqual(group1["parameters"], {"p_bits": 1024, "domain_parameters": "safe-prime"})

        rsa_sha1 = self.lookup("tls_signature_schemes", "0x0201")
        ecdsa_sha1 = self.lookup("tls_signature_schemes", "0x0203")
        self.assertIsNotNone(rsa_sha1)
        self.assertIsNotNone(ecdsa_sha1)
        self.assertEqual(rsa_sha1["record_id"], "rsassa-pkcs1-v1_5")
        self.assertEqual(ecdsa_sha1["record_id"], "ecdsa")
        self.assertEqual(rsa_sha1["with"], ["sha-1"])
        self.assertEqual(ecdsa_sha1["with"], ["sha-1"])
        self.assertTrue(rsa_sha1.get("source"))
        self.assertTrue(ecdsa_sha1.get("source"))
        self.assertNotIn("0x0201", self.unmapped)
        self.assertNotIn("0x0203", self.unmapped)

        defaults = {
            "tls_named_groups": "ke-initiate",
            "ssh_kex_methods": "ke-initiate",
            "ike_groups": "ke-initiate",
            "tls_signature_schemes": "sign",
            "certificate_signature_algorithms": "sign",
            "handshake_signature_algorithms": "sign",
            "ssh_host_key_types": "sign",
        }
        for section, expected in defaults.items():
            self.assertEqual(self.mapping[section]["default_use"], expected, section)

    def test_review_followup_multi_record_and_cyclonedx_x931(self) -> None:
        multi = [
            (section_name, key, entry)
            for section_name, section in mapping_sections(self.mapping).items()
            for key, entry in section["entries"].items()
            if entry.get("record_ids")
        ]
        self.assertEqual(len(multi), 7, [(s, k) for s, k, _ in multi])
        x931 = self.lookup("catalog_cyclonedx", "RSA-X9.31")
        self.assertIsNotNone(x931)
        self.assertEqual(x931["record_id"], "rsa-x9-31")
        self.assertIn("modulus_bits", x931.get("requires") or [])

    def test_hash_combination_rule_examples(self) -> None:
        today = date(2026, 12, 31)
        sha1 = self.lookup("certificate_signature_algorithms", "sha1WithRSAEncryption")
        self.assertIsNotNone(sha1)
        self.assertEqual(sha1.get("with"), ["sha-1"])
        self.assertIn("modulus_bits", sha1.get("requires") or [])
        self.assertEqual(
            combined_status(sha1, "sign", today, {"modulus_bits": 2048}, self.records),
            "disallowed",
        )
        ecdsa_sha224 = self.lookup("tls_signature_schemes", "ecdsa_sha224")
        self.assertIsNotNone(ecdsa_sha224)
        self.assertEqual(ecdsa_sha224.get("with"), ["sha-224"])
        self.assertIn("curve", ecdsa_sha224.get("requires") or [])
        self.assertEqual(
            combined_status(ecdsa_sha224, "sign", today, {"curve": "P-384"}, self.records),
            "deprecated",
        )

    def test_special_cases_match_the_work_order(self) -> None:
        tls_groups = self.mapping["tls_named_groups"]["entries"]
        for key, identifier in (("x25519-alone", "X25519"), ("x448-alone", "X448")):
            entry = tls_groups[key]
            self.assertEqual(entry["tier"], "not_in_nist_catalog")
            self.assertEqual(entry["note"], X25519_NOTE)
            self.assertIn(identifier, entry["identifiers"])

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

        sm2 = tls_groups["curvesm2mlkem768"]
        self.assertEqual(sm2["record_id"], "ml-kem")
        self.assertEqual(sm2["parameters"], {"parameter_set": "ML-KEM-768"})
        self.assertEqual(sm2["classical_component"]["identifier"], "curveSM2")
        self.assertEqual(sm2["classical_component"]["tier"], "not_in_nist_catalog")

        for key in ("x25519kyber768draft00", "secp256r1kyber768draft00"):
            entry = tls_groups[key]
            self.assertNotIn("record_id", entry)
            self.assertEqual(entry["tier"], "not_in_nist_catalog")
            self.assertEqual(entry["note"], KYBER_NOTE)

        sntrup = self.mapping["ssh_kex_methods"]["entries"]["sntrup761"]
        self.assertEqual(sntrup["tier"], "not_in_nist_catalog")
        self.assertIn("sntrup761x25519-sha512", sntrup["identifiers"])
        self.assertIn("sntrup761x25519-sha512@openssh.com", sntrup["identifiers"])

        dual = self.mapping["ssh_host_key_types"]["entries"]["ssh-mldsa44-ed25519"]
        self.assertEqual(dual["record_id"], "ml-dsa")
        self.assertEqual(dual["parameters"], {"parameter_set": "ML-DSA-44"})
        self.assertEqual(dual["classical_component"]["record_id"], "eddsa")
        self.assertEqual(dual["classical_component"]["parameters"], {"curve": "edwards25519"})
        self.assertIn("dual signature", dual["note"])
        self.assertNotIn("ssh-mldsa65", MAPPING.read_text(encoding="utf-8"))
        self.assertNotIn("ssh-mldsa87", MAPPING.read_text(encoding="utf-8"))

        curve448 = self.mapping["ssh_kex_methods"]["entries"]["curve448-sha512"]
        self.assertEqual(curve448["tier"], "not_in_nist_catalog")
        self.assertEqual(curve448["note"], X25519_NOTE)

    def test_namespace_lookup_keeps_colliding_numbers_distinct(self) -> None:
        expected = {
            ("tls_named_groups", "19"): ("ecdh", {"curve": "P-192"}),
            ("ike_groups", "19"): ("ecdh", {"curve": "P-256"}),
            ("tls_named_groups", "23"): ("ecdh", {"curve": "P-256"}),
            ("ike_groups", "23"): ("ffdh", {"p_bits": 2048, "domain_parameters": "FIPS 186-type"}),
            ("tls_named_groups", "24"): ("ecdh", {"curve": "P-384"}),
            ("ike_groups", "24"): ("ffdh", {"p_bits": 2048, "domain_parameters": "FIPS 186-type"}),
            ("tls_named_groups", "25"): ("ecdh", {"curve": "P-521"}),
            ("ike_groups", "25"): ("ecdh", {"curve": "P-192"}),
        }
        for (namespace, identifier), (record_id, parameters) in expected.items():
            entry = self.lookup(namespace, identifier)
            self.assertIsNotNone(entry, f"{namespace}/{identifier}")
            self.assertEqual(entry["record_id"], record_id, f"{namespace}/{identifier}")
            self.assertEqual(entry.get("parameters"), parameters, f"{namespace}/{identifier}")
        self.assertNotEqual(
            self.lookup("tls_named_groups", "23"),
            self.lookup("ike_groups", "23"),
        )

    def test_rsa_key_type_rule_parses_any_size(self) -> None:
        section = self.mapping["certificate_key_types"]
        self.assertTrue(section.get("rules"))
        self.assertFalse(
            any(
                re.fullmatch(r"RSA-[0-9]+", str(identifier))
                for entry in section["entries"].values()
                for identifier in entry["identifiers"]
            ),
            "RSA size-by-size entries must be replaced by the rule",
        )
        for bits in (512, 2047, 2048, 7680):
            entry = self.lookup("certificate_key_types", f"RSA-{bits}")
            self.assertIsNotNone(entry, f"RSA-{bits}")
            self.assertEqual(entry["record_id"], "rsassa-pss")
            self.assertEqual(entry["parameters"], {"modulus_bits": bits})
            today = date(2026, 12, 31)
            status = catalog_status_from_row(
                self.records["rsassa-pss"], "sign", today, entry["parameters"]
            )
            if bits < 2048:
                self.assertEqual(status, "disallowed", f"RSA-{bits}")
            else:
                self.assertEqual(status, "acceptable", f"RSA-{bits}")

    def test_jose_and_ssh_coverage_additions(self) -> None:
        for name in (
            "EdDSA", "ES256K", "ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW",
            "ECDH-ES+A256KW", "dir", "none", "PBES2-HS256+A128KW",
            "PBES2-HS384+A192KW", "PBES2-HS512+A256KW",
        ):
            self.assert_known(("jose_algorithms",), name, "JOSE")
        eddsa = self.lookup("jose_algorithms", "EdDSA")
        self.assertIsNotNone(eddsa)
        self.assertEqual(eddsa["record_id"], "eddsa")
        self.assertIn("curve", eddsa["requires"])
        for name in ("ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW"):
            entry = self.lookup("jose_algorithms", name)
            self.assertIsNotNone(entry)
            self.assertEqual(entry["record_id"], "ecdh")
            self.assertIn("curve", entry["requires"])
            self.assertIn("X25519", entry["note"])
        for name, hash_value in (
            ("PBES2-HS256+A128KW", "SHA-256"),
            ("PBES2-HS384+A192KW", "SHA-384"),
            ("PBES2-HS512+A256KW", "SHA-512"),
        ):
            entry = self.lookup("jose_algorithms", name)
            self.assertIsNotNone(entry)
            self.assertEqual(entry["record_id"], "pbkdf")
            self.assertEqual(entry["parameters"], {"hash": hash_value})
        self.assertIn("ES256K", self.unmapped)
        self.assertIn("dir", self.unmapped)
        self.assertIn("none", self.unmapped)

        for name in (
            "diffie-hellman-group-exchange-sha1", "diffie-hellman-group-exchange-sha256",
            "curve448-sha512",
        ):
            self.assert_known(("ssh_kex_methods",), name, "SSH kex")
        gex = self.lookup("ssh_kex_methods", "diffie-hellman-group-exchange-sha256")
        self.assertIn("p_bits", gex["requires"])
        self.assertEqual(gex["parameters"], {"domain_parameters": "safe-prime"})
        for name in (
            "mlkem768nistp256-sha256", "mlkem1024-sha384", "mlkem1024nistp384-sha384",
            "mlkem768x25519-sha256", "sntrup761x25519-sha512",
            "sntrup761x25519-sha512@openssh.com",
        ):
            self.assert_known(("ssh_kex_methods",), name, "SSH kex")
        p256 = self.lookup("ssh_kex_methods", "mlkem768nistp256-sha256")
        self.assertEqual(p256["record_id"], "ml-kem")
        self.assertEqual(p256["parameters"], {"parameter_set": "ML-KEM-768"})
        self.assertEqual(p256["classical_component"]["parameters"], {"curve": "P-256"})
        pure = self.lookup("ssh_kex_methods", "mlkem1024-sha384")
        self.assertEqual(pure["record_id"], "ml-kem")
        self.assertEqual(pure["parameters"], {"parameter_set": "ML-KEM-1024"})
        self.assertNotIn("classical_component", pure)
        for name in (
            "ssh-ed25519-cert-v01@openssh.com",
            "sk-ssh-ed25519-cert-v01@openssh.com",
            "ecdsa-sha2-nistp256-cert-v01@openssh.com",
            "ecdsa-sha2-nistp384-cert-v01@openssh.com",
            "ecdsa-sha2-nistp521-cert-v01@openssh.com",
            "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
            "ssh-rsa-cert-v01@openssh.com",
            "rsa-sha2-256-cert-v01@openssh.com",
            "rsa-sha2-512-cert-v01@openssh.com",
            "ssh-dss-cert-v01@openssh.com",
            "ssh-mldsa44-ed25519-cert",
        ):
            self.assert_known(("ssh_host_key_types",), name, "SSH cert host key")

    def test_required_cover_lists_are_mapped(self) -> None:
        tls_groups = [
            "23", "24", "25", "29", "256", "257", "258", "259", "260",
            "512", "513", "514",
            "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
            "curveSM2MLKEM768", "X25519Kyber768Draft00", "SecP256r1Kyber768Draft00",
        ]
        for identifier in tls_groups:
            self.assertIsNotNone(self.lookup("tls_named_groups", identifier), identifier)

        tls_sigs = [
            "0x0201", "0x0203", "0x0403", "0x0503", "0x0603", "0x0807", "0x0808",
            "rsa_pss_rsae_sha256", "rsa_pss_pss_sha512",
            "rsa_pkcs1_sha256", "rsa_pkcs1_sha512",
            "0x0904", "0x0905", "0x0906",
            "ecdsa_secp256r1_sha256", "ed25519", "ed448",
        ]
        for value in range(0x0911, 0x091D):
            tls_sigs.append(f"0x{value:04x}")
        for identifier in tls_sigs:
            self.assertIsNotNone(self.lookup("tls_signature_schemes", identifier), identifier)

        for identifier in (
            "EC P-256", "EC P-384", "RSA-2048", "ML-DSA-65",
        ):
            self.assertIsNotNone(self.lookup("certificate_key_types", identifier), identifier)
        for identifier in ("ecdsa-with-SHA256", "sha256WithRSAEncryption", "RSASSA-PSS"):
            self.assertIsNotNone(
                self.lookup("certificate_signature_algorithms", identifier), identifier
            )

        for identifier in (
            "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521", "rsa-sha2-256", "rsa-sha2-512",
            "ssh-dss", "ssh-mldsa44-ed25519", "mlkem768x25519-sha256",
            "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
        ):
            self.assertIsNotNone(self.lookup("ssh_host_key_types", identifier) or
                                 self.lookup("ssh_kex_methods", identifier), identifier)

        for identifier in (
            "1", "2", "5", "14", "15", "16", "17", "18",
            "19", "20", "21", "22", "23", "24", "35", "36", "37",
        ):
            self.assertIsNotNone(self.lookup("ike_groups", identifier), identifier)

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
        self.assertFalse({v for v in jose if not self.lookup("jose_algorithms", v) and v not in self.unmapped})
        self.assertFalse({v for v in cose if not self.lookup("cose_algorithms", v) and v not in self.unmapped})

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
        self.assertFalse({v for v in oids if not self.lookup("catalog_oids", v)})
        self.assertFalse({v for v in cdx if not self.lookup("catalog_cyclonedx", v)})

    def test_every_identifier_in_latest_results_and_endpoints_is_mapped_or_explicitly_unmapped(self) -> None:
        for path in (ROOT / "index" / "results" / "latest.json", ROOT / "index" / "endpoints" / "latest.json"):
            identifiers = identifiers_in_document(path)
            self.assertTrue(identifiers, f"no identifiers read from {path}")
            # Collect with field context so lookup stays namespace-aware.
            document = json.loads(path.read_text(encoding="utf-8"))
            for row in document.get("results") or []:
                for field, namespaces in FIELD_NAMESPACES.items():
                    if field not in row:
                        continue
                    values: set[str] = set()
                    collect_identifier_values(row[field], values)
                    for value in values:
                        if value in self.unmapped:
                            item = self.unmapped[value]
                            self.assertTrue(str(item.get("reason") or "").strip(), value)
                            self.assertTrue(str(item.get("source") or "").strip(), value)
                            continue
                        self.assertTrue(
                            any(self.lookup(namespace, value) for namespace in namespaces),
                            f"{path.relative_to(ROOT)} {field}: silent miss {value!r} in {namespaces}",
                        )
                for field in CHAIN_FIELDS:
                    value = row.get(field)
                    if isinstance(value, dict):
                        items = [value]
                    elif isinstance(value, list):
                        items = value
                    else:
                        items = []
                    for item in items:
                        if not isinstance(item, dict):
                            continue
                        for key in ("certificate_key", "certificate_signature", "signature"):
                            if key not in item:
                                continue
                            values = set()
                            collect_identifier_values(item[key], values)
                            for identifier in values:
                                if identifier in self.unmapped:
                                    continue
                                namespaces = (
                                    ("certificate_key_types",) if key == "certificate_key"
                                    else ("certificate_signature_algorithms",)
                                )
                                self.assertTrue(
                                    any(self.lookup(namespace, identifier) for namespace in namespaces),
                                    f"{path.relative_to(ROOT)} {field}.{key}: silent miss {identifier!r}",
                                )

    def test_source_emitted_identifiers_are_mapped_or_explicitly_unmapped(self) -> None:
        group_names = (
            rust_strings_between(
                ROOT / "src" / "lib.rs",
                "pub fn group_name_opt",
                "/// Name of a TLS signature scheme",
            )
            + rust_strings_between(
                ROOT / "src" / "tls.rs",
                "fn registered_group",
                "/// Records a TLS",
            )
        )
        signature_names = rust_strings_between(
            ROOT / "src" / "lib.rs",
            "pub fn signature_scheme_name",
            "/// Name of a TLS cipher suite",
        )
        ssh_kex_names = rust_strings_between(
            ROOT / "src" / "ssh.rs",
            "pub const PQ_KEX",
            "];",
        )
        pinned = (
            (ROOT / "tests" / "fixtures" / "openssh-10.6p1-ssh-q-key.txt")
            .read_text(encoding="utf-8")
            .splitlines()
            + (ROOT / "tests" / "fixtures" / "openssh-10.6p1-ssh-q-kex.txt")
            .read_text(encoding="utf-8")
            .splitlines()
        )

        for name in group_names:
            if "{" in name or name.startswith("0x"):
                continue
            self.assert_known(("tls_named_groups",), name, "src group table")
        for name in signature_names:
            if "{" in name or name.startswith("0x"):
                continue
            self.assert_known(("tls_signature_schemes",), name, "src signature table")
        for name in ssh_kex_names + ["mlkem1024-sha384"]:
            self.assert_known(("ssh_kex_methods",), name, "src SSH kex table")
        for name in pinned:
            name = name.strip()
            if not name:
                continue
            self.assert_known(
                ("ssh_kex_methods", "ssh_host_key_types"),
                name,
                "pinned OpenSSH 10.6p1 ssh -Q output",
            )
        for name in (
            "EdDSA", "ES256K", "ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW",
            "ECDH-ES+A256KW", "dir", "none", "PBES2-HS256+A128KW",
            "PBES2-HS384+A192KW", "PBES2-HS512+A256KW",
        ):
            self.assert_known(("jose_algorithms",), name, "JOSE required set")

    def test_unmapped_entries_have_reasons_and_sources(self) -> None:
        unmapped = self.mapping.get("unmapped")
        self.assertIsInstance(unmapped, list)
        self.assertTrue(unmapped)
        seen: set[str] = set()
        for item in unmapped:
            identifier = str(item["identifier"])
            self.assertTrue(str(item.get("reason") or "").strip(), identifier)
            self.assertTrue(str(item.get("source") or "").strip(), identifier)
            self.assertNotIn(identifier, seen)
            seen.add(identifier)

    def test_hand_written_entries_carry_a_source(self) -> None:
        raw_lines = MAPPING.read_text(encoding="utf-8").splitlines()
        hand_sections: dict[str, dict] = {}
        current_section: str | None = None
        pending_hand = False
        for line in raw_lines:
            if line and not line.startswith(" ") and line.endswith(":"):
                current_section = line[:-1]
                continue
            stripped = line.strip()
            if stripped.startswith("# hand-written"):
                pending_hand = True
                continue
            if pending_hand and stripped and not stripped.startswith("#"):
                match = re.match(r"([A-Za-z0-9_-]+):", stripped)
                self.assertIsNotNone(match, stripped)
                key = match.group(1)
                self.assertIsNotNone(current_section, stripped)
                entry = self.mapping[current_section]["entries"][key]
                self.assertTrue(
                    str(entry.get("source") or "").strip(),
                    f"{current_section}/{key} is hand-written without source",
                )
                hand_sections.setdefault(current_section, {})[key] = entry
                pending_hand = False
        self.assertTrue(hand_sections)
        self.assertIn("ssh_kex_methods", hand_sections)
        self.assertIn("tls_signature_schemes", hand_sections)


if __name__ == "__main__":
    unittest.main()
