"""Compact Post-Quantum Index verdict data."""
from __future__ import annotations
import json
from pathlib import Path
from typing import Any, Literal, TypedDict

__version__ = "1.1.7"
SignatureVerdict = Literal["ready", "partial", "not_ready", "unknown", "interop_gap", "not_measured"]
CheckResult = Literal["pass", "fail", "not_tested", "not_applicable", "could_not_test", "interop_gap"]
ProfileLevel = Literal["pass", "fail", "incomplete", "not_evaluated"]
VersionState = Literal["ready", "after_config", "not_ready", "depends_on_base", "unknown", "not_measured_below_floor"]
StopPoint = Literal["before_client_hello", "before_server_hello", "after_certificate", "after_certificate_verify", "completed", "unknown"]

class SignatureChainResult(TypedDict, total=False):
    signature_verdict: SignatureVerdict
    signature_detail: str
    stop_point: StopPoint
    certificate_key: str
    certificate_signature: str

class IndexCase(TypedDict, total=False):
    key: str
    version: str
    role: str
    config: str
    variant: str
    verdict: str
    key_exchange: str
    signature: str
    signature_verdict: SignatureVerdict
    signature_detail: str
    signature_algorithms: list[str]
    mldsa_signature_algorithms: list[str]
    signature_algorithms_cert: list[str] | None
    mldsa_signature_algorithms_cert: list[str] | None
    signature_mldsa_chain: SignatureChainResult | None
    signature_mixed_chain: SignatureChainResult | None
    certificate_key: str
    certificate_signature: str
    profile_version: str
    checks: dict[str, dict[str, Any]]
    levels: dict[str, ProfileLevel]
    higher_parameter_sets: CheckResult | None

class IndexVariant(TypedDict, total=False):
    variant: str
    base_os: str
    tls_library: str
    tls_library_version: str
    state: str
    case_key: str | None
    evidence_url: str | None

class IndexVersion(TypedDict, total=False):
    version: str
    lts: bool
    state: VersionState
    headline: str
    key_exchange: str
    signature_verdict: SignatureVerdict
    variants: list[IndexVariant]
    url: str
    last_tested: str | None

class IndexProduct(TypedDict, total=False):
    id: str
    name: str
    category: str
    line_depth: int
    deciding_component: str
    url: str
    usage: dict[str, Any]
    floor: dict[str, Any]
    versions: list[IndexVersion]
    cases: list[IndexCase]

class IndexData(TypedDict, total=False):
    schema: str
    schema_version: str
    profile_version: str
    generated_at: str
    pq_doctor_version: str
    signature_verdicts: dict[SignatureVerdict, int]
    signature_case_verdicts: dict[SignatureVerdict, int]
    products: list[IndexProduct]

_DATA: IndexData = json.loads(Path(__file__).with_name("data.json").read_text(encoding="utf-8"))

def all_products() -> list[IndexProduct]:
    return _DATA["products"]

def find(product_id: str) -> IndexProduct | None:
    return next((p for p in _DATA["products"] if p["id"] == product_id), None)

def get(product_id: str, version: str | None = None) -> IndexVersion | None:
    product = find(product_id)
    if not product:
        return None
    if version is None:
        return product["versions"][0] if product["versions"] else None
    return next((v for v in product["versions"] if v["version"] == str(version)), None)
