"""CycloneDX 1.7 CBOM builder and structural validator (F15, TRD §5)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from app.scanner.domain import ScanFinding


def _asset_type(kind: str) -> str:
    return {
        "key_establishment": "algorithm",
        "signature": "algorithm",
        "hash": "algorithm",
        "cipher": "algorithm",
        "certificate": "certificate",
    }.get(kind, "other")


def _primitive_label(kind: str) -> str:
    return {
        "key_establishment": "kem",
        "signature": "signature",
        "hash": "hash",
        "cipher": "ae",
    }.get(kind, "unknown")


def build_cbom_1_7(
    *,
    target: str,
    scan_type: str,
    policy_version: str,
    findings: list[ScanFinding],
) -> dict[str, Any]:
    """Build a CycloneDX 1.7 CBOM document with cryptographic-asset components."""
    components: list[dict[str, Any]] = []
    for idx, f in enumerate(findings):
        crypto_props: dict[str, Any] = {
            "assetType": _asset_type(f.asset_kind),
            "algorithmProperties": {
                "primitive": _primitive_label(f.asset_kind),
            }
            if f.asset_kind != "certificate"
            else None,
            "oid": None,
        }
        if crypto_props["algorithmProperties"] is None:
            del crypto_props["algorithmProperties"]
        del crypto_props["oid"]

        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": f"crypto-asset-{idx + 1}",
                "name": f.algorithm,
                "cryptoProperties": crypto_props,
                "evidence": {
                    "occurrences": [
                        {
                            "location": f.location,
                            "additionalContext": f.detail,
                        }
                    ]
                },
                "properties": [
                    {"name": "pqc:class", "value": f.cls},
                    {"name": "pqc:severity", "value": f.severity},
                    {"name": "pqc:confidence", "value": str(round(f.confidence, 2))},
                    {"name": "pqc:rule", "value": f.rule},
                    {"name": "pqc:hndl", "value": str(f.hndl).lower()},
                    {"name": "pqc:untested", "value": str(f.untested).lower()},
                ],
            }
        )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "pqc-platform-scanner",
                        "version": "0.1.0",
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": target,
            },
            "properties": [
                {"name": "pqc:scan_type", "value": scan_type},
                {"name": "pqc:policy_version", "value": policy_version},
            ],
        },
        "components": components,
    }


def validate_cbom_1_7(doc: dict[str, Any]) -> list[str]:
    """Validate required CycloneDX 1.7 CBOM structural invariants."""
    errors: list[str] = []
    if doc.get("bomFormat") != "CycloneDX":
        errors.append("bomFormat must be 'CycloneDX'")
    if doc.get("specVersion") != "1.7":
        errors.append("specVersion must be '1.7'")
    serial = doc.get("serialNumber", "")
    if not isinstance(serial, str) or not serial.startswith("urn:uuid:"):
        errors.append("serialNumber must start with 'urn:uuid:'")
    if not isinstance(doc.get("metadata"), dict):
        errors.append("metadata object is required")
    comps = doc.get("components")
    if not isinstance(comps, list):
        errors.append("components must be a list")
        return errors
    for idx, comp in enumerate(comps):
        if comp.get("type") != "cryptographic-asset":
            errors.append(f"components[{idx}].type must be 'cryptographic-asset'")
        if not comp.get("name"):
            errors.append(f"components[{idx}].name is required")
        if not isinstance(comp.get("cryptoProperties"), dict):
            errors.append(f"components[{idx}].cryptoProperties object is required")
        elif comp["cryptoProperties"].get("assetType") not in ("algorithm", "certificate", "protocol", "related-crypto-material", "other"):
            errors.append(f"components[{idx}].cryptoProperties.assetType invalid")
        ev = comp.get("evidence")
        if not isinstance(ev, dict) or not isinstance(ev.get("occurrences"), list) or not ev["occurrences"]:
            errors.append(f"components[{idx}].evidence.occurrences must be non-empty")
    return errors
