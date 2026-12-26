"""CBOM policy gate scanner with baseline diff and SARIF 2.1.0 export.

Exit codes (TRD §5):
  0 = pass (no new policy violations)
  1 = policy violation (one or more new violations not present in baseline)
  2 = scan error (bad arguments, missing path, invalid policy/baseline)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import yaml

# Allow running from repo root without editable install
_BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if _BACKEND_DIR.is_dir() and str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.scanner.cbom import build_cbom_1_7, validate_cbom_1_7
from app.scanner.domain import HNDLAssumptions, ScanFinding
from app.scanner.repo_scanner import scan_python_source


def _violation_key(algorithm: str, location: str, cls: str) -> tuple[str, str, str]:
    return (cls, algorithm, location)


def _baseline_keys(baseline_path: Path) -> set[tuple[str, str, str]]:
    doc = json.loads(baseline_path.read_text(encoding="utf-8"))
    errors = validate_cbom_1_7(doc)
    if errors:
        raise ValueError(f"Invalid baseline CBOM: {errors}")
    keys: set[tuple[str, str, str]] = set()
    for comp in doc.get("components", []):
        props = {p["name"]: p["value"] for p in comp.get("properties", [])}
        cls = props.get("pqc:class", "unknown")
        alg = str(comp.get("name", ""))
        for occ in comp.get("evidence", {}).get("occurrences", []):
            keys.add(_violation_key(alg, str(occ.get("location", "")), cls))
    return keys


def to_sarif_2_1_0(violations: list[ScanFinding]) -> dict[str, Any]:
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in violations:
        if f.rule not in rules_map:
            rules_map[f.rule] = {
                "id": f.rule,
                "shortDescription": {"text": f"{f.algorithm} ({f.cls})"},
            }
        file_uri, _, line_str = f.location.rpartition(":")
        start_line = int(line_str) if line_str.isdigit() else 1
        results.append(
            {
                "ruleId": f.rule,
                "level": "error" if f.severity == "high" else "warning",
                "message": {"text": f"{f.algorithm} classified as {f.cls}: {f.detail}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": file_uri or f.location},
                            "region": {"startLine": start_line},
                        }
                    }
                ],
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "pqc-scan",
                        "version": "0.1.0",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def run_policy_gate(
    *,
    policy_path: Path,
    target_path: Path,
    baseline_path: Path | None = None,
    sarif_out: Path | None = None,
    cbom_out: Path | None = None,
) -> tuple[int, dict[str, Any]]:
    if not policy_path.is_file():
        return 2, {"error": f"Policy file not found: {policy_path}"}
    if not target_path.exists():
        return 2, {"error": f"Target path not found: {target_path}"}

    policy = yaml.safe_load(policy_path.read_text(encoding="utf-8")) or {}
    gate_cfg = policy.get("gate", {})
    fail_classes = set(gate_cfg.get("fail_on_new_classes", ["quantum_vulnerable", "classically_weak"]))
    hndl_cfg = policy.get("hndl_defaults", {})
    assumptions = HNDLAssumptions(
        data_lifetime_years=float(hndl_cfg.get("data_lifetime_years", 7)),
        migration_years=float(hndl_cfg.get("migration_years", 2)),
        crqc_horizon_years=float(hndl_cfg.get("crqc_horizon_years", 10)),
    )

    try:
        baseline = _baseline_keys(baseline_path) if baseline_path else set()
    except Exception as exc:
        return 2, {"error": f"Failed to load baseline CBOM: {exc}"}

    findings: list[ScanFinding] = []
    py_files = [target_path] if target_path.is_file() else sorted(target_path.rglob("*.py"))
    base_dir = target_path.parent if target_path.is_file() else target_path
    for py_file in py_files:
        if any(part in ("node_modules", ".venv", "__pycache__", ".git") for part in py_file.parts):
            continue
        rel = str(py_file.relative_to(base_dir)).replace("\\", "/")
        try:
            src = py_file.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        findings.extend(scan_python_source(src, rel, assumptions=assumptions))

    cbom_doc = build_cbom_1_7(
        target=str(target_path),
        scan_type="repo",
        policy_version=str(policy.get("policy_version", "unknown")),
        findings=findings,
    )
    if cbom_out:
        cbom_out.write_text(json.dumps(cbom_doc, indent=2), encoding="utf-8")

    new_violations = [
        f
        for f in findings
        if f.cls in fail_classes and _violation_key(f.algorithm, f.location, f.cls) not in baseline
    ]
    if sarif_out:
        sarif_out.write_text(json.dumps(to_sarif_2_1_0(new_violations), indent=2), encoding="utf-8")

    exit_code = 1 if new_violations else 0
    return exit_code, {
        "exit_code": exit_code,
        "total_findings": len(findings),
        "new_violations": len(new_violations),
        "violations": [f.to_dict() for f in new_violations],
    }
