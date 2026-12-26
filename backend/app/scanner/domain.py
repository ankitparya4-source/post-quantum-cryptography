"""Pure domain types, classification, readiness score, and HNDL triage (TRD §5)."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Literal

FindingClass = Literal[
    "quantum_vulnerable",
    "classically_weak",
    "hybrid",
    "pqc",
    "symmetric_ok",
    "unknown",
]
AssetKind = Literal["key_establishment", "signature", "hash", "cipher", "certificate", "other"]
Severity = Literal["high", "medium", "low"]

DEFAULT_WEIGHTS: dict[str, int] = {"high": 5, "medium": 3, "low": 1}


class ScannerError(Exception):
    """Base scanner domain error."""


class SSRFBlockedError(ScannerError):
    """Raised when a scan target violates SSRF, scheme, port, or redirect policy."""


class UnsafeArchiveError(ScannerError):
    """Raised when an uploaded archive exceeds safety limits or contains traversal entries."""


class ScanNotFoundError(ScannerError):
    """Raised when a scan ID does not exist."""


class ScanForbiddenError(ScannerError):
    """Raised when a user tries to read another user's scan (BOLA)."""


@dataclass(frozen=True, slots=True)
class HNDLAssumptions:
    data_lifetime_years: float
    migration_years: float
    crqc_horizon_years: float

    def to_dict(self) -> dict[str, float]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class ScanFinding:
    cls: FindingClass
    algorithm: str
    asset_kind: AssetKind
    location: str
    severity: Severity
    confidence: float
    rule: str
    detail: str
    hndl: bool = False
    untested: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "class": self.cls,
            "algorithm": self.algorithm,
            "asset_kind": self.asset_kind,
            "location": self.location,
            "severity": self.severity,
            "confidence": round(self.confidence, 2),
            "rule": self.rule,
            "detail": self.detail,
            "hndl": self.hndl,
            "untested": self.untested,
        }


def evaluate_hndl(
    asset_kind: AssetKind,
    cls: FindingClass,
    assumptions: HNDLAssumptions,
) -> bool:
    """Flag classical key establishment when data_lifetime + migration > crqc_horizon.

    Per TRD §5: HNDL applies ONLY to key establishment, never to signatures.
    """
    if asset_kind != "key_establishment":
        return False
    if cls not in ("quantum_vulnerable", "classically_weak"):
        return False
    return (
        assumptions.data_lifetime_years + assumptions.migration_years
        > assumptions.crqc_horizon_years
    )


def compute_readiness_score(
    findings: list[ScanFinding],
    weights: dict[str, int] | None = None,
) -> float | None:
    """Score = 100 * (1 - sum(weight vuln/weak) / sum(weight classified)).

    Per TRD §5: returns None when there are no classified assets.
    """
    w = weights or DEFAULT_WEIGHTS
    classified = [f for f in findings if f.cls != "unknown" and not f.untested]
    if not classified:
        return None
    total_w = sum(w[f.severity] for f in classified)
    if total_w <= 0:
        return None
    risk_w = sum(
        w[f.severity] for f in classified if f.cls in ("quantum_vulnerable", "classically_weak")
    )
    return round(100.0 * (1.0 - (risk_w / total_w)), 1)


def summarize_findings(
    findings: list[ScanFinding],
    weights: dict[str, int] | None = None,
) -> dict[str, Any]:
    counts: dict[str, int] = {
        "quantum_vulnerable": 0,
        "classically_weak": 0,
        "hybrid": 0,
        "pqc": 0,
        "symmetric_ok": 0,
        "unknown": 0,
        "untested": 0,
        "hndl": 0,
    }
    for f in findings:
        counts[f.cls] = counts.get(f.cls, 0) + 1
        if f.untested:
            counts["untested"] += 1
        if f.hndl:
            counts["hndl"] += 1
    return {
        "readiness_score": compute_readiness_score(findings, weights),
        "is_heuristic": True,
        "counts": counts,
    }
