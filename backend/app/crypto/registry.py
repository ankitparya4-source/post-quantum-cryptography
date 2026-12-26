"""Versioned crypto suite registry driven by policy/policy.yaml (D5)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from app.crypto.interfaces import (
    HPKESpec,
    SignatureSpec,
    SuiteSpec,
    UnknownSuiteError,
)


def _parse_int_id(raw: int | str) -> int:
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str):
        return int(raw, 16) if raw.lower().startswith("0x") else int(raw)
    raise ValueError(f"Invalid numeric identifier: {raw!r}")


class SuiteRegistry:
    """Immutable suite registry loaded from YAML configuration."""

    def __init__(self, policy_version: str, suites: dict[str, SuiteSpec]) -> None:
        self.policy_version = policy_version
        self._suites = dict(suites)

    @classmethod
    def from_yaml(cls, path: Path) -> SuiteRegistry:
        if not path.is_file():
            raise FileNotFoundError(f"Policy configuration not found: {path}")
        raw: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        policy_version = str(raw.get("policy_version", "unknown"))
        suites_raw = raw.get("suites")
        if not isinstance(suites_raw, dict) or not suites_raw:
            raise ValueError("policy.yaml must define a non-empty 'suites' mapping")

        suites: dict[str, SuiteSpec] = {}
        for suite_id, entry in suites_raw.items():
            hpke_raw = entry["hpke"]
            sig_raw = entry["signature"]
            suites[suite_id] = SuiteSpec(
                id=str(entry["id"]),
                status=entry["status"],
                classification=entry["classification"],
                description=str(entry.get("description", "")),
                hpke=HPKESpec(
                    kem=str(hpke_raw["kem"]),
                    kem_id=_parse_int_id(hpke_raw["kem_id"]),
                    kdf=str(hpke_raw["kdf"]),
                    kdf_id=_parse_int_id(hpke_raw["kdf_id"]),
                    aead=str(hpke_raw["aead"]),
                    aead_id=_parse_int_id(hpke_raw["aead_id"]),
                ),
                signature=SignatureSpec(
                    algorithm=str(sig_raw["algorithm"]),
                    supports_context=bool(sig_raw["supports_context"]),
                    manifest_context=str(sig_raw["manifest_context"]),
                ),
                chunk_size_bytes=int(entry["chunk_size_bytes"]),
            )
        return cls(policy_version=policy_version, suites=suites)

    def get(self, suite_id: str, *, allow_disabled: bool = False) -> SuiteSpec:
        spec = self._suites.get(suite_id)
        if spec is None:
            raise UnknownSuiteError(f"Unknown crypto suite: {suite_id!r}")
        if not allow_disabled and spec.status == "disabled":
            raise UnknownSuiteError(f"Crypto suite is disabled by policy: {suite_id!r}")
        return spec

    def default_suite(self) -> SuiteSpec:
        defaults = [s for s in self._suites.values() if s.status == "default"]
        if len(defaults) != 1:
            raise ValueError(f"Expected exactly 1 default suite, found {len(defaults)}")
        return defaults[0]

    def list_all(self) -> tuple[SuiteSpec, ...]:
        return tuple(self._suites.values())


def default_policy_path() -> Path:
    return Path(__file__).resolve().parents[3] / "policy" / "policy.yaml"
