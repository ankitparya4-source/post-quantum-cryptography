"""JWKS document analyzer (F13 / D4, TRD §5)."""

from __future__ import annotations

import base64
from typing import Any

from app.scanner.domain import FindingClass, ScanFinding, Severity


def _rsa_modulus_bits(n_b64u: str) -> int | None:
    if not isinstance(n_b64u, str) or not n_b64u:
        return None
    pad = "=" * ((-len(n_b64u)) % 4)
    try:
        raw = base64.urlsafe_b64decode(n_b64u + pad)
        val = int.from_bytes(raw, "big")
        return val.bit_length()
    except Exception:
        return None


def analyze_jwks_document(jwks: dict[str, Any], location: str = "/.well-known/jwks.json") -> list[ScanFinding]:
    """Parse a JWKS JSON object and classify every signing/key asset."""
    keys = jwks.get("keys")
    if not isinstance(keys, list):
        return [
            ScanFinding(
                cls="unknown",
                algorithm="invalid-jwks",
                asset_kind="signature",
                location=location,
                severity="low",
                confidence=0.5,
                rule="jwks.parse_error",
                detail="JWKS document does not contain a 'keys' list",
                untested=True,
            )
        ]

    findings: list[ScanFinding] = []
    for idx, k in enumerate(keys):
        if not isinstance(k, dict):
            continue
        kty = str(k.get("kty", "")).upper()
        alg = str(k.get("alg", ""))
        crv = str(k.get("crv", ""))
        kid = str(k.get("kid", f"index-{idx}"))
        loc = f"{location}#kid={kid}"

        cls: FindingClass = "unknown"
        severity: Severity = "low"
        label = alg or kty or "unknown"
        detail = f"kty={kty or 'missing'}, alg={alg or 'missing'}"
        confidence = 0.95

        if kty == "AKP" or alg.upper().startswith(("ML-DSA-", "SLH-DSA-", "FN-DSA-")):
            cls = "pqc"
            severity = "low"
            label = alg or "ML-DSA"
            detail = f"Post-quantum signature key ({detail})"
        elif kty == "RSA" or alg.upper().startswith(("RS", "PS")):
            bits = _rsa_modulus_bits(str(k.get("n", "")))
            label = f"{alg or 'RSA'}/RSA-{bits}" if bits else (alg or "RSA")
            if bits is not None and bits < 2048:
                cls = "classically_weak"
                severity = "high"
                detail = f"Classically weak RSA key ({bits} bits) and quantum-vulnerable"
            else:
                cls = "quantum_vulnerable"
                severity = "high"
                detail = f"Classical RSA key ({bits or 'unknown'} bits) vulnerable to Shor's algorithm"
        elif kty in ("EC", "OKP") or alg.upper().startswith(("ES", "ED")):
            cls = "quantum_vulnerable"
            severity = "high"
            label = f"{alg or kty}/{crv}" if crv else (alg or kty)
            detail = f"Classical ECC/EdDSA key ({detail}) vulnerable to Shor's algorithm"
        else:
            cls = "unknown"
            severity = "low"
            confidence = 0.4
            detail = f"Unrecognized JWK parameters ({detail})"

        findings.append(
            ScanFinding(
                cls=cls,
                algorithm=label,
                asset_kind="signature",
                location=loc,
                severity=severity,
                confidence=confidence,
                rule="jwks.key_algorithm",
                detail=detail,
            )
        )
    return findings
