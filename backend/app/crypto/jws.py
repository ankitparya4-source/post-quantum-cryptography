"""Thin RFC 7515 / RFC 9864 / RFC 9964 JWS module over SignatureProvider (TRD §2).

Security invariants:
- `kid` binds strictly to a single server-stored `alg`; header `alg` never selects
  the verifier and must exact-match the key record's `alg`.
- `ML-DSA-65` uses RFC 9964 (`kty: "AKP"`, `alg: "ML-DSA-65"`, 32-byte seed private key,
  empty context).
- `Ed25519` uses RFC 9864 (`kty: "OKP"`, `crv: "Ed25519"`, `alg: "Ed25519"`).
- `RS256` uses RFC 7518 (`kty: "RSA"`, `alg: "RS256"`).
- Fails closed on unknown `kid`, `none`, alg mismatch, bad signature, expired `exp`,
  bad `iss`/`aud`, or `min_mode=pqc` against a classical key.
"""

from __future__ import annotations

import base64
import json
import re
import time
from dataclasses import dataclass
from typing import Any, Literal

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.crypto.interfaces import KeyRef, VerificationError
from app.crypto.providers import get_signature_provider

TokenAlg = Literal["RS256", "Ed25519", "ML-DSA-65"]
ALLOWED_JWT_ALGS: tuple[TokenAlg, ...] = ("RS256", "Ed25519", "ML-DSA-65")
PQC_JWT_ALGS: frozenset[str] = frozenset({"ML-DSA-65"})


_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(segment: str) -> bytes:
    if not isinstance(segment, str) or not segment:
        raise VerificationError("Empty base64url segment")
    if not _B64URL_RE.fullmatch(segment):
        raise VerificationError("Invalid base64url characters")
    if len(segment) % 4 == 1:
        raise VerificationError("Invalid base64url segment length")
    padding_len = (-len(segment)) % 4
    try:
        return base64.urlsafe_b64decode(segment + ("=" * padding_len))
    except Exception as exc:
        raise VerificationError(f"Invalid base64url encoding: {exc}") from exc


def int_to_b64url(val: int) -> str:
    length = max(1, (val.bit_length() + 7) // 8)
    return b64url_encode(val.to_bytes(length, "big"))


@dataclass(frozen=True, slots=True)
class VerifyingKeyRecord:
    kid: str
    alg: TokenAlg
    public_key: bytes
    status: Literal["active", "retiring", "revoked"]
    retire_at_epoch: int | None = None


def build_public_jwk(kid: str, alg: TokenAlg, public_key: bytes) -> dict[str, str]:
    """Export public key in RFC 7517 / RFC 9864 / RFC 9964 JWK format."""
    if alg == "ML-DSA-65":
        return {
            "kty": "AKP",
            "alg": "ML-DSA-65",
            "kid": kid,
            "use": "sig",
            "pub": b64url_encode(public_key),
        }
    if alg == "Ed25519":
        return {
            "kty": "OKP",
            "crv": "Ed25519",
            "alg": "Ed25519",
            "kid": kid,
            "use": "sig",
            "x": b64url_encode(public_key),
        }
    if alg == "RS256":
        pub = serialization.load_der_public_key(public_key)
        if not isinstance(pub, rsa.RSAPublicKey):
            raise ValueError("Expected RSA public key bytes for RS256 JWK")
        numbers = pub.public_numbers()
        return {
            "kty": "RSA",
            "alg": "RS256",
            "kid": kid,
            "use": "sig",
            "n": int_to_b64url(numbers.n),
            "e": int_to_b64url(numbers.e),
        }
    raise ValueError(f"Unsupported JWS alg: {alg!r}")


def sign_jwt(
    *,
    kid: str,
    alg: TokenAlg,
    private_key: bytes,
    claims: dict[str, Any],
) -> str:
    """Sign a compact JWS/JWT with empty context (RFC 9964 / RFC 9864 / RFC 7515)."""
    if alg not in ALLOWED_JWT_ALGS:
        raise ValueError(f"Unsupported JWT alg: {alg!r}")
    provider = get_signature_provider(alg)
    header = {"typ": "JWT", "alg": alg, "kid": kid}
    header_b64 = b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    payload_b64 = b64url_encode(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = provider.sign(KeyRef(algorithm=alg, key_id=kid, _secret=private_key), signing_input, ctx=b"")
    return f"{header_b64}.{payload_b64}.{b64url_encode(sig)}"


def verify_jwt(
    *,
    token: str,
    resolve_key: Any,
    expected_issuer: str,
    expected_audience: str,
    min_mode: Literal["classical", "pqc"] = "classical",
    now_epoch: int | None = None,
) -> tuple[dict[str, Any], VerifyingKeyRecord]:
    """Verify a compact JWT with strict `kid` -> `alg` binding and fail-closed checks.

    `resolve_key(kid: str) -> VerifyingKeyRecord | None` fetches the authoritative key.
    """
    parts = token.split(".")
    if len(parts) != 3:
        raise VerificationError("Malformed JWT: expected 3 segments")
    header_b64, payload_b64, sig_b64 = parts

    try:
        header = json.loads(b64url_decode(header_b64).decode("utf-8"))
    except VerificationError:
        raise
    except Exception as exc:
        raise VerificationError(f"Malformed JWT header JSON: {exc}") from exc

    if not isinstance(header, dict):
        raise VerificationError("JWT header must be a JSON object")
    kid = header.get("kid")
    header_alg = header.get("alg")
    if not isinstance(kid, str) or not kid:
        raise VerificationError("JWT header missing kid")
    if header.get("typ") not in (None, "JWT"):
        raise VerificationError("Unsupported JWT typ")
    if not isinstance(header_alg, str) or header_alg not in ALLOWED_JWT_ALGS:
        raise VerificationError(f"Disallowed JWT algorithm: {header_alg!r}")

    key_rec: VerifyingKeyRecord | None = resolve_key(kid)
    if key_rec is None:
        raise VerificationError("Unknown signing key id")

    # Authoritative key record governs verification; header alg must exact-match.
    if key_rec.alg != header_alg:
        raise VerificationError("JWT header alg does not match signing key alg")
    if key_rec.status == "revoked":
        raise VerificationError("Signing key has been revoked")

    now = int(time.time()) if now_epoch is None else now_epoch
    if key_rec.status == "retiring" and key_rec.retire_at_epoch is not None and now >= key_rec.retire_at_epoch:
        raise VerificationError("Retiring signing key grace window has elapsed")

    if min_mode == "pqc" and key_rec.alg not in PQC_JWT_ALGS:
        raise VerificationError("Classical token rejected by min_mode=pqc policy")

    provider = get_signature_provider(key_rec.alg)
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = b64url_decode(sig_b64)
    if not provider.verify(key_rec.public_key, signing_input, sig, ctx=b""):
        raise VerificationError("JWT signature verification failed")

    try:
        claims = json.loads(b64url_decode(payload_b64).decode("utf-8"))
    except VerificationError:
        raise
    except Exception as exc:
        raise VerificationError(f"Malformed JWT payload JSON: {exc}") from exc

    if not isinstance(claims, dict):
        raise VerificationError("JWT payload must be a JSON object")
    if claims.get("iss") != expected_issuer:
        raise VerificationError("JWT issuer mismatch")
    if claims.get("aud") != expected_audience:
        raise VerificationError("JWT audience mismatch")
    exp = claims.get("exp")
    if not _is_strict_int(exp) or now >= exp:
        raise VerificationError("JWT has expired")
    nbf = claims.get("nbf")
    if nbf is not None:
        if not _is_strict_int(nbf):
            raise VerificationError("JWT nbf claim must be an integer")
        if now < nbf:
            raise VerificationError("JWT is not yet valid")

    return claims, key_rec
