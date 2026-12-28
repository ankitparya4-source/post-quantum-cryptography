"""Pure-stdlib RFC 6238 TOTP MFA helper (INFRA-04, zero external deps)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

TOTP_PERIOD = 30
TOTP_DIGITS = 6
TOTP_SKEW_STEPS = 1


def generate_totp_secret() -> str:
    """Generate a 160-bit base32-encoded TOTP secret without padding."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _decode_base32_secret(secret: str) -> bytes:
    normalized = secret.strip().upper().replace(" ", "")
    padding = "=" * ((8 - len(normalized) % 8) % 8)
    return base64.b32decode(normalized + padding, casefold=True)


def compute_totp(secret: str, *, for_time: int | None = None, period: int = TOTP_PERIOD) -> str:
    """Compute a 6-digit RFC 6238 TOTP code using HMAC-SHA1 (standard authenticator format)."""
    key = _decode_base32_secret(secret)
    ts = int(time.time()) if for_time is None else int(for_time)
    counter = ts // period
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    truncated = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(truncated % (10**TOTP_DIGITS)).zfill(TOTP_DIGITS)


def verify_totp(
    secret: str,
    code: str | None,
    *,
    now: int | None = None,
    skew_steps: int = TOTP_SKEW_STEPS,
) -> bool:
    """Constant-time verification of a 6-digit TOTP code across ±skew_steps."""
    if not code or not isinstance(code, str):
        return False
    cleaned = code.strip()
    if len(cleaned) != TOTP_DIGITS or not cleaned.isdigit():
        return False
    ts = int(time.time()) if now is None else int(now)
    matched = False
    for delta in range(-skew_steps, skew_steps + 1):
        expected = compute_totp(secret, for_time=ts + (delta * TOTP_PERIOD))
        if hmac.compare_digest(expected, cleaned):
            matched = True
    return matched


def build_otpauth_uri(*, secret: str, email: str, issuer: str = "Lattice-PQC") -> str:
    label = quote(f"{issuer}:{email}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&digits={TOTP_DIGITS}&period={TOTP_PERIOD}"
