"""RFC 8785 JSON Canonicalization Scheme (JCS) implementation.

Pure-Python implementation supporting the JSON data model used by vault AAD,
HPKE `info`, key fingerprints, and signed manifests so Python and TypeScript
produce byte-identical canonical outputs.
"""

from __future__ import annotations

import json
import math
from typing import Any

from app.crypto.interfaces import CanonicalizationError


def _utf16_sort_key(text: str) -> tuple[int, ...]:
    """RFC 8785 §3.2.3 sorts object property names by UTF-16 code units."""
    encoded = text.encode("utf-16-be")
    return tuple(
        int.from_bytes(encoded[i : i + 2], "big")
        for i in range(0, len(encoded), 2)
    )


def _format_number(value: int | float) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if not math.isfinite(value):
        raise CanonicalizationError(f"Non-finite float is not valid in RFC 8785: {value!r}")
    if value == 0.0:
        return "0"
    if value.is_integer() and abs(value) < 1e21:
        return str(int(value))
    raw = json.dumps(value)
    if "e+" in raw or "e-" in raw:
        mantissa, exp = raw.split("e")
        exp_int = int(exp)
        if -6 <= exp_int < 21:
            if exp_int >= 0:
                digits = mantissa.replace(".", "")
                dot_pos = mantissa.index(".") if "." in mantissa else len(mantissa)
                new_pos = dot_pos + exp_int
                if new_pos >= len(digits):
                    return digits + "0" * (new_pos - len(digits))
                return digits[:new_pos] + "." + digits[new_pos:]
            sign = "-" if mantissa.startswith("-") else ""
            unsigned = mantissa.lstrip("-").replace(".", "")
            return f"{sign}0.{'0' * (-exp_int - 1)}{unsigned}"
        return f"{mantissa}e{exp_int:+d}"
    return raw


def _serialize(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _format_number(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_serialize(item) for item in value) + "]"
    if isinstance(value, dict):
        keys: list[str] = []
        for k in value.keys():
            if not isinstance(k, str):
                raise CanonicalizationError(f"JSON object key must be str, got {type(k).__name__}")
            keys.append(k)
        keys.sort(key=_utf16_sort_key)
        parts = [f"{_serialize(k)}:{_serialize(value[k])}" for k in keys]
        return "{" + ",".join(parts) + "}"
    raise CanonicalizationError(f"Unsupported type for RFC 8785 canonicalization: {type(value).__name__}")


def jcs_canonicalize(value: Any) -> bytes:
    """Return UTF-8 encoded RFC 8785 canonical JSON bytes."""
    return _serialize(value).encode("utf-8")
