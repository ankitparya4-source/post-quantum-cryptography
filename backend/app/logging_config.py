"""Structured JSON logging with automatic secret/PII redaction (Gate 1 #19, PERF-01)."""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import datetime, timezone
from typing import Any

_SENSITIVE_KEY_RE = re.compile(
    r"(password|pw_hash|secret|token|authorization|cookie|bearer|api[_-]?key|enc_private|recovery_blob|totp|mfa_secret|private_key)",
    re.IGNORECASE,
)
_BEARER_VALUE_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]+", re.IGNORECASE)


def redact_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: ("[REDACTED]" if _SENSITIVE_KEY_RE.search(str(k)) else redact_value(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, str):
        return _BEARER_VALUE_RE.sub(r"\1[REDACTED]", value)
    return value


class JsonRedactingFormatter(logging.Formatter):
    """Formats log records as single-line JSON with secret/PII redaction."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_value(record.getMessage()),
        }
        error_id = getattr(record, "error_id", None)
        if error_id:
            payload["error_id"] = str(error_id)
        if record.exc_info:
            payload["exception"] = redact_value(self.formatException(record.exc_info))
        return json.dumps(payload, separators=(",", ":"))


def configure_structured_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonRedactingFormatter())
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
