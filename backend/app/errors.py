"""RFC 9457 (application/problem+json) error helpers."""

from __future__ import annotations

import uuid

from fastapi.responses import JSONResponse


def problem_response(
    *,
    status: int,
    title: str,
    detail: str,
    type_uri: str = "about:blank",
    instance: str | None = None,
) -> JSONResponse:
    error_id = str(uuid.uuid4())
    body = {
        "type": type_uri,
        "title": title,
        "status": status,
        "detail": detail,
        "error_id": error_id,
    }
    if instance:
        body["instance"] = instance
    return JSONResponse(
        status_code=status,
        content=body,
        media_type="application/problem+json",
    )
