"""Thin FastAPI transport layer for Scanner & CBOM endpoints (TRD §3)."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.domain import AuthUser
from app.auth.router import get_current_user, get_db
from app.errors import problem_response
from app.scanner.domain import (
    HNDLAssumptions,
    ScanForbiddenError,
    ScanNotFoundError,
    ScannerError,
    SSRFBlockedError,
    UnsafeArchiveError,
)
from app.scanner.repo_scanner import MAX_ARCHIVE_BYTES
from app.scanner.service import ScannerService

router = APIRouter(prefix="/api/v1", tags=["scanner"])


async def _read_bounded_body(request: Request, max_bytes: int) -> bytes:
    """Stream request body up to max_bytes without buffering unbounded payloads."""
    cl = request.headers.get("content-length")
    if cl is not None:
        try:
            declared = int(cl)
        except ValueError as exc:
            raise ScannerError("Invalid Content-Length header") from exc
        if declared < 0 or declared > max_bytes:
            raise UnsafeArchiveError(f"Archive exceeds {max_bytes} byte limit")
    buf = bytearray()
    async for chunk in request.stream():
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise UnsafeArchiveError(f"Archive exceeds {max_bytes} byte limit")
    return bytes(buf)


class CreateScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["tls", "jwks"]
    target: str = Field(min_length=1, max_length=512)
    authorized: bool = False
    data_lifetime_y: float = Field(default=7.0, ge=0.0, le=100.0)
    migration_y: float = Field(default=2.0, ge=0.0, le=50.0)
    crqc_horizon_y: float = Field(default=10.0, ge=1.0, le=100.0)


def get_scanner_service(request: Request) -> ScannerService:
    return request.app.state.scanner_service


@router.post("/scans", status_code=202)
async def create_scan(
    body: CreateScanRequest,
    actor: AuthUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
    scanner: ScannerService = Depends(get_scanner_service),
) -> dict[str, Any]:
    assumptions = HNDLAssumptions(
        data_lifetime_years=body.data_lifetime_y,
        migration_years=body.migration_y,
        crqc_horizon_years=body.crqc_horizon_y,
    )
    return await scanner.create_and_run_scan(
        session,
        actor=actor,
        scan_type=body.type,
        target=body.target,
        authorized=body.authorized,
        assumptions=assumptions,
    )


@router.post("/scans/repo", status_code=202)
async def scan_repo_archive(
    request: Request,
    target: str = Query(default="uploaded-repo.zip", max_length=256),
    data_lifetime_y: float = Query(default=7.0, ge=0.0, le=100.0),
    migration_y: float = Query(default=2.0, ge=0.0, le=50.0),
    crqc_horizon_y: float = Query(default=10.0, ge=1.0, le=100.0),
    actor: AuthUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
    scanner: ScannerService = Depends(get_scanner_service),
) -> dict[str, Any]:
    archive_bytes = await _read_bounded_body(request, MAX_ARCHIVE_BYTES)
    assumptions = HNDLAssumptions(
        data_lifetime_years=data_lifetime_y,
        migration_years=migration_y,
        crqc_horizon_years=crqc_horizon_y,
    )
    return await scanner.create_and_run_scan(
        session,
        actor=actor,
        scan_type="repo",
        target=target,
        authorized=True,
        assumptions=assumptions,
        archive_bytes=archive_bytes,
    )


@router.get("/scans/{scan_id}")
async def get_scan(
    scan_id: str,
    actor: AuthUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
    scanner: ScannerService = Depends(get_scanner_service),
) -> dict[str, Any]:
    return await scanner.get_scan(session, actor=actor, scan_id=scan_id)


@router.get("/scans/{scan_id}/cbom")
async def get_scan_cbom(
    scan_id: str,
    actor: AuthUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
    scanner: ScannerService = Depends(get_scanner_service),
) -> dict[str, Any]:
    return await scanner.get_cbom(session, actor=actor, scan_id=scan_id)


def register_scanner_exception_handlers(app: Any) -> None:
    @app.exception_handler(SSRFBlockedError)
    async def _ssrf(request: Request, exc: SSRFBlockedError) -> Response:
        return problem_response(status=400, title="Target blocked by SSRF policy", detail=str(exc), instance=str(request.url.path))

    @app.exception_handler(UnsafeArchiveError)
    async def _archive(request: Request, exc: UnsafeArchiveError) -> Response:
        return problem_response(status=422, title="Unsafe repository archive", detail=str(exc), instance=str(request.url.path))

    @app.exception_handler(ScanNotFoundError)
    async def _not_found(request: Request, exc: ScanNotFoundError) -> Response:
        return problem_response(status=404, title="Scan not found", detail=str(exc), instance=str(request.url.path))

    @app.exception_handler(ScanForbiddenError)
    async def _forbidden(request: Request, exc: ScanForbiddenError) -> Response:
        return problem_response(status=403, title="Forbidden", detail=str(exc), instance=str(request.url.path))

    @app.exception_handler(ScannerError)
    async def _generic(request: Request, exc: ScannerError) -> Response:
        return problem_response(status=422, title="Scanner error", detail=str(exc), instance=str(request.url.path))
