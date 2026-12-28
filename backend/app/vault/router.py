"""Thin FastAPI transport layer for Vault endpoints (TRD §3)."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from fastapi import APIRouter, Depends, Header, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.domain import AuthUser
from app.auth.router import get_current_user, get_db
from app.errors import problem_response
from app.vault.domain import (
    VaultConflictError,
    VaultForbiddenError,
    VaultNotFoundError,
    VaultPreconditionError,
    VaultValidationError,
)
from app.vault.service import MAX_CHUNK_BYTES, VaultService

router = APIRouter(prefix="/api/v1", tags=["vault"])


async def _read_bounded_chunk(request: Request, max_bytes: int) -> bytes:
    """Stream chunk upload up to max_bytes without buffering unbounded payloads."""
    cl = request.headers.get("content-length")
    if cl is not None:
        try:
            declared = int(cl)
        except ValueError as exc:
            raise VaultValidationError("Invalid Content-Length header") from exc
        if declared < 0 or declared > max_bytes:
            raise VaultValidationError(f"Chunk exceeds maximum size of {max_bytes} bytes")
    buf = bytearray()
    async for part in request.stream():
        buf.extend(part)
        if len(buf) > max_bytes:
            raise VaultValidationError(f"Chunk exceeds maximum size of {max_bytes} bytes")
    return bytes(buf)


class PutKeysRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    suite: str = Field(min_length=1, max_length=16)
    kem_pk: str = Field(min_length=1, max_length=8192)
    sig_pk: str = Field(min_length=1, max_length=16384)
    enc_private: str = Field(min_length=1, max_length=32768)
    kdf_params: dict[str, Any]
    recovery_blob: str = Field(min_length=1, max_length=32768)
    fpr: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")


class InitFileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    suite: str
    size: int = Field(ge=0)
    chunk_count: int = Field(ge=1)


class CommitManifestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    manifest: dict[str, Any]
    signature: str


def get_vault_service(request: Request) -> VaultService:
    return request.app.state.vault_service


@router.put("/keys/me")
async def put_my_keys(
    body: PutKeysRequest,
    actor: AuthUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
    vault: VaultService = Depends(get_vault_service),
) -> dict[str, str]:
    view = await vault.put_my_keys(
        session,
        actor=actor,
        suite=body.suite,
        kem_pk_b64=body.kem_pk,
        sig_pk_b64=body.sig_pk,
        enc_private_b64=body.enc_private,
        kdf_params=body.kdf_params,
        recovery_blob_b64=body.recovery_blob,
        fpr=body.fpr,
    )
    return asdict(view)


@router.get("/keys/me")
async def get_my_keys(
    suite: str | None = None,
    actor: AuthUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
    vault: VaultService = Depends(get_vault_service),
) -> dict[str, Any]:
    view = await vault.get_my_key_bundle(session, actor=actor, suite=suite)
    return asdict(view)


@router.get("/keys/fpr/{fpr}")
async def get_key_by_fpr(
    fpr: str,
    _actor: AuthUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
    vault: VaultService = Depends(get_vault_service),
) -> dict[str, str]:
    view = await vault.get_user_public_key_by_fpr(session, fpr=fpr)
    return asdict(view)


@router.get("/keys/{user_id}")
async def get_user_keys(
    user_id: str,
    _actor: AuthUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
    vault: VaultService = Depends(get_vault_service),
) -> dict[str, str]:
    view = await vault.get_user_public_key(session, user_id=user_id)
    return asdict(view)


@router.post("/files", status_code=201)
async def init_file(
    body: InitFileRequest,
    actor: AuthUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
    vault: VaultService = Depends(get_vault_service),
) -> dict[str, Any]:
    return await vault.init_file(
        session, actor=actor, suite=body.suite, size=body.size, chunk_count=body.chunk_count
    )


@router.put("/files/{file_id}/v/{version}/chunks/{chunk_n}")
async def upload_chunk(
    file_id: str,
    version: int,
    chunk_n: int,
    request: Request,
    actor: AuthUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
    vault: VaultService = Depends(get_vault_service),
) -> dict[str, Any]:
    payload = await _read_bounded_chunk(request, MAX_CHUNK_BYTES)
    return await vault.put_chunk(
        session, actor=actor, file_id=file_id, version=version, chunk_n=chunk_n, payload=payload
    )


@router.post("/files/{file_id}/v/{version}/commit", status_code=201)
async def commit_file(
    file_id: str,
    version: int,
    body: CommitManifestRequest,
    response: Response,
    actor: AuthUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
    vault: VaultService = Depends(get_vault_service),
) -> dict[str, Any]:
    detail = await vault.commit_file(
        session,
        actor=actor,
        file_id=file_id,
        version=version,
        manifest_dict=body.manifest,
        signature_b64=body.signature,
    )
    response.headers["ETag"] = detail.etag
    return asdict(detail)


@router.get("/files")
async def list_files(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    actor: AuthUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
    vault: VaultService = Depends(get_vault_service),
) -> dict[str, Any]:
    items = await vault.list_files(session, actor=actor, limit=limit, offset=offset)
    return {"files": [asdict(i) for i in items], "limit": limit, "offset": offset}


@router.get("/files/{file_id}")
async def get_file(
    file_id: str,
    response: Response,
    actor: AuthUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
    vault: VaultService = Depends(get_vault_service),
) -> dict[str, Any]:
    detail = await vault.get_file_detail(session, actor=actor, file_id=file_id)
    response.headers["ETag"] = detail.etag
    return asdict(detail)


@router.get("/files/{file_id}/chunks/{chunk_n}")
async def download_chunk(
    file_id: str,
    chunk_n: int,
    actor: AuthUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
    vault: VaultService = Depends(get_vault_service),
) -> Response:
    data = await vault.get_chunk(session, actor=actor, file_id=file_id, chunk_n=chunk_n)
    return Response(content=data, media_type="application/octet-stream")


@router.post("/files/{file_id}/revisions", status_code=201)
async def create_revision(
    file_id: str,
    body: CommitManifestRequest,
    response: Response,
    if_match: str | None = Header(default=None, alias="If-Match"),
    actor: AuthUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
    vault: VaultService = Depends(get_vault_service),
) -> dict[str, Any]:
    detail = await vault.create_revision(
        session,
        actor=actor,
        file_id=file_id,
        if_match=if_match,
        manifest_dict=body.manifest,
        signature_b64=body.signature,
    )
    response.headers["ETag"] = detail.etag
    return asdict(detail)


@router.delete("/files/{file_id}/v/{old_version}", status_code=204)
async def purge_old_version(
    file_id: str,
    old_version: int,
    actor: AuthUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
    vault: VaultService = Depends(get_vault_service),
) -> Response:
    await vault.purge_old_version(session, actor=actor, file_id=file_id, old_version=old_version)
    return Response(status_code=204)


@router.delete("/files/{file_id}", status_code=204)
async def delete_file(
    file_id: str,
    actor: AuthUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
    vault: VaultService = Depends(get_vault_service),
) -> Response:
    await vault.delete_file(session, actor=actor, file_id=file_id)
    return Response(status_code=204)


def register_vault_exception_handlers(app: Any) -> None:
    @app.exception_handler(VaultNotFoundError)
    async def _not_found(request: Request, exc: VaultNotFoundError) -> Response:
        return problem_response(status=404, title="Not found", detail=str(exc), instance=str(request.url.path))

    @app.exception_handler(VaultForbiddenError)
    async def _forbidden(request: Request, exc: VaultForbiddenError) -> Response:
        return problem_response(status=403, title="Forbidden", detail=str(exc), instance=str(request.url.path))

    @app.exception_handler(VaultValidationError)
    async def _validation(request: Request, exc: VaultValidationError) -> Response:
        return problem_response(status=422, title="Invalid vault payload", detail=str(exc), instance=str(request.url.path))

    @app.exception_handler(VaultPreconditionError)
    async def _precond(request: Request, exc: VaultPreconditionError) -> Response:
        return problem_response(status=412, title="Precondition failed", detail=str(exc), instance=str(request.url.path))

    @app.exception_handler(VaultConflictError)
    async def _conflict(request: Request, exc: VaultConflictError) -> Response:
        return problem_response(status=409, title="Conflict", detail=str(exc), instance=str(request.url.path))
