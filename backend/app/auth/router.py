"""Thin FastAPI transport layer for Auth, JWKS, Crypto Mode, and Telemetry (TRD §3)."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any, Literal
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, Header, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.domain import (
    AuthUser,
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    PolicyViolationError,
)
from app.auth.service import AuthService, REFRESH_TTL_SECONDS
from app.crypto.interfaces import VerificationError
from app.crypto.jws import TokenAlg
from app.db.session import session_scope
from app.errors import problem_response

REFRESH_COOKIE_NAME = "pqc_refresh"

router = APIRouter()


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=5, max_length=320)
    password: str = Field(min_length=10, max_length=256)


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=5, max_length=320)
    password: str = Field(min_length=1, max_length=256)


class VerifyMfaRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$")


class CryptoModeUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: TokenAlg
    min_mode: Literal["classical", "pqc"]
    expected_revision: int = Field(ge=1)


async def get_db(request: Request) -> AsyncIterator[AsyncSession]:
    async for session in session_scope(request.app.state.session_factory):
        yield session


def get_auth_service(request: Request) -> AuthService:
    return request.app.state.auth_service


def _enforce_csrf_origin(request: Request) -> None:
    """Verify Origin/Referer on cookie-authenticated state-changing endpoints (fail closed)."""
    allowed: set[str] = request.app.state.allowed_origins
    origin = request.headers.get("origin")
    referer = request.headers.get("referer")
    candidate = origin
    if not candidate and referer:
        parsed = urlparse(referer)
        candidate = f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else None
    if not candidate or candidate not in allowed:
        raise AuthorizationError("CSRF origin check failed")


def _set_refresh_cookie(response: Response, token: str, *, secure: bool) -> None:
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=token,
        max_age=REFRESH_TTL_SECONDS,
        httponly=True,
        secure=secure,
        samesite="strict",
        path="/api/v1/auth",
    )


def _clear_refresh_cookie(response: Response, *, secure: bool) -> None:
    response.delete_cookie(
        key=REFRESH_COOKIE_NAME,
        httponly=True,
        secure=secure,
        samesite="strict",
        path="/api/v1/auth",
    )


async def get_current_user(
    request: Request,
    session: AsyncSession = Depends(get_db),
    auth_service: AuthService = Depends(get_auth_service),
) -> AuthUser:
    auth_header = request.headers.get("authorization", "")
    if not auth_header.startswith("Bearer "):
        raise AuthenticationError("Missing Bearer access token")
    token = auth_header[7:].strip()
    if not token:
        raise AuthenticationError("Empty Bearer access token")
    user, _alg, _kid = await auth_service.authenticate_access_token(session, token=token)
    return user


@router.get("/.well-known/jwks.json", tags=["auth"])
async def jwks_endpoint(
    session: AsyncSession = Depends(get_db),
    auth_service: AuthService = Depends(get_auth_service),
) -> dict[str, list[dict[str, str]]]:
    return await auth_service.list_public_jwks(session)


@router.post("/api/v1/auth/register", status_code=201, tags=["auth"])
async def register(
    body: RegisterRequest,
    session: AsyncSession = Depends(get_db),
    auth_service: AuthService = Depends(get_auth_service),
) -> dict[str, str]:
    user = await auth_service.register(session, email=body.email, password=body.password, role="user")
    return {"id": user.id, "email": user.email, "role": user.role}


@router.post("/api/v1/auth/login", tags=["auth"])
async def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    session: AsyncSession = Depends(get_db),
    auth_service: AuthService = Depends(get_auth_service),
) -> Any:
    limiter = getattr(request.app.state, "rate_limiter", None)
    if limiter is not None:
        allowed, retry_after = limiter.check_login_account(body.email)
        if not allowed:
            resp = problem_response(
                status=429,
                title="Too many login attempts",
                detail=f"Account temporarily throttled. Retry after {retry_after}s.",
                instance=str(request.url.path),
            )
            resp.headers["Retry-After"] = str(retry_after)
            return resp
    try:
        pair = await auth_service.login(session, email=body.email, password=body.password)
    except AuthenticationError:
        if limiter is not None:
            limiter.record_login_failure(body.email)
        raise
    if limiter is not None:
        limiter.clear_login_failures(body.email)
    _set_refresh_cookie(response, pair.refresh_token, secure=request.app.state.cookie_secure)
    return {
        "access_token": pair.access_token,
        "token_type": pair.token_type,
        "alg": pair.alg,
        "kid": pair.kid,
        "expires_in": pair.expires_in,
        "user": {"id": pair.user.id, "email": pair.user.email, "role": pair.user.role},
    }


@router.post("/api/v1/auth/refresh", tags=["auth"])
async def refresh(
    request: Request,
    response: Response,
    session: AsyncSession = Depends(get_db),
    auth_service: AuthService = Depends(get_auth_service),
) -> dict[str, Any]:
    _enforce_csrf_origin(request)
    raw = request.cookies.get(REFRESH_COOKIE_NAME, "")
    pair = await auth_service.refresh(session, raw_refresh_token=raw)
    _set_refresh_cookie(response, pair.refresh_token, secure=request.app.state.cookie_secure)
    return {
        "access_token": pair.access_token,
        "token_type": pair.token_type,
        "alg": pair.alg,
        "kid": pair.kid,
        "expires_in": pair.expires_in,
        "user": {"id": pair.user.id, "email": pair.user.email, "role": pair.user.role},
    }


@router.post("/api/v1/auth/logout", status_code=204, tags=["auth"])
async def logout(
    request: Request,
    response: Response,
    session: AsyncSession = Depends(get_db),
    auth_service: AuthService = Depends(get_auth_service),
) -> Response:
    _enforce_csrf_origin(request)
    raw = request.cookies.get(REFRESH_COOKIE_NAME)
    await auth_service.logout(session, raw_refresh_token=raw)
    _clear_refresh_cookie(response, secure=request.app.state.cookie_secure)
    return Response(status_code=204)


@router.post("/api/v1/auth/mfa/enroll", tags=["auth"])
async def enroll_mfa(
    actor: AuthUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
    auth_service: AuthService = Depends(get_auth_service),
) -> dict[str, str]:
    return await auth_service.enroll_mfa(session, actor=actor)


@router.post("/api/v1/auth/mfa/verify", tags=["auth"])
async def verify_mfa(
    body: VerifyMfaRequest,
    actor: AuthUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
    auth_service: AuthService = Depends(get_auth_service),
) -> dict[str, bool]:
    return await auth_service.verify_and_enable_mfa(session, actor=actor, totp_code=body.code)


@router.get("/api/v1/admin/crypto-mode", tags=["admin"])
async def get_crypto_mode(
    actor: AuthUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
    auth_service: AuthService = Depends(get_auth_service),
) -> dict[str, Any]:
    cfg = await auth_service.get_crypto_mode(session, actor=actor)
    return {
        "revision": cfg.revision,
        "mode": cfg.mode,
        "min_mode": cfg.min_mode,
        "changed_by": cfg.changed_by,
        "active_kid": cfg.active_kid,
    }


@router.put("/api/v1/admin/crypto-mode", tags=["admin"])
async def update_crypto_mode(
    body: CryptoModeUpdateRequest,
    x_totp_code: str | None = Header(default=None, alias="X-TOTP-Code"),
    actor: AuthUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
    auth_service: AuthService = Depends(get_auth_service),
) -> dict[str, Any]:
    await auth_service.require_mfa_step_up(session, actor=actor, totp_code=x_totp_code)
    cfg = await auth_service.switch_crypto_mode(
        session,
        actor=actor,
        mode=body.mode,
        min_mode=body.min_mode,
        expected_revision=body.expected_revision,
    )
    return {
        "revision": cfg.revision,
        "mode": cfg.mode,
        "min_mode": cfg.min_mode,
        "changed_by": cfg.changed_by,
        "active_kid": cfg.active_kid,
    }


@router.get("/api/v1/telemetry", tags=["telemetry"])
async def get_telemetry(
    request: Request,
    since_hours: int = Query(default=24, ge=1, le=720),
    _actor: AuthUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    aggs = await request.app.state.telemetry.aggregates(session, since_hours=since_hours)
    return {"aggregates": aggs}


@router.get("/api/v1/health", tags=["system"])
async def health(request: Request) -> dict[str, Any]:
    caps = request.app.state.capabilities
    return {
        "status": "ok",
        "python_version": caps.python_version,
        "cryptography_version": caps.cryptography_version,
        "verified_suites": list(caps.verified_suites),
    }


def register_exception_handlers(app: Any) -> None:
    @app.exception_handler(AuthenticationError)
    @app.exception_handler(VerificationError)
    async def _auth_exc(request: Request, exc: Exception) -> Response:
        return problem_response(
            status=401,
            title="Authentication failed",
            detail=str(exc),
            instance=str(request.url.path),
        )

    @app.exception_handler(AuthorizationError)
    async def _authz_exc(request: Request, exc: AuthorizationError) -> Response:
        return problem_response(
            status=403,
            title="Forbidden",
            detail=str(exc),
            instance=str(request.url.path),
        )

    @app.exception_handler(ConflictError)
    async def _conflict_exc(request: Request, exc: ConflictError) -> Response:
        return problem_response(
            status=409,
            title="Conflict",
            detail=str(exc),
            instance=str(request.url.path),
        )

    @app.exception_handler(PolicyViolationError)
    async def _policy_exc(request: Request, exc: PolicyViolationError) -> Response:
        return problem_response(
            status=422,
            title="Policy violation",
            detail=str(exc),
            instance=str(request.url.path),
        )
