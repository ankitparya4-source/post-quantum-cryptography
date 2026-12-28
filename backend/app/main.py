"""FastAPI application factory for PQC Security & Crypto-Agility Platform."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware

from app.auth.router import register_exception_handlers, router as auth_router
from app.auth.service import AuthService
from app.benchmark.router import router as benchmark_router
from app.crypto.keystore import ServerKEK
from app.crypto.registry import SuiteRegistry, default_policy_path
from app.crypto.startup import verify_startup_capabilities
from app.db.session import create_engine_and_sessionmaker, init_schema, session_scope
from app.errors import problem_response
from app.logging_config import configure_structured_logging
from app.rate_limit import SlidingWindowRateLimiter, install_rate_limiter
from app.redis_client import make_sync_redis, publish_auth_invalidate
from app.scanner.router import register_scanner_exception_handlers, router as scanner_router
from app.scanner.service import ScannerService
from app.telemetry.service import TelemetryService
from app.vault.blob_store import LocalBlobStore
from app.vault.router import register_vault_exception_handlers, router as vault_router
from app.vault.service import VaultService
from app.ws import EventHub, router as ws_router


def create_app(
    *,
    database_url: str | None = None,
    kek: ServerKEK | None = None,
    allowed_origins: list[str] | None = None,
    cookie_secure: bool = True,
    blob_root: Path | None = None,
    rate_limiter: SlidingWindowRateLimiter | None = None,
    redis_url: str | None = None,
    admin_mfa_required: bool | None = None,
) -> FastAPI:
    configure_structured_logging(os.environ.get("LOG_LEVEL", "INFO"))
    db_url = database_url or os.environ.get("DATABASE_URL")
    if not db_url:
        raise RuntimeError("DATABASE_URL environment variable is required")

    resolved_redis_url = redis_url if redis_url is not None else os.environ.get("REDIS_URL")
    redis_client = make_sync_redis(resolved_redis_url)
    resolved_mfa_required = (
        admin_mfa_required
        if admin_mfa_required is not None
        else os.environ.get("ADMIN_MFA_REQUIRED", "false").lower() in ("1", "true", "yes")
    )
    auto_create_schema = (
        database_url is not None
        or os.environ.get("AUTO_CREATE_SCHEMA", "0").lower() in ("1", "true", "yes")
    )

    resolved_kek = kek or ServerKEK.from_env()
    origins = allowed_origins or [
        o.strip()
        for o in os.environ.get(
            "ALLOWED_ORIGINS", "https://localhost:8443,http://localhost:5173"
        ).split(",")
        if o.strip()
    ]

    engine, session_factory = create_engine_and_sessionmaker(db_url)
    telemetry = TelemetryService(session_factory)
    auth_service = AuthService(
        kek=resolved_kek,
        telemetry=telemetry,
        on_config_changed=(
            (lambda rev: publish_auth_invalidate(redis_client, revision=rev))
            if redis_client is not None
            else None
        ),
        admin_mfa_required=resolved_mfa_required,
    )
    registry = SuiteRegistry.from_yaml(default_policy_path())
    resolved_blobs = blob_root or Path(os.environ.get("VAULT_BLOB_DIR", "/tmp/pqc_vault_blobs"))
    vault_service = VaultService(
        blob_store=LocalBlobStore(resolved_blobs),
        registry=registry,
        telemetry=telemetry,
    )
    scanner_service = ScannerService(policy_version=registry.policy_version)
    scanner_service.set_redis_client(redis_client)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        caps = verify_startup_capabilities()
        app.state.capabilities = caps
        if auto_create_schema:
            await init_schema(engine)
        async for session in session_scope(session_factory):
            await auth_service.bootstrap(session)
        bridge_task: asyncio.Task[None] | None = None
        if resolved_redis_url:
            bridge_task = asyncio.create_task(
                app.state.event_hub.run_redis_bridge(resolved_redis_url, auth_service=auth_service)
            )
        try:
            yield
        finally:
            if bridge_task is not None:
                bridge_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await bridge_task
            if redis_client is not None:
                with contextlib.suppress(Exception):
                    redis_client.close()
            await telemetry.flush()
            await engine.dispose()

    app = FastAPI(
        title="PQC Security & Crypto-Agility Platform",
        version="0.2.0",
        lifespan=lifespan,
    )
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.telemetry = telemetry
    app.state.auth_service = auth_service
    app.state.vault_service = vault_service
    app.state.scanner_service = scanner_service
    app.state.redis_client = redis_client
    app.state.event_hub = EventHub()
    app.state.allowed_origins = set(origins)
    app.state.cookie_secure = cookie_secure

    trusted_proxies = {
        p.strip() for p in os.environ.get("TRUSTED_PROXIES", "").split(",") if p.strip()
    }
    install_rate_limiter(
        app,
        rate_limiter or SlidingWindowRateLimiter(redis_client=redis_client, trusted_proxies=trusted_proxies),
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "If-Match"],
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
        )
        return response

    register_exception_handlers(app)
    register_vault_exception_handlers(app)
    register_scanner_exception_handlers(app)

    _logger = logging.getLogger("pqc.api")

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> Response:
        error_id = str(uuid.uuid4())
        _logger.error(
            "Unhandled error on %s %s",
            request.method,
            request.url.path,
            exc_info=exc,
            extra={"error_id": error_id},
        )
        return problem_response(
            status=500,
            title="Internal server error",
            detail=f"An unexpected error occurred (error_id={error_id}).",
            instance=str(request.url.path),
        )

    app.include_router(auth_router)
    app.include_router(vault_router)
    app.include_router(scanner_router)
    app.include_router(benchmark_router)
    app.include_router(ws_router)
    return app
