"""Auth application service (F4–F6).

Pure business logic: no FastAPI requests, headers, cookies, or HTTPException imports.
"""

from __future__ import annotations

import asyncio
import hashlib
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Literal, cast

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.domain import (
    AuthUser,
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    CryptoModeConfig,
    MinMode,
    PolicyViolationError,
    Role,
    TokenPair,
)
from app.auth.mfa import build_otpauth_uri, generate_totp_secret, verify_totp
from app.auth.passwords import dummy_verify_password, hash_password, verify_password
from app.crypto.jws import (
    ALLOWED_JWT_ALGS,
    PQC_JWT_ALGS,
    TokenAlg,
    VerifyingKeyRecord,
    build_public_jwk,
    sign_jwt,
    verify_jwt,
)
from app.crypto.keystore import ServerKEK
from app.crypto.providers import get_signature_provider
from app.db.models import AuditLog, CryptoConfig, RefreshToken, SigningKey, User
from app.telemetry.service import TelemetryEvent, TelemetryService

ACCESS_TTL_SECONDS = 600  # 10 min (TRD §2 retiring grace window = access TTL)
REFRESH_TTL_SECONDS = 60 * 60 * 24 * 7  # 7 days
JWT_ISSUER = "pqc-platform"
JWT_AUDIENCE = "pqc-platform-api"


def _hash_refresh_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("ascii")).hexdigest()


def _as_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _new_kid(alg: TokenAlg) -> str:
    slug = alg.lower().replace("-", "")
    return f"{slug}-{uuid.uuid4().hex[:12]}"


class AuthService:
    """Orchestrates identity, hot-swappable JWT signing keys, and token rotation."""

    def __init__(
        self,
        *,
        kek: ServerKEK,
        telemetry: TelemetryService,
        issuer: str = JWT_ISSUER,
        audience: str = JWT_AUDIENCE,
        access_ttl_seconds: int = ACCESS_TTL_SECONDS,
        refresh_ttl_seconds: int = REFRESH_TTL_SECONDS,
        on_config_changed: Any | None = None,
        admin_mfa_required: bool = False,
    ) -> None:
        self._kek = kek
        self._telemetry = telemetry
        self._issuer = issuer
        self._audience = audience
        self._access_ttl = access_ttl_seconds
        self._refresh_ttl = refresh_ttl_seconds
        self._on_config_changed = on_config_changed
        self._admin_mfa_required = admin_mfa_required
        # Hot-path read-through caches to keep JWT verify p95 well under 5 ms
        self._key_cache: dict[str, VerifyingKeyRecord] = {}
        self._active_private_cache: tuple[str, TokenAlg, bytes] | None = None
        self._config_cache: CryptoModeConfig | None = None

    def invalidate_caches(self) -> None:
        self._key_cache.clear()
        self._active_private_cache = None
        self._config_cache = None

    async def bootstrap(self, session: AsyncSession, *, initial_mode: TokenAlg = "RS256") -> CryptoModeConfig:
        """Ensure an initial crypto_config row and exactly one active signing key exist."""
        cfg_res = await session.execute(
            select(CryptoConfig).order_by(CryptoConfig.revision.desc()).limit(1)
        )
        cfg = cfg_res.scalar_one_or_none()
        if cfg is None:
            cfg = CryptoConfig(
                revision=1,
                mode=initial_mode,
                min_mode="classical",
                changed_by="system",
            )
            session.add(cfg)
            try:
                await session.flush()
            except IntegrityError:
                await session.rollback()
                cfg_res = await session.execute(
                    select(CryptoConfig).order_by(CryptoConfig.revision.desc()).limit(1)
                )
                cfg = cfg_res.scalar_one()

        key_res = await session.execute(
            select(SigningKey).where(SigningKey.status == "active").limit(1)
        )
        active_key = key_res.scalar_one_or_none()
        if active_key is None:
            try:
                active_key = await self._create_signing_key(session, cast(TokenAlg, cfg.mode))
            except IntegrityError:
                await session.rollback()

        await self._refresh_caches(session)
        return self._config_cache  # type: ignore[return-value]

    async def _create_signing_key(self, session: AsyncSession, alg: TokenAlg) -> SigningKey:
        provider = get_signature_provider(alg)
        kp = provider.keygen()
        kid = _new_kid(alg)
        enc_priv = self._kek.seal_private_key(kid, alg, kp.private_key)
        row = SigningKey(
            kid=kid,
            alg=alg,
            public=kp.public_key,
            enc_private=enc_priv,
            status="active",
            retire_at=None,
        )
        session.add(row)
        await session.flush()
        return row

    async def _refresh_caches(self, session: AsyncSession) -> None:
        cfg_res = await session.execute(
            select(CryptoConfig).order_by(CryptoConfig.revision.desc()).limit(1)
        )
        cfg = cfg_res.scalar_one()

        keys_res = await session.execute(select(SigningKey))
        keys = keys_res.scalars().all()
        new_cache: dict[str, VerifyingKeyRecord] = {}
        active_row: SigningKey | None = None
        for k in keys:
            retire_epoch = int(_as_utc(k.retire_at).timestamp()) if k.retire_at else None
            new_cache[k.kid] = VerifyingKeyRecord(
                kid=k.kid,
                alg=cast(TokenAlg, k.alg),
                public_key=k.public,
                status=cast(Literal["active", "retiring", "revoked"], k.status),
                retire_at_epoch=retire_epoch,
            )
            if k.status == "active":
                active_row = k

        if active_row is None:
            raise AuthenticationError("No active signing key configured")

        priv_bytes = self._kek.open_private_key(active_row.kid, active_row.alg, active_row.enc_private)
        self._key_cache = new_cache
        self._active_private_cache = (active_row.kid, cast(TokenAlg, active_row.alg), priv_bytes)
        self._config_cache = CryptoModeConfig(
            revision=cfg.revision,
            mode=cast(TokenAlg, cfg.mode),
            min_mode=cast(MinMode, cfg.min_mode),
            changed_by=cfg.changed_by,
            active_kid=active_row.kid,
        )

    async def _ensure_caches(self, session: AsyncSession) -> None:
        if self._config_cache is None or self._active_private_cache is None or not self._key_cache:
            await self._refresh_caches(session)

    async def register(
        self,
        session: AsyncSession,
        *,
        email: str,
        password: str,
        role: Role = "user",
    ) -> AuthUser:
        norm_email = email.strip().lower()
        existing = await session.execute(select(User).where(User.email == norm_email))
        if existing.scalar_one_or_none() is not None:
            raise ConflictError("An account with this email already exists")
        pw_hash = await asyncio.to_thread(hash_password, password)
        user = User(
            id=str(uuid.uuid4()),
            email=norm_email,
            pw_hash=pw_hash,
            role=role,
        )
        session.add(user)
        session.add(AuditLog(actor=user.id, action="auth.register", object=f"user:{user.id}"))
        await session.flush()
        return AuthUser(id=user.id, email=user.email, role=cast(Role, user.role))

    async def login(
        self,
        session: AsyncSession,
        *,
        email: str,
        password: str,
    ) -> TokenPair:
        norm_email = email.strip().lower()
        res = await session.execute(select(User).where(User.email == norm_email))
        user = res.scalar_one_or_none()
        if user is None:
            await asyncio.to_thread(dummy_verify_password, password)
            raise AuthenticationError("Invalid email or password")
        if not await asyncio.to_thread(verify_password, user.pw_hash, password):
            raise AuthenticationError("Invalid email or password")

        auth_user = AuthUser(id=user.id, email=user.email, role=cast(Role, user.role))
        pair = await self._issue_token_pair(session, auth_user, family=str(uuid.uuid4()))
        session.add(AuditLog(actor=user.id, action="auth.login", object=f"alg:{pair.alg}"))
        return pair

    async def _issue_token_pair(
        self,
        session: AsyncSession,
        user: AuthUser,
        *,
        family: str,
    ) -> TokenPair:
        await self._ensure_caches(session)
        assert self._active_private_cache is not None
        kid, alg, priv_bytes = self._active_private_cache

        now = int(time.time())
        claims = {
            "iss": self._issuer,
            "aud": self._audience,
            "sub": user.id,
            "role": user.role,
            "iat": now,
            "nbf": now,
            "exp": now + self._access_ttl,
            "jti": str(uuid.uuid4()),
        }
        t0 = time.perf_counter_ns()
        access_token = sign_jwt(kid=kid, alg=alg, private_key=priv_bytes, claims=claims)
        t1 = time.perf_counter_ns()
        await self._telemetry.record(
            TelemetryEvent(
                source="server",
                op="jwt_sign",
                alg=alg,
                suite=None,
                duration_ns=t1 - t0,
                bytes_in=0,
                bytes_out=len(access_token.encode("ascii")),
            )
        )

        raw_refresh = secrets.token_urlsafe(32)
        refresh_row = RefreshToken(
            hash=_hash_refresh_token(raw_refresh),
            user_id=user.id,
            family=family,
            expires_at=datetime.now(timezone.utc) + timedelta(seconds=self._refresh_ttl),
            revoked_at=None,
        )
        session.add(refresh_row)
        await session.flush()

        return TokenPair(
            access_token=access_token,
            refresh_token=raw_refresh,
            token_type="Bearer",
            alg=alg,
            kid=kid,
            expires_in=self._access_ttl,
            user=user,
        )

    async def refresh(self, session: AsyncSession, *, raw_refresh_token: str) -> TokenPair:
        if not raw_refresh_token:
            raise AuthenticationError("Missing refresh token")
        token_hash = _hash_refresh_token(raw_refresh_token)
        now_dt = datetime.now(timezone.utc)
        # Atomically claim the refresh token so concurrent requests cannot both rotate it.
        claim_res = await session.execute(
            update(RefreshToken)
            .where(
                RefreshToken.hash == token_hash,
                RefreshToken.revoked_at.is_(None),
                RefreshToken.expires_at > now_dt,
            )
            .values(revoked_at=now_dt)
        )
        if claim_res.rowcount == 1:
            row_res = await session.execute(select(RefreshToken).where(RefreshToken.hash == token_hash))
            row = row_res.scalar_one()
        else:
            row_res = await session.execute(select(RefreshToken).where(RefreshToken.hash == token_hash))
            row = row_res.scalar_one_or_none()
            if row is None:
                raise AuthenticationError("Invalid refresh token")
            if row.revoked_at is not None:
                # Reuse detection: commit family revocation + audit log BEFORE raising 401,
                # otherwise the request transaction rollback would undo containment.
                await session.execute(
                    update(RefreshToken)
                    .where(RefreshToken.family == row.family, RefreshToken.revoked_at.is_(None))
                    .values(revoked_at=now_dt)
                )
                session.add(
                    AuditLog(
                        actor=row.user_id,
                        action="auth.refresh_reuse_detected",
                        object=f"family:{row.family}",
                    )
                )
                await session.commit()
                raise AuthenticationError("Refresh token reuse detected; session family revoked")
            raise AuthenticationError("Refresh token expired")

        user_res = await session.execute(select(User).where(User.id == row.user_id))
        user = user_res.scalar_one_or_none()
        if user is None:
            raise AuthenticationError("Account no longer exists")

        auth_user = AuthUser(id=user.id, email=user.email, role=cast(Role, user.role))
        return await self._issue_token_pair(session, auth_user, family=row.family)

    async def logout(self, session: AsyncSession, *, raw_refresh_token: str | None) -> None:
        if not raw_refresh_token:
            return
        token_hash = _hash_refresh_token(raw_refresh_token)
        res = await session.execute(select(RefreshToken).where(RefreshToken.hash == token_hash))
        row = res.scalar_one_or_none()
        if row is None:
            return
        now_dt = datetime.now(timezone.utc)
        await session.execute(
            update(RefreshToken)
            .where(RefreshToken.family == row.family, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now_dt)
        )
        session.add(AuditLog(actor=row.user_id, action="auth.logout", object=f"family:{row.family}"))

    async def authenticate_access_token(
        self,
        session: AsyncSession,
        *,
        token: str,
        now_epoch: int | None = None,
    ) -> tuple[AuthUser, TokenAlg, str]:
        await self._ensure_caches(session)
        assert self._config_cache is not None

        t0 = time.perf_counter_ns()
        claims, key_rec = verify_jwt(
            token=token,
            resolve_key=self._key_cache.get,
            expected_issuer=self._issuer,
            expected_audience=self._audience,
            min_mode=self._config_cache.min_mode,
            now_epoch=now_epoch,
        )
        t1 = time.perf_counter_ns()
        await self._telemetry.record(
            TelemetryEvent(
                source="server",
                op="jwt_verify",
                alg=key_rec.alg,
                suite=None,
                duration_ns=t1 - t0,
                bytes_in=len(token.encode("ascii")),
                bytes_out=0,
            )
        )
        sub = claims.get("sub")
        role = claims.get("role")
        if not isinstance(sub, str) or role not in ("user", "admin"):
            raise AuthenticationError("Invalid JWT subject or role claims")
        return AuthUser(id=sub, email="", role=cast(Role, role)), key_rec.alg, key_rec.kid

    async def get_crypto_mode(self, session: AsyncSession, *, actor: AuthUser) -> CryptoModeConfig:
        if actor.role != "admin":
            raise AuthorizationError("Admin role required to read crypto mode configuration")
        await self._ensure_caches(session)
        assert self._config_cache is not None
        return self._config_cache

    async def switch_crypto_mode(
        self,
        session: AsyncSession,
        *,
        actor: AuthUser,
        mode: TokenAlg,
        min_mode: MinMode,
        expected_revision: int,
    ) -> CryptoModeConfig:
        if actor.role != "admin":
            raise AuthorizationError("Admin role required to change crypto mode")
        if mode not in ALLOWED_JWT_ALGS:
            raise PolicyViolationError(f"Unsupported signing mode: {mode!r}")
        if min_mode == "pqc" and mode not in PQC_JWT_ALGS:
            raise PolicyViolationError("Cannot set classical signing mode when min_mode=pqc")

        cur_res = await session.execute(
            select(CryptoConfig).order_by(CryptoConfig.revision.desc()).limit(1)
        )
        current = cur_res.scalar_one()
        if current.revision != expected_revision:
            raise ConflictError(
                f"Stale crypto_config revision: expected {expected_revision}, current {current.revision}"
            )

        now_dt = datetime.now(timezone.utc)
        retire_at = now_dt + timedelta(seconds=self._access_ttl)

        # Retire previous active key(s) for access-TTL grace window (if algorithm changes)
        if mode != current.mode:
            old_keys_res = await session.execute(
                select(SigningKey).where(SigningKey.status == "active")
            )
            for old_key in old_keys_res.scalars().all():
                if min_mode == "pqc" and old_key.alg not in PQC_JWT_ALGS:
                    old_key.status = "revoked"
                    old_key.retire_at = now_dt
                else:
                    old_key.status = "retiring"
                    old_key.retire_at = retire_at
            await self._create_signing_key(session, mode)

        # Defense in depth: under min_mode=pqc, revoke ALL active/retiring classical keys
        if min_mode == "pqc":
            all_open_res = await session.execute(
                select(SigningKey).where(SigningKey.status.in_(("active", "retiring")))
            )
            for k in all_open_res.scalars().all():
                if k.alg not in PQC_JWT_ALGS:
                    k.status = "revoked"
                    k.retire_at = now_dt

        new_cfg = CryptoConfig(
            revision=current.revision + 1,
            mode=mode,
            min_mode=min_mode,
            changed_by=actor.id,
        )
        session.add(new_cfg)
        session.add(
            AuditLog(
                actor=actor.id,
                action="admin.crypto_mode_switch",
                object=f"rev:{new_cfg.revision}:mode={mode}:min={min_mode}",
            )
        )
        await session.flush()
        await self._refresh_caches(session)
        assert self._config_cache is not None
        if self._on_config_changed is not None:
            self._on_config_changed(self._config_cache.revision)
        return self._config_cache

    async def enroll_mfa(self, session: AsyncSession, *, actor: AuthUser) -> dict[str, str]:
        """Provision a fresh TOTP secret for the authenticated user (not yet active until verified)."""
        res = await session.execute(select(User).where(User.id == actor.id))
        user = res.scalar_one_or_none()
        if user is None:
            raise AuthenticationError("Account not found")
        secret = generate_totp_secret()
        user.mfa_secret = secret
        user.mfa_enabled = False
        session.add(AuditLog(actor=actor.id, action="auth.mfa_enroll", object=f"user:{actor.id}"))
        await session.flush()
        return {
            "secret": secret,
            "otpauth_uri": build_otpauth_uri(secret=secret, email=user.email),
        }

    async def verify_and_enable_mfa(
        self, session: AsyncSession, *, actor: AuthUser, totp_code: str
    ) -> dict[str, bool]:
        res = await session.execute(select(User).where(User.id == actor.id))
        user = res.scalar_one_or_none()
        if user is None or not user.mfa_secret:
            raise AuthenticationError("MFA has not been enrolled")
        if not verify_totp(user.mfa_secret, totp_code):
            raise AuthenticationError("Invalid TOTP code")
        user.mfa_enabled = True
        session.add(AuditLog(actor=actor.id, action="auth.mfa_enabled", object=f"user:{actor.id}"))
        await session.flush()
        return {"mfa_enabled": True}

    async def require_mfa_step_up(
        self, session: AsyncSession, *, actor: AuthUser, totp_code: str | None
    ) -> None:
        """Enforce TOTP step-up when user has MFA enabled OR ADMIN_MFA_REQUIRED=true."""
        res = await session.execute(select(User).where(User.id == actor.id))
        user = res.scalar_one_or_none()
        if user is None:
            raise AuthenticationError("Account not found")
        if not user.mfa_enabled and not self._admin_mfa_required:
            return
        if not user.mfa_enabled or not user.mfa_secret:
            raise AuthorizationError("Admin MFA enrollment is required for this operation")
        if not verify_totp(user.mfa_secret, totp_code):
            raise AuthenticationError("Valid X-TOTP-Code header required")

    async def list_public_jwks(self, session: AsyncSession, *, now_epoch: int | None = None) -> dict[str, list[dict[str, str]]]:
        await self._ensure_caches(session)
        assert self._config_cache is not None
        now = int(time.time()) if now_epoch is None else now_epoch
        jwks: list[dict[str, str]] = []
        for rec in self._key_cache.values():
            if rec.status == "revoked":
                continue
            if self._config_cache.min_mode == "pqc" and rec.alg not in PQC_JWT_ALGS:
                continue
            if rec.status == "retiring" and rec.retire_at_epoch is not None and now >= rec.retire_at_epoch:
                continue
            jwks.append(build_public_jwk(rec.kid, rec.alg, rec.public_key))
        return {"keys": jwks}
