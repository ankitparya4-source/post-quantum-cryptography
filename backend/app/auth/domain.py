"""Auth pure domain models and exceptions (zero HTTP/ORM dependencies)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from app.crypto.jws import TokenAlg

Role = Literal["user", "admin"]
MinMode = Literal["classical", "pqc"]


class AuthError(Exception):
    """Base authentication/authorization domain error."""


class AuthenticationError(AuthError):
    """Raised on invalid credentials, token failure, or revoked session."""


class AuthorizationError(AuthError):
    """Raised when an authenticated principal lacks required role/permission."""


class ConflictError(AuthError):
    """Raised on duplicate email or stale optimistic-concurrency revision."""


class PolicyViolationError(AuthError):
    """Raised when an operation violates active crypto policy (e.g. min_mode)."""


@dataclass(frozen=True, slots=True)
class AuthUser:
    id: str
    email: str
    role: Role


@dataclass(frozen=True, slots=True)
class CryptoModeConfig:
    revision: int
    mode: TokenAlg
    min_mode: MinMode
    changed_by: str
    active_kid: str


@dataclass(frozen=True, slots=True)
class TokenPair:
    access_token: str
    refresh_token: str
    token_type: str
    alg: TokenAlg
    kid: str
    expires_in: int
    user: AuthUser
