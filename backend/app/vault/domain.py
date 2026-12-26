"""Vault pure domain exceptions and DTOs (ciphertext-only, zero HTTP/ORM deps)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


class VaultError(Exception):
    """Base vault domain error."""


class VaultNotFoundError(VaultError):
    """Raised when a user key, file, revision, or chunk does not exist."""


class VaultForbiddenError(VaultError):
    """Raised on ownership or recipient access denial (BOLA/IDOR protection)."""


class VaultValidationError(VaultError):
    """Raised on invalid sizes, hashes, signatures, or malformed manifests."""


class VaultPreconditionError(VaultError):
    """Raised on stale `If-Match` revision ETag."""


class VaultConflictError(VaultError):
    """Raised when attempting conflicting idempotent chunk writes or duplicate state."""


@dataclass(frozen=True, slots=True)
class OwnerKeyBundleView:
    """Returned STRICTLY to the key owner (`GET /api/v1/keys/me`) for client-side unlock/recovery."""

    user_id: str
    suite: str
    kem_pk: str
    sig_pk: str
    enc_private: str
    kdf_params: dict[str, Any]
    recovery_blob: str
    fpr: str
    status: str


@dataclass(frozen=True, slots=True)
class PublicUserKeyView:
    user_id: str
    suite: str
    kem_pk_b64: str
    sig_pk_b64: str
    fpr: str
    status: str


@dataclass(frozen=True, slots=True)
class FileSummaryView:
    file_id: str
    owner_id: str
    suite: str
    current_version: int
    latest_revision: int
    state: str
    chunk_count: int
    meta_ct: str
    recipient_count: int


@dataclass(frozen=True, slots=True)
class FileDetailView:
    file_id: str
    owner_id: str
    version: int
    revision: int
    etag: str
    manifest: dict[str, Any]
    signature_b64: str
    owner_sig_pk_b64: str
