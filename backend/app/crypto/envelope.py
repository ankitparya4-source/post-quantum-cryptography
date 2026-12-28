"""Vault envelope construction, canonical inputs, and verification rules (TRD §2)."""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass
from typing import Any

from app.crypto.interfaces import (
    EnvelopeError,
    SignatureProvider,
    SuiteSpec,
    VerificationError,
)
from app.crypto.jcs import jcs_canonicalize

CHUNK_NONCE_SIZE = 12
MAX_CHUNK_COUNTER = (1 << 88) - 1  # 11-byte unsigned big-endian counter
HPKE_INFO_PREFIX = b"pqc-vault/dek/v1"
MANIFEST_CONTEXT_BYTES = b"pqc-vault/manifest/v1"
SUBKEY_INFO_CHUNKS = b"pqc-vault/subkey/chunks/v1"
SUBKEY_INFO_METADATA = b"pqc-vault/subkey/meta/v1"


def build_chunk_nonce(chunk_index: int, is_final: bool) -> bytes:
    """Build 12-byte AES-256-GCM nonce: 11-byte big-endian counter || 1-byte final flag."""
    if chunk_index < 0 or chunk_index > MAX_CHUNK_COUNTER:
        raise EnvelopeError(f"Chunk index out of range: {chunk_index}")
    final_byte = b"\x01" if is_final else b"\x00"
    return chunk_index.to_bytes(11, "big") + final_byte


def parse_chunk_nonce(nonce: bytes) -> tuple[int, bool]:
    """Inverse of build_chunk_nonce; rejects malformed lengths or invalid final bytes."""
    if len(nonce) != CHUNK_NONCE_SIZE:
        raise EnvelopeError(f"Expected {CHUNK_NONCE_SIZE}-byte nonce, got {len(nonce)}")
    final_flag = nonce[11]
    if final_flag not in (0, 1):
        raise EnvelopeError(f"Invalid final flag byte in chunk nonce: {final_flag:#x}")
    return int.from_bytes(nonce[:11], "big"), bool(final_flag)


def build_envelope_aad(suite: str, file_id: str, version: int) -> bytes:
    """AAD = JCS {suite, file_id, version}."""
    if version < 1:
        raise EnvelopeError(f"File version must be >= 1, got {version}")
    return jcs_canonicalize({"suite": suite, "file_id": file_id, "version": version})


def build_hpke_info(suite: str, file_id: str, version: int, recipient_fpr: str) -> bytes:
    """HPKE info = 'pqc-vault/dek/v1' || JCS {suite, file_id, version, recipient_fpr}."""
    if version < 1:
        raise EnvelopeError(f"File version must be >= 1, got {version}")
    return HPKE_INFO_PREFIX + jcs_canonicalize(
        {
            "suite": suite,
            "file_id": file_id,
            "version": version,
            "recipient_fpr": recipient_fpr,
        }
    )


def compute_user_fingerprint(suite: str, kem_pk: bytes, sig_pk: bytes) -> str:
    """fpr = lowercase hex SHA-256 over JCS {suite, kem_pk, sig_pk} (standard base64)."""
    payload = jcs_canonicalize(
        {
            "suite": suite,
            "kem_pk": base64.b64encode(kem_pk).decode("ascii"),
            "sig_pk": base64.b64encode(sig_pk).decode("ascii"),
        }
    )
    return hashlib.sha256(payload).hexdigest()


_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _strict_positive_int(raw: Any, label: str) -> int:
    if not isinstance(raw, int) or isinstance(raw, bool) or raw < 1:
        raise EnvelopeError(f"Manifest {label} must be a positive integer")
    return raw


@dataclass(frozen=True, slots=True)
class ManifestRecipient:
    fpr: str
    wrapped_dek: str  # base64-encoded enc || ct

    def to_dict(self) -> dict[str, str]:
        return {"fpr": self.fpr, "wrapped_dek": self.wrapped_dek}


@dataclass(frozen=True, slots=True)
class VaultManifest:
    suite: str
    file_id: str
    version: int
    revision: int
    owner_fpr: str
    chunk_size: int
    chunks: tuple[str, ...]
    meta_ct: str
    recipients: tuple[ManifestRecipient, ...]
    content_suite: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "suite": self.suite,
            "file_id": self.file_id,
            "version": self.version,
            "revision": self.revision,
            "owner_fpr": self.owner_fpr,
            "chunk_size": self.chunk_size,
            "chunks": list(self.chunks),
            "meta_ct": self.meta_ct,
            "recipients": [r.to_dict() for r in self.recipients],
        }
        if self.content_suite is not None:
            out["content_suite"] = self.content_suite
        return out

    def canonical_bytes(self) -> bytes:
        return jcs_canonicalize(self.to_dict())

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> VaultManifest:
        try:
            raw_recipients = data["recipients"]
            if not isinstance(raw_recipients, list) or not raw_recipients:
                raise EnvelopeError("Manifest must include at least one recipient")
            seen_fprs: set[str] = set()
            rec_list: list[ManifestRecipient] = []
            for r in raw_recipients:
                if not isinstance(r, dict):
                    raise EnvelopeError("Manifest recipient entry must be an object")
                fpr = r["fpr"]
                wrapped = r["wrapped_dek"]
                if not isinstance(fpr, str) or not _HEX64_RE.fullmatch(fpr):
                    raise EnvelopeError(f"Invalid recipient fingerprint: {fpr!r}")
                if fpr in seen_fprs:
                    raise EnvelopeError(f"Duplicate recipient fingerprint in manifest: {fpr}")
                if not isinstance(wrapped, str) or not wrapped:
                    raise EnvelopeError("Recipient wrapped_dek must be a non-empty string")
                seen_fprs.add(fpr)
                rec_list.append(ManifestRecipient(fpr=fpr, wrapped_dek=wrapped))
            recipients = tuple(rec_list)

            version = _strict_positive_int(data["version"], "version")
            revision = _strict_positive_int(data["revision"], "revision")
            chunk_size = _strict_positive_int(data["chunk_size"], "chunk_size")

            raw_chunks = data["chunks"]
            if not isinstance(raw_chunks, list) or not raw_chunks:
                raise EnvelopeError("Manifest must reference at least one chunk")
            chunk_list: list[str] = []
            for c in raw_chunks:
                if not isinstance(c, str) or not _HEX64_RE.fullmatch(c):
                    raise EnvelopeError(f"Invalid chunk SHA-256 hex digest: {c!r}")
                chunk_list.append(c)
            chunks = tuple(chunk_list)

            owner_fpr = data["owner_fpr"]
            if not isinstance(owner_fpr, str) or not _HEX64_RE.fullmatch(owner_fpr):
                raise EnvelopeError(f"Invalid owner_fpr: {owner_fpr!r}")
        except EnvelopeError:
            raise
        except (KeyError, TypeError, ValueError) as exc:
            raise EnvelopeError(f"Malformed vault manifest: {exc}") from exc

        raw_cs = data.get("content_suite")
        return cls(
            suite=str(data["suite"]),
            file_id=str(data["file_id"]),
            version=version,
            revision=revision,
            owner_fpr=owner_fpr,
            chunk_size=chunk_size,
            chunks=chunks,
            meta_ct=str(data["meta_ct"]),
            recipients=recipients,
            content_suite=str(raw_cs) if raw_cs is not None else None,
        )


def prepare_manifest_signing_input(
    suite_spec: SuiteSpec, manifest: VaultManifest
) -> tuple[bytes, bytes]:
    """Return (message_bytes, ctx_bytes) for signing/verifying a manifest."""
    if manifest.suite != suite_spec.id:
        raise EnvelopeError(
            f"Manifest suite {manifest.suite!r} does not match suite spec {suite_spec.id!r}"
        )
    ctx_label = suite_spec.signature.manifest_context.encode("utf-8")
    canonical = manifest.canonical_bytes()
    if suite_spec.signature.supports_context:
        return canonical, ctx_label
    return ctx_label + canonical, b""


def verify_manifest_signature(
    provider: SignatureProvider,
    suite_spec: SuiteSpec,
    owner_sig_pk: bytes,
    manifest: VaultManifest,
    signature: bytes,
) -> None:
    """Verify a manifest signature and fail closed with VerificationError."""
    if provider.algorithm != suite_spec.signature.algorithm:
        raise VerificationError(
            f"Signature provider mismatch: got {provider.algorithm!r}, "
            f"expected {suite_spec.signature.algorithm!r}"
        )
    msg, ctx = prepare_manifest_signing_input(suite_spec, manifest)
    if not provider.verify(owner_sig_pk, msg, signature, ctx=ctx):
        raise VerificationError("Manifest signature verification failed")
