"""Vault application service (F7–F9, TRD §2–§3).

Ciphertext-only design (D1): server NEVER receives plaintext, DEKs, passphrases,
recovery codes, or unencrypted private keys.
"""

from __future__ import annotations

import asyncio
import base64
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.domain import AuthUser
from app.crypto.envelope import (
    VaultManifest,
    compute_user_fingerprint,
    verify_manifest_signature,
)
from app.crypto.interfaces import EnvelopeError, UnknownSuiteError, VerificationError
from app.crypto.providers import get_signature_provider
from app.crypto.registry import SuiteRegistry
from app.db.models import AuditLog, FileAccess, FileChunk, FileRevision, UserKey, VaultFile
from app.db.session import schedule_post_commit
from app.telemetry.service import TelemetryEvent, TelemetryService
from app.vault.blob_store import LocalBlobStore
from app.vault.domain import (
    FileDetailView,
    FileSummaryView,
    OwnerKeyBundleView,
    PublicUserKeyView,
    VaultConflictError,
    VaultForbiddenError,
    VaultNotFoundError,
    VaultPreconditionError,
    VaultValidationError,
)

# Exact raw public key sizes (TRD §2)
EXPECTED_KEY_SIZES: dict[str, tuple[int, int]] = {
    "V1": (1216, 1952),  # (X-Wing kem_pk, ML-DSA-65 sig_pk)
    "C1": (32, 32),      # (X25519 kem_pk, Ed25519 sig_pk)
}
MAX_FILE_BYTES = 100 * 1024 * 1024  # 100 MiB (N6)
MAX_CHUNK_BYTES = 1048576 + 64      # 1 MiB + GCM tag overhead allowance
MAX_CHUNKS = 200


def _decode_b64(raw: str, label: str) -> bytes:
    try:
        return base64.b64decode(raw, validate=True)
    except Exception as exc:
        raise VaultValidationError(f"Invalid base64 for {label}") from exc


def _etag(file_id: str, version: int, revision: int) -> str:
    return f'"{file_id}:v{version}:r{revision}"'


class VaultService:
    """Orchestrates user key bundles, ciphertext chunks, manifests, and access control."""

    def __init__(
        self,
        *,
        blob_store: LocalBlobStore,
        registry: SuiteRegistry,
        telemetry: TelemetryService,
    ) -> None:
        self._blobs = blob_store
        self._registry = registry
        self._telemetry = telemetry

    async def put_my_keys(
        self,
        session: AsyncSession,
        *,
        actor: AuthUser,
        suite: str,
        kem_pk_b64: str,
        sig_pk_b64: str,
        enc_private_b64: str,
        kdf_params: dict[str, Any],
        recovery_blob_b64: str,
        fpr: str,
    ) -> PublicUserKeyView:
        try:
            self._registry.get(suite)
        except UnknownSuiteError as exc:
            raise VaultValidationError(str(exc)) from exc

        kem_pk = _decode_b64(kem_pk_b64, "kem_pk")
        sig_pk = _decode_b64(sig_pk_b64, "sig_pk")
        enc_private = _decode_b64(enc_private_b64, "enc_private")
        recovery_blob = _decode_b64(recovery_blob_b64, "recovery_blob")

        exp_kem, exp_sig = EXPECTED_KEY_SIZES.get(suite, (0, 0))
        if len(kem_pk) != exp_kem or len(sig_pk) != exp_sig:
            raise VaultValidationError(
                f"Invalid public key size for suite {suite}: got ({len(kem_pk)}, {len(sig_pk)})"
            )
        if len(enc_private) <= 28 or len(recovery_blob) <= 28:
            raise VaultValidationError("Encrypted private key and recovery blobs are required")
        if len(enc_private) > 16384 or len(recovery_blob) > 16384:
            raise VaultValidationError("Encrypted key bundle blobs exceed 16 KiB limit")
        if kdf_params.get("algorithm") != "argon2id":
            raise VaultValidationError("kdf_params.algorithm must be 'argon2id'")
        mem_kib = kdf_params.get("memory_kib")
        iters = kdf_params.get("iterations")
        par = kdf_params.get("parallelism")
        if mem_kib is not None and (
            isinstance(mem_kib, bool) or not isinstance(mem_kib, int) or not (16384 <= mem_kib <= 262144)
        ):
            raise VaultValidationError("kdf_params.memory_kib must be an integer between 16384 and 262144")
        if iters is not None and (
            isinstance(iters, bool) or not isinstance(iters, int) or not (1 <= iters <= 10)
        ):
            raise VaultValidationError("kdf_params.iterations must be an integer between 1 and 10")
        if par is not None and (
            isinstance(par, bool) or not isinstance(par, int) or not (1 <= par <= 4)
        ):
            raise VaultValidationError("kdf_params.parallelism must be an integer between 1 and 4")

        computed_fpr = compute_user_fingerprint(suite, kem_pk, sig_pk)
        if computed_fpr != fpr:
            raise VaultValidationError("Provided fingerprint does not match public keys")

        existing_res = await session.execute(select(UserKey).where(UserKey.fpr == fpr))
        existing_row = existing_res.scalar_one_or_none()
        if existing_row is not None:
            if existing_row.user_id != actor.id:
                raise VaultValidationError("Key fingerprint is already registered")
            # Owner recovery/passphrase rotation: update ONLY encrypted blobs & KDF params
            existing_row.enc_private = enc_private
            existing_row.kdf_params = kdf_params
            existing_row.recovery_blob = recovery_blob
            session.add(AuditLog(actor=actor.id, action="vault.key_rewrap", object=f"fpr:{fpr[:16]}"))
            await session.flush()
            return PublicUserKeyView(
                user_id=actor.id,
                suite=existing_row.suite,
                kem_pk_b64=kem_pk_b64,
                sig_pk_b64=sig_pk_b64,
                fpr=fpr,
                status=existing_row.status,
            )

        # Mark prior active keys for this user as rotated
        prior_res = await session.execute(
            select(UserKey).where(UserKey.user_id == actor.id, UserKey.status == "active")
        )
        for prior in prior_res.scalars().all():
            prior.status = "rotated"

        row = UserKey(
            id=str(uuid.uuid4()),
            user_id=actor.id,
            suite=suite,
            kem_pk=kem_pk,
            sig_pk=sig_pk,
            enc_private=enc_private,
            kdf_params=kdf_params,
            recovery_blob=recovery_blob,
            fpr=fpr,
            status="active",
        )
        session.add(row)
        session.add(AuditLog(actor=actor.id, action="vault.key_upload", object=f"fpr:{fpr[:16]}"))
        await session.flush()

        return PublicUserKeyView(
            user_id=actor.id,
            suite=suite,
            kem_pk_b64=kem_pk_b64,
            sig_pk_b64=sig_pk_b64,
            fpr=fpr,
            status="active",
        )

    async def get_my_key_bundle(
        self,
        session: AsyncSession,
        *,
        actor: AuthUser,
        suite: str | None = None,
    ) -> OwnerKeyBundleView:
        """Return authenticated owner's encrypted private bundle (for client unlock/recovery/migration)."""
        stmt = select(UserKey).where(UserKey.user_id == actor.id)
        if suite is not None:
            try:
                self._registry.get(suite)
            except UnknownSuiteError as exc:
                raise VaultValidationError(str(exc)) from exc
            stmt = stmt.where(UserKey.suite == suite)
        else:
            stmt = stmt.where(UserKey.status == "active")
        stmt = stmt.order_by(UserKey.created_at.desc()).limit(1)
        res = await session.execute(stmt)
        key = res.scalar_one_or_none()
        if key is None:
            raise VaultNotFoundError("No matching vault key bundle found for your account")
        return OwnerKeyBundleView(
            user_id=key.user_id,
            suite=key.suite,
            kem_pk=base64.b64encode(key.kem_pk).decode("ascii"),
            sig_pk=base64.b64encode(key.sig_pk).decode("ascii"),
            enc_private=base64.b64encode(key.enc_private).decode("ascii"),
            kdf_params=key.kdf_params,
            recovery_blob=base64.b64encode(key.recovery_blob).decode("ascii"),
            fpr=key.fpr,
            status=key.status,
        )

    async def get_user_public_key_by_fpr(
        self, session: AsyncSession, *, fpr: str
    ) -> PublicUserKeyView:
        """Resolve a recipient's public key by fingerprint (public fields ONLY)."""
        key = await self._get_key_by_fpr(session, fpr)
        return PublicUserKeyView(
            user_id=key.user_id,
            suite=key.suite,
            kem_pk_b64=base64.b64encode(key.kem_pk).decode("ascii"),
            sig_pk_b64=base64.b64encode(key.sig_pk).decode("ascii"),
            fpr=key.fpr,
            status=key.status,
        )

    async def get_user_public_key(
        self, session: AsyncSession, *, user_id: str
    ) -> PublicUserKeyView:
        """Return ONLY public keys & fingerprint (never enc_private or recovery_blob)."""
        res = await session.execute(
            select(UserKey)
            .where(UserKey.user_id == user_id, UserKey.status == "active")
            .order_by(UserKey.created_at.desc())
            .limit(1)
        )
        key = res.scalar_one_or_none()
        if key is None:
            raise VaultNotFoundError("User has no active vault key")
        return PublicUserKeyView(
            user_id=key.user_id,
            suite=key.suite,
            kem_pk_b64=base64.b64encode(key.kem_pk).decode("ascii"),
            sig_pk_b64=base64.b64encode(key.sig_pk).decode("ascii"),
            fpr=key.fpr,
            status=key.status,
        )

    async def init_file(
        self,
        session: AsyncSession,
        *,
        actor: AuthUser,
        suite: str,
        size: int,
        chunk_count: int,
    ) -> dict[str, Any]:
        try:
            self._registry.get(suite)
        except UnknownSuiteError as exc:
            raise VaultValidationError(str(exc)) from exc
        if size < 0 or size > MAX_FILE_BYTES:
            raise VaultValidationError(f"File size must be between 0 and {MAX_FILE_BYTES} bytes")
        if chunk_count < 1 or chunk_count > MAX_CHUNKS:
            raise VaultValidationError(f"chunk_count must be between 1 and {MAX_CHUNKS}")

        file_id = str(uuid.uuid4())
        vf = VaultFile(id=file_id, owner_id=actor.id, current_version=1, state="uploading")
        session.add(vf)
        session.add(FileAccess(file_id=file_id, user_id=actor.id, revoked_at=None))
        session.add(AuditLog(actor=actor.id, action="vault.file_init", object=f"file:{file_id}"))
        await session.flush()
        return {"file_id": file_id, "version": 1, "suite": suite, "chunk_count": chunk_count}

    async def put_chunk(
        self,
        session: AsyncSession,
        *,
        actor: AuthUser,
        file_id: str,
        version: int,
        chunk_n: int,
        payload: bytes,
    ) -> dict[str, Any]:
        vf = await self._require_owner(session, actor=actor, file_id=file_id)
        if vf.state == "uploading" and version != vf.current_version:
            raise VaultValidationError("Chunk version does not match active upload")
        if vf.state == "active" and version != vf.current_version + 1:
            raise VaultValidationError("Staged version uploads must target current_version + 1")
        if chunk_n < 0 or chunk_n >= MAX_CHUNKS:
            raise VaultValidationError("Chunk index out of bounds")
        if len(payload) > MAX_CHUNK_BYTES:
            raise VaultValidationError("Chunk payload exceeds maximum allowed size")

        digest, size, path = await asyncio.to_thread(
            self._blobs.write_chunk, file_id, version, chunk_n, payload
        )
        existing_res = await session.execute(
            select(FileChunk).where(
                FileChunk.file_id == file_id,
                FileChunk.version == version,
                FileChunk.n == chunk_n,
            )
        )
        existing = existing_res.scalar_one_or_none()
        if existing is not None:
            if existing.sha256 != digest:
                raise VaultValidationError("Chunk already uploaded with a different hash")
            return {"file_id": file_id, "version": version, "n": chunk_n, "sha256": digest, "size": size}

        session.add(
            FileChunk(file_id=file_id, version=version, n=chunk_n, sha256=digest, size=size, path=path)
        )
        await session.flush()
        return {"file_id": file_id, "version": version, "n": chunk_n, "sha256": digest, "size": size}

    async def commit_file(
        self,
        session: AsyncSession,
        *,
        actor: AuthUser,
        file_id: str,
        version: int,
        manifest_dict: dict[str, Any],
        signature_b64: str,
    ) -> FileDetailView:
        vf = await self._require_owner(session, actor=actor, file_id=file_id)
        manifest = self._parse_and_validate_manifest(manifest_dict, expected_file_id=file_id, expected_version=version)
        suite_spec = self._registry.get(manifest.suite)

        # Verify owner key matches manifest.owner_fpr and verify signature BEFORE commit
        owner_key = await self._get_key_by_fpr(session, manifest.owner_fpr)
        if owner_key.user_id != actor.id:
            raise VaultForbiddenError("Manifest owner_fpr does not belong to authenticated owner")
        sig = _decode_b64(signature_b64, "signature")
        t0 = time.perf_counter_ns()
        self._verify_sig_or_raise(suite_spec, owner_key.sig_pk, manifest, sig)
        t1 = time.perf_counter_ns()
        await self._telemetry.record(
            TelemetryEvent(
                source="server",
                op="manifest_verify",
                alg=suite_spec.signature.algorithm,
                suite=manifest.suite,
                duration_ns=t1 - t0,
                bytes_in=len(sig),
                bytes_out=0,
            )
        )

        # Verify EVERY chunk referenced by the manifest is uploaded with matching SHA-256
        chunks_res = await session.execute(
            select(FileChunk)
            .where(FileChunk.file_id == file_id, FileChunk.version == version)
            .order_by(FileChunk.n.asc())
        )
        stored_chunks = chunks_res.scalars().all()
        if len(stored_chunks) != len(manifest.chunks):
            raise VaultValidationError(
                f"Chunk count mismatch: uploaded {len(stored_chunks)}, manifest requires {len(manifest.chunks)}"
            )
        for idx, (chunk_row, expected_hash) in enumerate(zip(stored_chunks, manifest.chunks, strict=True)):
            if chunk_row.n != idx or chunk_row.sha256 != expected_hash:
                raise VaultValidationError(f"Chunk {idx} hash or ordering mismatch against manifest")

        # Save revision and sync recipient access grants
        if vf.state == "active" and version != vf.current_version + 1:
            raise VaultValidationError("New content version must equal current_version + 1")
        rev = FileRevision(
            file_id=file_id,
            version=version,
            revision=manifest.revision,
            suite=manifest.suite,
            manifest=manifest.to_dict(),
            signature=sig,
        )
        session.add(rev)
        vf.current_version = version
        vf.state = "active"
        await self._sync_file_access(session, file_id=file_id, owner_id=actor.id, manifest=manifest)
        session.add(
            AuditLog(
                actor=actor.id,
                action="vault.file_commit",
                object=f"file:{file_id}:v{version}:r{manifest.revision}:suite={manifest.suite}",
            )
        )
        try:
            await session.flush()
        except IntegrityError as exc:
            raise VaultConflictError(f"Concurrent commit conflict for file {file_id} v{version}") from exc

        return FileDetailView(
            file_id=file_id,
            owner_id=actor.id,
            version=version,
            revision=manifest.revision,
            etag=_etag(file_id, version, manifest.revision),
            manifest=manifest.to_dict(),
            signature_b64=signature_b64,
            owner_sig_pk_b64=base64.b64encode(owner_key.sig_pk).decode("ascii"),
        )

    async def purge_old_version(
        self,
        session: AsyncSession,
        *,
        actor: AuthUser,
        file_id: str,
        old_version: int,
    ) -> None:
        """Purge superseded version chunks and revisions AFTER new version commit."""
        vf = await self._require_owner(session, actor=actor, file_id=file_id)
        if old_version >= vf.current_version:
            raise VaultValidationError("Cannot purge the current or future version")
        await session.execute(
            delete(FileChunk).where(FileChunk.file_id == vf.id, FileChunk.version == old_version)
        )
        await session.execute(
            delete(FileRevision).where(FileRevision.file_id == vf.id, FileRevision.version == old_version)
        )
        session.add(
            AuditLog(
                actor=actor.id,
                action="vault.version_purge",
                object=f"file:{file_id}:v{old_version}",
            )
        )
        await session.flush()
        schedule_post_commit(session, lambda fid=file_id, v=old_version: self._blobs.delete_version(fid, v))

    async def list_files(
        self,
        session: AsyncSession,
        *,
        actor: AuthUser,
        limit: int = 50,
        offset: int = 0,
    ) -> list[FileSummaryView]:
        bounded_limit = max(1, min(200, limit))
        bounded_offset = max(0, offset)
        access_res = await session.execute(
            select(FileAccess.file_id).where(
                FileAccess.user_id == actor.id,
                FileAccess.revoked_at.is_(None),
            )
        )
        allowed_ids = list(access_res.scalars().all())
        if not allowed_ids:
            return []

        files_res = await session.execute(
            select(VaultFile)
            .where(VaultFile.id.in_(allowed_ids), VaultFile.state == "active")
            .order_by(VaultFile.created_at.desc())
            .offset(bounded_offset)
            .limit(bounded_limit)
        )
        files = files_res.scalars().all()
        if not files:
            return []

        # Single batched query eliminates N+1 revision lookups.
        file_ids = [vf.id for vf in files]
        rev_res = await session.execute(
            select(FileRevision)
            .where(FileRevision.file_id.in_(file_ids))
            .order_by(FileRevision.file_id.asc(), FileRevision.version.desc(), FileRevision.revision.desc())
        )
        latest_by_file_ver: dict[tuple[str, int], FileRevision] = {}
        for rev in rev_res.scalars().all():
            key = (rev.file_id, rev.version)
            if key not in latest_by_file_ver:
                latest_by_file_ver[key] = rev

        summaries: list[FileSummaryView] = []
        for vf in files:
            rev = latest_by_file_ver.get((vf.id, vf.current_version))
            if rev is None:
                continue
            summaries.append(
                FileSummaryView(
                    file_id=vf.id,
                    owner_id=vf.owner_id,
                    suite=rev.suite,
                    current_version=vf.current_version,
                    latest_revision=rev.revision,
                    state=vf.state,
                    chunk_count=len(rev.manifest.get("chunks", [])),
                    meta_ct=str(rev.manifest.get("meta_ct", "")),
                    recipient_count=len(rev.manifest.get("recipients", [])),
                )
            )
        return summaries

    async def get_file_detail(
        self, session: AsyncSession, *, actor: AuthUser, file_id: str
    ) -> FileDetailView:
        vf = await self._require_recipient(session, actor=actor, file_id=file_id)
        rev = await self._latest_revision(session, file_id=vf.id, version=vf.current_version)
        owner_key = await self._get_key_by_fpr(session, str(rev.manifest["owner_fpr"]))
        return FileDetailView(
            file_id=vf.id,
            owner_id=vf.owner_id,
            version=rev.version,
            revision=rev.revision,
            etag=_etag(vf.id, rev.version, rev.revision),
            manifest=rev.manifest,
            signature_b64=base64.b64encode(rev.signature).decode("ascii"),
            owner_sig_pk_b64=base64.b64encode(owner_key.sig_pk).decode("ascii"),
        )

    async def get_chunk(
        self, session: AsyncSession, *, actor: AuthUser, file_id: str, chunk_n: int
    ) -> bytes:
        vf = await self._require_recipient(session, actor=actor, file_id=file_id)
        chunk_res = await session.execute(
            select(FileChunk).where(
                FileChunk.file_id == vf.id,
                FileChunk.version == vf.current_version,
                FileChunk.n == chunk_n,
            )
        )
        chunk_row = chunk_res.scalar_one_or_none()
        if chunk_row is None:
            raise VaultNotFoundError("Chunk not found")
        return await asyncio.to_thread(
            self._blobs.read_chunk, vf.id, vf.current_version, chunk_n, chunk_row.sha256
        )

    async def create_revision(
        self,
        session: AsyncSession,
        *,
        actor: AuthUser,
        file_id: str,
        if_match: str | None,
        manifest_dict: dict[str, Any],
        signature_b64: str,
    ) -> FileDetailView:
        vf = await self._require_owner(session, actor=actor, file_id=file_id)
        latest = await self._latest_revision(session, file_id=vf.id, version=vf.current_version)
        current_etag = _etag(vf.id, latest.version, latest.revision)
        if not if_match or if_match.strip() != current_etag:
            raise VaultPreconditionError(
                f"Stale If-Match ETag: expected {current_etag}, got {if_match!r}"
            )

        manifest = self._parse_and_validate_manifest(
            manifest_dict, expected_file_id=file_id, expected_version=vf.current_version
        )
        if manifest.revision != latest.revision + 1:
            raise VaultValidationError(
                f"Expected revision {latest.revision + 1}, got {manifest.revision}"
            )
        suite_spec = self._registry.get(manifest.suite)
        owner_key = await self._get_key_by_fpr(session, manifest.owner_fpr)
        if owner_key.user_id != actor.id:
            raise VaultForbiddenError("Manifest owner_fpr does not belong to authenticated owner")
        sig = _decode_b64(signature_b64, "signature")
        self._verify_sig_or_raise(suite_spec, owner_key.sig_pk, manifest, sig)

        new_rev = FileRevision(
            file_id=file_id,
            version=vf.current_version,
            revision=manifest.revision,
            suite=manifest.suite,
            manifest=manifest.to_dict(),
            signature=sig,
        )
        session.add(new_rev)
        await self._sync_file_access(session, file_id=file_id, owner_id=actor.id, manifest=manifest)
        session.add(
            AuditLog(
                actor=actor.id,
                action="vault.file_revision",
                object=f"file:{file_id}:v{vf.current_version}:r{manifest.revision}",
            )
        )
        try:
            await session.flush()
        except IntegrityError as exc:
            raise VaultConflictError(f"Concurrent revision conflict for file {file_id}") from exc

        return FileDetailView(
            file_id=file_id,
            owner_id=actor.id,
            version=vf.current_version,
            revision=manifest.revision,
            etag=_etag(file_id, vf.current_version, manifest.revision),
            manifest=manifest.to_dict(),
            signature_b64=signature_b64,
            owner_sig_pk_b64=base64.b64encode(owner_key.sig_pk).decode("ascii"),
        )

    async def delete_file(self, session: AsyncSession, *, actor: AuthUser, file_id: str) -> None:
        vf = await self._require_owner(session, actor=actor, file_id=file_id)
        await session.execute(delete(FileAccess).where(FileAccess.file_id == vf.id))
        await session.execute(delete(FileChunk).where(FileChunk.file_id == vf.id))
        await session.execute(delete(FileRevision).where(FileRevision.file_id == vf.id))
        await session.delete(vf)
        session.add(AuditLog(actor=actor.id, action="vault.file_delete", object=f"file:{file_id}"))
        await session.flush()
        schedule_post_commit(session, lambda fid=file_id: self._blobs.delete_file(fid))

    async def _require_owner(self, session: AsyncSession, *, actor: AuthUser, file_id: str) -> VaultFile:
        res = await session.execute(select(VaultFile).where(VaultFile.id == file_id))
        vf = res.scalar_one_or_none()
        if vf is None:
            raise VaultNotFoundError("File not found")
        if vf.owner_id != actor.id:
            raise VaultForbiddenError("Only file owner can modify this file")
        return vf

    async def _require_recipient(self, session: AsyncSession, *, actor: AuthUser, file_id: str) -> VaultFile:
        res = await session.execute(select(VaultFile).where(VaultFile.id == file_id))
        vf = res.scalar_one_or_none()
        if vf is None:
            raise VaultNotFoundError("File not found")
        acc_res = await session.execute(
            select(FileAccess).where(
                FileAccess.file_id == file_id,
                FileAccess.user_id == actor.id,
                FileAccess.revoked_at.is_(None),
            )
        )
        if acc_res.scalar_one_or_none() is None:
            raise VaultForbiddenError("Access denied to this file")
        return vf

    async def _latest_revision(self, session: AsyncSession, *, file_id: str, version: int) -> FileRevision:
        res = await session.execute(
            select(FileRevision)
            .where(FileRevision.file_id == file_id, FileRevision.version == version)
            .order_by(FileRevision.revision.desc())
            .limit(1)
        )
        rev = res.scalar_one_or_none()
        if rev is None:
            raise VaultNotFoundError("Committed file revision not found")
        return rev

    async def _get_key_by_fpr(self, session: AsyncSession, fpr: str) -> UserKey:
        res = await session.execute(select(UserKey).where(UserKey.fpr == fpr))
        key = res.scalar_one_or_none()
        if key is None:
            raise VaultValidationError(f"Unknown key fingerprint: {fpr[:16]}")
        return key

    def _parse_and_validate_manifest(
        self,
        manifest_dict: dict[str, Any],
        *,
        expected_file_id: str,
        expected_version: int,
    ) -> VaultManifest:
        try:
            manifest = VaultManifest.from_dict(manifest_dict)
            self._registry.get(manifest.suite)
            if manifest.content_suite is not None:
                self._registry.get(manifest.content_suite)
        except (EnvelopeError, UnknownSuiteError) as exc:
            raise VaultValidationError(str(exc)) from exc
        if manifest.file_id != expected_file_id or manifest.version != expected_version:
            raise VaultValidationError("Manifest file_id/version mismatch against route")
        return manifest

    def _verify_sig_or_raise(
        self,
        suite_spec: Any,
        owner_sig_pk: bytes,
        manifest: VaultManifest,
        signature: bytes,
    ) -> None:
        provider = get_signature_provider(suite_spec.signature.algorithm)
        try:
            verify_manifest_signature(provider, suite_spec, owner_sig_pk, manifest, signature)
        except VerificationError as exc:
            raise VaultValidationError(f"Manifest signature verification failed: {exc}") from exc

    async def _sync_file_access(
        self,
        session: AsyncSession,
        *,
        file_id: str,
        owner_id: str,
        manifest: VaultManifest,
    ) -> None:
        recipient_user_ids: set[str] = {owner_id}
        for r in manifest.recipients:
            key = await self._get_key_by_fpr(session, r.fpr)
            recipient_user_ids.add(key.user_id)

        existing_res = await session.execute(
            select(FileAccess).where(FileAccess.file_id == file_id)
        )
        existing_by_user = {row.user_id: row for row in existing_res.scalars().all()}
        now_dt = datetime.now(timezone.utc)

        for uid, row in existing_by_user.items():
            if uid in recipient_user_ids:
                row.revoked_at = None
            elif row.revoked_at is None:
                row.revoked_at = now_dt

        for uid in recipient_user_ids:
            if uid not in existing_by_user:
                session.add(FileAccess(file_id=file_id, user_id=uid, revoked_at=None))
