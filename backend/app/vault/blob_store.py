"""Filesystem adapter for encrypted vault chunk blobs (ciphertext only)."""

from __future__ import annotations

import hashlib
import re
import shutil
from pathlib import Path

from app.vault.domain import VaultConflictError, VaultNotFoundError, VaultValidationError

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class LocalBlobStore:
    """Stores encrypted chunk bytes with strict path containment and SHA-256 verification."""

    def __init__(self, root: Path) -> None:
        self._root = root.resolve()
        self._root.mkdir(parents=True, exist_ok=True)

    def _chunk_path(self, file_id: str, version: int, chunk_n: int) -> Path:
        if not _SAFE_ID_RE.match(file_id):
            raise VaultValidationError("Invalid file identifier format")
        if version < 1 or chunk_n < 0:
            raise VaultValidationError("Invalid version or chunk index")
        target = (self._root / file_id / f"v{version}" / f"{chunk_n}.bin").resolve()
        if not target.is_relative_to(self._root):
            raise VaultValidationError("Path traversal rejected")
        return target

    def write_chunk(self, file_id: str, version: int, chunk_n: int, data: bytes) -> tuple[str, int, str]:
        if not data:
            raise VaultValidationError("Encrypted chunk payload cannot be empty")
        digest = hashlib.sha256(data).hexdigest()
        path = self._chunk_path(file_id, version, chunk_n)
        if path.exists():
            existing_hash = hashlib.sha256(path.read_bytes()).hexdigest()
            if existing_hash != digest:
                raise VaultConflictError(
                    f"Chunk {chunk_n} already exists with different SHA-256 hash"
                )
            return digest, len(data), str(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return digest, len(data), str(path)

    def read_chunk(self, file_id: str, version: int, chunk_n: int, expected_sha256: str) -> bytes:
        path = self._chunk_path(file_id, version, chunk_n)
        if not path.is_file():
            raise VaultNotFoundError(f"Chunk {chunk_n} not found")
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != expected_sha256:
            raise VaultValidationError("Stored ciphertext chunk failed integrity verification")
        return data

    def delete_version(self, file_id: str, version: int) -> None:
        if not _SAFE_ID_RE.match(file_id) or version < 1:
            raise VaultValidationError("Invalid file identifier or version")
        target = (self._root / file_id / f"v{version}").resolve()
        if not target.is_relative_to(self._root):
            raise VaultValidationError("Path traversal rejected")
        if target.exists():
            shutil.rmtree(target)

    def delete_file(self, file_id: str) -> None:
        if not _SAFE_ID_RE.match(file_id):
            raise VaultValidationError("Invalid file identifier format")
        target = (self._root / file_id).resolve()
        if not target.is_relative_to(self._root):
            raise VaultValidationError("Path traversal rejected")
        if target.exists():
            shutil.rmtree(target)
