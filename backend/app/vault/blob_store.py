"""Filesystem adapter for encrypted vault chunk blobs (ciphertext only, INFRA-03)."""

from __future__ import annotations

import hashlib
import logging
import os
import re
import shutil
import tempfile
from pathlib import Path

from app.vault.domain import VaultConflictError, VaultNotFoundError, VaultValidationError

logger = logging.getLogger("pqc.blobs")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class LocalBlobStore:
    """Stores encrypted chunk bytes atomically with path containment and SHA-256 verification."""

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
        # Write atomically: temp file in same directory -> fsync -> os.replace().
        fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", suffix=".bin", dir=str(path.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            if path.exists():
                existing_hash = hashlib.sha256(path.read_bytes()).hexdigest()
                if existing_hash != digest:
                    raise VaultConflictError(
                        f"Chunk {chunk_n} already exists with different SHA-256 hash"
                    )
                tmp_path.unlink(missing_ok=True)
                return digest, len(data), str(path)
            os.replace(str(tmp_path), str(path))
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise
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

    def cleanup_orphans(self, valid_file_versions: set[tuple[str, int]] | None = None) -> dict[str, int]:
        """Remove stale .tmp-* files and, when provided, unreferenced file/version directories."""
        removed_tmp = 0
        removed_dirs = 0
        for tmp_file in self._root.rglob(".tmp-*.bin"):
            if tmp_file.is_file() and tmp_file.resolve().is_relative_to(self._root):
                tmp_file.unlink(missing_ok=True)
                removed_tmp += 1
        if valid_file_versions is not None:
            valid_file_ids = {fid for fid, _v in valid_file_versions}
            for file_dir in list(self._root.iterdir()):
                if not file_dir.is_dir():
                    continue
                fid = file_dir.name
                if fid not in valid_file_ids:
                    shutil.rmtree(file_dir)
                    removed_dirs += 1
                    continue
                for ver_dir in list(file_dir.iterdir()):
                    if not ver_dir.is_dir() or not ver_dir.name.startswith("v"):
                        continue
                    try:
                        ver_num = int(ver_dir.name[1:])
                    except ValueError:
                        continue
                    if (fid, ver_num) not in valid_file_versions:
                        shutil.rmtree(ver_dir)
                        removed_dirs += 1
        if removed_tmp or removed_dirs:
            logger.info("Blob orphan cleanup removed tmp=%d dirs=%d", removed_tmp, removed_dirs)
        return {"removed_tmp": removed_tmp, "removed_dirs": removed_dirs}
