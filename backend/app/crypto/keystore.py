"""AES-256-GCM envelope encryption for server signing keys using a KEK (TRD §2).

KEK is loaded exclusively from a Docker secret file (`PQC_KEK_PATH`) or environment
variable (`PQC_KEK_B64`). Never uses hardcoded defaults.
"""

from __future__ import annotations

import base64
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.crypto.interfaces import CryptoError, VerificationError

KEK_SIZE = 32
NONCE_SIZE = 12


class ServerKEK:
    """Wraps and unwraps server signing private keys with AES-256-GCM."""

    def __init__(self, key_bytes: bytes) -> None:
        if len(key_bytes) != KEK_SIZE:
            raise CryptoError(f"Server KEK must be exactly {KEK_SIZE} bytes, got {len(key_bytes)}")
        self._aead = AESGCM(key_bytes)

    @classmethod
    def from_env(cls) -> ServerKEK:
        secret_path = os.environ.get("PQC_KEK_PATH")
        if secret_path:
            raw = Path(secret_path).read_text(encoding="utf-8").strip()
            return cls(base64.b64decode(raw, validate=True))
        env_b64 = os.environ.get("PQC_KEK_B64")
        if env_b64:
            return cls(base64.b64decode(env_b64.strip(), validate=True))
        raise CryptoError(
            "Missing server KEK configuration: set PQC_KEK_PATH (Docker secret) or PQC_KEK_B64"
        )

    def _aad(self, kid: str, alg: str) -> bytes:
        return f"pqc-signing-key/v1|{kid}|{alg}".encode("utf-8")

    def seal_private_key(self, kid: str, alg: str, private_key: bytes) -> bytes:
        nonce = os.urandom(NONCE_SIZE)
        ct = self._aead.encrypt(nonce, private_key, self._aad(kid, alg))
        return nonce + ct

    def open_private_key(self, kid: str, alg: str, blob: bytes) -> bytes:
        if len(blob) <= NONCE_SIZE + 16:
            raise VerificationError("Encrypted signing key blob is truncated")
        nonce, ct = blob[:NONCE_SIZE], blob[NONCE_SIZE:]
        try:
            return self._aead.decrypt(nonce, ct, self._aad(kid, alg))
        except InvalidTag as exc:
            raise VerificationError("Server signing key failed KEK integrity check") from exc
