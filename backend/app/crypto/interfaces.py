"""Core cryptographic domain interfaces, value objects, and exceptions.

Pure domain module: zero imports from web frameworks, ORMs, or crypto libraries.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol, runtime_checkable

SuiteStatus = Literal["default", "active", "legacy", "deprecated", "disabled"]
AlgorithmClass = Literal[
    "pqc",
    "hybrid",
    "quantum_vulnerable",
    "classically_weak",
    "symmetric_ok",
    "unknown",
]


class CryptoError(Exception):
    """Base error for all cryptographic domain failures."""


class UnsupportedAlgorithmError(CryptoError):
    """Raised when a runtime lacks a required algorithm or parameter set."""


class UnknownSuiteError(CryptoError):
    """Raised when a requested suite ID is absent or disabled (fail closed)."""


class ContextNotSupportedError(CryptoError):
    """Raised when a non-empty signing context is passed to a provider that cannot honor it."""


class VerificationError(CryptoError):
    """Raised when a signature, tag, hash, or manifest fails verification."""


class CanonicalizationError(CryptoError):
    """Raised when data cannot be serialized canonically per RFC 8785."""


class EnvelopeError(CryptoError):
    """Raised on malformed chunk indices, nonces, AAD, or envelope parameters."""


@dataclass(frozen=True, slots=True)
class KeyPair:
    """Raw public/private key material pair."""

    algorithm: str
    public_key: bytes
    private_key: bytes


@dataclass(frozen=True, slots=True)
class KeyRef:
    """Opaque handle or raw seed/bytes referencing a private key.

    Never prints secret material in repr().
    """

    algorithm: str
    key_id: str | None = None
    _secret: bytes = b""

    def secret_bytes(self) -> bytes:
        if not self._secret:
            raise CryptoError(f"KeyRef for {self.algorithm} does not contain secret material")
        return self._secret

    def __repr__(self) -> str:
        return f"KeyRef(algorithm={self.algorithm!r}, key_id={self.key_id!r}, _secret=<redacted>)"


@dataclass(frozen=True, slots=True)
class HPKESpec:
    kem: str
    kem_id: int
    kdf: str
    kdf_id: int
    aead: str
    aead_id: int


@dataclass(frozen=True, slots=True)
class SignatureSpec:
    algorithm: str
    supports_context: bool
    manifest_context: str


@dataclass(frozen=True, slots=True)
class SuiteSpec:
    id: str
    status: SuiteStatus
    classification: AlgorithmClass
    description: str
    hpke: HPKESpec
    signature: SignatureSpec
    chunk_size_bytes: int


@runtime_checkable
class KEMProvider(Protocol):
    """Key Encapsulation Mechanism provider interface (TRD §2)."""

    @property
    def algorithm(self) -> str: ...

    def keygen(self) -> KeyPair: ...

    def encapsulate(self, pk: bytes) -> tuple[bytes, bytes]:
        """Returns (ciphertext, shared_secret)."""
        ...

    def decapsulate(self, sk: KeyRef, ct: bytes) -> bytes:
        """Returns shared_secret."""
        ...


@runtime_checkable
class SignatureProvider(Protocol):
    """Digital signature provider interface (TRD §2).

    Providers that cannot honor `ctx` MUST raise ContextNotSupportedError
    when given a non-empty value.
    """

    @property
    def algorithm(self) -> str: ...

    @property
    def supports_context(self) -> bool: ...

    def keygen(self) -> KeyPair: ...

    def sign(self, sk: KeyRef, msg: bytes, ctx: bytes = b"") -> bytes: ...

    def verify(self, pk: bytes, msg: bytes, sig: bytes, ctx: bytes = b"") -> bool: ...


@runtime_checkable
class HPKEProvider(Protocol):
    """RFC 9180 HPKE Base-mode seal/open provider for DEK wrapping."""

    @property
    def kem_name(self) -> str: ...

    @property
    def kem_id(self) -> int: ...

    @property
    def enc_length(self) -> int: ...

    def generate_keypair(self) -> KeyPair: ...

    def seal(
        self,
        recipient_pk: bytes,
        plaintext: bytes,
        info: bytes = b"",
    ) -> tuple[bytes, bytes]:
        """Returns (enc, ciphertext)."""
        ...

    def open(
        self,
        recipient_sk: KeyRef,
        enc: bytes,
        ciphertext: bytes,
        info: bytes = b"",
    ) -> bytes:
        """Returns plaintext or raises VerificationError."""
        ...
