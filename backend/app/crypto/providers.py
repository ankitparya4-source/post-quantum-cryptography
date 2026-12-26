"""Cryptographic provider implementations backed by cryptography>=50 (TRD §2).

Infrastructure adapter module: translates pure domain interfaces in
`app.crypto.interfaces` to concrete `cryptography` primitives.
"""

from __future__ import annotations

import hashlib
import os

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, hpke, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, padding, rsa, x25519

from app.crypto.interfaces import (
    ContextNotSupportedError,
    HPKEProvider,
    KEMProvider,
    KeyPair,
    KeyRef,
    SignatureProvider,
    UnsupportedAlgorithmError,
    VerificationError,
)

# X-Wing (draft-connolly-cfrg-xwing-kem) raw key sizes
XWING_SEED_SIZE = 32
XWING_MLKEM768_PK_SIZE = 1184
XWING_X25519_PK_SIZE = 32
XWING_PK_SIZE = XWING_MLKEM768_PK_SIZE + XWING_X25519_PK_SIZE  # 1216
XWING_ENC_SIZE = 1120

X25519_KEY_SIZE = 32
X25519_ENC_SIZE = 32


def _expand_xwing_seed(seed: bytes) -> tuple[mlkem.MLKEM768PrivateKey, x25519.X25519PrivateKey]:
    """Expand a 32-byte X-Wing seed via SHAKE256 into (ML-KEM-768 sk, X25519 sk)."""
    if len(seed) != XWING_SEED_SIZE:
        raise ValueError(f"X-Wing seed must be {XWING_SEED_SIZE} bytes, got {len(seed)}")
    expanded = hashlib.shake_256(seed).digest(96)
    mlkem_seed = expanded[0:64]  # d (32) || z (32)
    x25519_sk_bytes = expanded[64:96]
    return (
        mlkem.MLKEM768PrivateKey.from_seed_bytes(mlkem_seed),
        x25519.X25519PrivateKey.from_private_bytes(x25519_sk_bytes),
    )


def _load_xwing_public_key(pk_bytes: bytes) -> hpke.MLKEM768X25519PublicKey:
    if len(pk_bytes) != XWING_PK_SIZE:
        raise ValueError(f"X-Wing public key must be {XWING_PK_SIZE} bytes, got {len(pk_bytes)}")
    mlkem_pk = mlkem.MLKEM768PublicKey.from_public_bytes(pk_bytes[:XWING_MLKEM768_PK_SIZE])
    x_pk = x25519.X25519PublicKey.from_public_bytes(pk_bytes[XWING_MLKEM768_PK_SIZE:])
    return hpke.MLKEM768X25519PublicKey(mlkem_pk, x_pk)


def _load_xwing_private_key(sk_seed: bytes) -> hpke.MLKEM768X25519PrivateKey:
    mlkem_sk, x_sk = _expand_xwing_seed(sk_seed)
    return hpke.MLKEM768X25519PrivateKey(mlkem_sk, x_sk)


class XWingHPKEProvider(HPKEProvider):
    """RFC 9180 HPKE Base mode: X-Wing (0x647A) / HKDF-SHA256 / AES-256-GCM."""

    kem_name = "X-Wing"
    kem_id = 0x647A

    def __init__(self) -> None:
        self._suite = hpke.Suite(
            hpke.KEM.MLKEM768_X25519,
            hpke.KDF.HKDF_SHA256,
            hpke.AEAD.AES_256_GCM,
        )
        self._enc_length = int(hpke.KEM.MLKEM768_X25519.enc_length())
        if self._enc_length != XWING_ENC_SIZE:
            raise UnsupportedAlgorithmError(
                f"Unexpected X-Wing enc length: {self._enc_length} != {XWING_ENC_SIZE}"
            )

    @property
    def enc_length(self) -> int:
        return self._enc_length

    def generate_keypair(self) -> KeyPair:
        seed = os.urandom(XWING_SEED_SIZE)
        return self.derive_keypair(seed)

    def derive_keypair(self, seed: bytes) -> KeyPair:
        mlkem_sk, x_sk = _expand_xwing_seed(seed)
        pk_bytes = (
            mlkem_sk.public_key().public_bytes_raw()
            + x_sk.public_key().public_bytes_raw()
        )
        return KeyPair(algorithm=self.kem_name, public_key=pk_bytes, private_key=seed)

    def seal(
        self,
        recipient_pk: bytes,
        plaintext: bytes,
        info: bytes = b"",
    ) -> tuple[bytes, bytes]:
        pk = _load_xwing_public_key(recipient_pk)
        combined = self._suite.encrypt(plaintext, pk, info=info or None)
        return combined[: self._enc_length], combined[self._enc_length :]

    def open(
        self,
        recipient_sk: KeyRef,
        enc: bytes,
        ciphertext: bytes,
        info: bytes = b"",
    ) -> bytes:
        if len(enc) != self._enc_length:
            raise VerificationError(
                f"Invalid X-Wing enc length: expected {self._enc_length}, got {len(enc)}"
            )
        sk = _load_xwing_private_key(recipient_sk.secret_bytes())
        try:
            return self._suite.decrypt(enc + ciphertext, sk, info=info or None)
        except InvalidTag as exc:
            raise VerificationError("HPKE X-Wing decryption failed authentication") from exc
        except Exception as exc:
            raise VerificationError(f"HPKE X-Wing decryption failed: {exc}") from exc


class X25519HPKEProvider(HPKEProvider):
    """RFC 9180 HPKE Base mode: DHKEM-X25519 (0x0020) / HKDF-SHA256 / AES-256-GCM."""

    kem_name = "DHKEM-X25519"
    kem_id = 0x0020

    def __init__(self) -> None:
        self._suite = hpke.Suite(
            hpke.KEM.X25519,
            hpke.KDF.HKDF_SHA256,
            hpke.AEAD.AES_256_GCM,
        )
        self._enc_length = int(hpke.KEM.X25519.enc_length())
        if self._enc_length != X25519_ENC_SIZE:
            raise UnsupportedAlgorithmError(
                f"Unexpected X25519 enc length: {self._enc_length} != {X25519_ENC_SIZE}"
            )

    @property
    def enc_length(self) -> int:
        return self._enc_length

    def generate_keypair(self) -> KeyPair:
        sk = x25519.X25519PrivateKey.generate()
        return KeyPair(
            algorithm=self.kem_name,
            public_key=sk.public_key().public_bytes_raw(),
            private_key=sk.private_bytes_raw(),
        )

    def seal(
        self,
        recipient_pk: bytes,
        plaintext: bytes,
        info: bytes = b"",
    ) -> tuple[bytes, bytes]:
        if len(recipient_pk) != X25519_KEY_SIZE:
            raise ValueError(f"X25519 public key must be {X25519_KEY_SIZE} bytes")
        pk = x25519.X25519PublicKey.from_public_bytes(recipient_pk)
        combined = self._suite.encrypt(plaintext, pk, info=info or None)
        return combined[: self._enc_length], combined[self._enc_length :]

    def open(
        self,
        recipient_sk: KeyRef,
        enc: bytes,
        ciphertext: bytes,
        info: bytes = b"",
    ) -> bytes:
        if len(enc) != self._enc_length:
            raise VerificationError(
                f"Invalid X25519 enc length: expected {self._enc_length}, got {len(enc)}"
            )
        sk_bytes = recipient_sk.secret_bytes()
        if len(sk_bytes) != X25519_KEY_SIZE:
            raise VerificationError("Invalid X25519 private key length")
        sk = x25519.X25519PrivateKey.from_private_bytes(sk_bytes)
        try:
            return self._suite.decrypt(enc + ciphertext, sk, info=info or None)
        except InvalidTag as exc:
            raise VerificationError("HPKE X25519 decryption failed authentication") from exc
        except Exception as exc:
            raise VerificationError(f"HPKE X25519 decryption failed: {exc}") from exc


class MLKEMProvider(KEMProvider):
    """Direct ML-KEM provider (768/1024) backed by cryptography>=50."""

    def __init__(self, parameter_set: str = "ML-KEM-768") -> None:
        if parameter_set == "ML-KEM-768":
            self._priv_cls = mlkem.MLKEM768PrivateKey
            self._pub_cls = mlkem.MLKEM768PublicKey
        elif parameter_set == "ML-KEM-1024":
            self._priv_cls = mlkem.MLKEM1024PrivateKey
            self._pub_cls = mlkem.MLKEM1024PublicKey
        else:
            raise UnsupportedAlgorithmError(
                f"ML-KEM parameter set not supported by current cryptography build: {parameter_set!r}"
            )
        self._algorithm = parameter_set

    @property
    def algorithm(self) -> str:
        return self._algorithm

    def keygen(self) -> KeyPair:
        sk = self._priv_cls.generate()
        return KeyPair(
            algorithm=self._algorithm,
            public_key=sk.public_key().public_bytes_raw(),
            private_key=sk.private_bytes_raw(),
        )

    def encapsulate(self, pk: bytes) -> tuple[bytes, bytes]:
        pub = self._pub_cls.from_public_bytes(pk)
        shared_secret, ciphertext = pub.encapsulate()
        return ciphertext, shared_secret

    def decapsulate(self, sk: KeyRef, ct: bytes) -> bytes:
        priv = self._priv_cls.from_seed_bytes(sk.secret_bytes())
        return priv.decapsulate(ct)


class MLDSAProvider(SignatureProvider):
    """FIPS 204 ML-DSA provider (44/65/87) with native context support."""

    def __init__(self, parameter_set: str = "ML-DSA-65") -> None:
        mapping = {
            "ML-DSA-44": (mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey),
            "ML-DSA-65": (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
            "ML-DSA-87": (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey),
        }
        pair = mapping.get(parameter_set)
        if pair is None:
            raise UnsupportedAlgorithmError(f"Unsupported ML-DSA parameter set: {parameter_set!r}")
        self._priv_cls, self._pub_cls = pair
        self._algorithm = parameter_set

    @property
    def algorithm(self) -> str:
        return self._algorithm

    @property
    def supports_context(self) -> bool:
        return True

    def keygen(self) -> KeyPair:
        sk = self._priv_cls.generate()
        return KeyPair(
            algorithm=self._algorithm,
            public_key=sk.public_key().public_bytes_raw(),
            private_key=sk.private_bytes_raw(),
        )

    def sign(self, sk: KeyRef, msg: bytes, ctx: bytes = b"") -> bytes:
        priv = self._priv_cls.from_seed_bytes(sk.secret_bytes())
        return priv.sign(msg, context=ctx if ctx else None)

    def verify(self, pk: bytes, msg: bytes, sig: bytes, ctx: bytes = b"") -> bool:
        try:
            pub = self._pub_cls.from_public_bytes(pk)
            pub.verify(sig, msg, context=ctx if ctx else None)
            return True
        except (InvalidSignature, ValueError):
            return False


class Ed25519Provider(SignatureProvider):
    """Classical Ed25519 provider; strictly rejects non-empty `ctx` (TRD §2)."""

    algorithm = "Ed25519"
    supports_context = False

    def keygen(self) -> KeyPair:
        sk = ed25519.Ed25519PrivateKey.generate()
        return KeyPair(
            algorithm=self.algorithm,
            public_key=sk.public_key().public_bytes_raw(),
            private_key=sk.private_bytes_raw(),
        )

    def sign(self, sk: KeyRef, msg: bytes, ctx: bytes = b"") -> bytes:
        if ctx:
            raise ContextNotSupportedError(
                "Ed25519 provider does not honor non-empty context; pass empty ctx"
            )
        priv = ed25519.Ed25519PrivateKey.from_private_bytes(sk.secret_bytes())
        return priv.sign(msg)

    def verify(self, pk: bytes, msg: bytes, sig: bytes, ctx: bytes = b"") -> bool:
        if ctx:
            raise ContextNotSupportedError(
                "Ed25519 provider does not honor non-empty context; pass empty ctx"
            )
        try:
            pub = ed25519.Ed25519PublicKey.from_public_bytes(pk)
            pub.verify(sig, msg)
            return True
        except (InvalidSignature, ValueError):
            return False


class RS256Provider(SignatureProvider):
    """Classical RSASSA-PKCS1-v1_5 SHA-256 (RSA-2048) provider for JWT RS256 mode."""

    algorithm = "RS256"
    supports_context = False

    def keygen(self) -> KeyPair:
        sk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        priv_der = sk.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        pub_der = sk.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return KeyPair(algorithm=self.algorithm, public_key=pub_der, private_key=priv_der)

    def sign(self, sk: KeyRef, msg: bytes, ctx: bytes = b"") -> bytes:
        if ctx:
            raise ContextNotSupportedError(
                "RS256 provider does not honor non-empty context; pass empty ctx"
            )
        priv = serialization.load_der_private_key(sk.secret_bytes(), password=None)
        if not isinstance(priv, rsa.RSAPrivateKey):
            raise VerificationError("Expected RSA private key for RS256")
        return priv.sign(msg, padding.PKCS1v15(), hashes.SHA256())

    def verify(self, pk: bytes, msg: bytes, sig: bytes, ctx: bytes = b"") -> bool:
        if ctx:
            raise ContextNotSupportedError(
                "RS256 provider does not honor non-empty context; pass empty ctx"
            )
        try:
            pub = serialization.load_der_public_key(pk)
            if not isinstance(pub, rsa.RSAPublicKey):
                return False
            pub.verify(sig, msg, padding.PKCS1v15(), hashes.SHA256())
            return True
        except (InvalidSignature, ValueError):
            return False


def get_hpke_provider(kem_name: str) -> HPKEProvider:
    if kem_name == "X-Wing":
        return XWingHPKEProvider()
    if kem_name == "DHKEM-X25519":
        return X25519HPKEProvider()
    raise UnsupportedAlgorithmError(f"Unsupported HPKE KEM: {kem_name!r}")


def get_signature_provider(algorithm: str) -> SignatureProvider:
    if algorithm in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        return MLDSAProvider(algorithm)
    if algorithm == "Ed25519":
        return Ed25519Provider()
    if algorithm == "RS256":
        return RS256Provider()
    raise UnsupportedAlgorithmError(f"Unsupported signature algorithm: {algorithm!r}")
