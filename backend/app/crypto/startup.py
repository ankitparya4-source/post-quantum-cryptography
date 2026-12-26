"""Startup cryptographic capability verification (TRD §2: fail closed)."""

from __future__ import annotations

import platform
import ssl
from dataclasses import dataclass

import cryptography
from cryptography.hazmat.bindings._rust import openssl as rust_openssl

from app.crypto.interfaces import KeyRef, UnsupportedAlgorithmError
from app.crypto.providers import get_hpke_provider, get_signature_provider
from app.crypto.registry import SuiteRegistry, default_policy_path


@dataclass(frozen=True, slots=True)
class RuntimeCryptoCapabilities:
    python_version: str
    platform: str
    cryptography_version: str
    python_openssl_version: str
    rust_openssl_version: str
    verified_suites: tuple[str, ...]


def verify_startup_capabilities(registry: SuiteRegistry | None = None) -> RuntimeCryptoCapabilities:
    """Self-test every enabled suite at startup; refuse to boot on any failure."""
    reg = registry or SuiteRegistry.from_yaml(default_policy_path())
    verified: list[str] = []

    for suite in reg.list_all():
        if suite.status == "disabled":
            continue
        hpke_prov = get_hpke_provider(suite.hpke.kem)
        sig_prov = get_signature_provider(suite.signature.algorithm)

        # Quick round-trip HPKE sanity check
        kp = hpke_prov.generate_keypair()
        probe = b"\x42" * 32
        enc, ct = hpke_prov.seal(kp.public_key, probe, info=b"startup-selftest")
        opened = hpke_prov.open(
            KeyRef(algorithm=hpke_prov.kem_name, _secret=kp.private_key),
            enc,
            ct,
            info=b"startup-selftest",
        )
        if opened != probe:
            raise UnsupportedAlgorithmError(f"HPKE self-test mismatch for suite {suite.id}")

        # Quick round-trip signature sanity check
        skp = sig_prov.keygen()
        ctx = b"startup-selftest" if sig_prov.supports_context else b""
        sig = sig_prov.sign(
            KeyRef(algorithm=sig_prov.algorithm, _secret=skp.private_key),
            b"startup-selftest",
            ctx=ctx,
        )
        if not sig_prov.verify(skp.public_key, b"startup-selftest", sig, ctx=ctx):
            raise UnsupportedAlgorithmError(f"Signature self-test failed for suite {suite.id}")

        verified.append(suite.id)

    if not verified:
        raise UnsupportedAlgorithmError("No enabled crypto suites passed startup capability check")

    return RuntimeCryptoCapabilities(
        python_version=platform.python_version(),
        platform=platform.platform(),
        cryptography_version=cryptography.__version__,
        python_openssl_version=ssl.OPENSSL_VERSION,
        rust_openssl_version=rust_openssl.openssl_version_text(),
        verified_suites=tuple(verified),
    )
