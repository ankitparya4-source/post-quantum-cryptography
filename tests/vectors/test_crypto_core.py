"""S1 Core round-trip, contract, and negative tamper tests.

Note: These tests verify provider contracts, byte sizes, and fail-closed tamper
rejection via round-trips. Published external specification KAT vectors live in
`tests/vectors/test_external_kats.py`.
"""

from __future__ import annotations

import base64
from dataclasses import replace
import os

import pytest

from app.crypto.envelope import (
    VaultManifest,
    ManifestRecipient,
    build_chunk_nonce,
    build_envelope_aad,
    build_hpke_info,
    compute_user_fingerprint,
    parse_chunk_nonce,
    prepare_manifest_signing_input,
    verify_manifest_signature,
)
from app.crypto.interfaces import (
    ContextNotSupportedError,
    EnvelopeError,
    KeyRef,
    UnknownSuiteError,
    VerificationError,
)
from app.crypto.jcs import jcs_canonicalize
from app.crypto.providers import get_hpke_provider, get_signature_provider
from app.crypto.registry import SuiteRegistry, default_policy_path
from app.crypto.startup import verify_startup_capabilities


def test_jcs_canonicalization_matches_rfc8785() -> None:
    assert jcs_canonicalize({"version": 1, "suite": "V1", "file_id": "abc"}) == (
        b'{"file_id":"abc","suite":"V1","version":1}'
    )
    assert jcs_canonicalize([-0.0, 0.0, 1.0, True, None]) == b"[0,0,1,true,null]"


def test_chunk_nonce_roundtrip_and_invalid_flag() -> None:
    nonce = build_chunk_nonce(258, True)
    assert nonce.hex() == "000000000000000000010201"
    assert parse_chunk_nonce(nonce) == (258, True)

    with pytest.raises(EnvelopeError):
        parse_chunk_nonce(b"\x00" * 11 + b"\x02")
    with pytest.raises(EnvelopeError):
        build_chunk_nonce(-1, False)


def test_registry_loads_policy_and_fails_closed() -> None:
    reg = SuiteRegistry.from_yaml(default_policy_path())
    assert reg.default_suite().id == "V1"
    assert reg.get("V1").hpke.kem_id == 0x647A
    assert reg.get("C1").signature.algorithm == "Ed25519"
    with pytest.raises(UnknownSuiteError):
        reg.get("NONEXISTENT")


def test_keyref_redacts_secret_in_repr() -> None:
    ref = KeyRef(algorithm="ML-DSA-65", key_id="k1", _secret=b"super-secret-bytes")
    assert "super-secret" not in repr(ref)
    assert "<redacted>" in repr(ref)


@pytest.mark.parametrize("suite_id,expected_pk,expected_wrapped,expected_sig_pk,expected_sig", [
    ("V1", 1216, 1168, 1952, 3309),
    ("C1", 32, 80, 32, 64),
])
def test_suite_roundtrip_sizes_and_tamper_rejection(
    suite_id: str,
    expected_pk: int,
    expected_wrapped: int,
    expected_sig_pk: int,
    expected_sig: int,
) -> None:
    reg = SuiteRegistry.from_yaml(default_policy_path())
    spec = reg.get(suite_id)
    hpke_prov = get_hpke_provider(spec.hpke.kem)
    sig_prov = get_signature_provider(spec.signature.algorithm)

    kp = hpke_prov.generate_keypair()
    assert len(kp.public_key) == expected_pk

    skp = sig_prov.keygen()
    assert len(skp.public_key) == expected_sig_pk

    fpr = compute_user_fingerprint(suite_id, kp.public_key, skp.public_key)
    info = build_hpke_info(suite_id, "file-uuid", 1, fpr)
    aad = build_envelope_aad(suite_id, "file-uuid", 1)
    assert b'"file_id":"file-uuid"' in aad

    dek = os.urandom(32)
    enc, ct = hpke_prov.seal(kp.public_key, dek, info=info)
    assert len(enc) + len(ct) == expected_wrapped

    opened = hpke_prov.open(KeyRef(hpke_prov.kem_name, _secret=kp.private_key), enc, ct, info=info)
    assert opened == dek

    # Wrong info must fail closed
    with pytest.raises(VerificationError):
        hpke_prov.open(KeyRef(hpke_prov.kem_name, _secret=kp.private_key), enc, ct, info=b"wrong")

    # Bit-flipped ciphertext must fail closed
    tampered = bytearray(ct)
    tampered[-1] ^= 0xFF
    with pytest.raises(VerificationError):
        hpke_prov.open(KeyRef(hpke_prov.kem_name, _secret=kp.private_key), enc, bytes(tampered), info=info)

    manifest = VaultManifest(
        suite=suite_id,
        file_id="00000000-0000-4000-8000-000000000001",
        version=1,
        revision=1,
        owner_fpr=fpr,
        chunk_size=1048576,
        chunks=("11" * 32,),
        meta_ct=base64.b64encode(b"meta").decode("ascii"),
        recipients=(ManifestRecipient(fpr=fpr, wrapped_dek=base64.b64encode(enc + ct).decode("ascii")),),
    )
    msg, ctx = prepare_manifest_signing_input(spec, manifest)
    sig = sig_prov.sign(KeyRef(sig_prov.algorithm, _secret=skp.private_key), msg, ctx=ctx)
    assert len(sig) == expected_sig
    verify_manifest_signature(sig_prov, spec, skp.public_key, manifest, sig)

    # Tampered manifest must fail closed
    bad_manifest = replace(manifest, revision=2)
    with pytest.raises(VerificationError):
        verify_manifest_signature(sig_prov, spec, skp.public_key, bad_manifest, sig)


def test_ed25519_rejects_non_empty_context() -> None:
    ed = get_signature_provider("Ed25519")
    kp = ed.keygen()
    with pytest.raises(ContextNotSupportedError):
        ed.sign(KeyRef("Ed25519", _secret=kp.private_key), b"msg", ctx=b"non-empty")
    with pytest.raises(ContextNotSupportedError):
        ed.verify(kp.public_key, b"msg", b"\x00" * 64, ctx=b"non-empty")


def test_startup_capability_check_passes() -> None:
    caps = verify_startup_capabilities()
    assert "V1" in caps.verified_suites
    assert "C1" in caps.verified_suites


@pytest.mark.parametrize("param,ct_len", [("ML-KEM-768", 1088), ("ML-KEM-1024", 1568)])
def test_mlkem_provider_contract_order(param: str, ct_len: int) -> None:
    from app.crypto.providers import MLKEMProvider

    kem = MLKEMProvider(param)
    kp = kem.keygen()
    ct, ss_enc = kem.encapsulate(kp.public_key)
    assert len(ct) == ct_len
    assert len(ss_enc) == 32
    ss_dec = kem.decapsulate(KeyRef(param, _secret=kp.private_key), ct)
    assert ss_dec == ss_enc
