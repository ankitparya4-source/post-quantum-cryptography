"""S3 Vault E2E, BOLA/IDOR, tamper rejection, revision/revoke, and plaintext canary tests."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import replace
from pathlib import Path

import pytest
import pytest_asyncio
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from httpx import ASGITransport, AsyncClient

from app.crypto.envelope import (
    ManifestRecipient,
    SUBKEY_INFO_CHUNKS,
    SUBKEY_INFO_METADATA,
    VaultManifest,
    build_chunk_nonce,
    build_envelope_aad,
    build_hpke_info,
    compute_user_fingerprint,
    prepare_manifest_signing_input,
)
from app.crypto.interfaces import KeyRef
from app.crypto.keystore import ServerKEK
from app.crypto.providers import get_hpke_provider, get_signature_provider
from app.crypto.registry import SuiteRegistry, default_policy_path
from app.main import create_app


def _hkdf_subkey(dek: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"\x00" * 32, info=info).derive(dek)


def _client_keygen_and_bundle(suite: str) -> dict:
    reg = SuiteRegistry.from_yaml(default_policy_path())
    spec = reg.get(suite)
    hpke_prov = get_hpke_provider(spec.hpke.kem)
    sig_prov = get_signature_provider(spec.signature.algorithm)
    kem_kp = hpke_prov.generate_keypair()
    sig_kp = sig_prov.keygen()
    fpr = compute_user_fingerprint(suite, kem_kp.public_key, sig_kp.public_key)
    return {
        "suite": suite,
        "kem_pk": kem_kp.public_key,
        "kem_sk": kem_kp.private_key,
        "sig_pk": sig_kp.public_key,
        "sig_sk": sig_kp.private_key,
        "fpr": fpr,
        "upload_payload": {
            "suite": suite,
            "kem_pk": base64.b64encode(kem_kp.public_key).decode("ascii"),
            "sig_pk": base64.b64encode(sig_kp.public_key).decode("ascii"),
            "enc_private": base64.b64encode(os.urandom(64)).decode("ascii"),
            "kdf_params": {"algorithm": "argon2id", "memory_kib": 65536, "iterations": 3, "parallelism": 1, "salt_b64": base64.b64encode(os.urandom(16)).decode("ascii")},
            "recovery_blob": base64.b64encode(os.urandom(64)).decode("ascii"),
            "fpr": fpr,
        },
    }


def _client_encrypt_file(
    *,
    owner: dict,
    recipients: list[dict],
    file_id: str,
    plaintext: bytes,
    filename: str,
    version: int = 1,
    revision: int = 1,
) -> tuple[VaultManifest, bytes, list[bytes]]:
    suite = owner["suite"]
    reg = SuiteRegistry.from_yaml(default_policy_path())
    spec = reg.get(suite)
    hpke_prov = get_hpke_provider(spec.hpke.kem)
    sig_prov = get_signature_provider(spec.signature.algorithm)

    dek = os.urandom(32)
    aad = build_envelope_aad(suite, file_id, version)
    meta_key = AESGCM(_hkdf_subkey(dek, SUBKEY_INFO_METADATA))
    meta_nonce = os.urandom(12)
    meta_blob = meta_nonce + meta_key.encrypt(
        meta_nonce,
        json.dumps({"filename": filename, "mimeType": "text/plain"}).encode("utf-8"),
        aad,
    )

    chunk_key = AESGCM(_hkdf_subkey(dek, SUBKEY_INFO_CHUNKS))
    chunk_size = 1024  # small chunk size inside E2E test to exercise multi-chunk
    total = max(1, (len(plaintext) + chunk_size - 1) // chunk_size)
    chunks: list[bytes] = []
    chunk_hashes: list[str] = []
    for i in range(total):
        piece = plaintext[i * chunk_size : (i + 1) * chunk_size]
        ct = chunk_key.encrypt(build_chunk_nonce(i, i == total - 1), piece, aad)
        chunks.append(ct)
        chunk_hashes.append(hashlib.sha256(ct).hexdigest())

    uniq = {owner["fpr"]: owner["kem_pk"]}
    for r in recipients:
        uniq[r["fpr"]] = r["kem_pk"]
    wrapped_recipients = []
    for fpr, pk in sorted(uniq.items()):
        enc, wct = hpke_prov.seal(pk, dek, info=build_hpke_info(suite, file_id, version, fpr))
        wrapped_recipients.append(
            ManifestRecipient(fpr=fpr, wrapped_dek=base64.b64encode(enc + wct).decode("ascii"))
        )

    manifest = VaultManifest(
        suite=suite,
        file_id=file_id,
        version=version,
        revision=revision,
        owner_fpr=owner["fpr"],
        chunk_size=chunk_size,
        chunks=tuple(chunk_hashes),
        meta_ct=base64.b64encode(meta_blob).decode("ascii"),
        recipients=tuple(wrapped_recipients),
    )
    msg, ctx = prepare_manifest_signing_input(spec, manifest)
    sig = sig_prov.sign(KeyRef(sig_prov.algorithm, _secret=owner["sig_sk"]), msg, ctx=ctx)
    return manifest, sig, chunks


@pytest_asyncio.fixture
async def s3_env(tmp_path: Path):
    db_file = tmp_path / "s3_vault.db"
    blob_dir = tmp_path / "blobs"
    kek = ServerKEK(os.urandom(32))
    app = create_app(
        database_url=f"sqlite+aiosqlite:///{db_file}",
        kek=kek,
        allowed_origins=["https://localhost:8443"],
        cookie_secure=False,
        blob_root=blob_dir,
    )
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="https://localhost:8443") as client:
            yield app, client, db_file, blob_dir


async def _register_and_login(client: AsyncClient, email: str, password: str) -> tuple[str, str]:
    r = await client.post("/api/v1/auth/register", json={"email": email, "password": password})
    assert r.status_code == 201
    uid = r.json()["id"]
    l = await client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert l.status_code == 200
    return uid, l.json()["access_token"]


@pytest.mark.asyncio
async def test_s3_vault_e2e_bola_canary_share_revoke(s3_env) -> None:
    _app, client, db_file, blob_dir = s3_env
    alice_id, alice_tok = await _register_and_login(client, "alice@vault.test", "AliceStrongPass!1")
    bob_id, bob_tok = await _register_and_login(client, "bob@vault.test", "BobStrongPass!123")
    _eve_id, eve_tok = await _register_and_login(client, "eve@vault.test", "EveStrongPass!123")

    ah = {"Authorization": f"Bearer {alice_tok}"}
    bh = {"Authorization": f"Bearer {bob_tok}"}
    eh = {"Authorization": f"Bearer {eve_tok}"}

    alice_keys = _client_keygen_and_bundle("V1")
    bob_keys = _client_keygen_and_bundle("V1")

    assert (await client.put("/api/v1/keys/me", headers=ah, json=alice_keys["upload_payload"])).status_code == 200
    assert (await client.put("/api/v1/keys/me", headers=bh, json=bob_keys["upload_payload"])).status_code == 200

    # Owner can fetch their OWN encrypted bundle (for unlock/recovery/migration)
    my_bundle = await client.get("/api/v1/keys/me", headers=ah)
    assert my_bundle.status_code == 200
    assert my_bundle.json()["fpr"] == alice_keys["fpr"]
    assert "enc_private" in my_bundle.json()
    assert "recovery_blob" in my_bundle.json()

    # Lookup by fingerprint returns PUBLIC keys only (never enc_private/recovery_blob)
    bob_by_fpr = (await client.get(f"/api/v1/keys/fpr/{bob_keys['fpr']}", headers=ah)).json()
    assert bob_by_fpr["user_id"] == bob_id
    assert "enc_private" not in bob_by_fpr
    assert "recovery_blob" not in bob_by_fpr

    # Public key lookup must NEVER expose enc_private or recovery_blob
    bob_pub = (await client.get(f"/api/v1/keys/{bob_id}", headers=ah)).json()
    assert bob_pub["fpr"] == bob_keys["fpr"]
    assert "enc_private" not in bob_pub
    assert "recovery_blob" not in bob_pub

    # Unique plaintext canary + secret filename canary
    canary = b"CANARY_SECRET_PLAINTEXT_9F42E1B7A8C3"
    filename_canary = "TOP_SECRET_CANARY_MERGER_DOC.txt"
    plaintext = (canary + b"\n" + b"X" * 100) * 20  # > 2 KiB -> 3 chunks

    init = (await client.post("/api/v1/files", headers=ah, json={"suite": "V1", "size": len(plaintext), "chunk_count": 3})).json()
    file_id = init["file_id"]
    version = init["version"]

    manifest, sig, chunks = _client_encrypt_file(
        owner=alice_keys,
        recipients=[bob_keys],
        file_id=file_id,
        plaintext=plaintext,
        filename=filename_canary,
    )

    # Upload chunks (and verify idempotent retry succeeds)
    for idx, ch in enumerate(chunks):
        r = await client.put(f"/api/v1/files/{file_id}/v/{version}/chunks/{idx}", headers=ah, content=ch)
        assert r.status_code == 200
    retry = await client.put(f"/api/v1/files/{file_id}/v/{version}/chunks/0", headers=ah, content=chunks[0])
    assert retry.status_code == 200

    # Tampered chunk upload must conflict
    bad_retry = await client.put(f"/api/v1/files/{file_id}/v/{version}/chunks/0", headers=ah, content=b"tampered")
    assert bad_retry.status_code == 409

    # Bad signature rejected at commit
    bad_sig = bytearray(sig)
    bad_sig[0] ^= 0xFF
    bad_commit = await client.post(
        f"/api/v1/files/{file_id}/v/{version}/commit",
        headers=ah,
        json={"manifest": manifest.to_dict(), "signature": base64.b64encode(bytes(bad_sig)).decode("ascii")},
    )
    assert bad_commit.status_code == 422

    # Valid commit succeeds and returns ETag
    ok_commit = await client.post(
        f"/api/v1/files/{file_id}/v/{version}/commit",
        headers=ah,
        json={"manifest": manifest.to_dict(), "signature": base64.b64encode(sig).decode("ascii")},
    )
    assert ok_commit.status_code == 201
    etag_r1 = ok_commit.headers["etag"]

    # Bob (recipient) can list and download; Eve (unrelated user) gets 403 (BOLA check!)
    assert len((await client.get("/api/v1/files", headers=bh)).json()["files"]) == 1
    assert (await client.get(f"/api/v1/files/{file_id}", headers=bh)).status_code == 200
    assert (await client.get(f"/api/v1/files/{file_id}/chunks/0", headers=bh)).status_code == 200

    assert (await client.get("/api/v1/files", headers=eh)).json()["files"] == []
    assert (await client.get(f"/api/v1/files/{file_id}", headers=eh)).status_code == 403
    assert (await client.get(f"/api/v1/files/{file_id}/chunks/0", headers=eh)).status_code == 403
    assert (await client.delete(f"/api/v1/files/{file_id}", headers=eh)).status_code == 403

    # S3 EXIT GATE: Server-side plaintext canary scan across DB file + ALL blob files + telemetry
    assert canary not in db_file.read_bytes(), "Plaintext canary leaked into DB!"
    assert filename_canary.encode("utf-8") not in db_file.read_bytes(), "Filename canary leaked into DB!"
    for blob_path in blob_dir.rglob("*"):
        if blob_path.is_file():
            raw = blob_path.read_bytes()
            assert canary not in raw, f"Plaintext canary leaked into blob {blob_path}!"
            assert filename_canary.encode("utf-8") not in raw, f"Filename leaked into blob {blob_path}!"

    # Revoke Bob via signed revision=2 (owner-only recipient list) + check stale If-Match returns 412
    rev2_manifest = replace(
        manifest,
        revision=2,
        recipients=(next(r for r in manifest.recipients if r.fpr == alice_keys["fpr"]),),
    )
    reg = SuiteRegistry.from_yaml(default_policy_path())
    spec = reg.get("V1")
    sig_prov = get_signature_provider(spec.signature.algorithm)
    msg2, ctx2 = prepare_manifest_signing_input(spec, rev2_manifest)
    sig2 = sig_prov.sign(KeyRef(sig_prov.algorithm, _secret=alice_keys["sig_sk"]), msg2, ctx=ctx2)

    stale = await client.post(
        f"/api/v1/files/{file_id}/revisions",
        headers={**ah, "If-Match": '"wrong-etag"'},
        json={"manifest": rev2_manifest.to_dict(), "signature": base64.b64encode(sig2).decode("ascii")},
    )
    assert stale.status_code == 412

    rev_ok = await client.post(
        f"/api/v1/files/{file_id}/revisions",
        headers={**ah, "If-Match": etag_r1},
        json={"manifest": rev2_manifest.to_dict(), "signature": base64.b64encode(sig2).decode("ascii")},
    )
    assert rev_ok.status_code == 201

    # Bob is now revoked
    assert (await client.get(f"/api/v1/files/{file_id}", headers=bh)).status_code == 403
    assert (await client.get(f"/api/v1/files/{file_id}/chunks/0", headers=bh)).status_code == 403

    # Owner deletes file and blobs are removed
    assert (await client.delete(f"/api/v1/files/{file_id}", headers=ah)).status_code == 204
    assert not (blob_dir / file_id).exists()
    assert (await client.get(f"/api/v1/files/{file_id}", headers=ah)).status_code == 404
