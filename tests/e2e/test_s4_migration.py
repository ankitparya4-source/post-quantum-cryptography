"""S4 Agility E2E tests: server-side staged v+1 re-encrypt migration + old version purge."""

from __future__ import annotations

import base64
import os
from pathlib import Path

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.crypto.keystore import ServerKEK
from app.main import create_app
from tests.e2e.test_s3_vault import _client_encrypt_file, _client_keygen_and_bundle, _register_and_login


@pytest_asyncio.fixture
async def s4_env(tmp_path: Path):
    db_file = tmp_path / "s4_agility.db"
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
            yield app, client, blob_dir


@pytest.mark.asyncio
async def test_s4_c1_to_v1_reencrypt_and_purge(s4_env) -> None:
    _app, client, blob_dir = s4_env
    _alice_id, alice_tok = await _register_and_login(client, "alice@s4.test", "AliceStrongPass!1")
    ah = {"Authorization": f"Bearer {alice_tok}"}

    # 1. Alice starts with C1 legacy key and uploads a C1 file (v1)
    c1_keys = _client_keygen_and_bundle("C1")
    assert (await client.put("/api/v1/keys/me", headers=ah, json=c1_keys["upload_payload"])).status_code == 200

    plaintext = b"Legacy C1 confidential record migrated to V1 hybrid PQ"
    init = (await client.post("/api/v1/files", headers=ah, json={"suite": "C1", "size": len(plaintext), "chunk_count": 1})).json()
    file_id = init["file_id"]

    m1, s1, c1 = _client_encrypt_file(
        owner=c1_keys, recipients=[], file_id=file_id, plaintext=plaintext, filename="legacy.txt", version=1, revision=1
    )
    assert (await client.put(f"/api/v1/files/{file_id}/v/1/chunks/0", headers=ah, content=c1[0])).status_code == 200
    assert (
        await client.post(
            f"/api/v1/files/{file_id}/v/1/commit",
            headers=ah,
            json={"manifest": m1.to_dict(), "signature": base64.b64encode(s1).decode("ascii")},
        )
    ).status_code == 201
    assert (blob_dir / file_id / "v1" / "0.bin").is_file()

    # 2. Alice rotates to V1 hybrid PQ key and stages re-encrypted version=2
    v1_keys = _client_keygen_and_bundle("V1")
    assert (await client.put("/api/v1/keys/me", headers=ah, json=v1_keys["upload_payload"])).status_code == 200

    m2, s2, c2 = _client_encrypt_file(
        owner=v1_keys, recipients=[], file_id=file_id, plaintext=plaintext, filename="legacy.txt", version=2, revision=1
    )
    assert (await client.put(f"/api/v1/files/{file_id}/v/2/chunks/0", headers=ah, content=c2[0])).status_code == 200

    # Cannot purge v1 before v2 is committed
    assert (await client.delete(f"/api/v1/files/{file_id}/v/1", headers=ah)).status_code == 422

    # Commit v2 (V1 suite)
    commit_v2 = await client.post(
        f"/api/v1/files/{file_id}/v/2/commit",
        headers=ah,
        json={"manifest": m2.to_dict(), "signature": base64.b64encode(s2).decode("ascii")},
    )
    assert commit_v2.status_code == 201
    assert commit_v2.json()["manifest"]["suite"] == "V1"
    assert commit_v2.json()["version"] == 2

    # Cannot purge active v2
    assert (await client.delete(f"/api/v1/files/{file_id}/v/2", headers=ah)).status_code == 422

    # Purge old v1 after verification
    assert (await client.delete(f"/api/v1/files/{file_id}/v/1", headers=ah)).status_code == 204
    assert not (blob_dir / file_id / "v1").exists()
    assert (blob_dir / file_id / "v2" / "0.bin").is_file()
