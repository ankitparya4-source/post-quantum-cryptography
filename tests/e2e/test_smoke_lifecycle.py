"""End-to-end vault lifecycle smoke test (DEMO-01).

Covers: register/login -> key upload -> init/upload/commit v1 (Alice + Bob) ->
Bob download & signer key check -> Alice revokes Bob via v2 + purge v1 ->
Bob blocked from v2 and v1 purged.
"""

from __future__ import annotations

import base64
import os
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app.crypto.keystore import ServerKEK
from app.main import create_app
from tests.e2e.test_s3_vault import _client_encrypt_file, _client_keygen_and_bundle


@pytest.mark.asyncio
async def test_smoke_vault_lifecycle_with_dek_rotation_revoke(tmp_path: Path) -> None:
    app = create_app(
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'smoke.db'}",
        kek=ServerKEK(os.urandom(32)),
        allowed_origins=["https://localhost:8443"],
        cookie_secure=False,
        blob_root=tmp_path / "blobs",
    )

    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="https://localhost:8443") as client:
            # 1. Register & login Alice and Bob
            for email, pw in [("alice@smoke.test", "AlicePass123!"), ("bob@smoke.test", "BobPass12345!")]:
                r = await client.post("/api/v1/auth/register", json={"email": email, "password": pw})
                assert r.status_code == 201

            alice_login = (await client.post("/api/v1/auth/login", json={"email": "alice@smoke.test", "password": "AlicePass123!"})).json()
            bob_login = (await client.post("/api/v1/auth/login", json={"email": "bob@smoke.test", "password": "BobPass12345!"})).json()
            alice_h = {"Authorization": f"Bearer {alice_login['access_token']}"}
            bob_h = {"Authorization": f"Bearer {bob_login['access_token']}"}

            # 2. Upload V1 key bundles
            alice_keys = _client_keygen_and_bundle("V1")
            bob_keys = _client_keygen_and_bundle("V1")
            assert (await client.put("/api/v1/keys/me", json=alice_keys["upload_payload"], headers=alice_h)).status_code == 200
            assert (await client.put("/api/v1/keys/me", json=bob_keys["upload_payload"], headers=bob_h)).status_code == 200

            # 3. Alice uploads & commits v1 shared with Bob
            plaintext = b"smoke test secret payload"
            init = await client.post("/api/v1/files", json={"suite": "V1", "size": len(plaintext), "chunk_count": 1}, headers=alice_h)
            assert init.status_code == 201
            file_id = init.json()["file_id"]

            manifest_v1, sig_v1, chunks_v1 = _client_encrypt_file(
                owner=alice_keys,
                recipients=[bob_keys],
                file_id=file_id,
                plaintext=plaintext,
                filename="smoke.txt",
                version=1,
                revision=1,
            )
            assert (await client.put(f"/api/v1/files/{file_id}/v/1/chunks/0", content=chunks_v1[0], headers=alice_h)).status_code == 200
            commit_v1 = await client.post(
                f"/api/v1/files/{file_id}/v/1/commit",
                json={"manifest": manifest_v1.to_dict(), "signature": base64.b64encode(sig_v1).decode("ascii")},
                headers=alice_h,
            )
            assert commit_v1.status_code == 201

            # 4. Bob fetches v1 and verifies server returned Alice's exact signing public key
            bob_detail = await client.get(f"/api/v1/files/{file_id}", headers=bob_h)
            assert bob_detail.status_code == 200
            assert base64.b64decode(bob_detail.json()["owner_sig_pk_b64"]) == alice_keys["sig_pk"]
            bob_chunk = await client.get(f"/api/v1/files/{file_id}/chunks/0", headers=bob_h)
            assert bob_chunk.status_code == 200
            assert bob_chunk.content == chunks_v1[0]

            # 5. Alice revokes Bob via fresh DEK re-encryption (v2) and purges v1
            manifest_v2, sig_v2, chunks_v2 = _client_encrypt_file(
                owner=alice_keys,
                recipients=[],
                file_id=file_id,
                plaintext=plaintext,
                filename="smoke.txt",
                version=2,
                revision=1,
            )
            assert chunks_v2[0] != chunks_v1[0]
            assert (await client.put(f"/api/v1/files/{file_id}/v/2/chunks/0", content=chunks_v2[0], headers=alice_h)).status_code == 200
            commit_v2 = await client.post(
                f"/api/v1/files/{file_id}/v/2/commit",
                json={"manifest": manifest_v2.to_dict(), "signature": base64.b64encode(sig_v2).decode("ascii")},
                headers=alice_h,
            )
            assert commit_v2.status_code == 201
            purge_v1 = await client.delete(f"/api/v1/files/{file_id}/v/1", headers=alice_h)
            assert purge_v1.status_code == 204

            # 6. Bob is blocked from v2; Alice still accesses v2
            assert (await client.get(f"/api/v1/files/{file_id}", headers=bob_h)).status_code == 403
            assert (await client.get(f"/api/v1/files/{file_id}/chunks/0", headers=bob_h)).status_code == 403
            alice_detail_v2 = await client.get(f"/api/v1/files/{file_id}", headers=alice_h)
            assert alice_detail_v2.status_code == 200
            assert alice_detail_v2.json()["version"] == 2
