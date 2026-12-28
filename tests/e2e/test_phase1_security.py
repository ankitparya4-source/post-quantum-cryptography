"""Phase 1 security & correctness regression tests (SEC-01..05, BUG-01/04/05)."""

from __future__ import annotations

import asyncio
import base64
import io
import os
import zipfile
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app.auth.domain import AuthenticationError
from app.auth.service import AuthService
from app.crypto.envelope import VaultManifest
from app.crypto.interfaces import EnvelopeError, VerificationError
from app.crypto.jws import b64url_decode, sign_jwt, verify_jwt, VerifyingKeyRecord
from app.crypto.keystore import ServerKEK
from app.crypto.providers import get_signature_provider
from app.db.session import session_scope
from app.main import create_app
from app.scanner.domain import SSRFBlockedError
from app.scanner.ssrf import validate_scan_target
from app.vault.service import MAX_CHUNK_BYTES
from app.scanner.repo_scanner import MAX_ARCHIVE_BYTES


@pytest.mark.parametrize(
    "mapped_target",
    [
        "https://[::ffff:127.0.0.1]:443/.well-known/jwks.json",
        "https://[::ffff:169.254.169.254]:443/latest/meta-data/",
        "https://[::ffff:10.0.0.1]:443/",
    ],
)
def test_sec04_ssrf_blocks_ipv4_mapped_ipv6(mapped_target: str) -> None:
    with pytest.raises(SSRFBlockedError):
        validate_scan_target(mapped_target)


def test_sec05_jws_and_manifest_strict_validation() -> None:
    # Strict base64url rejects invalid chars
    with pytest.raises(VerificationError):
        b64url_decode("abc$def")
    with pytest.raises(VerificationError):
        b64url_decode("a")

    # Boolean exp/nbf rejected
    prov = get_signature_provider("Ed25519")
    kp = prov.keygen()
    rec = VerifyingKeyRecord(kid="k1", alg="Ed25519", public_key=kp.public_key, status="active")
    tok_bool_exp = sign_jwt(
        kid="k1",
        alg="Ed25519",
        private_key=kp.private_key,
        claims={"iss": "i", "aud": "a", "exp": True, "sub": "u", "role": "user"},
    )
    with pytest.raises(VerificationError):
        verify_jwt(token=tok_bool_exp, resolve_key=lambda _k: rec, expected_issuer="i", expected_audience="a", now_epoch=0)

    tok_bad_nbf = sign_jwt(
        kid="k1",
        alg="Ed25519",
        private_key=kp.private_key,
        claims={"iss": "i", "aud": "a", "exp": 9999999999, "nbf": "nope", "sub": "u", "role": "user"},
    )
    with pytest.raises(VerificationError):
        verify_jwt(token=tok_bad_nbf, resolve_key=lambda _k: rec, expected_issuer="i", expected_audience="a", now_epoch=10)

    # Manifest rejects boolean ints, empty recipients, duplicate fpr, invalid hex chunk
    good_fpr = "a" * 64
    good_chunk = "b" * 64
    base_manifest = {
        "suite": "V1",
        "file_id": "f1",
        "version": 1,
        "revision": 1,
        "owner_fpr": good_fpr,
        "chunk_size": 1024,
        "chunks": [good_chunk],
        "meta_ct": "AA==",
        "recipients": [{"fpr": good_fpr, "wrapped_dek": "AA=="}],
    }
    assert VaultManifest.from_dict(base_manifest).version == 1

    with pytest.raises(EnvelopeError):
        VaultManifest.from_dict({**base_manifest, "version": True})
    with pytest.raises(EnvelopeError):
        VaultManifest.from_dict({**base_manifest, "recipients": []})
    with pytest.raises(EnvelopeError):
        VaultManifest.from_dict(
            {
                **base_manifest,
                "recipients": [
                    {"fpr": good_fpr, "wrapped_dek": "AA=="},
                    {"fpr": good_fpr, "wrapped_dek": "BB=="},
                ],
            }
        )
    with pytest.raises(EnvelopeError):
        VaultManifest.from_dict({**base_manifest, "chunks": ["NOTHEX"]})


@pytest.mark.asyncio
async def test_phase1_api_csrf_bounds_scan_meta_and_refresh_race(tmp_path: Path) -> None:
    app = create_app(
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'p1.db'}",
        kek=ServerKEK(os.urandom(32)),
        allowed_origins=["https://localhost:8443"],
        cookie_secure=False,
        blob_root=tmp_path / "blobs",
    )
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="https://localhost:8443") as client:
            # Unknown email login runs dummy Argon2id verify and returns 401
            bad_login = await client.post("/api/v1/auth/login", json={"email": "nobody@test.dev", "password": "wrong"})
            assert bad_login.status_code == 401

            # Register & login
            assert (await client.post("/api/v1/auth/register", json={"email": "p1@test.dev", "password": "StrongPassword!123"})).status_code == 201
            login_res = await client.post("/api/v1/auth/login", json={"email": "p1@test.dev", "password": "StrongPassword!123"})
            assert login_res.status_code == 200
            tok = login_res.json()["access_token"]
            auth_headers = {"Authorization": f"Bearer {tok}"}

            # SEC-03: missing BOTH Origin and Referer fails closed with 403
            r_no_origin = await client.post("/api/v1/auth/refresh")
            assert r_no_origin.status_code == 403
            l_no_origin = await client.post("/api/v1/auth/logout")
            assert l_no_origin.status_code == 403

            # SEC-01: declared oversized Content-Length rejected immediately
            big_chunk = await client.put(
                "/api/v1/files/f-nonexistent/v/1/chunks/0",
                headers={**auth_headers, "content-length": str(MAX_CHUNK_BYTES + 10)},
                content=b"x",
            )
            assert big_chunk.status_code == 422

            big_zip = await client.post(
                "/api/v1/scans/repo",
                headers={**auth_headers, "content-length": str(MAX_ARCHIVE_BYTES + 10)},
                content=b"x",
            )
            assert big_zip.status_code == 422

            # SEC-05: Argon2id bounds enforced on /keys/me
            bad_kdf = await client.put(
                "/api/v1/keys/me",
                headers=auth_headers,
                json={
                    "suite": "C1",
                    "kem_pk": base64.b64encode(b"\x01" * 32).decode(),
                    "sig_pk": base64.b64encode(b"\x02" * 32).decode(),
                    "enc_private": base64.b64encode(b"\x03" * 64).decode(),
                    "kdf_params": {"algorithm": "argon2id", "memory_kib": 99999999, "iterations": 3, "parallelism": 1},
                    "recovery_blob": base64.b64encode(b"\x04" * 64).decode(),
                    "fpr": "a" * 64,
                },
            )
            assert bad_kdf.status_code == 422

            # BUG-04: GET /api/v1/scans/{id} preserves asset_kind, rule, detail, untested
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("weak.py", "import hashlib\nhashlib.sha1(b'x')\n")
            post_scan = await client.post(
                "/api/v1/scans/repo?target=p1.zip",
                headers=auth_headers,
                content=buf.getvalue(),
            )
            assert post_scan.status_code == 202, post_scan.text
            scan_data = post_scan.json()
            get_scan = await client.get(f"/api/v1/scans/{scan_data['job_id']}", headers=auth_headers)
            assert get_scan.status_code == 200
            f_post = scan_data["findings"][0]
            f_get = get_scan.json()["findings"][0]
            assert f_get["asset_kind"] == f_post["asset_kind"] == "hash"
            assert f_get["rule"] == f_post["rule"] == "py.weak_hash.sha1"
            assert f_get["detail"] == f_post["detail"]
            assert f_get["untested"] == f_post["untested"] is False

            # BUG-05: concurrent refresh rotation allows at most 1 winner
            auth_svc: AuthService = app.state.auth_service
            raw_refresh = client.cookies.get("pqc_refresh", "")

            async def _do_refresh() -> str:
                outcome = "err:none"
                async for session in session_scope(app.state.session_factory):
                    try:
                        pair = await auth_svc.refresh(session, raw_refresh_token=raw_refresh)
                        outcome = f"ok:{pair.refresh_token[:6]}"
                    except AuthenticationError:
                        outcome = "err:401"
                return outcome

            results = await asyncio.gather(_do_refresh(), _do_refresh())
            assert results.count("err:401") >= 1
            assert sum(1 for r in results if r.startswith("ok:")) <= 1
