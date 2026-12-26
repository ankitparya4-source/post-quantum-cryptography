"""S2 Auth E2E, security, hot-swap, telemetry, and JWT verify p95 tests (F4–F6)."""

from __future__ import annotations

import base64
import json
import os
import time
from pathlib import Path

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.auth.service import AuthService
from app.crypto.jws import b64url_decode, b64url_encode, verify_jwt
from app.crypto.keystore import ServerKEK
from app.db.session import session_scope
from app.main import create_app


@pytest_asyncio.fixture
async def s2_env(tmp_path: Path):
    db_file = tmp_path / "s2_test.db"
    kek = ServerKEK(os.urandom(32))
    app = create_app(
        database_url=f"sqlite+aiosqlite:///{db_file}",
        kek=kek,
        allowed_origins=["https://localhost:8443"],
        cookie_secure=False,
    )
    async with app.router.lifespan_context(app):
        # Seed an admin account via the service directly (public /register always creates role='user')
        auth_svc: AuthService = app.state.auth_service
        async for session in session_scope(app.state.session_factory):
            await auth_svc.register(
                session,
                email="admin@example.com",
                password="AdminStrongPassword!123",
                role="admin",
            )
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="https://localhost:8443") as client:
            yield app, client


async def _login(client: AsyncClient, email: str, password: str) -> dict:
    res = await client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    return res.json()


@pytest.mark.asyncio
async def test_s2_register_rbac_and_rfc9457_errors(s2_env) -> None:
    _app, client = s2_env
    # Health + startup capability check
    h = await client.get("/api/v1/health")
    assert h.status_code == 200
    assert "V1" in h.json()["verified_suites"]
    assert h.headers["x-content-type-options"] == "nosniff"
    assert "default-src 'self'" in h.headers["content-security-policy"]

    # Public register always assigns role='user'
    r = await client.post(
        "/api/v1/auth/register",
        json={"email": "alice@example.com", "password": "AliceStrongPassword!123"},
    )
    assert r.status_code == 201
    assert r.json()["role"] == "user"

    # Duplicate email returns 409 RFC 9457 problem+json
    dup = await client.post(
        "/api/v1/auth/register",
        json={"email": "alice@example.com", "password": "AliceStrongPassword!123"},
    )
    assert dup.status_code == 409
    assert dup.headers["content-type"].startswith("application/problem+json")
    assert "error_id" in dup.json()

    # Regular user forbidden from admin crypto-mode
    alice_tok = (await _login(client, "alice@example.com", "AliceStrongPassword!123"))["access_token"]
    forb = await client.get(
        "/api/v1/admin/crypto-mode",
        headers={"Authorization": f"Bearer {alice_tok}"},
    )
    assert forb.status_code == 403
    assert forb.headers["content-type"].startswith("application/problem+json")


@pytest.mark.asyncio
async def test_s2_hot_swap_jwks_min_mode_and_p95(s2_env) -> None:
    app, client = s2_env
    admin_tok_rs = (await _login(client, "admin@example.com", "AdminStrongPassword!123"))["access_token"]
    headers_rs = {"Authorization": f"Bearer {admin_tok_rs}"}

    # Verify RS256 JWKS and header
    jwks = (await client.get("/.well-known/jwks.json")).json()["keys"]
    assert any(k["alg"] == "RS256" and k["kty"] == "RSA" for k in jwks)

    cfg = (await client.get("/api/v1/admin/crypto-mode", headers=headers_rs)).json()
    assert cfg["mode"] == "RS256"
    assert cfg["revision"] == 1

    # Optimistic concurrency conflict check (stale revision)
    stale = await client.put(
        "/api/v1/admin/crypto-mode",
        headers=headers_rs,
        json={"mode": "Ed25519", "min_mode": "classical", "expected_revision": 99},
    )
    assert stale.status_code == 409

    # 1. Switch RS256 -> Ed25519 (zero route changes!)
    sw1 = await client.put(
        "/api/v1/admin/crypto-mode",
        headers=headers_rs,
        json={"mode": "Ed25519", "min_mode": "classical", "expected_revision": 1},
    )
    assert sw1.status_code == 200
    assert sw1.json()["mode"] == "Ed25519"
    assert sw1.json()["revision"] == 2

    # Old RS256 token still valid during retiring grace window
    still_ok = await client.get("/api/v1/admin/crypto-mode", headers=headers_rs)
    assert still_ok.status_code == 200

    # New login gets Ed25519 token
    ed_login = await _login(client, "admin@example.com", "AdminStrongPassword!123")
    assert ed_login["alg"] == "Ed25519"
    ed_tok = ed_login["access_token"]
    headers_ed = {"Authorization": f"Bearer {ed_tok}"}
    jwks_ed = (await client.get("/.well-known/jwks.json")).json()["keys"]
    assert any(k["alg"] == "Ed25519" and k["kty"] == "OKP" and k["crv"] == "Ed25519" for k in jwks_ed)

    # 2. Switch Ed25519 -> ML-DSA-65 with min_mode=pqc
    sw2 = await client.put(
        "/api/v1/admin/crypto-mode",
        headers=headers_ed,
        json={"mode": "ML-DSA-65", "min_mode": "pqc", "expected_revision": 2},
    )
    assert sw2.status_code == 200
    assert sw2.json()["mode"] == "ML-DSA-65"
    assert sw2.json()["min_mode"] == "pqc"

    # Classical tokens (RS256 & Ed25519) are rejected IMMEDIATELY under min_mode=pqc
    assert (await client.get("/api/v1/admin/crypto-mode", headers=headers_rs)).status_code == 401
    assert (await client.get("/api/v1/admin/crypto-mode", headers=headers_ed)).status_code == 401

    # New login gets ML-DSA-65 token (RFC 9964 kty=AKP, ~4.6 KB+)
    pq_login = await _login(client, "admin@example.com", "AdminStrongPassword!123")
    assert pq_login["alg"] == "ML-DSA-65"
    pq_tok = pq_login["access_token"]
    assert len(pq_tok) > 4500, f"Expected ML-DSA-65 JWT > 4.5 KB, got {len(pq_tok)}"
    headers_pq = {"Authorization": f"Bearer {pq_tok}"}

    jwks_pq = (await client.get("/.well-known/jwks.json")).json()["keys"]
    akp_keys = [k for k in jwks_pq if k["alg"] == "ML-DSA-65"]
    assert len(akp_keys) == 1
    assert akp_keys[0]["kty"] == "AKP"
    assert len(b64url_decode(akp_keys[0]["pub"])) == 1952
    # Classical keys must not be advertised as active/verifiable after min_mode=pqc revocation
    assert all(k["alg"] == "ML-DSA-65" for k in jwks_pq)

    assert (await client.get("/api/v1/admin/crypto-mode", headers=headers_pq)).status_code == 200

    # Algorithm confusion & none attacks fail closed
    h_b64, p_b64, s_b64 = pq_tok.split(".")
    forged_none = f"{b64url_encode(json.dumps({'alg': 'none', 'typ': 'JWT'}).encode())}.{p_b64}."
    assert (await client.get("/api/v1/admin/crypto-mode", headers={"Authorization": f"Bearer {forged_none}"})).status_code == 401

    hdr = json.loads(b64url_decode(h_b64))
    hdr["alg"] = "Ed25519"  # header alg swap mismatch against ML-DSA-65 kid
    swapped = f"{b64url_encode(json.dumps(hdr).encode())}.{p_b64}.{s_b64}"
    assert (await client.get("/api/v1/admin/crypto-mode", headers={"Authorization": f"Bearer {swapped}"})).status_code == 401

    # Expired token fails closed
    auth_svc: AuthService = app.state.auth_service
    with pytest.raises(Exception):
        async for session in session_scope(app.state.session_factory):
            await auth_svc.authenticate_access_token(
                session, token=pq_tok, now_epoch=int(time.time()) + 3600
            )

    # Check PRD §5 server JWT verify p95 < 5 ms across all 3 modes (against active key records)
    from dataclasses import replace

    for mode_name, tok in [("RS256", admin_tok_rs), ("Ed25519", ed_tok), ("ML-DSA-65", pq_tok)]:
        durs_ms = []
        active_lookup = lambda kid, _cache=auth_svc._key_cache: (
            replace(_cache[kid], status="active", retire_at_epoch=None) if kid in _cache else None
        )
        for _ in range(30):
            t0 = time.perf_counter_ns()
            verify_jwt(
                token=tok,
                resolve_key=active_lookup,
                expected_issuer="pqc-platform",
                expected_audience="pqc-platform-api",
                min_mode="classical",
            )
            durs_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
        durs_ms.sort()
        p95 = durs_ms[int(len(durs_ms) * 0.95) - 1]
        print(f"[BENCH] {mode_name} JWT len={len(tok)} B, verify p95={p95:.4f} ms")
        assert p95 < 5.0, f"{mode_name} verify p95 {p95:.3f} ms exceeded 5 ms target"

    # Passive telemetry populated and sanitized
    tel_res = await client.get("/api/v1/telemetry", headers=headers_pq)
    assert tel_res.status_code == 200
    tel_json = tel_res.json()
    aggs = tel_json["aggregates"]
    assert any(a["op"] == "jwt_sign" and a["alg"] == "ML-DSA-65" and a["source"] == "server" for a in aggs)
    assert any(a["op"] == "jwt_verify" and a["alg"] == "ML-DSA-65" and a["source"] == "server" for a in aggs)
    dumped = json.dumps(tel_json)
    assert "admin@example.com" not in dumped
    assert "AdminStrongPassword" not in dumped
    assert pq_tok not in dumped


@pytest.mark.asyncio
async def test_s2_refresh_rotation_reuse_detection_and_csrf(s2_env) -> None:
    _app, client = s2_env
    login_res = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin@example.com", "password": "AdminStrongPassword!123"},
    )
    assert login_res.status_code == 200
    old_refresh = login_res.cookies.get("pqc_refresh")
    assert old_refresh

    # CSRF origin mismatch rejected
    csrf_bad = await client.post(
        "/api/v1/auth/refresh",
        headers={"Origin": "https://evil.example", "Cookie": f"pqc_refresh={old_refresh}"},
    )
    assert csrf_bad.status_code == 403

    # Valid refresh rotates token
    ref1 = await client.post(
        "/api/v1/auth/refresh",
        headers={"Origin": "https://localhost:8443", "Cookie": f"pqc_refresh={old_refresh}"},
    )
    assert ref1.status_code == 200
    new_refresh = ref1.cookies.get("pqc_refresh")
    assert new_refresh and new_refresh != old_refresh

    # Reusing rotated token triggers reuse detection AND revokes entire family
    reuse = await client.post(
        "/api/v1/auth/refresh",
        headers={"Origin": "https://localhost:8443", "Cookie": f"pqc_refresh={old_refresh}"},
    )
    assert reuse.status_code == 401

    # Even the newer token in the compromised family is now revoked
    after_revoke = await client.post(
        "/api/v1/auth/refresh",
        headers={"Origin": "https://localhost:8443", "Cookie": f"pqc_refresh={new_refresh}"},
    )
    assert after_revoke.status_code == 401


@pytest.mark.asyncio
async def test_s2_kek_rejects_missing_or_wrong_key() -> None:
    k1 = ServerKEK(os.urandom(32))
    k2 = ServerKEK(os.urandom(32))
    blob = k1.seal_private_key("kid-1", "ML-DSA-65", b"x" * 32)
    assert k1.open_private_key("kid-1", "ML-DSA-65", blob) == b"x" * 32
    with pytest.raises(Exception):
        k2.open_private_key("kid-1", "ML-DSA-65", blob)
    with pytest.raises(Exception):
        k1.open_private_key("kid-2", "ML-DSA-65", blob)  # AAD kid binding
