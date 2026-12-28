"""Phase 4 tests: TOTP MFA step-up, redacted JSON logging, bounded telemetry, pagination."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.auth.mfa import compute_totp, generate_totp_secret, verify_totp
from app.crypto.keystore import ServerKEK
from app.db.models import TelemetryRecord, User
from app.db.session import session_scope
from app.logging_config import JsonRedactingFormatter
from app.main import create_app


def test_totp_generate_compute_verify() -> None:
    secret = generate_totp_secret()
    now = 1_700_000_000
    code = compute_totp(secret, for_time=now)
    assert len(code) == 6 and code.isdigit()
    assert verify_totp(secret, code, now=now)
    assert verify_totp(secret, code, now=now + 25)
    assert not verify_totp(secret, "000000", now=now) or code == "000000"
    assert not verify_totp(secret, "12345", now=now)
    assert not verify_totp(secret, None, now=now)


def test_json_redacting_formatter_strips_secrets() -> None:
    fmt = JsonRedactingFormatter()
    rec = logging.LogRecord(
        name="pqc.test",
        level=logging.INFO,
        pathname="x.py",
        lineno=1,
        msg="auth failed for Bearer eyJhbGciOiJIUzI1NiJ9.abc.def",
        args=(),
        exc_info=None,
    )
    rec.error_id = "err-123"
    line = fmt.format(rec)
    parsed = json.loads(line)
    assert parsed["error_id"] == "err-123"
    assert "eyJhbGciOiJIUzI1NiJ9" not in parsed["message"]
    assert "Bearer [REDACTED]" in parsed["message"]


@pytest.mark.asyncio
async def test_admin_mfa_step_up_pagination_and_bounded_telemetry(tmp_path: Path) -> None:
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'p4.db'}"
    kek = ServerKEK(b"m" * 32)
    app = create_app(
        database_url=db_url,
        kek=kek,
        cookie_secure=False,
        blob_root=tmp_path / "blobs",
        redis_url="",
        admin_mfa_required=True,
    )

    with TestClient(app) as client:
        r = client.post(
            "/api/v1/auth/register",
            json={"email": "boss@example.com", "password": "StrongAdminPassword!1"},
        )
        assert r.status_code == 201
        async for session in session_scope(app.state.session_factory):
            res = await session.execute(select(User).where(User.email == "boss@example.com"))
            u = res.scalar_one()
            u.role = "admin"

        login_r = client.post(
            "/api/v1/auth/login",
            json={"email": "boss@example.com", "password": "StrongAdminPassword!1"},
        )
        assert login_r.status_code == 200
        token = login_r.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # Before MFA enrollment, privileged admin routes must reject with 403
        blocked = client.put(
            "/api/v1/admin/crypto-mode",
            headers=headers,
            json={"mode": "ML-DSA-65", "min_mode": "classical", "expected_revision": 1},
        )
        assert blocked.status_code == 403

        # Enroll and verify TOTP MFA
        enroll_r = client.post("/api/v1/auth/mfa/enroll", headers=headers)
        assert enroll_r.status_code == 200
        secret = enroll_r.json()["secret"]
        assert enroll_r.json()["otpauth_uri"].startswith("otpauth://totp/")

        bad_verify = client.post("/api/v1/auth/mfa/verify", headers=headers, json={"code": "000000"})
        if compute_totp(secret) != "000000":
            assert bad_verify.status_code == 401

        good_code = compute_totp(secret)
        ok_verify = client.post("/api/v1/auth/mfa/verify", headers=headers, json={"code": good_code})
        assert ok_verify.status_code == 200
        assert ok_verify.json()["mfa_enabled"] is True

        # Missing or wrong X-TOTP-Code on crypto-mode -> 401
        missing_totp = client.put(
            "/api/v1/admin/crypto-mode",
            headers=headers,
            json={"mode": "ML-DSA-65", "min_mode": "classical", "expected_revision": 1},
        )
        assert missing_totp.status_code == 401

        # Valid X-TOTP-Code succeeds
        ok_switch = client.put(
            "/api/v1/admin/crypto-mode",
            headers={**headers, "X-TOTP-Code": compute_totp(secret)},
            json={"mode": "ML-DSA-65", "min_mode": "classical", "expected_revision": 1},
        )
        assert ok_switch.status_code == 200
        assert ok_switch.json()["mode"] == "ML-DSA-65"

        # Benchmarks also enforce TOTP step-up
        bench_denied = client.post(
            "/api/v1/benchmarks",
            headers=headers,
            json={"algorithms": ["Ed25519"], "iterations": 1, "warmup": 0},
        )
        assert bench_denied.status_code == 401
        bench_ok = client.post(
            "/api/v1/benchmarks",
            headers={**headers, "X-TOTP-Code": compute_totp(secret)},
            json={"algorithms": ["Ed25519"], "iterations": 1, "warmup": 0},
        )
        assert bench_ok.status_code == 202

        # Pagination metadata on GET /api/v1/files
        files_r = client.get("/api/v1/files?limit=10&offset=0", headers=headers)
        assert files_r.status_code == 200
        assert files_r.json()["limit"] == 10
        assert files_r.json()["offset"] == 0

        # Bounded telemetry window excludes stale rows (>24h old)
        async for session in session_scope(app.state.session_factory):
            session.add(
                TelemetryRecord(
                    ts=datetime.now(timezone.utc) - timedelta(hours=48),
                    source="server",
                    op="stale_op",
                    alg="Ed25519",
                    suite=None,
                    duration_ns=1_000_000,
                    bytes_in=0,
                    bytes_out=0,
                    env_id="test",
                )
            )
        tel_24h = client.get("/api/v1/telemetry?since_hours=24", headers=headers)
        assert tel_24h.status_code == 200
        assert all(a["op"] != "stale_op" for a in tel_24h.json()["aggregates"])
        tel_72h = client.get("/api/v1/telemetry?since_hours=72", headers=headers)
        assert tel_72h.status_code == 200
        assert any(a["op"] == "stale_op" for a in tel_72h.json()["aggregates"])
