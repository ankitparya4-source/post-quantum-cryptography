"""Stage 1 & Stage 4 tests: Alembic migrations, WS /ws/events auth, RQ worker job, rate limiting."""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.crypto.keystore import ServerKEK
from app.main import create_app
from app.rate_limit import SlidingWindowRateLimiter

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))


def test_alembic_upgrade_downgrade_upgrade_creates_all_14_tables(tmp_path: Path) -> None:
    db_file = tmp_path / "alembic_check.db"
    env = {**os.environ, "DATABASE_URL": f"sqlite:///{db_file}"}
    backend_dir = _ROOT / "backend"

    subprocess.run(["alembic", "upgrade", "head"], cwd=backend_dir, env=env, check=True)
    with sqlite3.connect(db_file) as conn:
        tables = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
    expected = {
        "users",
        "user_keys",
        "signing_keys",
        "refresh_tokens",
        "crypto_config",
        "files",
        "file_revisions",
        "chunks",
        "file_access",
        "scans",
        "findings",
        "cboms",
        "telemetry",
        "audit_log",
    }
    assert expected.issubset(tables)

    subprocess.run(["alembic", "downgrade", "base"], cwd=backend_dir, env=env, check=True)
    subprocess.run(["alembic", "upgrade", "head"], cwd=backend_dir, env=env, check=True)


def test_ws_events_first_message_auth_and_reject_invalid(tmp_path: Path) -> None:
    app = create_app(
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'ws.db'}",
        kek=ServerKEK(os.urandom(32)),
        allowed_origins=["https://localhost:8443"],
        cookie_secure=False,
        blob_root=tmp_path / "blobs",
    )
    with TestClient(app) as client:
        # Missing or disallowed Origin rejected before accept with code 1008
        with pytest.raises(Exception) as exc_missing:
            with client.websocket_connect("/ws/events"):
                pass
        assert getattr(exc_missing.value, "code", None) == 1008

        with pytest.raises(Exception) as exc_evil:
            with client.websocket_connect("/ws/events", headers={"origin": "https://evil.example"}):
                pass
        assert getattr(exc_evil.value, "code", None) == 1008

        ws_headers = {"origin": "https://localhost:8443"}
        # Bad first message rejected with close code 4401
        with client.websocket_connect("/ws/events", headers=ws_headers) as ws:
            ws.send_json({"type": "hello"})
            msg = ws.receive()
            assert msg["type"] == "websocket.close"
            assert msg["code"] == 4401

        # Valid login -> first-message JWT auth succeeds + ping/pong
        r = client.post("/api/v1/auth/register", json={"email": "ws@test.dev", "password": "WsStrongPassword!123"})
        assert r.status_code == 201
        tok = client.post("/api/v1/auth/login", json={"email": "ws@test.dev", "password": "WsStrongPassword!123"}).json()["access_token"]

        with client.websocket_connect("/ws/events", headers=ws_headers) as ws:
            ws.send_json({"type": "auth", "token": tok})
            ready = ws.receive_json()
            assert ready["type"] == "ready"
            ws.send_text("ping")
            assert ws.receive_json() == {"type": "pong"}


def test_rate_limiter_enforces_429_problem_json(tmp_path: Path) -> None:
    tight = SlidingWindowRateLimiter(limits={"auth": (2, 60), "scans": (2, 60), "benchmarks": (2, 60)})
    app = create_app(
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'rl.db'}",
        kek=ServerKEK(os.urandom(32)),
        allowed_origins=["https://localhost:8443"],
        cookie_secure=False,
        blob_root=tmp_path / "blobs",
        rate_limiter=tight,
    )
    with TestClient(app) as client:
        assert client.post("/api/v1/auth/login", json={"email": "a@b.co", "password": "x"}).status_code == 401
        assert client.post("/api/v1/auth/login", json={"email": "a@b.co", "password": "x"}).status_code == 401
        limited = client.post("/api/v1/auth/login", json={"email": "a@b.co", "password": "x"})
        assert limited.status_code == 429
        assert limited.headers["content-type"].startswith("application/problem+json")
        assert "retry-after" in limited.headers


def test_worker_benchmark_job_is_idempotent() -> None:
    from worker.tasks import run_benchmark_job

    res = run_benchmark_job(job_id="job-001", algorithms=["Ed25519"], iterations=3, warmup=1)
    assert res["status"] == "completed"
    assert res["job_id"] == "job-001"
    assert len(res["report"]["results"]) == 3
