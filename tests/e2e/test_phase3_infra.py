"""Phase 3 tests: Redis rate limiter, login backoff, benchmark persistence, atomic blobs & post-commit deletes."""

from __future__ import annotations

import base64
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.auth.service import AuthService
from app.crypto.keystore import ServerKEK
from app.db.models import User
from app.db.session import create_engine_and_sessionmaker, init_schema, schedule_post_commit, session_scope
from app.main import create_app
from app.rate_limit import LOGIN_FREE_ATTEMPTS, SlidingWindowRateLimiter, resolve_client_ip
from app.telemetry.service import TelemetryService
from app.vault.blob_store import LocalBlobStore
from app.vault.domain import VaultConflictError


class _FakeRedis:
    def __init__(self, *, fail: bool = False) -> None:
        self._data: dict[str, int | str] = {}
        self._ttl: dict[str, int] = {}
        self.fail = fail

    def _maybe_fail(self) -> None:
        if self.fail:
            raise ConnectionError("Redis unavailable")

    def incr(self, key: str) -> int:
        self._maybe_fail()
        val = int(self._data.get(key, 0)) + 1
        self._data[key] = val
        return val

    def expire(self, key: str, seconds: int) -> None:
        self._maybe_fail()
        self._ttl[key] = seconds

    def ttl(self, key: str) -> int:
        self._maybe_fail()
        return self._ttl.get(key, -2)

    def setex(self, key: str, seconds: int, value: str) -> None:
        self._maybe_fail()
        self._data[key] = value
        self._ttl[key] = seconds

    def delete(self, *keys: str) -> None:
        self._maybe_fail()
        for k in keys:
            self._data.pop(k, None)
            self._ttl.pop(k, None)


def test_blob_store_atomic_write_and_orphan_cleanup(tmp_path: Path) -> None:
    store = LocalBlobStore(tmp_path / "blobs")
    digest, size, path_str = store.write_chunk("file-1", 1, 0, b"ciphertext-bytes")
    assert size == len(b"ciphertext-bytes")
    assert Path(path_str).is_file()
    assert not list((tmp_path / "blobs").rglob(".tmp-*.bin"))

    # Idempotent same payload succeeds
    digest2, _, _ = store.write_chunk("file-1", 1, 0, b"ciphertext-bytes")
    assert digest2 == digest

    # Conflicting payload rejected
    with pytest.raises(VaultConflictError):
        store.write_chunk("file-1", 1, 0, b"different-ciphertext")

    # Seed orphan temp file, orphan version dir, and orphan file dir
    (tmp_path / "blobs" / "file-1" / "v1" / ".tmp-stale.bin").write_bytes(b"partial")
    (tmp_path / "blobs" / "file-1" / "v2").mkdir(parents=True)
    (tmp_path / "blobs" / "orphan-file" / "v1").mkdir(parents=True)

    result = store.cleanup_orphans(valid_file_versions={("file-1", 1)})
    assert result["removed_tmp"] == 1
    assert result["removed_dirs"] == 2
    assert (tmp_path / "blobs" / "file-1" / "v1" / "0.bin").is_file()
    assert not (tmp_path / "blobs" / "file-1" / "v2").exists()
    assert not (tmp_path / "blobs" / "orphan-file").exists()


@pytest.mark.asyncio
async def test_session_scope_post_commit_runs_only_on_commit(tmp_path: Path) -> None:
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'pc.db'}"
    engine, session_factory = create_engine_and_sessionmaker(db_url)
    try:
        await init_schema(engine)
        events: list[str] = []

        # Rollback case: callback must NOT execute
        with pytest.raises(RuntimeError, match="boom"):
            async for session in session_scope(session_factory):
                schedule_post_commit(session, lambda: events.append("deleted-on-rollback"))
                raise RuntimeError("boom")
        assert events == []

        # Commit case: callback MUST execute
        async for session in session_scope(session_factory):
            schedule_post_commit(session, lambda: events.append("deleted-on-commit"))
        assert events == ["deleted-on-commit"]
    finally:
        await engine.dispose()


def test_rate_limiter_redis_fallback_routes_and_login_backoff() -> None:
    fake = _FakeRedis()
    limiter = SlidingWindowRateLimiter(
        limits={
            "auth": (2, 60),
            "telemetry": (1, 60),
            "vault_upload": (1, 60),
        },
        redis_client=fake,
    )

    assert limiter.check(client_ip="203.0.113.5", path="/api/v1/telemetry/client", method="POST") == (True, 0)
    allowed, retry = limiter.check(client_ip="203.0.113.5", path="/api/v1/telemetry/client", method="POST")
    assert not allowed and retry >= 1

    assert limiter.check(client_ip="203.0.113.5", path="/api/v1/files/abc/v/1/chunks/0", method="PUT") == (True, 0)
    allowed, _ = limiter.check(client_ip="203.0.113.5", path="/api/v1/files/abc/v/1/chunks/1", method="PUT")
    assert not allowed

    # Redis outage falls back to in-memory instead of crashing
    fake.fail = True
    assert limiter.check(client_ip="198.51.100.2", path="/api/v1/auth/login", method="POST") == (True, 0)
    assert limiter.check(client_ip="198.51.100.2", path="/api/v1/auth/login", method="POST") == (True, 0)
    allowed, _ = limiter.check(client_ip="198.51.100.2", path="/api/v1/auth/login", method="POST")
    assert not allowed

    # Per-account login exponential backoff
    fake.fail = False
    acct = "alice@example.com"
    for _ in range(LOGIN_FREE_ATTEMPTS):
        limiter.record_login_failure(acct)
    allowed, retry = limiter.check_login_account(acct)
    assert not allowed and retry >= 1
    limiter.clear_login_failures(acct)
    assert limiter.check_login_account(acct) == (True, 0)


def test_resolve_client_ip_trusts_only_trusted_proxies() -> None:
    req_from_proxy = SimpleNamespace(
        client=SimpleNamespace(host="127.0.0.1"),
        headers={"x-forwarded-for": "203.0.113.42, 10.0.0.1"},
    )
    assert resolve_client_ip(req_from_proxy) == "203.0.113.42"  # type: ignore[arg-type]

    req_from_untrusted = SimpleNamespace(
        client=SimpleNamespace(host="198.51.100.9"),
        headers={"x-forwarded-for": "203.0.113.42"},
    )
    assert resolve_client_ip(req_from_untrusted) == "198.51.100.9"  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_benchmark_persistence_across_restarts_and_cache_invalidation_hook(tmp_path: Path) -> None:
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'bench.db'}"
    kek = ServerKEK(b"k" * 32)
    invalidations: list[int] = []

    app1 = create_app(
        database_url=db_url,
        kek=kek,
        cookie_secure=False,
        blob_root=tmp_path / "blobs",
        redis_url="",
    )
    with TestClient(app1) as c1:
        r = c1.post("/api/v1/auth/register", json={"email": "admin@example.com", "password": "StrongPassword!123"})
        assert r.status_code == 201
        async for session in session_scope(app1.state.session_factory):
            res = await session.execute(select(User).where(User.email == "admin@example.com"))
            u = res.scalar_one()
            u.role = "admin"

        login_r = c1.post("/api/v1/auth/login", json={"email": "admin@example.com", "password": "StrongPassword!123"})
        assert login_r.status_code == 200
        token = login_r.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        b_r = c1.post(
            "/api/v1/benchmarks",
            headers=headers,
            json={"algorithms": ["Ed25519"], "iterations": 2, "warmup": 0, "seed": 7},
        )
        assert b_r.status_code == 202
        bench_id = b_r.json()["id"]
        assert b_r.json()["status"] == "completed"

    # Restart simulation: brand new FastAPI app reading the same SQLite DB
    app2 = create_app(
        database_url=db_url,
        kek=kek,
        cookie_secure=False,
        blob_root=tmp_path / "blobs",
        redis_url="",
    )
    with TestClient(app2) as c2:
        login_r = c2.post("/api/v1/auth/login", json={"email": "admin@example.com", "password": "StrongPassword!123"})
        token2 = login_r.json()["access_token"]
        get_r = c2.get(f"/api/v1/benchmarks/{bench_id}", headers={"Authorization": f"Bearer {token2}"})
        assert get_r.status_code == 200
        assert get_r.json()["id"] == bench_id
        assert get_r.json()["status"] == "completed"

    # Cache invalidation callback fires on switch_crypto_mode
    engine, sf = create_engine_and_sessionmaker(db_url)
    try:
        svc = AuthService(kek=kek, telemetry=TelemetryService(sf), on_config_changed=invalidations.append)
        async for session in session_scope(sf):
            cfg = await svc.bootstrap(session)
            admin_res = await session.execute(select(User).where(User.email == "admin@example.com"))
            admin_row = admin_res.scalar_one()
            from app.auth.domain import AuthUser

            await svc.switch_crypto_mode(
                session,
                actor=AuthUser(id=admin_row.id, email=admin_row.email, role="admin"),
                mode="ML-DSA-65",
                min_mode="classical",
                expected_revision=cfg.revision,
            )
        assert len(invalidations) == 1
        assert invalidations[0] == cfg.revision + 1
    finally:
        await engine.dispose()
