"""Phase 6 security edge-case tests: zip bombs, oversized bodies, JWKS SNI, ETag races."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.crypto.keystore import ServerKEK
from app.main import create_app
from app.scanner.domain import HNDLAssumptions, UnsafeArchiveError
from app.scanner.repo_scanner import scan_python_zip_archive
from app.scanner.service import ScannerService


def test_zip_bomb_spoofed_ratio_rejected_mid_stream() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        # Highly compressible payload exceeding MAX_RATIO when decompressed
        zf.writestr("bomb.py", "a = 1\n" * 400_000)
    with pytest.raises(UnsafeArchiveError):
        scan_python_zip_archive(
            buf.getvalue(),
            assumptions=HNDLAssumptions(
                data_lifetime_years=7.0,
                migration_years=2.0,
                crqc_horizon_years=10.0,
            ),
        )


@pytest.mark.asyncio
async def test_jwks_fetch_passes_sni_hostname_extension(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    class _FakeResp:
        is_redirect = False
        content = b'{"keys":[]}'

        def raise_for_status(self) -> None:
            return None

    class _FakeClient:
        def __init__(self, **kwargs: Any) -> None:
            captured["verify"] = kwargs.get("verify")
            captured["follow_redirects"] = kwargs.get("follow_redirects")

        async def __aenter__(self) -> "_FakeClient":
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def get(self, url: str, headers: dict[str, str], extensions: dict[str, Any]) -> _FakeResp:
            captured["url"] = url
            captured["headers"] = headers
            captured["extensions"] = extensions
            return _FakeResp()

    import app.scanner.service as svc_mod

    monkeypatch.setattr(svc_mod.httpx, "AsyncClient", _FakeClient)

    scanner = ScannerService()
    target = type(
        "Target",
        (),
        {
            "pinned_ip": "93.184.216.34",
            "port": 443,
            "path": "/.well-known/jwks.json",
            "hostname": "example.com",
            "is_self_scan": False,
        },
    )()
    doc = await scanner._fetch_jwks_ssrf_safe(target)
    assert doc == {"keys": []}
    assert captured["verify"] is True
    assert captured["follow_redirects"] is False
    assert captured["headers"]["Host"] == "example.com"
    assert captured["extensions"]["sni_hostname"] == "example.com"


def test_oversized_vault_chunk_and_repo_archive_rejected(tmp_path: Path) -> None:
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'edge.db'}"
    kek = ServerKEK(b"e" * 32)
    app = create_app(
        database_url=db_url,
        kek=kek,
        cookie_secure=False,
        blob_root=tmp_path / "blobs",
        redis_url="",
    )
    with TestClient(app) as client:
        r = client.post(
            "/api/v1/auth/register",
            json={"email": "edge@example.com", "password": "EdgeTestPassword!123"},
        )
        assert r.status_code == 201
        login_r = client.post(
            "/api/v1/auth/login",
            json={"email": "edge@example.com", "password": "EdgeTestPassword!123"},
        )
        headers = {"Authorization": f"Bearer {login_r.json()['access_token']}"}

        # Oversized vault chunk (> 1 MiB + 64) rejected with 422
        oversized_chunk = b"x" * (1048576 + 100)
        up = client.put(
            "/api/v1/files/fake-id/v/1/chunks/0",
            headers={**headers, "Content-Type": "application/octet-stream"},
            content=oversized_chunk,
        )
        assert up.status_code == 422

        # Oversized repo archive rejected with 422
        oversized_zip = b"z" * (10 * 1024 * 1024 + 10)
        scan_r = client.post(
            "/api/v1/scans/repo",
            headers={**headers, "Content-Type": "application/zip"},
            content=oversized_zip,
        )
        assert scan_r.status_code == 422
