"""S6 tests: pqc-scan CBOM policy gate (exit 0/1/2, baseline diff, SARIF 2.1.0), benchmarks, client telemetry."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

_CLI_DIR = Path(__file__).resolve().parents[2] / "cli"
if str(_CLI_DIR) not in sys.path:
    sys.path.insert(0, str(_CLI_DIR))

from pqc_scan.gate import run_policy_gate

from app.auth.service import AuthService
from app.crypto.keystore import ServerKEK
from app.crypto.registry import default_policy_path
from app.db.session import session_scope
from app.main import create_app


def test_pqc_scan_policy_gate_diff_sarif_and_exit_codes(tmp_path: Path) -> None:
    policy = default_policy_path()
    repo = tmp_path / "sample_repo"
    repo.mkdir()
    (repo / "legacy.py").write_text("import hashlib\nhashlib.sha1(b'abc')\n", encoding="utf-8")

    # 1. No baseline -> SHA-1 triggers exit code 1 + valid SARIF 2.1.0 + CBOM 1.7
    baseline_cbom = tmp_path / "baseline.json"
    sarif_out = tmp_path / "out.sarif"
    code1, rep1 = run_policy_gate(
        policy_path=policy,
        target_path=repo,
        sarif_out=sarif_out,
        cbom_out=baseline_cbom,
    )
    assert code1 == 1
    assert rep1["new_violations"] == 1
    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 1

    # 2. Same repo with baseline -> exit code 0 (zero NEW violations)
    code0, rep0 = run_policy_gate(
        policy_path=policy,
        target_path=repo,
        baseline_path=baseline_cbom,
    )
    assert code0 == 0
    assert rep0["new_violations"] == 0

    # 3. Adding a new quantum-vulnerable asset fails again (exit 1, only 1 NEW violation)
    (repo / "new_vuln.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
        encoding="utf-8",
    )
    code_new, rep_new = run_policy_gate(
        policy_path=policy,
        target_path=repo,
        baseline_path=baseline_cbom,
    )
    assert code_new == 1
    assert rep_new["new_violations"] == 1

    # 4. Missing target -> exit code 2 (scan error)
    code2, _rep2 = run_policy_gate(policy_path=policy, target_path=tmp_path / "missing")
    assert code2 == 2


@pytest_asyncio.fixture
async def s6_env(tmp_path: Path):
    app = create_app(
        database_url=f"sqlite+aiosqlite:///{tmp_path / 's6.db'}",
        kek=ServerKEK(os.urandom(32)),
        allowed_origins=["https://localhost:8443"],
        cookie_secure=False,
        blob_root=tmp_path / "blobs",
    )
    async with app.router.lifespan_context(app):
        auth_svc: AuthService = app.state.auth_service
        async for session in session_scope(app.state.session_factory):
            await auth_svc.register(session, email="admin@s6.test", password="AdminStrongPassword!123", role="admin")
            await auth_svc.register(session, email="user@s6.test", password="UserStrongPassword!123", role="user")
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="https://localhost:8443") as client:
            yield client


@pytest.mark.asyncio
async def test_s6_benchmark_api_and_separate_client_telemetry(s6_env: AsyncClient) -> None:
    admin_tok = (await s6_env.post("/api/v1/auth/login", json={"email": "admin@s6.test", "password": "AdminStrongPassword!123"})).json()["access_token"]
    user_tok = (await s6_env.post("/api/v1/auth/login", json={"email": "user@s6.test", "password": "UserStrongPassword!123"})).json()["access_token"]
    ah = {"Authorization": f"Bearer {admin_tok}"}
    uh = {"Authorization": f"Bearer {user_tok}"}

    # Non-admin forbidden from triggering server benchmarks
    assert (await s6_env.post("/api/v1/benchmarks", headers=uh, json={"algorithms": ["Ed25519"], "iterations": 5})).status_code == 403

    # Admin triggers server benchmark and reads report
    b_res = await s6_env.post(
        "/api/v1/benchmarks",
        headers=ah,
        json={"algorithms": ["Ed25519", "ML-DSA-65"], "iterations": 5, "warmup": 1},
    )
    assert b_res.status_code == 202, b_res.text
    b_data = b_res.json()
    assert b_data["source"] == "server"
    assert "environment" in b_data
    fetched = await s6_env.get(f"/api/v1/benchmarks/{b_data['id']}", headers=uh)
    assert fetched.status_code == 200

    # Browser client telemetry tagged strictly source='client'
    c_res = await s6_env.post(
        "/api/v1/telemetry/client",
        headers=uh,
        json={"samples": [{"op": "file_encrypt", "alg": "X-Wing+AES-256-GCM", "suite": "V1", "duration_ns": 51_000_000, "bytes_in": 10_485_760, "bytes_out": 10_485_920}]},
    )
    assert c_res.status_code == 202
    assert c_res.json()["source"] == "client"

    aggs = (await s6_env.get("/api/v1/telemetry", headers=uh)).json()["aggregates"]
    sources = {a["source"] for a in aggs}
    assert "server" in sources
    assert "bench" in sources
    assert "client" in sources
