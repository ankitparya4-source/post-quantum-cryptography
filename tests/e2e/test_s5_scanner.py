"""S5 Scanner tests: SSRF block matrix, hostile archives, JWKS, HNDL, CBOM 1.7, P/R corpus."""

from __future__ import annotations

import base64
import io
import os
import zipfile
from pathlib import Path

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.crypto.keystore import ServerKEK
from app.main import create_app
from app.scanner.cbom import validate_cbom_1_7
from app.scanner.domain import HNDLAssumptions, SSRFBlockedError, UnsafeArchiveError, compute_readiness_score
from app.scanner.jwks_scanner import analyze_jwks_document
from app.scanner.repo_scanner import scan_python_source, scan_python_zip_archive
from app.scanner.ssrf import validate_scan_target
from tests.e2e.test_s3_vault import _register_and_login


def _make_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


@pytest.mark.parametrize(
    "bad_target",
    [
        "https://127.0.0.1:443/.well-known/jwks.json",
        "https://[::1]:443/.well-known/jwks.json",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1:443/",
        "https://192.168.1.10:443/",
        "https://172.16.0.5:443/",
        "http://example.com:443/",
        "file:///etc/passwd",
        "https://example.com:8080/",
        "https://example.com:22/",
        "https://localhost:443/",
        "https://user:pass@example.com:443/",
    ],
)
def test_ssrf_block_matrix(bad_target: str) -> None:
    with pytest.raises(SSRFBlockedError):
        validate_scan_target(bad_target, resolver=lambda _h, _p: ["93.184.216.34"])


def test_ssrf_dns_rebinding_private_ip_blocked_and_self_scan_allowed() -> None:
    with pytest.raises(SSRFBlockedError):
        validate_scan_target("https://evil.example:443/", resolver=lambda _h, _p: ["93.184.216.34", "10.0.0.1"])

    ok_pub = validate_scan_target("https://example.com:443/", resolver=lambda _h, _p: ["93.184.216.34"])
    assert ok_pub.pinned_ip == "93.184.216.34"

    ok_hybrid = validate_scan_target("https://localhost:8443/")
    assert ok_hybrid.is_self_scan is True
    assert ok_hybrid.port == 8443

    ok_class = validate_scan_target("localhost:8444")
    assert ok_class.is_self_scan is True
    assert ok_class.port == 8444


def test_hostile_archives_rejected() -> None:
    traversal = _make_zip({"../../evil.py": b"import os\n"})
    with pytest.raises(UnsafeArchiveError):
        scan_python_zip_archive(traversal)

    bomb = _make_zip({"huge.py": b"A" * 200_000})  # compresses > 50x ratio
    with pytest.raises(UnsafeArchiveError):
        scan_python_zip_archive(bomb)


def test_jwks_scanner_classifies_all_modes_and_weak_rsa() -> None:
    rsa_1024_n = base64.urlsafe_b64encode((1 << 1023).to_bytes(128, "big")).rstrip(b"=").decode()
    rsa_2048_n = base64.urlsafe_b64encode((1 << 2047).to_bytes(256, "big")).rstrip(b"=").decode()
    jwks = {
        "keys": [
            {"kty": "RSA", "alg": "RS256", "kid": "weak-1", "n": rsa_1024_n, "e": "AQAB"},
            {"kty": "RSA", "alg": "RS256", "kid": "rsa-2", "n": rsa_2048_n, "e": "AQAB"},
            {"kty": "OKP", "crv": "Ed25519", "alg": "Ed25519", "kid": "ed-3", "x": "AAAA"},
            {"kty": "AKP", "alg": "ML-DSA-65", "kid": "pq-4", "pub": "AAAA"},
            {"kty": "CUSTOM", "kid": "unk-5"},
        ]
    }
    findings = analyze_jwks_document(jwks)
    by_kid = {f.location.split("kid=")[1]: f for f in findings}
    assert by_kid["weak-1"].cls == "classically_weak"
    assert by_kid["rsa-2"].cls == "quantum_vulnerable"
    assert by_kid["ed-3"].cls == "quantum_vulnerable"
    assert by_kid["pq-4"].cls == "pqc"
    assert by_kid["unk-5"].cls == "unknown"


def test_labeled_python_corpus_precision_recall_and_hndl() -> None:
    corpus = """
import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, ec, x25519, ed25519, mlkem, mldsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

hashlib.md5(b"x")
hashlib.sha1(b"x")
hashlib.sha256(b"x")
rsa.generate_private_key(public_exponent=65537, key_size=1024)
rsa.generate_private_key(public_exponent=65537, key_size=2048)
ec.generate_private_key(None)
x25519.X25519PrivateKey.generate()
ed25519.Ed25519PrivateKey.generate()
mlkem.MLKEM768PrivateKey.generate()
mldsa.MLDSA65PrivateKey.generate()
AESGCM(b"0" * 32)
"""
    expected = {
        "MD5": "classically_weak",
        "SHA-1": "classically_weak",
        "SHA-256": "symmetric_ok",
        "RSA-1024": "classically_weak",
        "RSA-2048": "quantum_vulnerable",
        "ECDSA/ECDH": "quantum_vulnerable",
        "X25519": "quantum_vulnerable",
        "Ed25519": "quantum_vulnerable",
        "ML-KEM": "pqc",
        "ML-DSA": "pqc",
        "AES-GCM": "symmetric_ok",
    }
    assumptions = HNDLAssumptions(data_lifetime_years=8, migration_years=3, crqc_horizon_years=10)
    findings = scan_python_source(corpus, "corpus.py", assumptions=assumptions)

    tp = sum(1 for f in findings if expected.get(f.algorithm) == f.cls)
    precision = tp / len(findings)
    recall = tp / len(expected)
    assert precision >= 0.90, f"Precision {precision:.2f} < 0.90"
    assert recall >= 0.85, f"Recall {recall:.2f} < 0.85"

    # HNDL MUST flag classical key establishment (RSA-2048, X25519) and NEVER signatures (Ed25519)
    by_alg = {f.algorithm: f for f in findings}
    assert by_alg["X25519"].hndl is True
    assert by_alg["RSA-2048"].hndl is True
    assert by_alg["Ed25519"].hndl is False
    assert by_alg["ML-KEM"].hndl is False

    # Empty asset list -> no readiness score (TRD §5)
    assert compute_readiness_score([]) is None


@pytest_asyncio.fixture
async def s5_env(tmp_path: Path):
    db_file = tmp_path / "s5_scan.db"
    app = create_app(
        database_url=f"sqlite+aiosqlite:///{db_file}",
        kek=ServerKEK(os.urandom(32)),
        allowed_origins=["https://localhost:8443"],
        cookie_secure=False,
        blob_root=tmp_path / "blobs",
    )
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="https://localhost:8443") as client:
            yield client


@pytest.mark.asyncio
async def test_s5_api_repo_scan_cbom_and_bola(s5_env: AsyncClient) -> None:
    _alice_id, alice_tok = await _register_and_login(s5_env, "alice@s5.test", "AliceStrongPass!1")
    _bob_id, bob_tok = await _register_and_login(s5_env, "bob@s5.test", "BobStrongPass!123")
    ah = {"Authorization": f"Bearer {alice_tok}"}
    bh = {"Authorization": f"Bearer {bob_tok}"}

    # Missing authorization attestation blocked
    no_auth = await s5_env.post("/api/v1/scans", headers=ah, json={"type": "tls", "target": "example.com:443", "authorized": False})
    assert no_auth.status_code == 400

    # SSRF target blocked via API
    ssrf_api = await s5_env.post("/api/v1/scans", headers=ah, json={"type": "jwks", "target": "https://169.254.169.254/latest/meta-data/", "authorized": True})
    assert ssrf_api.status_code == 400

    # Valid Python repo ZIP scan -> CycloneDX 1.7 CBOM + readiness score
    archive = _make_zip(
        {
            "app/crypto_demo.py": (
                b"import hashlib\n"
                b"from cryptography.hazmat.primitives.asymmetric import rsa\n"
                b"hashlib.sha1(b'x')\n"
                b"rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
            )
        }
    )
    res = await s5_env.post(
        "/api/v1/scans/repo?target=demo.zip&data_lifetime_y=8&migration_y=3&crqc_horizon_y=10",
        headers=ah,
        content=archive,
    )
    assert res.status_code == 202, res.text
    data = res.json()
    scan_id = data["job_id"]
    assert data["summary"]["counts"]["classically_weak"] == 1
    assert data["summary"]["counts"]["quantum_vulnerable"] == 1
    assert data["summary"]["readiness_score"] == 0.0

    # CBOM 1.7 valid download
    cbom_res = await s5_env.get(f"/api/v1/scans/{scan_id}/cbom", headers=ah)
    assert cbom_res.status_code == 200
    assert validate_cbom_1_7(cbom_res.json()) == []

    # BOLA check: Bob cannot read Alice's scan or CBOM
    assert (await s5_env.get(f"/api/v1/scans/{scan_id}", headers=bh)).status_code == 403
    assert (await s5_env.get(f"/api/v1/scans/{scan_id}/cbom", headers=bh)).status_code == 403
