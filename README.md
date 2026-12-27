# Lattice — PQC Security & Crypto-Agility Platform

Post-quantum cryptography security, crypto-agility, inventory, and benchmarking platform.

> **Disclaimer:** Portfolio/research system — not externally audited or FIPS 140 certified. The readiness score is a heuristic, not a compliance certification.

## Repository Layout

```text
backend/app/{crypto,auth,vault,scanner,benchmark,telemetry,db}
worker/
cli/pqc_scan/
web/src/{crypto,workers,features,components}
infra/{caddy,docker}
policy/{policy.yaml,baseline-cbom.json,semgrep-pqc.yaml}
tests/{vectors,interop,e2e}
docs/{KEY_FLOW_TRACE.md,DEMO_AND_DEFENSE_GUIDE.md}
```

## Implemented Components (S1–S6)

- **Crypto Core (`backend/app/crypto/`, `web/src/crypto/`):** Config-driven suite registry (`V1`: **HPKE (RFC 9180) with draft X-Wing (`0x647A`)** + `ML-DSA-65`; `C1`: `DHKEM-X25519` HPKE + `Ed25519`), byte-identical RFC 8785 (JCS) canonicalization, startup algorithm capability check (fails closed).
- **Auth (`backend/app/auth/`):** Argon2id password hashing, hot-swappable JWT signing (`RS256` / `Ed25519` / `ML-DSA-65`), strict `kid -> alg` binding, rotating HttpOnly refresh cookies with reuse containment, `min_mode=pqc` JWKS filtering.
- **Zero-Knowledge Vault (`backend/app/vault/`, `web/src/workers/cryptoWorker.ts`):** Browser-only encryption (`1 MiB` AES-256-GCM chunks, separate HKDF subkeys, signed RFC 8785 manifests), Argon2id (`64 MiB`, `t=3`) + 256-bit recovery key wrapping, client-side signer-key pinning on download (`FIX-01`), and **fresh-DEK re-encryption on recipient revocation (`FIX-02`)**.
- **Migration (`web/src/crypto/migration.ts`):** Client-driven `C1 -> V1` re-wrap and full re-encrypt (`version + 1` + purge old version).
- **Scanner & Policy Gate (`backend/app/scanner/`, `cli/pqc_scan/`):** SSRF-guarded TLS 1.3 and JWKS scanners, AST-based Python repo ZIP scanner, CycloneDX 1.7 CBOM diffing, SARIF 2.1.0 export.
- **Lab & Telemetry (`backend/app/benchmark/`, `backend/app/telemetry/`):** Separate browser and server benchmarks, passive non-PII timing telemetry.

## Security Design Rules

- Vault crypto runs exclusively in the browser; server stores ciphertext and public keys only (D1).
- Standard **HPKE (RFC 9180) with draft X-Wing (`0x647A`)** — no custom HKDF concatenation (D2).
- Fail closed on unknown suite, algorithm, context misuse, signer key mismatch, or signature failure (N2).
- Policy dates and suites live in `policy/policy.yaml` (D5).

## Local Quickstart

```powershell
# Backend (Python 3.15 via uv)
uv python install 3.15
uv venv --python 3.15 .venv
uv pip install --python .venv\Scripts\python.exe -e "./backend[dev]"

# Add .venv\Scripts to PATH so subprocess `alembic` calls resolve cleanly on Windows
$env:PATH="$PWD\.venv\Scripts;$env:PATH"
.venv\Scripts\python.exe -m pytest -v tests/vectors tests/e2e

# CBOM policy gate
$env:PYTHONPATH="cli;backend"
.venv\Scripts\python.exe -m pqc_scan --policy policy/policy.yaml --target backend/app --baseline policy/baseline-cbom.json --sarif pqc-results.sarif

# Web frontend
npm ci --prefix web
npm --prefix web run typecheck
npm --prefix web test
npm --prefix web run build
npm --prefix web audit --omit=dev
```

## Reproduced Verification Totals (2026-12-27, Windows)

Environment: Python `3.15.3`, `cryptography==51.0.1`, Node `v24.19.0`, npm `11.17.0`.

- **Backend `pytest` (`tests/vectors tests/e2e`):** **44/44 passed** (`43/43` prior run + `1/1` new `test_smoke_lifecycle.py`; includes published external KAT vectors in `tests/vectors/test_external_kats.py` — RFC 8785, RFC 8032, FIPS 180-4, RFC 7748 — plus round-trip/tamper tests in `test_crypto_core.py`). 1 Starlette `httpx` deprecation warning.
- **`pqc_scan` CBOM policy gate:** **exit 0** (`total_findings: 29`, `new_violations: 0`).
- **Web (`typecheck` / `vitest` / `build` / `audit`):** `tsc --noEmit` **0 errors**, Vitest **17 passed | 2 skipped** (`interop.test.ts` skipped), Vite build **PASS**, `npm audit --omit=dev` **0 vulnerabilities** (`npm ci` noted 3 dev-only advisories).

## Known Honest Limitations

- **Web E2EE trust model:** Browser clients trust the served JavaScript bundle (mitigated with strict CSP, self-hosted fonts, and zero external CDNs).
- **X-Wing status:** X-Wing is an IETF Internet-Draft (`draft-connolly-cfrg-xwing-kem`), used inside RFC 9180 HPKE.
- **TLS leaf certificates:** Hybrid TLS protects key exchange today; leaf X.509 certificates remain classical.
- **Local audit scope:** Docker/Caddy live TLS tests were not run in the local Windows environment (Docker not installed).

## Further Documentation

- [docs/KEY_FLOW_TRACE.md](./docs/KEY_FLOW_TRACE.md) — Upload, download, share, and revoke key trace with exact line refs.
- [docs/DEMO_AND_DEFENSE_GUIDE.md](./docs/DEMO_AND_DEFENSE_GUIDE.md) — 2-minute demo script and interview defense Q&A.
