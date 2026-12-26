# PQC Security & Crypto-Agility Platform

Post-quantum cryptography security, agility, inventory, and benchmarking platform following the Master Blueprint, PRD, TRD, and UI/UX specifications ([PQC.pdf](./PQC.pdf)).

> **Disclaimer:** Portfolio/research system — not externally audited or production-certified. Readiness score is a heuristic, not a compliance certification.

## Repository Layout

```text
backend/app/{crypto,auth,vault,scanner,benchmark,telemetry,db}
worker/
cli/pqc_scan/
web/src/{crypto,workers,features,components}
infra/{caddy,docker}
policy/policy.yaml
tests/{vectors,interop,e2e}
```

## Current Phase: S1 Core

- Provider interfaces (`KEMProvider`, `SignatureProvider`, `HPKEProvider`)
- Config-driven versioned suite registry (`V1`: X-Wing HPKE + ML-DSA-65, `C1`: DHKEM-X25519 HPKE + Ed25519)
- Byte-identical RFC 8785 (JCS) canonicalization (Python + TypeScript)
- Vault envelope primitives (1 MiB AES-256-GCM chunks, nonce/AAD/info/subkeys, manifest signing)
- Startup algorithm capability check (fails closed if a required algorithm is missing)
- Known-answer vector runner & Browser ↔ Python HPKE + ML-DSA interop harness
- Server benchmark engine (isolated worker, warm-up discarded, randomized order, p50/p95/p99, sizes, env metadata)

## Security Design Rules

- Vault crypto runs exclusively in the browser; server stores ciphertext and public keys only (D1).
- Standard RFC 9180 HPKE + X-Wing (`0x647A`) — no custom HKDF concatenation (D2).
- Fail closed on unknown suite, algorithm, context misuse, or signature failure (N2).
- Policy dates and suites live in `policy/policy.yaml` (D5).
