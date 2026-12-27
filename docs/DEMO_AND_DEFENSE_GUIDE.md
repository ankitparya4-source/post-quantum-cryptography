# Lattice — 2-Minute Demo Script & Interview Defense Guide

Updated: 2026-12-27 (post-audit Defensible Cut)

---

## 1. 2-Minute Demo Script

| Time | What to Show | What to Say |
| :--- | :--- | :--- |
| `0:00–0:20` | Landing / Overview | "Lattice is a post-quantum cryptography and crypto-agility platform. Teams need to find vulnerable crypto, swap algorithms without rewriting app logic, and measure the real cost — especially wire size." |
| `0:20–0:55` | Vault upload & download | "All encryption runs in a browser Web Worker using **HPKE (RFC 9180) with draft X-Wing** and **ML-DSA-65**. The server only stores ciphertext and public keys. On download, the client verifies the signer key against local identity or a pinned fingerprint before decrypting." |
| `0:55–1:25` | Revoke & `C1 -> V1` migration | "Revoking a recipient doesn't just drop them from a list — it generates a brand-new DEK, re-encrypts into `v+1`, commits, and purges the old server version. We also support full `C1 -> V1` migration with honest warnings about already-harvested data." |
| `1:25–1:50` | Scanner & `pqc_scan` CI gate | "Our scanner checks TLS hybrid groups, JWKS keys, and Python ASTs without executing scanned code, outputs CycloneDX 1.7 CBOM + SARIF, and fails CI on new quantum-vulnerable violations." |
| `1:50–2:00` | Honest close | "It's a portfolio/research platform, not FIPS-certified. The biggest trade-off isn't latency — it's wire size (`ML-DSA-65` JWTs are over 10× larger than `Ed25519`)." |

---

## 2. Without-Notes Interview Q&A

### Why hybrid (`X-Wing` = `X25519` + `ML-KEM-768`), and why call it "draft"?
- Defense in depth: `ML-KEM` is newer math than `X25519`. With `X-Wing`, an attacker must break **both** classical and lattice assumptions.
- Honesty matters: HPKE (`RFC 9180`) is a published RFC, while X-Wing (`draft-connolly-cfrg-xwing-kem`) is still an Internet-Draft. Saying *"HPKE (RFC 9180) with draft X-Wing"* is exact.

### What can vs. cannot a compromised server do?
- **Cannot (assuming honest JS):** read file plaintext or filenames, unwrap a DEK, or recover private keys without breaking Argon2id (`64 MiB`) or a 256-bit recovery code.
- **Can:** serve malicious JavaScript (standard web-E2EE limit, mitigated by strict CSP and zero external CDNs), deny service, delete blobs, or replay an older signed revision.

### Tell me about a real bug you caught and fixed.
- **Refresh-token reuse rollback:** Detecting a stolen/reused refresh cookie initially raised `401` inside the request DB transaction — rolling back the family revocation! Fixed by committing containment *before* raising `401`.
- **Audit follow-ups we also fixed:**
  - `FIX-01`: `handleDownload` previously trusted server-supplied `owner_sig_pk_b64` directly; now verified via `verifySignerKeyBinding`.
  - `FIX-02`: `handleRevokeRecipient` previously used `rewrap` (reusing the DEK); now re-encrypts with a fresh DEK into `v+1` and purges the old version.
  - `FIX-03`: Supplemented round-trip self-tests with published external KAT vectors (`RFC 8785`, `RFC 8032`, `FIPS 180-4`, `RFC 7748`).

---

## 3. Honest AI-Usage Framing

> "I used AI coding assistants to accelerate scaffolding and boilerplate, then ran a structured audit of the design and claims. That audit caught real gaps — unpinned signer keys on download, DEK reuse on revocation, self-generated test vectors, and a Windows `import resource` crash. I verified every claim against the live code, cut low-ROI scope so the project stays defensible, and reproduced the test suite locally before quoting any numbers."

---

## 4. Optional Playwright Browser E2E Checklist (when Docker/Caddy is up)

1. Register & login via `https://localhost:8443`.
2. Generate `V1` vault key and verify recovery code prompt.
3. Upload a file, refresh page (confirm silent session restore), download & verify intact plaintext.
4. Share with a second user, confirm recipient fingerprint pin.
5. Revoke second user, confirm `v2` created and second user receives `403`.
6. Run self-scan on `:8443` (hybrid) vs `:8444` (classical).
