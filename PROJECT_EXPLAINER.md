# Lattice — PQC Security & Crypto-Agility Platform
## Complete Plain-English Project Explainer & Presentation Guide

> **Disclaimer:** Portfolio/research system — not externally audited or FIPS 140 certified. The readiness score is a risk heuristic, not a legal compliance certification.

---

## The 30-Second Elevator Pitch

> **Lattice** is a **Post-Quantum Cryptography (PQC) Security & Crypto-Agility Platform**. It solves three problems teams face before quantum computers break today's public-key encryption: **finding** where vulnerable crypto lives, **swapping** algorithms safely without rewriting app logic, and **measuring** the real performance and size cost of doing so — across authentication tokens, encrypted file storage, TLS transport, and source code.

---

## Part 1: The Big Picture (Why Should Anyone Care?)

### What is cryptography in one sentence?
It's the **digital locks and wax seals** of the internet:
- **Encryption (locks)** keeps secrets private so only the right person can read them.
- **Signatures (wax seals)** prove *who* sent something and that *nobody changed a single word* along the way.

### What is the quantum problem?
Almost every lock protecting banking, messaging, logins, and websites today uses math problems (like `RSA` and `Elliptic Curves`) that are **super hard for normal computers** — they'd take millions of years to crack.

A powerful future **quantum computer** runs a famous shortcut algorithm (called **Shor's algorithm**) that solves those exact math problems dramatically faster. It's like someone inventing a **master skeleton key** that opens every traditional padlock on Earth.

### Why does this matter *today* if big quantum computers aren't here yet?
Because of a sneaky attack called **"Harvest Now, Decrypt Later" (HNDL)**:
- Picture a thief who steals your locked diary *today*. They can't read it yet, so they toss it in a closet.
- Years from now, they get a skeleton key and read *everything* — medical records, passports, company secrets, private contracts.
- If a secret needs to stay private for **10 years**, and upgrading your software takes **2 years**, you're **already late** if quantum computers arrive within 12 years.

### Who set the deadline?
In **October 2026**, the US standards body (**NIST**, publication **IR 8547**) finalized the timeline:
- **After 2030:** Stop relying on old quantum-vulnerable public-key locks (deprecated).
- **After 2035:** They are completely disallowed.

### So what is "Crypto-Agility"?
Imagine your house has doors where the locks are **welded shut into the wood** — changing locks means tearing down the door.
Now imagine doors with **snap-in lock slots** — you twist out the old lock and snap in a new one without touching the door.

**That's crypto-agility.** Our project (**Lattice**) is a working platform that proves how to build software with snap-in quantum-safe locks across **every layer** of a real web app.

---

## Part 2: Plain-English Dictionary of Our Algorithms & Terms

| Name in our app | Everyday analogy | Why it's there |
|---|---|---|
| **`AES-256-GCM`** | A titanium safe box | Encrypts your actual file contents. Quantum computers are *not* good at breaking it (symmetric math, not Shor's algorithm). It also has a built-in **tamper alarm** (if 1 bit flips, it refuses to open). |
| **`SHA-256`** | A digital fingerprint | Turns any file or key into a unique 64-character code. Change one comma, and the entire fingerprint changes completely. |
| **`Argon2id`** | A deliberately slow, heavy combination lock | Turns a human's passphrase into a strong secret key, using lots of memory (`64 MiB`) so hackers can't guess millions of passwords per second. |
| **`X25519` / `Ed25519` / `RSA-2048`** | Old classic padlocks & wax seals (**Suite `C1`**) | What the internet uses today. Fast and tiny — **but vulnerable to quantum computers.** Kept as our "before" baseline so you can *watch* our app upgrade off them. |
| **`ML-KEM-768` / `ML-DSA-65`** | New quantum-safe locks & wax seals (**NIST FIPS 203 & 204**) | Built on **lattice math** (a totally different problem quantum computers can't shortcut easily). Bigger than old keys/signatures, which is why measuring size & speed matters. |
| **`X-Wing`** | **Double-lock (Hybrid!)** | Combines **one classic lock (`X25519`) + one quantum-safe lock (`ML-KEM-768`)** together. If the new math ever has a flaw, the old lock still protects you; if quantum computers arrive, the new lock protects you. |
| **`HPKE` (RFC 9180)** | The standardized shipping envelope | Instead of inventing custom DIY crypto glue (where bugs love to hide), we use an official standard to wrap each file's secret key inside an `X-Wing` or `X25519` envelope. |
| **`JWT` + `JWKS`** | A VIP wristband + the public stamp book | When you log in, the server gives you a signed wristband (**JWT**) so you don't re-type your password on every click. Anyone can verify it using the server's public stamp book (**`/.well-known/jwks.json`**). |
| **`TLS 1.3`** | The armored tunnel between browser and server | Keeps data private *while it travels over the network*. |
| **`CBOM` (CycloneDX 1.7)** | An ingredient label for your app's locks | Lists every lock, hash, key, and certificate inside your system and flags which ones are safe vs. risky. |
| **`SSRF` protection** | A bouncer checking the address before knocking | Stops attackers from tricking our scanner into probing internal/private servers or cloud secret metadata. |
| **`Web Worker`** | A separate kitchen prep table | Runs heavy crypto math in the background so the web page never freezes while encrypting files or generating keys. |
| **`Alembic`** | Version control for database tables | Creates, upgrades, and cleanly rolls back all 14 database tables reproducibly. |

### Our Two Vault Suites
- **`C1` = Classical (old world):** `DHKEM-X25519` lock + `Ed25519` wax seal. Included to prove upgrading old stored files works end-to-end.
- **`V1` = Vault v1 (default, new world):** `X-Wing` double-lock (`0x647A`) + `ML-DSA-65` quantum-safe wax seal.

---

## Part 3: Walking Through the 4 Pillars Like a Story

### Pillar 1: Auth — "The Hot-Swappable VIP Wristband"
**How normal apps work:** They pick one wristband stamp (usually `RS256`, which uses old RSA math) and hardcode it everywhere.

**How our app works:**
1. You create an account. Your login password is hashed with **Argon2id** (never stored in plain text).
2. When you log in, you get two things:
   - A **short-lived VIP wristband (access token, 10 minutes)** kept *only in RAM/memory* — never saved in browser `localStorage`, so malicious scripts can't easily steal it.
   - A **secret rotating refresh cookie** (`HttpOnly; Secure; SameSite=Strict`). Refreshing the browser silently trades the cookie for a fresh wristband — and if a thief steals and reuses an *old* cookie, our app detects it and **revokes the entire session family immediately** (committed *before* returning `401` so containment isn't rolled back!).
3. **Crypto-agility in action:** An admin clicks a button in **Policy** to switch the entire platform live from **`RS256` → `Ed25519` → `ML-DSA-65` (quantum-safe!)**.
   - **Zero code changes. Zero route changes. Zero downtime.**
   - Old wristbands still work briefly during a 10-minute grace window — *unless* the admin enables **`min_mode = pqc`**, which **immediately rejects classical wristbands** and removes classical keys from `/.well-known/jwks.json`.
   - **Strict `kid → alg` binding:** Every wristband has a Key ID (`kid`). The server looks up that ID in its own key table to pick the verifier — it **never trusts** the token header's `alg` claim (blocks algorithm-confusion attacks).
   - **Real-world engineering catch:** A classical `Ed25519` JWT is **`437 bytes`**. A quantum-safe `ML-DSA-65` JWT is **`4,765 bytes` (over 10× larger!)** — which breaks web servers with small header buffers. We tuned **Caddy** (`read_buffer 65536`) and **Uvicorn** (`--h11-max-incomplete-event-size 65536`) and verified a real `4,765 B` token passing through HTTPS `:8443`.

---

### Pillar 2: Vault — "The Storage Locker Even the Bank Can't Peek Inside"
**How normal cloud storage works:** You upload a file; the server encrypts it *with its own keys*. If the server is hacked, your file is readable.

**How our Vault works (End-to-End Encrypted / Zero-Knowledge):**
Imagine locking your document inside a titanium box **in your own living room**, then mailing the locked box to a storage warehouse. The warehouse **never sees the key, never sees the file, and doesn't even know the filename.**

**Upload step-by-step:**
1. Heavy math runs inside a browser **Web Worker** so the UI stays smooth.
2. Generates a fresh random 256-bit key (**DEK**) just for *that file version*.
3. Derives two separate HKDF-SHA256 subkeys: one for **file chunks**, one for **metadata** (filename + MIME type are encrypted too!).
4. Splits the file into **1 MiB chunks**, encrypting each with `AES-256-GCM` using nonce = `11-byte BE counter || 1-byte final flag` and `AAD = JCS {suite, file_id, version}` so chunks cannot be reordered or truncated.
5. Wraps the DEK in a standard **RFC 9180 HPKE** envelope (`X-Wing` or `X25519`) for the owner and every recipient.
6. Builds a canonical **RFC 8785 (JCS) manifest** (chunk SHA-256 hashes, encrypted metadata, wrapped DEKs) and signs it (`ML-DSA-65` with FIPS 204 context `pqc-vault/manifest/v1`, or `Ed25519` with message prefix).
7. Uploads only the ciphertext chunks, manifest, and signature.

**Download step-by-step:**
Your browser **verifies the manifest signature FIRST**, checks every chunk's SHA-256 hash, opens the HPKE wrap, and authenticates **every single chunk** (including the final-chunk flag). If **one bit** is wrong, tampered, reordered, or missing, it **aborts with zero partial output saved.**

**Key protection & recovery:**
- Private keys are locked with a **separate vault passphrase** (Argon2id `64 MiB`, `t=3`) *and* a second copy is locked with a random **256-bit offline recovery code**.
- `GET /api/v1/keys/me` returns your *encrypted* bundle only to you (for unlock, recovery, and migration).
- `GET /api/v1/keys/{user_id}` and `GET /api/v1/keys/fpr/{fpr}` return **public keys only** — never private or recovery blobs.

**Sharing, pinning & revocation:**
- First-use **recipient fingerprint pinning** blocks sharing if a recipient's key suddenly changes until you confirm manually.
- Adding a new recipient preserves all existing recipients; clicking **Revoke** removes just that recipient via a new signed revision (`If-Match` ETag locking).
- Honest UI disclaimer: revoking blocks future server access, but previously downloaded copies stay exposed.

**Suite Migration (`C1 → V1`):**
- **Re-wrap (fast):** Same DEK & chunks; new `X-Wing` wrap + `ML-DSA-65` signature; explicitly tracks `content_suite: "C1"` so AAD stays valid and honestly warns that already-harvested chunks aren't protected.
- **Full Re-encrypt (stronger):** Decrypts client-side, invents a **brand-new DEK**, re-encrypts every chunk & metadata into **`version + 1`**, verifies commit, then **purges old `version 1`**. (Old captured copies still remain exposed — math can't rewrite the past.)

---

### Pillar 3: Scanner & Policy Gate — "The Building Inspector for Your Crypto"
You can't fix old locks if you don't know where they're hiding. Our scanner checks **three places**:

1. **Websites / Transport (`TLS 1.3`):** Probes 6 groups individually — 3 modern hybrids (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) and 3 classical (`X25519`, `P-256`, `P-384`).
   - We run **two live Caddy listeners**: **`:8443`** (hybrid `X25519MLKEM768` + `X25519` fallback) and **`:8444`** (classical `X25519` only, static demo JSON with zero user data).
   - Our scanner clearly tells them apart **and** reports separately that leaf X.509 certificates remain classical today.
2. **Login Token Endpoints (`JWKS`):** Parses `/.well-known/jwks.json` to classify weak (`RSA-1024`), quantum-vulnerable (`RSA-2048+`, `EC`, `Ed25519`), post-quantum (`ML-DSA-65` / `kty: AKP`), and `unknown` keys.
3. **Python Source Code (`ZIP` upload or CLI):** Uses Python's **AST** grammar parser (**never executes scanned code!**) to detect `MD5`, `SHA-1`, `RSA-1024`, `RSA-2048+`, `ECDSA/ECDH`, `X25519`, `Ed25519`, `DSA`, `ML-KEM`, `ML-DSA`, `X-Wing`, `AES-GCM`, and `SHA-2`. Rejects path traversal (`../../evil.py`), symlinks, and zip bombs (`>50×` compression ratio).

**SSRF defense:**
Strictly `https`-only, port allowlist (`443`/`8443`/`8444`), explicit self-scan allowlist (`localhost:8443/8444`, `caddy:8443/8444`), single-resolution DNS pinning, blocks loopback, RFC 1918 private IPs, `169.254.169.254` cloud metadata, credentials, and redirects.

**Outputs & Developer Workflow:**
- **CycloneDX 1.7 CBOM** JSON download (structurally validated).
- **Readiness score (0–100):** `100 × (1 − Σ weight(vuln or weak) / Σ weight(classified))` (`high=5, medium=3, low=1`; returns no score if 0 classified assets).
- **HNDL priority flag:** `data_lifetime + migration_years > crqc_horizon_years` (applies **only** to key establishment, never signatures!).
- **`pqc-scan` CLI & GitHub Action (`.github/workflows/pqc-gate.yml`):** Compares against a baseline CBOM, writes **SARIF 2.1.0**, and exits **`0`** (pass), **`1`** (new violation), or **`2`** (scan error).

---

### Pillar 4: Lab & Telemetry — "The Honest Speedometer"
Instead of guessing whether post-quantum crypto is "too slow," our Lab measures it:
- Warm-up discarded, randomized task order, fixed payloads, records exact CPU/OS/Python/cryptography/OpenSSL versions.
- Keeps **Browser** (Web Worker) and **Server** (OpenSSL 4.1.1 / Python 3.15) charts and CSV exports **strictly separate**.
- Passive telemetry records only timings and byte counts (`server`, `bench`, `client`) — **zero PII, emails, filenames, passwords, or tokens.**

**Real Measured Insights from This Machine:**
- **JWT verify p95 (target `< 5 ms`):**
  - `RS256` (`687 B`): **`0.17 ms`**
  - `Ed25519` (`437 B`): **`0.28 ms`**
  - `ML-DSA-65` (`4,765 B`): **`0.24 ms`**
- **10 MB `V1` encrypt + sign in browser (target `< 2,000 ms`):** **`~58 ms`**
- **The real tradeoff isn't speed — it's wire size:**
  - KEM public key: `32 B` (`X25519`) → **`1,216 B`** (`X-Wing`, **38×**)
  - Wrapped DEK per recipient: `80 B` → **`1,168 B`** (**14.6×**)
  - Signature: `64 B` (`Ed25519`) → **`3,309 B`** (`ML-DSA-65`, **51.7×**)
  - Signing public key: `32 B` → **`1,952 B`** (**61×**)

---

## Part 4: What Has Been Done Till Now (Verified Inventory)

- **Backend & Database:** `Python 3.15.3`, `cryptography==51.0.1` (`OpenSSL 3.5.10 / 4.1.1`), FastAPI, Pydantic v2, SQLAlchemy 2.x async, Alembic (all 14 TRD §4 tables verified `upgrade head / downgrade base / upgrade head`), `WS /ws/events` (first-message JWT auth), sliding-window rate limiter (`429 problem+json`), and idempotent RQ worker tasks.
- **Browser & UI (`Lattice`):** React, Vite, TypeScript, Tailwind, Recharts, Web Workers, pure black/crimson (`#C81B1C`) sharp `0px` design, self-hosted `Space Grotesk` & `JetBrains Mono` (zero external CDNs), React Bits–inspired `DecryptedText`, `SpotlightCard`, `Noise`, `ShinyText`, and `Magnet` primitives, silent session refresh, `Generate/Unlock/Recover` vault keys, multi-recipient share/pin/revoke, live `C1 → V1` migration, CBOM diff view, and isolated browser/server charts + CSV export.
- **Infrastructure (`Docker Compose`):** Live stack with **PostgreSQL 17**, **Redis 7**, **FastAPI backend** (Docker secret KEK), and **Caddy 2.10.2** (`:8443` hybrid `x25519mlkem768` vs `:8444` classical `x25519`) with HSTS, CSP, `X-Frame-Options: DENY`, `nosniff`, `Permissions-Policy`, and stripped `Server` header.
- **Verification Totals:**
  - Bidirectional Browser ↔ Python `V1` & `C1` interop: **PASS**
  - Backend + CLI + Alembic + WS + Worker + Rate Limit pytest: **`39/39` passed** (including **0 plaintext/filename canary leaks**, 12/12 SSRF blocks, zip-bomb rejection, `pqc-scan` exit codes `0/1/2`)
  - Web TypeScript + Vitest + production Vite build: **`0` TS errors**, **`15/15` passed**, **`0` `.map` files**, **`0` runtime npm vulnerabilities**
  - Live TLS self-scan: `:8443` = `['X25519MLKEM768', 'X25519']` (`has_hybrid: True`); `:8444` = `['X25519']` (`has_hybrid: False`); `4,765 B` `ML-DSA-65` JWT verified `200` through Caddy `:8443`.

---

## Part 5: What Else Can Be Done Further?

1. **Playwright Browser E2E:** Automate full click-through tests in Chromium against `https://localhost:8443` (register → keygen → upload → reload restore → share → revoke → migrate → self-scan).
2. **Redis-backed Rate Limiter & Dedicated RQ Worker Container:** Move rate-limit counters from process memory into Redis and run an RQ worker container pushing live progress into `WS /ws/events`.
3. **True Streaming for 100 MB Files + Pause/Cancel UI:** Stream chunk upload/download with bounded memory and live per-chunk progress bars.
4. **Scanner Depth:** Add scan history list (`GET /api/v1/scans`), execute `policy/semgrep-pqc.yaml` alongside AST analysis, and safely scan public GitHub archive URLs.
5. **Known Minor Items (Good to State Honestly):**
   - `ML-KEM-512` is not exposed by `cryptography==51.0.1` (explicitly listed as `unsupported`).
   - 3 dev-only advisories remain inside `vitest` (`<=4.1.11`); runtime dependencies have **0** vulnerabilities.
   - E2EE web clients inherently trust the delivered JavaScript bundle (mitigated with strict CSP, self-hosted fonts, and zero third-party scripts).

---

## Part 6: Quick Q&A Cheat Sheet (For Interviews / Presentations)

- **Q: "Can't the server just read the files if it gets hacked?"**
  *A: No. Encryption runs in the browser Web Worker. The server only stores ciphertext chunks, wrapped keys, and encrypted metadata. We even verified with a plaintext & filename canary test across the entire DB file and every blob on disk — zero matches.*
- **Q: "What if someone hacks the server and serves malicious JavaScript?"**
  *A: Great point — that's the honest limit of any web-based E2EE app, and we document it openly in our threat model. We reduce the surface with strict CSP headers, zero third-party scripts/CDNs, and self-hosted fonts.*
- **Q: "Are you really quantum-safe if TLS certificates are still classical?"**
  *A: Hybrid key exchange (`X25519MLKEM768`) protects against Harvest-Now-Decrypt-Later today. Certificates lag behind until browsers/CAs finalize PQ certificate rollouts, so our scanner deliberately reports them separately instead of showing a fake "Secure" badge.*
- **Q: "Why use `X-Wing` (hybrid) instead of just `ML-KEM-768`?"**
  *A: Defense in depth. `ML-KEM` is much newer than `X25519`. With `X-Wing`, an attacker has to break **both** the classical math and the post-quantum math.*
- **Q: "What were the most interesting real bugs you caught while building?"**
  *A: (1) Switching to `min_mode=pqc` revoked the active classical key but initially left an earlier retiring classical key in JWKS — fixed in both `switch_crypto_mode` and `list_public_jwks`; (2) Refresh-token theft reuse detection raised `401` inside the request transaction, rolling back the family revocation — fixed by committing containment before raising; (3) Changing `manifest.suite` during `re-wrap` rightly broke AES-GCM chunk AAD authentication — fixed honestly by adding explicit `content_suite` tracking.*
