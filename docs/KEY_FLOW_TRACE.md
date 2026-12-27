# Vault Key-Flow Trace (Upload, Download, Share & Revoke)

This document traces every key across one file upload, one file download, and sharing/revocation in the **Lattice PQC Platform** as implemented on **2026-12-27**. Every claim is tied to exact source lines so it can be verified and defended directly in code reviews and interviews.

---

## 1. Sequence Diagram

```mermaid
sequenceDiagram
    participant UI as Browser UI (App.tsx)
    participant W as Web Worker (cryptoWorker.ts)
    participant API as FastAPI Vault (service.py)
    participant Store as DB & Blob Store

    Note over UI,W: Key Unlock (once per session)
    UI->>API: GET /api/v1/keys/me (Bearer JWT)
    API->>Store: Load encrypted key bundle
    API-->>UI: {suite, kem_pk, sig_pk, fpr, enc_private, kdf_params, recovery_blob}
    UI->>W: unlock(bundle, passphrase)
    W->>W: Verify computed fpr == bundle.fpr
    W->>W: Argon2id(64 MiB, t=3, p=1) -> KEK -> AES-GCM unwrap
    W-->>UI: VaultIdentity (held in React memory)

    Note over UI,Store: Upload (handleUpload)
    UI->>API: POST /api/v1/files {suite, size, chunk_count}
    API-->>UI: {file_id, version}
    UI->>W: encrypt(identity, fileId, plaintext, metadata, recipients=[])
    W->>W: Random 256-bit DEK
    W->>W: HKDF-SHA256 -> chunkKey & metaKey
    W->>W: Encrypt metadata + 1 MiB AES-256-GCM chunks
    W->>W: HPKE seal(DEK) for owner (and recipients)
    W->>W: Sign RFC 8785 JCS manifest (ML-DSA-65 or Ed25519)
    W-->>UI: {manifest, signatureB64, chunks}
    loop Each chunk i
        UI->>API: PUT /api/v1/files/{file_id}/v/{version}/chunks/{i}
        API->>Store: Store ciphertext blob + SHA-256
    end
    UI->>API: POST /api/v1/files/{file_id}/v/{version}/commit
    API->>Store: Validate chunk count/hashes, save revision

    Note over UI,Store: Download (handleDownload)
    UI->>API: GET /api/v1/files/{file_id}
    API-->>UI: {manifest, signature_b64, owner_sig_pk_b64}
    loop Each chunk i
        UI->>API: GET /api/v1/files/{file_id}/chunks/{i}
        API-->>UI: ciphertext chunk bytes
    end
    UI->>W: decrypt(identity, ownerSigPublicKey, manifest, signature, chunks)
    W->>W: 1. Verify manifest signature (uses server-supplied owner_sig_pk_b64 - Finding #1)
    W->>W: 2. Verify chunk count & SHA-256 hashes
    W->>W: 3. HPKE open wrapped DEK
    W->>W: 4. HKDF-SHA256 -> chunkKey & metaKey
    W->>W: 5. Decrypt & authenticate metadata + all chunks
    W-->>UI: {plaintext, metadata} (all-or-nothing)
```

---

## 2. Key Inventory

| Key / Secret | Origin | Protection / Wrapping | Storage | Who Can See It |
| :--- | :--- | :--- | :--- | :--- |
| Vault passphrase | User input (min 10 chars) | Never stored; cleared from state after worker call (`App.tsx:314`, `:345`) | Transient RAM | User & Web Worker only |
| Recovery code | 32 random bytes (`crypto.getRandomValues`, `vault.ts:176-179`) | Shown once; used directly as 256-bit AES-GCM key | Offline (user) | User only |
| Vault KEM + Sig keypairs (`V1`: X-Wing + ML-DSA-65; `C1`: X25519 + Ed25519) | Browser Web Worker (`vault.ts:181-230`) | Private keys wrapped twice: Argon2id KEK (`64 MiB, t=3, p=1`) + recovery code, both AES-256-GCM with AAD `pqc-vault/user-key/v1\|{suite}\|{fpr}\|{kind}` (`vault.ts:103-105`) | Encrypted blobs in DB; unwrapped in browser RAM only | Private keys: browser only. Public keys: server + other users |
| File DEK | 32 random bytes per `encryptAndSignFile` call (`vault.ts:352`) | Wrapped per recipient using RFC 9180 HPKE (`vault.ts:386-397`) with `info = buildHpkeInfo(suite, file_id, version, fpr)` | Inside `manifest.recipients[].wrapped_dek` | File owner & listed recipients only |
| Chunk subkey & metadata subkey | HKDF-SHA256 from DEK (`vault.ts:320-335`, `:353-354`) with distinct `info` strings | Never stored or transmitted | Derived on the fly in Web Worker RAM | Same as DEK |
| `owner_sig_pk_b64` | Owner's `sig_pk` returned by `backend/app/vault/service.py:468` | Unencrypted public key | DB (`user_keys.sig_pk`) | Server + authorized recipients |

---

## 3. Exact Code References

- **Key generation, unlock & recovery:** [vault.ts](file:///C:/Users/agniv/Repositories/Personal/post-quantum-cryptography/web/src/crypto/vault.ts#L181-L318)
- **Encrypt & sign:** [vault.ts](file:///C:/Users/agniv/Repositories/Personal/post-quantum-cryptography/web/src/crypto/vault.ts#L337-L420)
- **Verify & decrypt (5-step fail-closed):** [vault.ts](file:///C:/Users/agniv/Repositories/Personal/post-quantum-cryptography/web/src/crypto/vault.ts#L422-L515)
- **Recipient pinning store (`RecipientTrustStore`):** [vault.ts](file:///C:/Users/agniv/Repositories/Personal/post-quantum-cryptography/web/src/crypto/vault.ts#L520-L537)
- **Web Worker boundary:** [cryptoWorker.ts](file:///C:/Users/agniv/Repositories/Personal/post-quantum-cryptography/web/src/workers/cryptoWorker.ts#L118-L220)
- **Upload handler:** `handleUpload` in [App.tsx](file:///C:/Users/agniv/Repositories/Personal/post-quantum-cryptography/web/src/App.tsx)
- **Download handler:** `handleDownload` in [App.tsx](file:///C:/Users/agniv/Repositories/Personal/post-quantum-cryptography/web/src/App.tsx#L505)
- **Share & Revoke handlers:** `handleShare` & `handleRevokeRecipient` in [App.tsx](file:///C:/Users/agniv/Repositories/Personal/post-quantum-cryptography/web/src/App.tsx#L565-L648)
- **Server detail & chunk endpoints:** [service.py](file:///C:/Users/agniv/Repositories/Personal/post-quantum-cryptography/backend/app/vault/service.py#L454-L485), [router.py](file:///C:/Users/agniv/Repositories/Personal/post-quantum-cryptography/backend/app/vault/router.py)

---

## 4. Trust Boundaries: Compromised Server

**What a compromised database/blob store CANNOT do (assuming honest client JS):**
- Read plaintext file contents or filenames/MIME types (only AES-256-GCM ciphertext is stored).
- Unwrap a DEK without the recipient's unlocked KEM private key.
- Recover a user's private keys from `enc_private` or `recovery_blob` without brute-forcing Argon2id (`64 MiB`) or a 256-bit random recovery code.

**What a compromised server CAN do (current honest limits):**
- Serve malicious JavaScript to browser clients (standard limit of web-based E2EE; mitigated by strict CSP, self-hosted fonts, and zero external scripts).
- Deny access, delete ciphertext, or replay an older signed revision.
- **Finding #1 (Open — fixed in Phase 2 `FIX-01`):** Supply a substituted `owner_sig_pk_b64` in `GET /api/v1/files/{file_id}`. Because `handleDownload` (`App.tsx:505`) passes the server-returned key directly to `decryptAndVerifyFile` without checking `RecipientTrustStore`, the client does not yet detect a swapped signer key on download.
- **Finding #2 (Open — fixed in Phase 2 `FIX-02`):** On revocation (`handleRevokeRecipient`, `App.tsx:648`), the client currently calls `type: "rewrap"` instead of `type: "reencrypt"`, which keeps the same DEK and ciphertext. A revoked recipient who retained the old DEK (not just plaintext) could still decrypt future revisions using that DEK.

---

## 5. Plain-English Interview Defense Points

- **Where does encryption happen?** Exclusively in the browser Web Worker (`cryptoWorker.ts`). The FastAPI server never receives plaintext, filenames, or private keys.
- **Why two HKDF subkeys from one DEK?** Domain separation — chunks and metadata never share the same AES-256-GCM key/nonce space.
- **Why verify signature before decrypting?** Prevents processing attacker-controlled manifests or tampered ciphertext before rejecting (`vault.ts:436-440`).
- **What are the honest gaps you found and are fixing?** Signer key pinning on download (`FIX-01`), rotating the DEK on revocation via `reencrypt` (`FIX-02`), and adding official external KAT vectors (`FIX-03`).
