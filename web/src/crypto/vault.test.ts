import { describe, expect, it } from "vitest";
import {
  IntegrityCheckError,
  KeyChangeBlockedError,
  RecipientTrustStore,
  bytesToHex,
  decryptAndVerifyFile,
  encryptAndSignFile,
  generateVaultIdentity,
  recoverVaultIdentity,
  unlockVaultIdentity,
  verifySignerKeyBinding,
} from "./index";

// Use reduced memory only inside unit tests for speed; production default is 64 MiB, t=3.
const TEST_KDF = { argon2MemoryKiB: 1024, argon2Iterations: 1 };

describe("Vault keys, Argon2id protection, and recovery (F7)", () => {
  it("generates, unlocks, rejects wrong passphrase, and recovers with new code", async () => {
    const { bundle, identity, recoveryCode } = await generateVaultIdentity(
      "V1",
      "vault-passphrase-123",
      TEST_KDF
    );
    expect(bundle.kdf_params.algorithm).toBe("argon2id");
    expect(bundle.fpr).toMatch(/^[0-9a-f]{64}$/);
    expect(recoveryCode).toMatch(/^[0-9a-f]{64}$/);

    const unlocked = await unlockVaultIdentity(bundle, "vault-passphrase-123");
    expect(unlocked.fpr).toBe(identity.fpr);
    expect(bytesToHex(unlocked.kemPrivateKey)).toBe(bytesToHex(identity.kemPrivateKey));

    await expect(unlockVaultIdentity(bundle, "wrong-passphrase")).rejects.toThrow(
      IntegrityCheckError
    );

    const recovered = await recoverVaultIdentity(
      bundle,
      recoveryCode,
      "brand-new-passphrase-456",
      TEST_KDF
    );
    expect(recovered.newRecoveryCode).not.toBe(recoveryCode);
    await expect(unlockVaultIdentity(recovered.bundle, "vault-passphrase-123")).rejects.toThrow();
    const okNew = await unlockVaultIdentity(recovered.bundle, "brand-new-passphrase-456");
    expect(okNew.fpr).toBe(identity.fpr);
  });
});

describe("E2EE chunked encrypt/sign/verify/decrypt (F8) & pinning (F9)", () => {
  it("encrypts multi-chunk V1 file for owner + recipient and rejects tamper/reorder/truncate", async () => {
    const alice = (await generateVaultIdentity("V1", "alice-vault-pass!", TEST_KDF)).identity;
    const bob = (await generateVaultIdentity("V1", "bob-vault-pass!!", TEST_KDF)).identity;

    // 2.25 MiB -> 3 chunks (1 MiB + 1 MiB + 0.25 MiB)
    const plaintext = new Uint8Array(2 * 1024 * 1024 + 256 * 1024);
    for (let i = 0; i < plaintext.length; i += 4096) {
      plaintext[i] = (i >>> 12) & 0xff;
    }

    const pkg = await encryptAndSignFile({
      owner: alice,
      fileId: "file-multi-001",
      plaintext,
      metadata: { filename: "secret-report.pdf", mimeType: "application/pdf" },
      recipients: [{ fpr: bob.fpr, kemPublicKey: bob.kemPublicKey }],
    });

    expect(pkg.chunks.length).toBe(3);
    expect(pkg.manifest.recipients.length).toBe(2);

    // Bob decrypts & verifies
    const dec = await decryptAndVerifyFile({
      recipient: bob,
      ownerSigPublicKey: alice.sigPublicKey,
      manifest: pkg.manifest,
      signature: pkg.signature,
      chunks: pkg.chunks,
    });
    expect(dec.metadata.filename).toBe("secret-report.pdf");
    expect(dec.plaintext.length).toBe(plaintext.length);
    expect(bytesToHex(dec.plaintext.subarray(0, 128))).toBe(
      bytesToHex(plaintext.subarray(0, 128))
    );

    // Tampered chunk fails closed
    const badChunk = pkg.chunks.map((c, idx) => {
      if (idx !== 1) return c;
      const copy = c.slice();
      copy[0] = copy[0]! ^ 0x01;
      return copy;
    });
    await expect(
      decryptAndVerifyFile({
        recipient: bob,
        ownerSigPublicKey: alice.sigPublicKey,
        manifest: pkg.manifest,
        signature: pkg.signature,
        chunks: badChunk,
      })
    ).rejects.toThrow(IntegrityCheckError);

    // Reordered chunks fail closed
    await expect(
      decryptAndVerifyFile({
        recipient: bob,
        ownerSigPublicKey: alice.sigPublicKey,
        manifest: pkg.manifest,
        signature: pkg.signature,
        chunks: [pkg.chunks[1]!, pkg.chunks[0]!, pkg.chunks[2]!],
      })
    ).rejects.toThrow(IntegrityCheckError);

    // Truncated chunks fail closed
    await expect(
      decryptAndVerifyFile({
        recipient: bob,
        ownerSigPublicKey: alice.sigPublicKey,
        manifest: pkg.manifest,
        signature: pkg.signature,
        chunks: pkg.chunks.slice(0, 2),
      })
    ).rejects.toThrow(IntegrityCheckError);

    // Tampered signature fails closed before decryption
    const badSig = pkg.signature.slice();
    badSig[0] = badSig[0]! ^ 0xff;
    await expect(
      decryptAndVerifyFile({
        recipient: bob,
        ownerSigPublicKey: alice.sigPublicKey,
        manifest: pkg.manifest,
        signature: badSig,
        chunks: pkg.chunks,
      })
    ).rejects.toThrow(IntegrityCheckError);
  });

  it("blocks sharing on changed recipient fingerprint until confirmed (F9)", () => {
    const store = new RecipientTrustStore();
    expect(store.pinOrVerify("bob", "aa".repeat(32))).toBe("pinned");
    expect(store.pinOrVerify("bob", "aa".repeat(32))).toBe("trusted");
    expect(() => store.pinOrVerify("bob", "bb".repeat(32))).toThrow(KeyChangeBlockedError);
    store.confirmKeyChange("bob", "bb".repeat(32));
    expect(store.pinOrVerify("bob", "bb".repeat(32))).toBe("trusted");
  });

  it("verifies self-owned signer key and pins remote owner signer key on download (FIX-01)", async () => {
    const alice = (await generateVaultIdentity("V1", "alice-signer-pass!", TEST_KDF)).identity;
    const bob = (await generateVaultIdentity("V1", "bob-signer-pass!!", TEST_KDF)).identity;
    const eve = (await generateVaultIdentity("V1", "eve-signer-pass!!", TEST_KDF)).identity;
    const store = new RecipientTrustStore();

    // self-owned file must match unlocked identity signing key
    expect(
      await verifySignerKeyBinding({
        trustStore: store,
        ownerId: "alice",
        expectedOwnerFpr: alice.fpr,
        ownerSigPublicKey: alice.sigPublicKey,
        selfIdentity: alice,
      })
    ).toBe("self");
    await expect(
      verifySignerKeyBinding({
        trustStore: store,
        ownerId: "alice",
        expectedOwnerFpr: alice.fpr,
        ownerSigPublicKey: eve.sigPublicKey,
        selfIdentity: alice,
      })
    ).rejects.toThrow(IntegrityCheckError);

    // remote owner key is pinned on first use and blocked if substituted
    expect(
      await verifySignerKeyBinding({
        trustStore: store,
        ownerId: "alice",
        expectedOwnerFpr: alice.fpr,
        ownerSigPublicKey: alice.sigPublicKey,
        selfIdentity: bob,
      })
    ).toBe("pinned");
    expect(
      await verifySignerKeyBinding({
        trustStore: store,
        ownerId: "alice",
        expectedOwnerFpr: alice.fpr,
        ownerSigPublicKey: alice.sigPublicKey,
        selfIdentity: bob,
      })
    ).toBe("trusted");
    await expect(
      verifySignerKeyBinding({
        trustStore: store,
        ownerId: "alice",
        expectedOwnerFpr: alice.fpr,
        ownerSigPublicKey: eve.sigPublicKey,
        selfIdentity: bob,
      })
    ).rejects.toThrow(KeyChangeBlockedError);

    // SEC-06: mismatched KEM/sig pair vs expectedOwnerFpr must be rejected even before pinning
    await expect(
      verifySignerKeyBinding({
        trustStore: new RecipientTrustStore(),
        ownerId: "alice",
        suite: "V1",
        expectedOwnerFpr: alice.fpr,
        ownerSigPublicKey: alice.sigPublicKey,
        ownerKemPublicKey: eve.kemPublicKey,
        selfIdentity: bob,
      })
    ).rejects.toThrow(IntegrityCheckError);
  });

  it("10 MB V1 encrypt + sign stays under PRD §5 2s target", async () => {
    const alice = (await generateVaultIdentity("V1", "alice-bench-pass!", TEST_KDF)).identity;
    const payload = new Uint8Array(10 * 1024 * 1024);
    payload[0] = 0x42;
    payload[payload.length - 1] = 0x99;

    const t0 = performance.now();
    const pkg = await encryptAndSignFile({
      owner: alice,
      fileId: "bench-10mb",
      plaintext: payload,
      metadata: { filename: "bench.bin", mimeType: "application/octet-stream" },
      recipients: [],
    });
    const elapsedMs = performance.now() - t0;
    console.log(`[BENCH] 10 MB V1 encrypt+sign: ${elapsedMs.toFixed(1)} ms (${pkg.chunks.length} chunks)`);
    expect(pkg.chunks.length).toBe(10);
    expect(elapsedMs).toBeLessThan(2000);
  });
});
