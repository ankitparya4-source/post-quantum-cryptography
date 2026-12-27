import { describe, expect, it } from "vitest";
import {
  MigrationBatchRunner,
  base64ToBytes,
  bytesToHex,
  decryptAndVerifyFile,
  encryptAndSignFile,
  generateVaultIdentity,
  reencryptFileToSuite,
  rewrapManifestToSuite,
} from "./index";

const TEST_KDF = { argon2MemoryKiB: 1024, argon2Iterations: 1 };

describe("Suite migration C1 -> V1 (A1 / F11)", () => {
  it("re-wrap keeps same DEK/chunks but upgrades wrap & signature to V1", async () => {
    const aliceC1 = (await generateVaultIdentity("C1", "alice-c1-pass!", TEST_KDF)).identity;
    const aliceV1 = (await generateVaultIdentity("V1", "alice-v1-pass!", TEST_KDF)).identity;
    const bobV1 = (await generateVaultIdentity("V1", "bob-v1-pass!!", TEST_KDF)).identity;

    const pt = new TextEncoder().encode("legacy classical secret document");
    const legacyPkg = await encryptAndSignFile({
      owner: aliceC1,
      fileId: "legacy-001",
      plaintext: pt,
      metadata: { filename: "legacy.txt", mimeType: "text/plain" },
      recipients: [],
    });
    expect(legacyPkg.manifest.suite).toBe("C1");

    const rewrapped = await rewrapManifestToSuite({
      legacyOwner: aliceC1,
      targetOwner: aliceV1,
      legacyManifest: legacyPkg.manifest,
      legacySignature: legacyPkg.signature,
      targetRecipients: [{ fpr: bobV1.fpr, kemPublicKey: bobV1.kemPublicKey }],
    });
    expect(rewrapped.manifest.suite).toBe("V1");
    expect(rewrapped.manifest.version).toBe(1);
    expect(rewrapped.manifest.revision).toBe(2);
    expect(rewrapped.protectsAlreadyHarvested).toBe(false);
    // Same ciphertext chunks!
    expect(rewrapped.manifest.chunks).toEqual(legacyPkg.manifest.chunks);

    // Bob (V1 only) can now decrypt using V1 HPKE + verify ML-DSA-65 manifest!
    const dec = await decryptAndVerifyFile({
      recipient: bobV1,
      ownerSigPublicKey: aliceV1.sigPublicKey,
      manifest: rewrapped.manifest,
      signature: rewrapped.signature,
      chunks: legacyPkg.chunks,
    });
    expect(new TextDecoder().decode(dec.plaintext)).toBe("legacy classical secret document");
  });

  it("re-encrypt produces new DEK, new chunks, new version=2, and tracks resumable batch", async () => {
    const aliceC1 = (await generateVaultIdentity("C1", "alice-c1-pass!", TEST_KDF)).identity;
    const aliceV1 = (await generateVaultIdentity("V1", "alice-v1-pass!", TEST_KDF)).identity;

    const pt = new TextEncoder().encode("harvest-now-decrypt-later test payload");
    const legacyPkg = await encryptAndSignFile({
      owner: aliceC1,
      fileId: "legacy-002",
      plaintext: pt,
      metadata: { filename: "migrate.txt", mimeType: "text/plain" },
      recipients: [],
    });

    const migrated = await reencryptFileToSuite({
      legacyOwner: aliceC1,
      targetOwner: aliceV1,
      legacyManifest: legacyPkg.manifest,
      legacySignature: legacyPkg.signature,
      legacyChunks: legacyPkg.chunks,
      targetRecipients: [],
    });
    expect(migrated.manifest.suite).toBe("V1");
    expect(migrated.manifest.version).toBe(2);
    expect(migrated.manifest.revision).toBe(1);
    expect(migrated.protectsAlreadyHarvested).toBe(false);
    expect(migrated.protectsFutureCaptures).toBe(true);
    // Different ciphertext chunks (fresh DEK + fresh AAD version)!
    expect(migrated.manifest.chunks[0]).not.toBe(legacyPkg.manifest.chunks[0]);
    expect(bytesToHex(base64ToBytes(migrated.manifest.meta_ct))).not.toBe(
      bytesToHex(base64ToBytes(legacyPkg.manifest.meta_ct))
    );

    const dec = await decryptAndVerifyFile({
      recipient: aliceV1,
      ownerSigPublicKey: aliceV1.sigPublicKey,
      manifest: migrated.manifest,
      signature: migrated.signature,
      chunks: migrated.chunks,
    });
    expect(new TextDecoder().decode(dec.plaintext)).toBe("harvest-now-decrypt-later test payload");

    // Resumable batch runner: first run fails f2, retry succeeds only f2 (skips done f1)
    const runner = new MigrationBatchRunner(
      [
        { fileId: "f1", fromSuite: "C1", oldVersion: 1 },
        { fileId: "f2", fromSuite: "C1", oldVersion: 1 },
      ],
      "V1",
      "re-encrypt"
    );
    let failOnce = true;
    const calls: string[] = [];
    await runner.run(async (item) => {
      calls.push(item.fileId);
      if (item.fileId === "f2" && failOnce) {
        failOnce = false;
        throw new Error("transient network error");
      }
      return { newVersion: 2, newRevision: 1 };
    });
    expect(runner.items[0]!.status).toBe("done");
    expect(runner.items[1]!.status).toBe("failed");

    calls.length = 0;
    await runner.run(async (item) => {
      calls.push(item.fileId);
      return { newVersion: 2, newRevision: 1 };
    });
    expect(calls).toEqual(["f2"]);
    expect(runner.items[1]!.status).toBe("done");
  });

  it("rotates DEK on recipient revocation via re-encrypt so revoked user cannot decrypt v2 (FIX-02)", async () => {
    const alice = (await generateVaultIdentity("V1", "alice-rev-pass!", TEST_KDF)).identity;
    const bob = (await generateVaultIdentity("V1", "bob-rev-pass!!", TEST_KDF)).identity;
    const carol = (await generateVaultIdentity("V1", "carol-rev-pass!", TEST_KDF)).identity;

    const pt = new TextEncoder().encode("shared secret revoked from bob");
    const v1 = await encryptAndSignFile({
      owner: alice,
      fileId: "revoke-001",
      plaintext: pt,
      metadata: { filename: "team.txt", mimeType: "text/plain" },
      recipients: [
        { fpr: bob.fpr, kemPublicKey: bob.kemPublicKey },
        { fpr: carol.fpr, kemPublicKey: carol.kemPublicKey },
      ],
    });
    expect(v1.manifest.recipients.length).toBe(3);

    // revoke bob by re-encrypting with fresh DEK for remaining recipients (carol)
    const v2 = await reencryptFileToSuite({
      legacyOwner: alice,
      targetOwner: alice,
      legacyManifest: v1.manifest,
      legacySignature: v1.signature,
      legacyChunks: v1.chunks,
      targetRecipients: [{ fpr: carol.fpr, kemPublicKey: carol.kemPublicKey }],
    });

    expect(v2.manifest.version).toBe(2);
    expect(v2.manifest.chunks[0]).not.toBe(v1.manifest.chunks[0]);
    expect(v2.manifest.recipients.map((r) => r.fpr)).not.toContain(bob.fpr);

    // carol still decrypts v2
    const decCarol = await decryptAndVerifyFile({
      recipient: carol,
      ownerSigPublicKey: alice.sigPublicKey,
      manifest: v2.manifest,
      signature: v2.signature,
      chunks: v2.chunks,
    });
    expect(new TextDecoder().decode(decCarol.plaintext)).toBe("shared secret revoked from bob");

    // bob is rejected on v2
    await expect(
      decryptAndVerifyFile({
        recipient: bob,
        ownerSigPublicKey: alice.sigPublicKey,
        manifest: v2.manifest,
        signature: v2.signature,
        chunks: v2.chunks,
      })
    ).rejects.toThrow();
  });
});
