/**
 * Web Worker offloading heavy client-side PQC crypto off the main UI thread (N3).
 *
 * Keeps private keys scoped in-memory inside the worker or returned only when
 * requested for explicit session unlock; never writes secrets to localStorage.
 */

import {
  base64ToBytes,
  bytesToBase64,
  createSuiteProviders,
  decryptAndVerifyFile,
  encryptAndSignFile,
  generateVaultIdentity,
  recoverVaultIdentity,
  reencryptFileToSuite,
  rewrapManifestToSuite,
  unlockVaultIdentity,
  type FileMetadata,
  type ProtectedKeyBundle,
  type RecipientPublicKey,
  type SuiteId,
  type VaultIdentity,
  type VaultManifest,
} from "../crypto";

export type WorkerRequest =
  | { id: number; type: "keygen"; suite: SuiteId; passphrase: string }
  | { id: number; type: "unlock"; bundle: ProtectedKeyBundle; passphrase: string }
  | { id: number; type: "recover"; bundle: ProtectedKeyBundle; recoveryCode: string; newPassphrase: string }
  | {
      id: number;
      type: "encrypt";
      identity: VaultIdentity;
      fileId: string;
      plaintext: Uint8Array;
      metadata: FileMetadata;
      recipients: RecipientPublicKey[];
    }
  | {
      id: number;
      type: "decrypt";
      identity: VaultIdentity;
      ownerSigPublicKey: Uint8Array;
      manifest: VaultManifest;
      signature: Uint8Array;
      chunks: Uint8Array[];
    }
  | {
      id: number;
      type: "rewrap";
      legacyOwner: VaultIdentity;
      targetOwner: VaultIdentity;
      legacyManifest: VaultManifest;
      legacySignature: Uint8Array;
      targetRecipients: RecipientPublicKey[];
    }
  | {
      id: number;
      type: "reencrypt";
      legacyOwner: VaultIdentity;
      targetOwner: VaultIdentity;
      legacyManifest: VaultManifest;
      legacySignature: Uint8Array;
      legacyChunks: Uint8Array[];
      targetRecipients: RecipientPublicKey[];
    }
  | { id: number; type: "bench"; iterations: number };

export type WorkerResponse =
  | { id: number; ok: true; type: "keygen"; bundle: ProtectedKeyBundle; identity: VaultIdentity; recoveryCode: string }
  | { id: number; ok: true; type: "unlock"; identity: VaultIdentity }
  | { id: number; ok: true; type: "recover"; bundle: ProtectedKeyBundle; identity: VaultIdentity; newRecoveryCode: string }
  | {
      id: number;
      ok: true;
      type: "encrypt";
      manifest: VaultManifest;
      signatureB64: string;
      chunks: Uint8Array[];
      elapsedMs: number;
    }
  | {
      id: number;
      ok: true;
      type: "decrypt";
      plaintext: Uint8Array;
      metadata: FileMetadata;
      elapsedMs: number;
    }
  | { id: number; ok: true; type: "rewrap"; manifest: VaultManifest; signatureB64: string }
  | {
      id: number;
      ok: true;
      type: "reencrypt";
      manifest: VaultManifest;
      signatureB64: string;
      chunks: Uint8Array[];
    }
  | {
      id: number;
      ok: true;
      type: "bench";
      source: "browser";
      rows: Array<{ algorithm: string; op: string; n: number; p50Ms: number; p95Ms: number; bytes: number }>;
    }
  | { id: number; ok: false; error: string };

function pct(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Math.round(sorted[idx]! * 100) / 100;
}

self.onmessage = async (ev: MessageEvent<WorkerRequest>) => {
  const req = ev.data;
  try {
    if (req.type === "keygen") {
      const { bundle, identity, recoveryCode } = await generateVaultIdentity(req.suite, req.passphrase);
      self.postMessage({ id: req.id, ok: true, type: "keygen", bundle, identity, recoveryCode } satisfies WorkerResponse);
      return;
    }

    if (req.type === "unlock") {
      const identity = await unlockVaultIdentity(req.bundle, req.passphrase);
      self.postMessage({ id: req.id, ok: true, type: "unlock", identity } satisfies WorkerResponse);
      return;
    }

    if (req.type === "recover") {
      const res = await recoverVaultIdentity(req.bundle, req.recoveryCode, req.newPassphrase);
      self.postMessage({
        id: req.id,
        ok: true,
        type: "recover",
        bundle: res.bundle,
        identity: res.identity,
        newRecoveryCode: res.newRecoveryCode,
      } satisfies WorkerResponse);
      return;
    }

    if (req.type === "encrypt") {
      const t0 = performance.now();
      const pkg = await encryptAndSignFile({
        owner: req.identity,
        fileId: req.fileId,
        plaintext: req.plaintext,
        metadata: req.metadata,
        recipients: req.recipients,
      });
      const elapsedMs = Math.round((performance.now() - t0) * 10) / 10;
      self.postMessage({
        id: req.id,
        ok: true,
        type: "encrypt",
        manifest: pkg.manifest,
        signatureB64: bytesToBase64(pkg.signature),
        chunks: pkg.chunks,
        elapsedMs,
      } satisfies WorkerResponse);
      return;
    }

    if (req.type === "decrypt") {
      const t0 = performance.now();
      const res = await decryptAndVerifyFile({
        recipient: req.identity,
        ownerSigPublicKey: req.ownerSigPublicKey,
        manifest: req.manifest,
        signature: req.signature,
        chunks: req.chunks,
      });
      const elapsedMs = Math.round((performance.now() - t0) * 10) / 10;
      self.postMessage({
        id: req.id,
        ok: true,
        type: "decrypt",
        plaintext: res.plaintext,
        metadata: res.metadata,
        elapsedMs,
      } satisfies WorkerResponse);
      return;
    }

    if (req.type === "rewrap") {
      const res = await rewrapManifestToSuite({
        legacyOwner: req.legacyOwner,
        targetOwner: req.targetOwner,
        legacyManifest: req.legacyManifest,
        legacySignature: req.legacySignature,
        targetRecipients: req.targetRecipients,
      });
      self.postMessage({
        id: req.id,
        ok: true,
        type: "rewrap",
        manifest: res.manifest,
        signatureB64: bytesToBase64(res.signature),
      } satisfies WorkerResponse);
      return;
    }

    if (req.type === "reencrypt") {
      const res = await reencryptFileToSuite({
        legacyOwner: req.legacyOwner,
        targetOwner: req.targetOwner,
        legacyManifest: req.legacyManifest,
        legacySignature: req.legacySignature,
        legacyChunks: req.legacyChunks,
        targetRecipients: req.targetRecipients,
      });
      self.postMessage({
        id: req.id,
        ok: true,
        type: "reencrypt",
        manifest: res.manifest,
        signatureB64: bytesToBase64(res.signature),
        chunks: res.chunks,
      } satisfies WorkerResponse);
      return;
    }

    if (req.type === "bench") {
      const msg = new TextEncoder().encode("pqc-browser-benchmark-payload");
      const dek = new Uint8Array(32).fill(0x42);
      const n = Math.max(1, Math.min(req.iterations, 50));
      const rows: Array<{ algorithm: string; op: string; n: number; p50Ms: number; p95Ms: number; bytes: number }> = [];

      for (const suite of ["V1", "C1"] as const) {
        const { hpke, signature } = createSuiteProviders(suite);
        const kp = await hpke.generateKeyPair();
        const skp = signature.keygen();
        const sealSamples: number[] = [];
        let wrappedLen = 0;
        for (let i = 0; i < n; i++) {
          const t0 = performance.now();
          const w = await hpke.seal(kp.publicKey, dek);
          sealSamples.push(performance.now() - t0);
          wrappedLen = w.length;
        }
        sealSamples.sort((a, b) => a - b);
        rows.push({
          algorithm: suite === "V1" ? "X-Wing HPKE" : "DHKEM-X25519 HPKE",
          op: "seal",
          n,
          p50Ms: pct(sealSamples, 50),
          p95Ms: pct(sealSamples, 95),
          bytes: wrappedLen,
        });

        const signSamples: number[] = [];
        let sigLen = 0;
        for (let i = 0; i < n; i++) {
          const t0 = performance.now();
          const s = signature.sign(skp.privateKey, msg);
          signSamples.push(performance.now() - t0);
          sigLen = s.length;
        }
        signSamples.sort((a, b) => a - b);
        rows.push({
          algorithm: suite === "V1" ? "ML-DSA-65" : "Ed25519",
          op: "sign",
          n,
          p50Ms: pct(signSamples, 50),
          p95Ms: pct(signSamples, 95),
          bytes: sigLen,
        });
      }

      void base64ToBytes;
      self.postMessage({ id: req.id, ok: true, type: "bench", source: "browser", rows } satisfies WorkerResponse);
    }
  } catch (err) {
    self.postMessage({
      id: req.id,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    } satisfies WorkerResponse);
  }
};
