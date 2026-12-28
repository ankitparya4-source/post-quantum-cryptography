/**
 * Web Worker offloading heavy client-side PQC crypto off the main UI thread (N3, UX-01).
 *
 * Supports both single-shot and streaming 1 MiB chunk encryption (`encrypt_init`,
 * `encrypt_chunk`, `encrypt_finalize`) with zero-copy ArrayBuffer transfers.
 * Never writes secrets to localStorage.
 */

import {
  CHUNK_SIZE_BYTES,
  base64ToBytes,
  buildChunkNonce,
  buildEnvelopeAad,
  buildHpkeInfo,
  bytesToBase64,
  createSuiteProviders,
  decryptAndVerifyFile,
  encryptAndSignFile,
  generateVaultIdentity,
  prepareManifestSigningInput,
  recoverVaultIdentity,
  reencryptFileToSuite,
  rewrapManifestToSuite,
  sha256Hex,
  unlockVaultIdentity,
  type FileMetadata,
  type ManifestRecipient,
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
      type: "encrypt_init";
      streamId: string;
      identity: VaultIdentity;
      fileId: string;
      metadata: FileMetadata;
      recipients: RecipientPublicKey[];
      totalChunks: number;
      chunkSize?: number;
    }
  | {
      id: number;
      type: "encrypt_chunk";
      streamId: string;
      chunkIndex: number;
      chunk: Uint8Array;
    }
  | {
      id: number;
      type: "encrypt_finalize";
      streamId: string;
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
  | { id: number; ok: true; type: "encrypt_init"; streamId: string }
  | { id: number; ok: true; type: "encrypt_chunk"; streamId: string; chunkIndex: number; ciphertext: Uint8Array; sha256: string }
  | {
      id: number;
      ok: true;
      type: "encrypt_finalize";
      streamId: string;
      manifest: VaultManifest;
      signatureB64: string;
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

interface StreamEncryptState {
  owner: VaultIdentity;
  fileId: string;
  version: number;
  revision: number;
  chunkSize: number;
  totalChunks: number;
  dek: Uint8Array;
  chunkKey: CryptoKey;
  aad: Uint8Array;
  metaBlobB64: string;
  recipients: RecipientPublicKey[];
  chunkHashes: string[];
  startedAt: number;
}

const activeStreams = new Map<string, StreamEncryptState>();
const utf8Enc = new TextEncoder();
const SUBKEY_INFO_CHUNKS = utf8Enc.encode("pqc-vault/subkey/chunks/v1");
const SUBKEY_INFO_METADATA = utf8Enc.encode("pqc-vault/subkey/meta/v1");

async function deriveSubkey(dek: Uint8Array, info: Uint8Array): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey("raw", dek as BufferSource, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: info as BufferSource },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

function transferableBuffers(views: Uint8Array[]): Transferable[] {
  const seen = new Set<ArrayBuffer>();
  const out: Transferable[] = [];
  for (const v of views) {
    if (v.buffer instanceof ArrayBuffer && v.byteOffset === 0 && v.byteLength === v.buffer.byteLength && !seen.has(v.buffer)) {
      seen.add(v.buffer);
      out.push(v.buffer);
    }
  }
  return out;
}

function postWithTransfer(msg: WorkerResponse, views: Uint8Array[] = []): void {
  const transfers = transferableBuffers(views);
  (self as unknown as DedicatedWorkerGlobalScope).postMessage(msg, transfers);
}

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
      postWithTransfer({ id: req.id, ok: true, type: "keygen", bundle, identity, recoveryCode });
      return;
    }

    if (req.type === "unlock") {
      const identity = await unlockVaultIdentity(req.bundle, req.passphrase);
      postWithTransfer({ id: req.id, ok: true, type: "unlock", identity });
      return;
    }

    if (req.type === "recover") {
      const res = await recoverVaultIdentity(req.bundle, req.recoveryCode, req.newPassphrase);
      postWithTransfer({
        id: req.id,
        ok: true,
        type: "recover",
        bundle: res.bundle,
        identity: res.identity,
        newRecoveryCode: res.newRecoveryCode,
      });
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
      postWithTransfer(
        {
          id: req.id,
          ok: true,
          type: "encrypt",
          manifest: pkg.manifest,
          signatureB64: bytesToBase64(pkg.signature),
          chunks: pkg.chunks,
          elapsedMs,
        },
        pkg.chunks
      );
      return;
    }

    if (req.type === "encrypt_init") {
      const startedAt = performance.now();
      const version = 1;
      const revision = 1;
      const chunkSize = req.chunkSize ?? CHUNK_SIZE_BYTES;
      const suite = req.identity.suite;
      const dek = crypto.getRandomValues(new Uint8Array(32));
      const chunkKey = await deriveSubkey(dek, SUBKEY_INFO_CHUNKS);
      const metaKey = await deriveSubkey(dek, SUBKEY_INFO_METADATA);
      const aad = buildEnvelopeAad(suite, req.fileId, version);
      const metaNonce = crypto.getRandomValues(new Uint8Array(12));
      const metaCtBuf = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: metaNonce as BufferSource, additionalData: aad as BufferSource },
        metaKey,
        utf8Enc.encode(JSON.stringify(req.metadata)) as BufferSource
      );
      const metaBlob = new Uint8Array(metaNonce.length + metaCtBuf.byteLength);
      metaBlob.set(metaNonce, 0);
      metaBlob.set(new Uint8Array(metaCtBuf), metaNonce.length);
      activeStreams.set(req.streamId, {
        owner: req.identity,
        fileId: req.fileId,
        version,
        revision,
        chunkSize,
        totalChunks: req.totalChunks,
        dek,
        chunkKey,
        aad,
        metaBlobB64: bytesToBase64(metaBlob),
        recipients: req.recipients,
        chunkHashes: new Array(req.totalChunks).fill(""),
        startedAt,
      });
      postWithTransfer({ id: req.id, ok: true, type: "encrypt_init", streamId: req.streamId });
      return;
    }

    if (req.type === "encrypt_chunk") {
      const state = activeStreams.get(req.streamId);
      if (!state) {
        throw new Error(`Unknown encryption stream: ${req.streamId}`);
      }
      const isFinal = req.chunkIndex === state.totalChunks - 1;
      const nonce = buildChunkNonce(req.chunkIndex, isFinal);
      const ctBuf = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: nonce as BufferSource, additionalData: state.aad as BufferSource },
        state.chunkKey,
        req.chunk as BufferSource
      );
      const ciphertext = new Uint8Array(ctBuf);
      const digest = await sha256Hex(ciphertext);
      state.chunkHashes[req.chunkIndex] = digest;
      postWithTransfer(
        {
          id: req.id,
          ok: true,
          type: "encrypt_chunk",
          streamId: req.streamId,
          chunkIndex: req.chunkIndex,
          ciphertext,
          sha256: digest,
        },
        [ciphertext]
      );
      return;
    }

    if (req.type === "encrypt_finalize") {
      const state = activeStreams.get(req.streamId);
      if (!state) {
        throw new Error(`Unknown encryption stream: ${req.streamId}`);
      }
      activeStreams.delete(req.streamId);
      if (state.chunkHashes.some((h) => !h)) {
        throw new Error("Cannot finalize stream before all chunks are encrypted");
      }
      const suite = state.owner.suite;
      const { hpke, signature } = createSuiteProviders(suite);
      const byFpr = new Map<string, Uint8Array>();
      byFpr.set(state.owner.fpr, state.owner.kemPublicKey);
      for (const r of state.recipients) {
        byFpr.set(r.fpr, r.kemPublicKey);
      }
      const manifestRecipients: ManifestRecipient[] = [];
      for (const [fpr, kemPk] of byFpr.entries()) {
        const info = buildHpkeInfo(suite, state.fileId, state.version, fpr);
        const wrapped = await hpke.seal(kemPk, state.dek, info);
        manifestRecipients.push({ fpr, wrapped_dek: bytesToBase64(wrapped) });
      }
      manifestRecipients.sort((a, b) => a.fpr.localeCompare(b.fpr));
      const manifest: VaultManifest = {
        suite,
        file_id: state.fileId,
        version: state.version,
        revision: state.revision,
        owner_fpr: state.owner.fpr,
        chunk_size: state.chunkSize,
        chunks: state.chunkHashes,
        meta_ct: state.metaBlobB64,
        recipients: manifestRecipients,
      };
      const { message, ctx } = prepareManifestSigningInput(manifest);
      const sig = signature.sign(state.owner.sigPrivateKey, message, ctx);
      const elapsedMs = Math.round((performance.now() - state.startedAt) * 10) / 10;
      postWithTransfer({
        id: req.id,
        ok: true,
        type: "encrypt_finalize",
        streamId: req.streamId,
        manifest,
        signatureB64: bytesToBase64(sig),
        elapsedMs,
      });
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
      postWithTransfer(
        {
          id: req.id,
          ok: true,
          type: "decrypt",
          plaintext: res.plaintext,
          metadata: res.metadata,
          elapsedMs,
        },
        [res.plaintext]
      );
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
      postWithTransfer({
        id: req.id,
        ok: true,
        type: "rewrap",
        manifest: res.manifest,
        signatureB64: bytesToBase64(res.signature),
      });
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
      postWithTransfer(
        {
          id: req.id,
          ok: true,
          type: "reencrypt",
          manifest: res.manifest,
          signatureB64: bytesToBase64(res.signature),
          chunks: res.chunks,
        },
        res.chunks
      );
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
      postWithTransfer({ id: req.id, ok: true, type: "bench", source: "browser", rows });
    }
  } catch (err) {
    postWithTransfer({
      id: req.id,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    });
  }
};
