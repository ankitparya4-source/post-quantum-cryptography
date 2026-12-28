/**
 * Browser-side Vault E2EE primitives (F7–F9, TRD §2).
 *
 * - Argon2id (RFC 9106: 64 MiB, t=3, p=1) key protection + 256-bit recovery code
 * - Per-version 256-bit DEK with separate HKDF-SHA256 subkeys (chunks vs metadata)
 * - 1 MiB AES-256-GCM chunks with nonce = 11B BE counter || 1B final flag
 * - RFC 9180 HPKE DEK wrapping + RFC 8785 signed manifest verified before decryption
 * - First-use recipient fingerprint pinning with key-change blocking
 */

import { argon2id } from "hash-wasm";
import {
  CHUNK_SIZE_BYTES,
  SUBKEY_INFO_CHUNKS,
  SUBKEY_INFO_METADATA,
  base64ToBytes,
  buildChunkNonce,
  buildEnvelopeAad,
  buildHpkeInfo,
  bytesToBase64,
  bytesToHex,
  computeUserFingerprint,
  concatBytes,
  hexToBytes,
  prepareManifestSigningInput,
  sha256Hex,
  type ManifestRecipient,
  type SuiteId,
  type VaultManifest,
} from "./envelope";
import { createSuiteProviders } from "./providers";

export interface Argon2Params {
  algorithm: "argon2id";
  memory_kib: number;
  iterations: number;
  parallelism: number;
  salt_b64: string;
}

export interface ProtectedKeyBundle {
  suite: SuiteId;
  kem_pk: string; // base64
  sig_pk: string; // base64
  fpr: string; // sha256 hex
  enc_private: string; // base64(12B nonce || AES-256-GCM ct)
  kdf_params: Argon2Params;
  recovery_blob: string; // base64(12B nonce || AES-256-GCM ct)
}

export interface VaultIdentity {
  suite: SuiteId;
  fpr: string;
  kemPublicKey: Uint8Array;
  kemPrivateKey: Uint8Array;
  sigPublicKey: Uint8Array;
  sigPrivateKey: Uint8Array;
}

export interface EncryptedFilePackage {
  manifest: VaultManifest;
  signature: Uint8Array;
  chunks: Uint8Array[];
  plaintextBytes: number;
}

export interface FileMetadata {
  filename: string;
  mimeType: string;
}

export interface RecipientPublicKey {
  fpr: string;
  kemPublicKey: Uint8Array;
}

export class IntegrityCheckError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "IntegrityCheckError";
  }
}

export class KeyChangeBlockedError extends Error {
  constructor(userId: string, pinnedFpr: string, currentFpr: string) {
    super(
      `Recipient ${userId} key fingerprint changed (${pinnedFpr.slice(0, 12)}... -> ${currentFpr.slice(0, 12)}...). Sharing is blocked until confirmed.`
    );
    this.name = "KeyChangeBlockedError";
  }
}

const DEFAULT_ARGON2_MEMORY_KIB = 65536; // 64 MiB (RFC 9106 / TRD §2)
const DEFAULT_ARGON2_ITERATIONS = 3;
const DEFAULT_ARGON2_PARALLELISM = 1;
const KEY_WRAP_NONCE_SIZE = 12;

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

function keyBundleAad(suite: SuiteId, fpr: string, kind: "passphrase" | "recovery"): Uint8Array {
  return utf8Enc.encode(`pqc-vault/user-key/v1|${suite}|${fpr}|${kind}`);
}

async function importAesGcmKey(rawKey: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", rawKey as BufferSource, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

async function aesGcmWrap(keyBytes: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
  const nonce = crypto.getRandomValues(new Uint8Array(KEY_WRAP_NONCE_SIZE));
  const key = await importAesGcmKey(keyBytes);
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce as BufferSource, additionalData: aad as BufferSource },
    key,
    plaintext as BufferSource
  );
  return concatBytes(nonce, new Uint8Array(ct));
}

async function aesGcmUnwrap(keyBytes: Uint8Array, blob: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
  if (blob.length <= KEY_WRAP_NONCE_SIZE + 16) {
    throw new IntegrityCheckError("Encrypted key blob is truncated");
  }
  const nonce = blob.slice(0, KEY_WRAP_NONCE_SIZE);
  const ct = blob.slice(KEY_WRAP_NONCE_SIZE);
  const key = await importAesGcmKey(keyBytes);
  try {
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: nonce as BufferSource, additionalData: aad as BufferSource },
      key,
      ct as BufferSource
    );
    return new Uint8Array(pt);
  } catch {
    throw new IntegrityCheckError("Wrong passphrase or damaged key data");
  }
}

async function derivePassphraseKey(passphrase: string, params: Argon2Params): Promise<Uint8Array> {
  const salt = base64ToBytes(params.salt_b64);
  return argon2id({
    password: passphrase,
    salt,
    parallelism: params.parallelism,
    iterations: params.iterations,
    memorySize: params.memory_kib,
    hashLength: 32,
    outputType: "binary",
  });
}

function serializePrivateBundle(kemSk: Uint8Array, sigSk: Uint8Array): Uint8Array {
  return utf8Enc.encode(
    JSON.stringify({
      kem_sk: bytesToBase64(kemSk),
      sig_sk: bytesToBase64(sigSk),
    })
  );
}

function deserializePrivateBundle(bytes: Uint8Array): { kemSk: Uint8Array; sigSk: Uint8Array } {
  const parsed = JSON.parse(utf8Dec.decode(bytes)) as { kem_sk?: string; sig_sk?: string };
  if (!parsed.kem_sk || !parsed.sig_sk) {
    throw new IntegrityCheckError("Malformed decrypted private key bundle");
  }
  return {
    kemSk: base64ToBytes(parsed.kem_sk),
    sigSk: base64ToBytes(parsed.sig_sk),
  };
}

export function generateRecoveryCode(): string {
  const raw = crypto.getRandomValues(new Uint8Array(32)); // 256-bit random
  return bytesToHex(raw);
}

export async function generateVaultIdentity(
  suite: SuiteId,
  passphrase: string,
  options?: { argon2MemoryKiB?: number; argon2Iterations?: number }
): Promise<{ bundle: ProtectedKeyBundle; identity: VaultIdentity; recoveryCode: string }> {
  if (!passphrase || passphrase.length < 10) {
    throw new Error("Vault passphrase must be at least 10 characters");
  }
  const { hpke, signature } = createSuiteProviders(suite);
  const kemKp = await hpke.generateKeyPair();
  const sigKp = signature.keygen();
  const fpr = await computeUserFingerprint(suite, kemKp.publicKey, sigKp.publicKey);

  const kdfParams: Argon2Params = {
    algorithm: "argon2id",
    memory_kib: options?.argon2MemoryKiB ?? DEFAULT_ARGON2_MEMORY_KIB,
    iterations: options?.argon2Iterations ?? DEFAULT_ARGON2_ITERATIONS,
    parallelism: DEFAULT_ARGON2_PARALLELISM,
    salt_b64: bytesToBase64(crypto.getRandomValues(new Uint8Array(16))),
  };

  const privPlain = serializePrivateBundle(kemKp.privateKey, sigKp.privateKey);
  const kek = await derivePassphraseKey(passphrase, kdfParams);
  const encPrivate = await aesGcmWrap(kek, privPlain, keyBundleAad(suite, fpr, "passphrase"));

  const recoveryCode = generateRecoveryCode();
  const recoveryKey = hexToBytes(recoveryCode);
  const recoveryBlob = await aesGcmWrap(recoveryKey, privPlain, keyBundleAad(suite, fpr, "recovery"));

  return {
    bundle: {
      suite,
      kem_pk: bytesToBase64(kemKp.publicKey),
      sig_pk: bytesToBase64(sigKp.publicKey),
      fpr,
      enc_private: bytesToBase64(encPrivate),
      kdf_params: kdfParams,
      recovery_blob: bytesToBase64(recoveryBlob),
    },
    identity: {
      suite,
      fpr,
      kemPublicKey: kemKp.publicKey,
      kemPrivateKey: kemKp.privateKey,
      sigPublicKey: sigKp.publicKey,
      sigPrivateKey: sigKp.privateKey,
    },
    recoveryCode,
  };
}

export async function unlockVaultIdentity(
  bundle: ProtectedKeyBundle,
  passphrase: string
): Promise<VaultIdentity> {
  const kemPk = base64ToBytes(bundle.kem_pk);
  const sigPk = base64ToBytes(bundle.sig_pk);
  const computedFpr = await computeUserFingerprint(bundle.suite, kemPk, sigPk);
  if (computedFpr !== bundle.fpr) {
    throw new IntegrityCheckError("Public key fingerprint mismatch");
  }
  const kek = await derivePassphraseKey(passphrase, bundle.kdf_params);
  const privBytes = await aesGcmUnwrap(
    kek,
    base64ToBytes(bundle.enc_private),
    keyBundleAad(bundle.suite, bundle.fpr, "passphrase")
  );
  const { kemSk, sigSk } = deserializePrivateBundle(privBytes);
  return {
    suite: bundle.suite,
    fpr: bundle.fpr,
    kemPublicKey: kemPk,
    kemPrivateKey: kemSk,
    sigPublicKey: sigPk,
    sigPrivateKey: sigSk,
  };
}

export async function recoverVaultIdentity(
  bundle: ProtectedKeyBundle,
  recoveryCode: string,
  newPassphrase: string,
  options?: { argon2MemoryKiB?: number; argon2Iterations?: number }
): Promise<{ bundle: ProtectedKeyBundle; identity: VaultIdentity; newRecoveryCode: string }> {
  const recoveryKey = hexToBytes(recoveryCode.trim());
  if (recoveryKey.length !== 32) {
    throw new IntegrityCheckError("Recovery code must be 256 bits (64 hex chars)");
  }
  const kemPk = base64ToBytes(bundle.kem_pk);
  const sigPk = base64ToBytes(bundle.sig_pk);
  const computedFpr = await computeUserFingerprint(bundle.suite, kemPk, sigPk);
  if (computedFpr !== bundle.fpr) {
    throw new IntegrityCheckError("Public key fingerprint mismatch");
  }
  const privBytes = await aesGcmUnwrap(
    recoveryKey,
    base64ToBytes(bundle.recovery_blob),
    keyBundleAad(bundle.suite, bundle.fpr, "recovery")
  );
  const { kemSk, sigSk } = deserializePrivateBundle(privBytes);

  const newKdfParams: Argon2Params = {
    algorithm: "argon2id",
    memory_kib: options?.argon2MemoryKiB ?? DEFAULT_ARGON2_MEMORY_KIB,
    iterations: options?.argon2Iterations ?? DEFAULT_ARGON2_ITERATIONS,
    parallelism: DEFAULT_ARGON2_PARALLELISM,
    salt_b64: bytesToBase64(crypto.getRandomValues(new Uint8Array(16))),
  };
  const newKek = await derivePassphraseKey(newPassphrase, newKdfParams);
  const newEncPrivate = await aesGcmWrap(newKek, privBytes, keyBundleAad(bundle.suite, bundle.fpr, "passphrase"));

  const newRecoveryCode = generateRecoveryCode();
  const newRecoveryBlob = await aesGcmWrap(
    hexToBytes(newRecoveryCode),
    privBytes,
    keyBundleAad(bundle.suite, bundle.fpr, "recovery")
  );

  return {
    bundle: {
      ...bundle,
      enc_private: bytesToBase64(newEncPrivate),
      kdf_params: newKdfParams,
      recovery_blob: bytesToBase64(newRecoveryBlob),
    },
    identity: {
      suite: bundle.suite,
      fpr: bundle.fpr,
      kemPublicKey: kemPk,
      kemPrivateKey: kemSk,
      sigPublicKey: sigPk,
      sigPrivateKey: sigSk,
    },
    newRecoveryCode,
  };
}

async function deriveSubkey(dek: Uint8Array, info: Uint8Array): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey("raw", dek as BufferSource, "HKDF", false, [
    "deriveKey",
  ]);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(32),
      info: info as BufferSource,
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export async function encryptAndSignFile(params: {
  owner: VaultIdentity;
  fileId: string;
  version?: number;
  revision?: number;
  plaintext: Uint8Array;
  metadata: FileMetadata;
  recipients: RecipientPublicKey[];
  chunkSize?: number;
}): Promise<EncryptedFilePackage> {
  const version = params.version ?? 1;
  const revision = params.revision ?? 1;
  const chunkSize = params.chunkSize ?? CHUNK_SIZE_BYTES;
  const suite = params.owner.suite;
  const { hpke, signature } = createSuiteProviders(suite);

  const dek = crypto.getRandomValues(new Uint8Array(32));
  const chunkKey = await deriveSubkey(dek, SUBKEY_INFO_CHUNKS);
  const metaKey = await deriveSubkey(dek, SUBKEY_INFO_METADATA);
  const aad = buildEnvelopeAad(suite, params.fileId, version);

  // Encrypt metadata blob with its own HKDF subkey + random nonce
  const metaNonce = crypto.getRandomValues(new Uint8Array(12));
  const metaCtBuf = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: metaNonce as BufferSource, additionalData: aad as BufferSource },
    metaKey,
    utf8Enc.encode(JSON.stringify(params.metadata)) as BufferSource
  );
  const metaBlob = concatBytes(metaNonce, new Uint8Array(metaCtBuf));

  // Encrypt chunks (always at least 1 chunk, even for empty files)
  const chunks: Uint8Array[] = [];
  const chunkHashes: string[] = [];
  const totalChunks = Math.max(1, Math.ceil(params.plaintext.length / chunkSize));

  for (let i = 0; i < totalChunks; i++) {
    const start = i * chunkSize;
    const end = Math.min(start + chunkSize, params.plaintext.length);
    const slice = params.plaintext.subarray(start, end);
    const isFinal = i === totalChunks - 1;
    const nonce = buildChunkNonce(i, isFinal);
    const ctBuf = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce as BufferSource, additionalData: aad as BufferSource },
      chunkKey,
      slice as BufferSource
    );
    const ctBytes = new Uint8Array(ctBuf);
    chunks.push(ctBytes);
    chunkHashes.push(await sha256Hex(ctBytes));
  }

  // Wrap DEK for unique recipient list (always includes owner)
  const byFpr = new Map<string, Uint8Array>();
  byFpr.set(params.owner.fpr, params.owner.kemPublicKey);
  for (const r of params.recipients) {
    byFpr.set(r.fpr, r.kemPublicKey);
  }
  const manifestRecipients: ManifestRecipient[] = [];
  for (const [fpr, kemPk] of byFpr.entries()) {
    const info = buildHpkeInfo(suite, params.fileId, version, fpr);
    const wrapped = await hpke.seal(kemPk, dek, info);
    manifestRecipients.push({ fpr, wrapped_dek: bytesToBase64(wrapped) });
  }
  manifestRecipients.sort((a, b) => a.fpr.localeCompare(b.fpr));

  const manifest: VaultManifest = {
    suite,
    file_id: params.fileId,
    version,
    revision,
    owner_fpr: params.owner.fpr,
    chunk_size: chunkSize,
    chunks: chunkHashes,
    meta_ct: bytesToBase64(metaBlob),
    recipients: manifestRecipients,
  };

  const { message, ctx } = prepareManifestSigningInput(manifest);
  const sig = signature.sign(params.owner.sigPrivateKey, message, ctx);

  return {
    manifest,
    signature: sig,
    chunks,
    plaintextBytes: params.plaintext.length,
  };
}

export async function decryptAndVerifyFile(params: {
  recipient: VaultIdentity;
  ownerSigPublicKey: Uint8Array;
  manifest: VaultManifest;
  signature: Uint8Array;
  chunks: Uint8Array[];
}): Promise<{ plaintext: Uint8Array; metadata: FileMetadata }> {
  const { manifest } = params;
  if (manifest.suite !== params.recipient.suite) {
    throw new IntegrityCheckError("Suite mismatch between recipient key and manifest");
  }
  const { hpke, signature } = createSuiteProviders(manifest.suite);

  // 1. Verify manifest signature BEFORE decrypting anything (TRD §2)
  const { message, ctx } = prepareManifestSigningInput(manifest);
  if (!signature.verify(params.ownerSigPublicKey, message, params.signature, ctx)) {
    throw new IntegrityCheckError("Integrity check failed. Nothing was saved.");
  }

  // 2. Verify chunk count and exact SHA-256 hash order before decrypting
  if (params.chunks.length !== manifest.chunks.length || manifest.chunks.length === 0) {
    throw new IntegrityCheckError("Chunk count mismatch or truncated file. Nothing was saved.");
  }
  for (let i = 0; i < manifest.chunks.length; i++) {
    const hash = await sha256Hex(params.chunks[i]!);
    if (hash !== manifest.chunks[i]) {
      throw new IntegrityCheckError(`Chunk ${i} hash mismatch. Nothing was saved.`);
    }
  }

  // 3. Unwrap DEK via RFC 9180 HPKE
  const recipientEntry = manifest.recipients.find((r) => r.fpr === params.recipient.fpr);
  if (!recipientEntry) {
    throw new IntegrityCheckError("No wrapped DEK for this recipient");
  }
  const info = buildHpkeInfo(manifest.suite, manifest.file_id, manifest.version, params.recipient.fpr);
  let dek: Uint8Array;
  try {
    dek = await hpke.open(
      params.recipient.kemPrivateKey,
      base64ToBytes(recipientEntry.wrapped_dek),
      info
    );
  } catch {
    throw new IntegrityCheckError("Failed to unwrap DEK. Nothing was saved.");
  }

  const chunkKey = await deriveSubkey(dek, SUBKEY_INFO_CHUNKS);
  const metaKey = await deriveSubkey(dek, SUBKEY_INFO_METADATA);
  const aad = buildEnvelopeAad(
    manifest.content_suite ?? manifest.suite,
    manifest.file_id,
    manifest.version
  );

  // 4. Decrypt metadata
  const metaBlob = base64ToBytes(manifest.meta_ct);
  if (metaBlob.length <= 12 + 16) {
    throw new IntegrityCheckError("Metadata blob is truncated. Nothing was saved.");
  }
  let metadata: FileMetadata;
  try {
    const metaPtBuf = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: metaBlob.slice(0, 12) as BufferSource,
        additionalData: aad as BufferSource,
      },
      metaKey,
      metaBlob.slice(12) as BufferSource
    );
    metadata = JSON.parse(utf8Dec.decode(new Uint8Array(metaPtBuf))) as FileMetadata;
  } catch {
    throw new IntegrityCheckError("Metadata authentication failed. Nothing was saved.");
  }

  // 5. Authenticate ALL chunks before releasing ANY output
  const decryptedChunks: Uint8Array[] = [];
  for (let i = 0; i < params.chunks.length; i++) {
    const isFinal = i === params.chunks.length - 1;
    const nonce = buildChunkNonce(i, isFinal);
    try {
      const ptBuf = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: nonce as BufferSource, additionalData: aad as BufferSource },
        chunkKey,
        params.chunks[i]! as BufferSource
      );
      decryptedChunks.push(new Uint8Array(ptBuf));
    } catch {
      throw new IntegrityCheckError(`Chunk ${i} authentication failed. Nothing was saved.`);
    }
  }

  return { plaintext: concatBytes(...decryptedChunks), metadata };
}

const TRUST_DB_NAME = "lattice-trust-store";
const TRUST_STORE_NAME = "pins";

function openTrustDb(): Promise<IDBDatabase | null> {
  if (typeof indexedDB === "undefined") return Promise.resolve(null);
  return new Promise((resolve) => {
    try {
      const req = indexedDB.open(TRUST_DB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(TRUST_STORE_NAME)) {
          db.createObjectStore(TRUST_STORE_NAME);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

/** First-use pinning + manual fingerprint confirmation store backed by IndexedDB (public pins only, F9). */
export class RecipientTrustStore {
  private readonly pins = new Map<string, string>();
  private hydratePromise: Promise<void> | null = null;

  hydrate(): Promise<void> {
    if (this.hydratePromise) return this.hydratePromise;
    this.hydratePromise = (async () => {
      const db = await openTrustDb();
      if (!db) return;
      await new Promise<void>((resolve) => {
        try {
          const tx = db.transaction(TRUST_STORE_NAME, "readonly");
          const store = tx.objectStore(TRUST_STORE_NAME);
          const keysReq = store.getAllKeys();
          const valsReq = store.getAll();
          tx.oncomplete = () => {
            const keys = keysReq.result ?? [];
            const vals = valsReq.result ?? [];
            for (let i = 0; i < keys.length; i++) {
              const k = keys[i];
              const v = vals[i];
              if (typeof k === "string" && typeof v === "string" && !this.pins.has(k)) {
                this.pins.set(k, v);
              }
            }
            db.close();
            resolve();
          };
          tx.onerror = () => {
            db.close();
            resolve();
          };
        } catch {
          db.close();
          resolve();
        }
      });
    })();
    return this.hydratePromise;
  }

  private persistPin(key: string, fpr: string): void {
    void openTrustDb().then((db) => {
      if (!db) return;
      try {
        const tx = db.transaction(TRUST_STORE_NAME, "readwrite");
        tx.objectStore(TRUST_STORE_NAME).put(fpr, key);
        tx.oncomplete = () => db.close();
        tx.onerror = () => db.close();
      } catch {
        db.close();
      }
    });
  }

  pinOrVerify(userId: string, currentFpr: string): "pinned" | "trusted" {
    const existing = this.pins.get(userId);
    if (!existing) {
      this.pins.set(userId, currentFpr);
      this.persistPin(userId, currentFpr);
      return "pinned";
    }
    if (existing !== currentFpr) {
      throw new KeyChangeBlockedError(userId, existing, currentFpr);
    }
    return "trusted";
  }

  confirmKeyChange(userId: string, newFpr: string): void {
    this.pins.set(userId, newFpr);
    this.persistPin(userId, newFpr);
  }
}

/** Verify signer public key matches local identity (self-owned) or pinned remote owner key bound to expectedOwnerFpr. */
export async function verifySignerKeyBinding(params: {
  trustStore: RecipientTrustStore;
  ownerId: string;
  suite?: SuiteId;
  expectedOwnerFpr: string;
  ownerSigPublicKey: Uint8Array;
  ownerKemPublicKey?: Uint8Array;
  selfIdentity: VaultIdentity;
}): Promise<"self" | "pinned" | "trusted"> {
  await params.trustStore.hydrate();
  if (params.expectedOwnerFpr === params.selfIdentity.fpr) {
    const expected = bytesToHex(params.selfIdentity.sigPublicKey);
    const actual = bytesToHex(params.ownerSigPublicKey);
    if (actual !== expected) {
      throw new IntegrityCheckError(
        "Server returned a signing public key that does not match your unlocked identity."
      );
    }
    return "self";
  }
  if (params.suite && params.ownerKemPublicKey) {
    const derivedFpr = await computeUserFingerprint(
      params.suite,
      params.ownerKemPublicKey,
      params.ownerSigPublicKey
    );
    if (derivedFpr !== params.expectedOwnerFpr) {
      throw new IntegrityCheckError(
        "Server returned a signer key pair whose fingerprint does not match the manifest owner_fpr."
      );
    }
  }
  const sigFpr = await sha256Hex(params.ownerSigPublicKey);
  return params.trustStore.pinOrVerify(`signer:${params.ownerId}`, sigFpr);
}
