/**
 * Client-driven resumable suite migration engine (A1 / F11, TRD §2).
 *
 * Server holds zero keys; all decryption, re-wrapping, re-encryption, and
 * re-signing occur in the browser.
 *
 * Modes:
 *   - "re-wrap":    New HPKE wrap + new signature under target suite; SAME DEK/chunks.
 *                   Does NOT protect already-harvested data.
 *   - "re-encrypt": NEW DEK, NEW chunks, NEW metadata blob, NEW wraps + signature.
 *                   Does NOT protect captured copies; protects against future captures.
 */

import {
  base64ToBytes,
  buildHpkeInfo,
  bytesToBase64,
  prepareManifestSigningInput,
  type ManifestRecipient,
  type SuiteId,
  type VaultManifest,
} from "./envelope";
import { createSuiteProviders } from "./providers";
import {
  IntegrityCheckError,
  decryptAndVerifyFile,
  encryptAndSignFile,
  type RecipientPublicKey,
  type VaultIdentity,
} from "./vault";

export type MigrationMode = "re-wrap" | "re-encrypt";
export type MigrationStatus =
  | "pending"
  | "fetching"
  | "transforming"
  | "uploading"
  | "verifying"
  | "purging"
  | "done"
  | "failed"
  | "paused";

export interface MigrationItemState {
  fileId: string;
  fromSuite: SuiteId;
  toSuite: SuiteId;
  mode: MigrationMode;
  status: MigrationStatus;
  oldVersion: number;
  newVersion?: number;
  newRevision?: number;
  protectsAlreadyHarvested: boolean;
  error?: string;
}

export interface RewrapResult {
  manifest: VaultManifest;
  signature: Uint8Array;
  protectsAlreadyHarvested: false;
}

/** Re-wrap DEK under target suite (same DEK & chunks; new revision & signature). */
export async function rewrapManifestToSuite(params: {
  legacyOwner: VaultIdentity;
  targetOwner: VaultIdentity;
  legacyManifest: VaultManifest;
  legacySignature: Uint8Array;
  targetRecipients: RecipientPublicKey[];
}): Promise<RewrapResult> {
  const { legacyManifest } = params;
  const legacyProviders = createSuiteProviders(legacyManifest.suite);
  const targetProviders = createSuiteProviders(params.targetOwner.suite);

  // 1. Verify legacy signature before unwrapping
  const legacyInput = prepareManifestSigningInput(legacyManifest);
  if (
    !legacyProviders.signature.verify(
      params.legacyOwner.sigPublicKey,
      legacyInput.message,
      params.legacySignature,
      legacyInput.ctx
    )
  ) {
    throw new IntegrityCheckError("Legacy manifest signature verification failed");
  }

  // 2. Unwrap existing DEK with legacy owner key
  const ownerEntry = legacyManifest.recipients.find((r) => r.fpr === params.legacyOwner.fpr);
  if (!ownerEntry) {
    throw new IntegrityCheckError("Legacy manifest missing owner wrapped DEK");
  }
  const legacyInfo = buildHpkeInfo(
    legacyManifest.suite,
    legacyManifest.file_id,
    legacyManifest.version,
    params.legacyOwner.fpr
  );
  const dek = await legacyProviders.hpke.open(
    params.legacyOwner.kemPrivateKey,
    base64ToBytes(ownerEntry.wrapped_dek),
    legacyInfo
  );

  // 3. Wrap the SAME DEK under target suite HPKE for owner + recipients
  const byFpr = new Map<string, Uint8Array>();
  byFpr.set(params.targetOwner.fpr, params.targetOwner.kemPublicKey);
  for (const r of params.targetRecipients) {
    byFpr.set(r.fpr, r.kemPublicKey);
  }
  const wrappedRecipients: ManifestRecipient[] = [];
  for (const [fpr, kemPk] of byFpr.entries()) {
    const info = buildHpkeInfo(
      params.targetOwner.suite,
      legacyManifest.file_id,
      legacyManifest.version,
      fpr
    );
    const wrapped = await targetProviders.hpke.seal(kemPk, dek, info);
    wrappedRecipients.push({ fpr, wrapped_dek: bytesToBase64(wrapped) });
  }
  wrappedRecipients.sort((a, b) => a.fpr.localeCompare(b.fpr));

  const newManifest: VaultManifest = {
    suite: params.targetOwner.suite,
    content_suite: legacyManifest.content_suite ?? legacyManifest.suite,
    file_id: legacyManifest.file_id,
    version: legacyManifest.version,
    revision: legacyManifest.revision + 1,
    owner_fpr: params.targetOwner.fpr,
    chunk_size: legacyManifest.chunk_size,
    chunks: [...legacyManifest.chunks],
    meta_ct: legacyManifest.meta_ct,
    recipients: wrappedRecipients,
  };
  const targetInput = prepareManifestSigningInput(newManifest);
  const newSig = targetProviders.signature.sign(
    params.targetOwner.sigPrivateKey,
    targetInput.message,
    targetInput.ctx
  );

  return {
    manifest: newManifest,
    signature: newSig,
    protectsAlreadyHarvested: false,
  };
}

/** Re-encrypt entire file under target suite with fresh DEK, chunks, and metadata (version + 1). */
export async function reencryptFileToSuite(params: {
  legacyOwner: VaultIdentity;
  targetOwner: VaultIdentity;
  legacyManifest: VaultManifest;
  legacySignature: Uint8Array;
  legacyChunks: Uint8Array[];
  targetRecipients: RecipientPublicKey[];
}) {
  const { plaintext, metadata } = await decryptAndVerifyFile({
    recipient: params.legacyOwner,
    ownerSigPublicKey: params.legacyOwner.sigPublicKey,
    manifest: params.legacyManifest,
    signature: params.legacySignature,
    chunks: params.legacyChunks,
  });

  const pkg = await encryptAndSignFile({
    owner: params.targetOwner,
    fileId: params.legacyManifest.file_id,
    version: params.legacyManifest.version + 1,
    revision: 1,
    plaintext,
    metadata,
    recipients: params.targetRecipients,
    chunkSize: params.legacyManifest.chunk_size,
  });

  return {
    ...pkg,
    protectsAlreadyHarvested: false as const,
    protectsFutureCaptures: true as const,
  };
}

/** Resumable batch tracker keeping original intact until each file verifies. */
export class MigrationBatchRunner {
  private paused = false;
  readonly items: MigrationItemState[];

  constructor(
    files: Array<{ fileId: string; fromSuite: SuiteId; oldVersion: number }>,
    toSuite: SuiteId,
    mode: MigrationMode
  ) {
    this.items = files.map((f) => ({
      fileId: f.fileId,
      fromSuite: f.fromSuite,
      toSuite,
      mode,
      status: "pending",
      oldVersion: f.oldVersion,
      protectsAlreadyHarvested: false,
    }));
  }

  pause(): void {
    this.paused = true;
  }

  resume(): void {
    this.paused = false;
  }

  async run(
    migrateOne: (item: MigrationItemState, setStatus: (s: MigrationStatus) => void) => Promise<{
      newVersion: number;
      newRevision: number;
    }>
  ): Promise<MigrationItemState[]> {
    for (const item of this.items) {
      if (item.status === "done") continue;
      if (this.paused) {
        item.status = "paused";
        continue;
      }
      try {
        const res = await migrateOne(item, (s) => {
          item.status = s;
        });
        item.newVersion = res.newVersion;
        item.newRevision = res.newRevision;
        item.error = undefined;
        item.status = "done";
      } catch (err) {
        item.status = "failed";
        item.error = err instanceof Error ? err.message : String(err);
      }
    }
    return this.items;
  }
}
