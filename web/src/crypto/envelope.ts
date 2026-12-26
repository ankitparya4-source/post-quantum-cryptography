/**
 * Vault envelope helpers matching backend/app/crypto/envelope.py byte-for-byte.
 */

import { jcsCanonicalize } from "./jcs";

export const CHUNK_SIZE_BYTES = 1048576; // 1 MiB
export const CHUNK_NONCE_SIZE = 12;
export const HPKE_INFO_PREFIX = new TextEncoder().encode("pqc-vault/dek/v1");
export const MANIFEST_CONTEXT = "pqc-vault/manifest/v1";
export const MANIFEST_CONTEXT_BYTES = new TextEncoder().encode(MANIFEST_CONTEXT);
export const SUBKEY_INFO_CHUNKS = new TextEncoder().encode("pqc-vault/subkey/chunks/v1");
export const SUBKEY_INFO_METADATA = new TextEncoder().encode("pqc-vault/subkey/meta/v1");

export type SuiteId = "V1" | "C1";

export interface ManifestRecipient {
  fpr: string;
  wrapped_dek: string; // base64(enc || ct)
}

export interface VaultManifest {
  suite: SuiteId;
  content_suite?: SuiteId; // Present after re-wrap when stored chunks still carry legacy AAD suite
  file_id: string;
  version: number;
  revision: number;
  owner_fpr: string;
  chunk_size: number;
  chunks: string[];
  meta_ct: string;
  recipients: ManifestRecipient[];
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i]!.toString(16).padStart(2, "0");
  }
  return hex;
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) {
    throw new RangeError("Hex string must have even length");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function buildChunkNonce(chunkIndex: bigint | number, isFinal: boolean): Uint8Array {
  const idx = BigInt(chunkIndex);
  const maxCounter = (1n << 88n) - 1n;
  if (idx < 0n || idx > maxCounter) {
    throw new RangeError(`Chunk index out of range: ${idx.toString()}`);
  }
  const nonce = new Uint8Array(CHUNK_NONCE_SIZE);
  let rem = idx;
  for (let i = 10; i >= 0; i--) {
    nonce[i] = Number(rem & 0xffn);
    rem >>= 8n;
  }
  nonce[11] = isFinal ? 0x01 : 0x00;
  return nonce;
}

export function buildEnvelopeAad(suite: SuiteId, fileId: string, version: number): Uint8Array {
  if (!Number.isInteger(version) || version < 1) {
    throw new RangeError(`File version must be >= 1, got ${version}`);
  }
  return jcsCanonicalize({ suite, file_id: fileId, version });
}

export function buildHpkeInfo(
  suite: SuiteId,
  fileId: string,
  version: number,
  recipientFpr: string
): Uint8Array {
  if (!Number.isInteger(version) || version < 1) {
    throw new RangeError(`File version must be >= 1, got ${version}`);
  }
  return concatBytes(
    HPKE_INFO_PREFIX,
    jcsCanonicalize({
      suite,
      file_id: fileId,
      version,
      recipient_fpr: recipientFpr,
    })
  );
}

export async function sha256Hex(data: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", data as BufferSource);
  return bytesToHex(new Uint8Array(digest));
}

export async function computeUserFingerprint(
  suite: SuiteId,
  kemPk: Uint8Array,
  sigPk: Uint8Array
): Promise<string> {
  const canonical = jcsCanonicalize({
    suite,
    kem_pk: bytesToBase64(kemPk),
    sig_pk: bytesToBase64(sigPk),
  });
  return sha256Hex(canonical);
}

export function prepareManifestSigningInput(manifest: VaultManifest): {
  message: Uint8Array;
  ctx: Uint8Array;
} {
  const canonical = jcsCanonicalize(manifest);
  if (manifest.suite === "V1") {
    return { message: canonical, ctx: MANIFEST_CONTEXT_BYTES };
  }
  return { message: concatBytes(MANIFEST_CONTEXT_BYTES, canonical), ctx: new Uint8Array(0) };
}
