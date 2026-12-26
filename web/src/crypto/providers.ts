/**
 * Browser-side cryptographic suite providers (TRD §2).
 *
 * Uses standard RFC 9180 HPKE (Base mode) with X-Wing (0x647A) or DHKEM-X25519
 * for DEK wrapping, and ML-DSA-65 (FIPS 204) or Ed25519 for manifest signing.
 */

import {
  Aes256Gcm,
  CipherSuite,
  DhkemX25519HkdfSha256,
  HkdfSha256,
} from "@hpke/core";
import { XWing } from "@hpke/hybridkem-x-wing";
import { ed25519 } from "@noble/curves/ed25519.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

import type { SuiteId } from "./envelope";

export interface RawKeyPair {
  algorithm: string;
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

export interface BrowserHPKEProvider {
  readonly kemName: string;
  readonly kemId: number;
  readonly encSize: number;
  generateKeyPair(): Promise<RawKeyPair>;
  seal(recipientPk: Uint8Array, plaintext: Uint8Array, info?: Uint8Array): Promise<Uint8Array>;
  open(recipientSk: Uint8Array, wrapped: Uint8Array, info?: Uint8Array): Promise<Uint8Array>;
}

export interface BrowserSignatureProvider {
  readonly algorithm: string;
  readonly supportsContext: boolean;
  keygen(): RawKeyPair;
  sign(secretKey: Uint8Array, message: Uint8Array, ctx?: Uint8Array): Uint8Array;
  verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array, ctx?: Uint8Array): boolean;
}

export class ContextNotSupportedError extends Error {
  constructor(algorithm: string) {
    super(`Signature algorithm ${algorithm} does not support non-empty context`);
    this.name = "ContextNotSupportedError";
  }
}

class HpkeWrapper implements BrowserHPKEProvider {
  private readonly suite: CipherSuite;
  readonly kemName: string;
  readonly kemId: number;
  readonly encSize: number;

  constructor(kem: XWing | DhkemX25519HkdfSha256, kemName: string) {
    this.suite = new CipherSuite({
      kem,
      kdf: new HkdfSha256(),
      aead: new Aes256Gcm(),
    });
    this.kemName = kemName;
    this.kemId = kem.id;
    this.encSize = kem.encSize;
  }

  async generateKeyPair(): Promise<RawKeyPair> {
    const kp = await this.suite.kem.generateKeyPair();
    const pkBuf = await this.suite.kem.serializePublicKey(kp.publicKey);
    const skBuf = await this.suite.kem.serializePrivateKey(kp.privateKey);
    return {
      algorithm: this.kemName,
      publicKey: new Uint8Array(pkBuf),
      privateKey: new Uint8Array(skBuf),
    };
  }

  async seal(
    recipientPk: Uint8Array,
    plaintext: Uint8Array,
    info: Uint8Array = new Uint8Array(0)
  ): Promise<Uint8Array> {
    const pk = await this.suite.kem.deserializePublicKey(recipientPk);
    const res = await this.suite.seal(
      { recipientPublicKey: pk, info: info as BufferSource },
      plaintext as BufferSource
    );
    const enc = new Uint8Array(res.enc);
    const ct = new Uint8Array(res.ct);
    const combined = new Uint8Array(enc.length + ct.length);
    combined.set(enc, 0);
    combined.set(ct, enc.length);
    return combined;
  }

  async open(
    recipientSk: Uint8Array,
    wrapped: Uint8Array,
    info: Uint8Array = new Uint8Array(0)
  ): Promise<Uint8Array> {
    if (wrapped.length <= this.encSize) {
      throw new Error(`Wrapped HPKE payload too short: ${wrapped.length} <= ${this.encSize}`);
    }
    const enc = wrapped.slice(0, this.encSize);
    const ct = wrapped.slice(this.encSize);
    const sk = await this.suite.kem.deserializePrivateKey(recipientSk);
    const pt = await this.suite.open(
      { recipientKey: sk, enc: enc as BufferSource, info: info as BufferSource },
      ct as BufferSource
    );
    return new Uint8Array(pt);
  }
}

class MLDSA65Provider implements BrowserSignatureProvider {
  readonly algorithm = "ML-DSA-65";
  readonly supportsContext = true;

  keygen(): RawKeyPair {
    const { publicKey, secretKey } = ml_dsa65.keygen();
    return { algorithm: this.algorithm, publicKey, privateKey: secretKey };
  }

  sign(secretKey: Uint8Array, message: Uint8Array, ctx: Uint8Array = new Uint8Array(0)): Uint8Array {
    return ml_dsa65.sign(message, secretKey, ctx.length > 0 ? { context: ctx } : undefined);
  }

  verify(
    publicKey: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array,
    ctx: Uint8Array = new Uint8Array(0)
  ): boolean {
    try {
      return ml_dsa65.verify(signature, message, publicKey, ctx.length > 0 ? { context: ctx } : undefined);
    } catch {
      return false;
    }
  }
}

class Ed25519Provider implements BrowserSignatureProvider {
  readonly algorithm = "Ed25519";
  readonly supportsContext = false;

  keygen(): RawKeyPair {
    const { publicKey, secretKey } = ed25519.keygen();
    return { algorithm: this.algorithm, publicKey, privateKey: secretKey };
  }

  sign(secretKey: Uint8Array, message: Uint8Array, ctx: Uint8Array = new Uint8Array(0)): Uint8Array {
    if (ctx.length > 0) {
      throw new ContextNotSupportedError(this.algorithm);
    }
    return ed25519.sign(message, secretKey);
  }

  verify(
    publicKey: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array,
    ctx: Uint8Array = new Uint8Array(0)
  ): boolean {
    if (ctx.length > 0) {
      throw new ContextNotSupportedError(this.algorithm);
    }
    try {
      return ed25519.verify(signature, message, publicKey);
    } catch {
      return false;
    }
  }
}

export function createSuiteProviders(suiteId: SuiteId): {
  hpke: BrowserHPKEProvider;
  signature: BrowserSignatureProvider;
} {
  if (suiteId === "V1") {
    return {
      hpke: new HpkeWrapper(new XWing(), "X-Wing"),
      signature: new MLDSA65Provider(),
    };
  }
  if (suiteId === "C1") {
    return {
      hpke: new HpkeWrapper(new DhkemX25519HkdfSha256(), "DHKEM-X25519"),
      signature: new Ed25519Provider(),
    };
  }
  throw new Error(`Unknown crypto suite: ${String(suiteId)}`);
}
