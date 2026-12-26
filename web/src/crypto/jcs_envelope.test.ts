import { describe, expect, it } from "vitest";
import {
  ContextNotSupportedError,
  buildChunkNonce,
  buildEnvelopeAad,
  buildHpkeInfo,
  bytesToHex,
  computeUserFingerprint,
  createSuiteProviders,
  jcsCanonicalize,
  prepareManifestSigningInput,
  type VaultManifest,
} from "./index";

const dec = new TextDecoder();
const enc = new TextEncoder();

describe("RFC 8785 JCS", () => {
  it("sorts object keys and strips insignificant whitespace", () => {
    const out = dec.decode(jcsCanonicalize({ version: 1, suite: "V1", file_id: "abc" }));
    expect(out).toBe('{"file_id":"abc","suite":"V1","version":1}');
  });

  it("matches RFC 8785 number edge cases", () => {
    expect(dec.decode(jcsCanonicalize([-0, 0, 1.0, true, null]))).toBe("[0,0,1,true,null]");
  });
});

describe("Vault envelope helpers", () => {
  it("builds 12-byte big-endian nonce with final flag", () => {
    expect(bytesToHex(buildChunkNonce(0, false))).toBe("000000000000000000000000");
    expect(bytesToHex(buildChunkNonce(258, true))).toBe("000000000000000000010201");
  });

  it("builds canonical AAD and HPKE info", () => {
    expect(dec.decode(buildEnvelopeAad("V1", "id-1", 2))).toBe(
      '{"file_id":"id-1","suite":"V1","version":2}'
    );
    expect(dec.decode(buildHpkeInfo("V1", "id-1", 2, "deadbeef"))).toBe(
      'pqc-vault/dek/v1{"file_id":"id-1","recipient_fpr":"deadbeef","suite":"V1","version":2}'
    );
  });

  it("computes deterministic fingerprint", async () => {
    const fpr = await computeUserFingerprint("C1", new Uint8Array([1, 2, 3]), new Uint8Array([4, 5, 6]));
    expect(fpr).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("Suite providers (V1 & C1)", () => {
  it("V1 X-Wing HPKE roundtrip and tamper rejection", async () => {
    const { hpke } = createSuiteProviders("V1");
    expect(hpke.kemId).toBe(0x647a);
    const kp = await hpke.generateKeyPair();
    expect(kp.publicKey.length).toBe(1216);
    const dek = crypto.getRandomValues(new Uint8Array(32));
    const info = buildHpkeInfo("V1", "file-1", 1, "aa".repeat(32));
    const wrapped = await hpke.seal(kp.publicKey, dek, info);
    expect(wrapped.length).toBe(1168); // 1120 enc + 32 dek + 16 tag
    const opened = await hpke.open(kp.privateKey, wrapped, info);
    expect(bytesToHex(opened)).toBe(bytesToHex(dek));

    // Wrong info must fail closed
    await expect(hpke.open(kp.privateKey, wrapped, enc.encode("wrong"))).rejects.toThrow();
    // Tampered ciphertext must fail closed
    const bad = wrapped.slice();
    bad[bad.length - 1] = bad[bad.length - 1]! ^ 0xff;
    await expect(hpke.open(kp.privateKey, bad, info)).rejects.toThrow();
  });

  it("V1 ML-DSA-65 manifest signing honors context", () => {
    const { signature } = createSuiteProviders("V1");
    const kp = signature.keygen();
    expect(kp.publicKey.length).toBe(1952);
    const manifest: VaultManifest = {
      suite: "V1",
      file_id: "00000000-0000-4000-8000-000000000001",
      version: 1,
      revision: 1,
      owner_fpr: "00".repeat(32),
      chunk_size: 1048576,
      chunks: ["11".repeat(32)],
      meta_ct: "AAAA",
      recipients: [{ fpr: "22".repeat(32), wrapped_dek: "BBBB" }],
    };
    const { message, ctx } = prepareManifestSigningInput(manifest);
    const sig = signature.sign(kp.privateKey, message, ctx);
    expect(sig.length).toBe(3309);
    expect(signature.verify(kp.publicKey, message, sig, ctx)).toBe(true);
    expect(signature.verify(kp.publicKey, message, sig, new Uint8Array(0))).toBe(false);
  });

  it("C1 DHKEM-X25519 HPKE and Ed25519 roundtrip + rejects non-empty ctx", async () => {
    const { hpke, signature } = createSuiteProviders("C1");
    const kp = await hpke.generateKeyPair();
    expect(kp.publicKey.length).toBe(32);
    const dek = crypto.getRandomValues(new Uint8Array(32));
    const info = buildHpkeInfo("C1", "file-2", 1, "bb".repeat(32));
    const wrapped = await hpke.seal(kp.publicKey, dek, info);
    expect(wrapped.length).toBe(80); // 32 enc + 32 dek + 16 tag
    const opened = await hpke.open(kp.privateKey, wrapped, info);
    expect(bytesToHex(opened)).toBe(bytesToHex(dek));

    const skp = signature.keygen();
    expect(skp.publicKey.length).toBe(32);
    expect(() => signature.sign(skp.privateKey, enc.encode("m"), enc.encode("ctx"))).toThrow(
      ContextNotSupportedError
    );
    expect(() =>
      signature.verify(skp.publicKey, enc.encode("m"), new Uint8Array(64), enc.encode("ctx"))
    ).toThrow(ContextNotSupportedError);
  });
});
