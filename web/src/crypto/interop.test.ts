import { readFileSync, writeFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  base64ToBytes,
  buildEnvelopeAad,
  buildHpkeInfo,
  bytesToBase64,
  bytesToHex,
  computeUserFingerprint,
  createSuiteProviders,
  prepareManifestSigningInput,
  type SuiteId,
  type VaultManifest,
} from "./index";

const mode = process.env.PQC_INTEROP_MODE;
const inFile = process.env.PQC_INTEROP_IN;
const outFile = process.env.PQC_INTEROP_OUT;

describe.skipIf(!mode)("Browser <-> Python Interop", () => {
  it("generates browser bundle for Python verification", async () => {
    if (mode !== "generate") return;
    expect(outFile).toBeTruthy();

    const suites: SuiteId[] = ["V1", "C1"];
    const bundle: Record<string, unknown> = {};

    for (const suiteId of suites) {
      const { hpke, signature } = createSuiteProviders(suiteId);
      const kemKp = await hpke.generateKeyPair();
      const sigKp = signature.keygen();
      const fpr = await computeUserFingerprint(suiteId, kemKp.publicKey, sigKp.publicKey);
      const fileId = `interop-${suiteId.toLowerCase()}-0001`;
      const dek = crypto.getRandomValues(new Uint8Array(32));
      const info = buildHpkeInfo(suiteId, fileId, 1, fpr);
      const aad = buildEnvelopeAad(suiteId, fileId, 1);
      const wrapped = await hpke.seal(kemKp.publicKey, dek, info);

      const manifest: VaultManifest = {
        suite: suiteId,
        file_id: fileId,
        version: 1,
        revision: 1,
        owner_fpr: fpr,
        chunk_size: 1048576,
        chunks: ["aa".repeat(32), "bb".repeat(32)],
        meta_ct: bytesToBase64(new Uint8Array([1, 2, 3, 4])),
        recipients: [{ fpr, wrapped_dek: bytesToBase64(wrapped) }],
      };
      const { message, ctx } = prepareManifestSigningInput(manifest);
      const sig = signature.sign(sigKp.privateKey, message, ctx);

      bundle[suiteId] = {
        kem_pk: bytesToBase64(kemKp.publicKey),
        kem_sk: bytesToBase64(kemKp.privateKey),
        sig_pk: bytesToBase64(sigKp.publicKey),
        fpr,
        file_id: fileId,
        version: 1,
        aad_b64: bytesToBase64(aad),
        info_b64: bytesToBase64(info),
        dek_b64: bytesToBase64(dek),
        wrapped_dek_b64: bytesToBase64(wrapped),
        manifest,
        signature_b64: bytesToBase64(sig),
      };
    }

    writeFileSync(outFile!, JSON.stringify(bundle, null, 2), "utf8");
  });

  it("verifies Python -> Browser HPKE and signatures", async () => {
    if (mode !== "verify") return;
    expect(inFile).toBeTruthy();

    const data = JSON.parse(readFileSync(inFile!, "utf8")) as Record<
      string,
      Record<string, string>
    >;

    for (const suiteId of Object.keys(data) as SuiteId[]) {
      const item = data[suiteId]!;
      const { hpke, signature } = createSuiteProviders(suiteId);

      const kemSk = base64ToBytes(item.kem_sk!);
      const info = base64ToBytes(item.info_b64!);
      const expectedDek = base64ToBytes(item.dek_b64!);
      const wrapped = base64ToBytes(item.wrapped_dek_b64!);
      const opened = await hpke.open(kemSk, wrapped, info);
      expect(bytesToHex(opened)).toBe(bytesToHex(expectedDek));

      const sigPk = base64ToBytes(item.sig_pk_b64!);
      const msg = base64ToBytes(item.msg_b64!);
      const ctx = base64ToBytes(item.ctx_b64!);
      const sig = base64ToBytes(item.sig_b64!);
      expect(signature.verify(sigPk, msg, sig, ctx)).toBe(true);
    }
  });
});
