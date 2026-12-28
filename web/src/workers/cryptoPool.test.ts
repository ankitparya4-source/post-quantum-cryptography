import { describe, expect, it } from "vitest";
import { collectTransferables, extractRequestTransferables } from "./cryptoPool";

describe("cryptoPool zero-copy transfer helpers", () => {
  it("extracts unique standalone ArrayBuffers and skips subarrays", () => {
    const standaloneA = new Uint8Array(64);
    const backing = new Uint8Array(128);
    const slice = backing.subarray(16, 48);
    const dupView = new Uint8Array(standaloneA.buffer);

    const out = collectTransferables([standaloneA, slice, dupView, undefined]);
    expect(out).toHaveLength(1);
    expect(out[0]).toBe(standaloneA.buffer);
  });

  it("extracts transferables for encrypt_chunk streaming requests", () => {
    const chunk = new Uint8Array(1024);
    const out = extractRequestTransferables({
      id: 1,
      type: "encrypt_chunk",
      streamId: "s1",
      chunkIndex: 0,
      chunk,
    });
    expect(out).toEqual([chunk.buffer]);
  });
});
