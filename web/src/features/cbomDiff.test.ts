import { describe, expect, it } from "vitest";
import { diffCbomFindings } from "./cbomDiff";

describe("CBOM baseline diff", () => {
  it("classifies added, existing, and resolved findings", () => {
    const baseline = {
      components: [
        {
          name: "SHA-1",
          properties: [{ name: "pqc:class", value: "classically_weak" }],
          evidence: { occurrences: [{ location: "a.py:1" }] },
        },
        {
          name: "MD5",
          properties: [{ name: "pqc:class", value: "classically_weak" }],
          evidence: { occurrences: [{ location: "old.py:2" }] },
        },
      ],
    };
    const current = [
      { class: "classically_weak", algorithm: "SHA-1", location: "a.py:1" },
      { class: "quantum_vulnerable", algorithm: "RSA-2048", location: "new.py:5" },
    ];
    const diff = diffCbomFindings(baseline, current);
    expect(diff.existing).toHaveLength(1);
    expect(diff.added).toHaveLength(1);
    expect(diff.added[0]!.algorithm).toBe("RSA-2048");
    expect(diff.resolved).toHaveLength(1);
    expect(diff.resolved[0]!.algorithm).toBe("MD5");
  });
});
