import { describe, expect, it } from "vitest";
import { diffCbomFindings } from "./cbomDiff";

describe("cbomDiff edge cases (TEST-03)", () => {
  it("handles empty baselines and identifies added vs resolved findings", () => {
    const diffEmpty = diffCbomFindings({ components: [] }, []);
    expect(diffEmpty.added).toHaveLength(0);
    expect(diffEmpty.existing).toHaveLength(0);
    expect(diffEmpty.resolved).toHaveLength(0);

    const baseline = {
      components: [
        {
          name: "RSA-2048",
          properties: [{ name: "pqc:class", value: "quantum-vulnerable" }],
          evidence: { occurrences: [{ location: "a.py:1" }] },
        },
      ],
    };
    const current = [{ class: "classically-weak", algorithm: "MD5", location: "b.py:2" }];
    const diff = diffCbomFindings(baseline, current);
    expect(diff.added).toHaveLength(1);
    expect(diff.resolved).toHaveLength(1);
    expect(diff.existing).toHaveLength(0);
  });
});
