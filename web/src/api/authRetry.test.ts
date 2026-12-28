import { describe, expect, it } from "vitest";

/**
 * Pure single-flight refresh helper contract test (TEST-03 / BUG-03).
 * Mirrors App.tsx apiFetch() behavior so concurrent 401s share one refresh call.
 */
async function runSingleFlightRefresh(
  inFlightRef: { current: Promise<string | null> | null },
  refreshFn: () => Promise<string | null>
): Promise<string | null> {
  if (!inFlightRef.current) {
    inFlightRef.current = refreshFn().finally(() => {
      inFlightRef.current = null;
    });
  }
  return inFlightRef.current;
}

describe("single-flight 401 token refresh contract (TEST-03)", () => {
  it("deduplicates concurrent refresh calls into exactly one request", async () => {
    let calls = 0;
    const ref: { current: Promise<string | null> | null } = { current: null };
    const refreshFn = async () => {
      calls += 1;
      await new Promise((r) => setTimeout(r, 15));
      return "fresh-token";
    };

    const [t1, t2, t3] = await Promise.all([
      runSingleFlightRefresh(ref, refreshFn),
      runSingleFlightRefresh(ref, refreshFn),
      runSingleFlightRefresh(ref, refreshFn),
    ]);
    expect(calls).toBe(1);
    expect(t1).toBe("fresh-token");
    expect(t2).toBe("fresh-token");
    expect(t3).toBe("fresh-token");
    expect(ref.current).toBeNull();
  });
});
