/**
 * Pure helper computing baseline CBOM diff (NEW / EXISTING / RESOLVED).
 */

export interface CbomDiffResult {
  added: Array<{ cls: string; algorithm: string; location: string }>;
  existing: Array<{ cls: string; algorithm: string; location: string }>;
  resolved: Array<{ cls: string; algorithm: string; location: string }>;
}

function keyOf(cls: string, algorithm: string, location: string): string {
  return `${cls}|${algorithm}|${location}`;
}

export function diffCbomFindings(
  baselineDoc: { components?: Array<{ name?: string; properties?: Array<{ name: string; value: string }>; evidence?: { occurrences?: Array<{ location?: string }> } }> },
  currentFindings: Array<{ class: string; algorithm: string; location: string }>
): CbomDiffResult {
  const baseMap = new Map<string, { cls: string; algorithm: string; location: string }>();
  for (const comp of baselineDoc.components ?? []) {
    const props = new Map((comp.properties ?? []).map((p) => [p.name, p.value]));
    const cls = props.get("pqc:class") ?? "unknown";
    const algorithm = comp.name ?? "unknown";
    for (const occ of comp.evidence?.occurrences ?? []) {
      const location = occ.location ?? "";
      baseMap.set(keyOf(cls, algorithm, location), { cls, algorithm, location });
    }
  }

  const curMap = new Map<string, { cls: string; algorithm: string; location: string }>();
  const added: CbomDiffResult["added"] = [];
  const existing: CbomDiffResult["existing"] = [];

  for (const f of currentFindings) {
    const k = keyOf(f.class, f.algorithm, f.location);
    const entry = { cls: f.class, algorithm: f.algorithm, location: f.location };
    curMap.set(k, entry);
    if (baseMap.has(k)) {
      existing.push(entry);
    } else {
      added.push(entry);
    }
  }

  const resolved: CbomDiffResult["resolved"] = [];
  for (const [k, entry] of baseMap.entries()) {
    if (!curMap.has(k)) {
      resolved.push(entry);
    }
  }

  return { added, existing, resolved };
}
