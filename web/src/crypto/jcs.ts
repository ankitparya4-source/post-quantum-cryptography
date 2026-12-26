/**
 * RFC 8785 JSON Canonicalization Scheme (JCS) implementation.
 * Matches backend/app/crypto/jcs.py byte-for-byte.
 */

const utf8Encoder = new TextEncoder();

function compareUtf16CodeUnits(a: string, b: string): number {
  const minLen = Math.min(a.length, b.length);
  for (let i = 0; i < minLen; i++) {
    const diff = a.charCodeAt(i) - b.charCodeAt(i);
    if (diff !== 0) return diff;
  }
  return a.length - b.length;
}

function serializeValue(value: unknown): string {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value)) {
      throw new Error(`Non-finite number is not valid in RFC 8785: ${String(value)}`);
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (t === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return "[" + value.map((item) => serializeValue(item)).join(",") + "]";
  }
  if (t === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort(compareUtf16CodeUnits);
    const parts: string[] = [];
    for (const key of keys) {
      const prop = obj[key];
      if (prop === undefined) continue;
      parts.push(`${JSON.stringify(key)}:${serializeValue(prop)}`);
    }
    return "{" + parts.join(",") + "}";
  }
  throw new Error(`Unsupported type for RFC 8785 canonicalization: ${t}`);
}

export function jcsCanonicalize(value: unknown): Uint8Array {
  return utf8Encoder.encode(serializeValue(value));
}
