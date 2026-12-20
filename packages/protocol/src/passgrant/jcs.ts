/**
 * RFC 8785 JSON Canonicalization Scheme (JCS).
 * - Object keys sorted by UTF-16 code unit order.
 * - Rejects NaN / Infinity; normalizes -0 to 0.
 * - Undefined object properties omitted; undefined array elements serialized as null.
 */

export function canonicalizeJson(value: unknown): string {
  if (value === null) return "null";

  const type = typeof value;
  if (type === "boolean") return value ? "true" : "false";

  if (type === "number") {
    if (!Number.isFinite(value as number)) {
      throw new Error("RFC 8785 JCS does not permit NaN or Infinity");
    }
    if (Object.is(value, -0)) return "0";
    return JSON.stringify(value);
  }

  if (type === "string") {
    return JSON.stringify(value);
  }

  if (Array.isArray(value)) {
    const parts: string[] = [];
    for (let i = 0; i < value.length; i++) {
      const item = value[i];
      parts.push(item === undefined ? "null" : canonicalizeJson(item));
    }
    return `[${parts.join(",")}]`;
  }

  if (type === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort(compareUtf16CodeUnits);
    const parts: string[] = [];
    for (const key of keys) {
      parts.push(`${JSON.stringify(key)}:${canonicalizeJson(obj[key])}`);
    }
    return `{${parts.join(",")}}`;
  }

  throw new Error(`Unsupported value type for JCS canonicalization: ${type}`);
}

function compareUtf16CodeUnits(a: string, b: string): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const diff = a.charCodeAt(i) - b.charCodeAt(i);
    if (diff !== 0) return diff;
  }
  return a.length - b.length;
}
