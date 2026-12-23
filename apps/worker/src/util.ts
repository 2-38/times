import { fromBase64Url, toBase64Url } from "../../../packages/protocol/src/base64url.ts";
import { DEFAULT_LIST_LIMIT, MAX_LIST_LIMIT } from "../../../packages/protocol/src/limits.ts";
import { badRequest, payloadTooLarge } from "./errors.ts";

export function nowMs(): number {
  return Date.now();
}

export function uuid(): string {
  return crypto.randomUUID();
}

export function randomBytes(length: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(length));
}

export async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", bytes as BufferSource);
  return new Uint8Array(digest);
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function bytesToBase64Url(bytes: Uint8Array | ArrayBuffer): string {
  return toBase64Url(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes));
}

export function base64UrlToBytes(input: unknown, field: string, exactLength?: number): Uint8Array {
  if (typeof input !== "string" || input.length === 0) {
    throw badRequest(`${field} is required`);
  }
  let bytes: Uint8Array;
  try {
    bytes = fromBase64Url(input);
  } catch {
    throw badRequest(`${field} must be valid base64url`);
  }
  if (exactLength !== undefined && bytes.byteLength !== exactLength) {
    throw badRequest(`${field} must be ${exactLength} bytes`);
  }
  return bytes;
}

export function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

export function constantTimeEqualBytes(
  a: ArrayBuffer | Uint8Array,
  b: ArrayBuffer | Uint8Array,
): boolean {
  const left = a instanceof Uint8Array ? a : new Uint8Array(a);
  const right = b instanceof Uint8Array ? b : new Uint8Array(b);
  if (left.byteLength !== right.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < left.byteLength; i++) {
    diff |= (left[i] as number) ^ (right[i] as number);
  }
  return diff === 0;
}

/** Reads request body strictly up to `maxBytes` regardless of Content-Length header. */
export async function readBoundedBytes(request: Request, maxBytes: number): Promise<Uint8Array> {
  const declared = request.headers.get("content-length");
  if (declared !== null && /^\d+$/.test(declared) && Number(declared) > maxBytes) {
    throw payloadTooLarge(`body exceeds ${maxBytes} bytes`);
  }
  const reader = request.body?.getReader();
  if (!reader) return new Uint8Array(0);

  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw payloadTooLarge(`body exceeds ${maxBytes} bytes`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export async function readJson<T = Record<string, unknown>>(
  request: Request,
  maxBytes = 64 * 1024,
): Promise<T> {
  const bytes = await readBoundedBytes(request, maxBytes);
  if (bytes.byteLength === 0) return {} as T;
  let parsed: unknown;
  try {
    parsed = JSON.parse(
      new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes),
    );
  } catch {
    throw badRequest("invalid JSON body");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw badRequest("JSON body must be an object");
  }
  return parsed as T;
}

/** Human-readable pairing code like `ABCD-EFGH` using unambiguous symbols. */
const CODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

export function generateUserCode(): string {
  const bytes = randomBytes(8);
  let raw = "";
  for (let i = 0; i < 8; i++) {
    raw += CODE_ALPHABET[(bytes[i] as number) % CODE_ALPHABET.length];
  }
  return `${raw.slice(0, 4)}-${raw.slice(4)}`;
}

export function normalizeUserCode(input: string): string {
  return input.toUpperCase().replace(/[^A-Z0-9]/g, "");
}

/**
 * Strictly parses the `limit` / `before` query parameters of the item list endpoints.
 * Absent values fall back to the defaults (no cursor / default page size) and an empty
 * `before` is treated as absent (unchanged); anything else, including an empty `limit`
 * (previously coerced to 1 via `Number("")`), must be a canonical decimal integer. A malformed cursor used to be ignored
 * silently, which made clients restart from the newest page and loop forever.
 * `limit` above the server maximum is still clamped for backward compatibility.
 */
export function parseListQuery(
  limitRaw: string | undefined,
  beforeRaw: string | undefined,
): { limit: number; before: number | null } {
  let limit = DEFAULT_LIST_LIMIT;
  if (limitRaw !== undefined) {
    const n = /^\d+$/.test(limitRaw) ? Number(limitRaw) : Number.NaN;
    if (!Number.isSafeInteger(n) || n < 1) {
      throw badRequest("limit must be a positive integer");
    }
    limit = Math.min(MAX_LIST_LIMIT, n);
  }
  let before: number | null = null;
  if (beforeRaw !== undefined && beforeRaw !== "") {
    const n = /^\d+$/.test(beforeRaw) ? Number(beforeRaw) : Number.NaN;
    if (!Number.isSafeInteger(n)) {
      throw badRequest("before must be a non-negative integer cursor (created_at in ms)");
    }
    before = n;
  }
  return { limit, before };
}
