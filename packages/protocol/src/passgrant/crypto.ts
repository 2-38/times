import { fromBase64Url, toBase64Url } from "../base64url.ts";
import { utf8 } from "../encode.ts";
import { canonicalizeJson } from "./jcs.ts";
import type {
  ActionDigestInput,
  AgentKeyAlgorithm,
  AgentKeyPair,
  MandatePayload,
  PublicJwk,
} from "./types.ts";

export const DOMAIN_MANDATE_V1 = "passgrant:mandate:v1:";
export const DOMAIN_ACTION_V1 = "passgrant:action:v1:";
export const DOMAIN_DPOP_V1 = "passgrant:dpop:v1:";
export const DOMAIN_VCODE_V1 = "passgrant:vcode:v1:";
export const DOMAIN_REVOKE_V1 = "passgrant:revoke:v1:";

const VCODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

export function toArrayBufferCopy(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.byteLength;
  }
  return out;
}

export function pgConstantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= (a[i] as number) ^ (b[i] as number);
  }
  return diff === 0;
}

export async function pgSha256(data: Uint8Array | string): Promise<Uint8Array> {
  const bytes = typeof data === "string" ? utf8(data) : data;
  const digest = await crypto.subtle.digest("SHA-256", toArrayBufferCopy(bytes));
  return new Uint8Array(digest);
}

export async function sha256Base64Url(data: Uint8Array | string): Promise<string> {
  return toBase64Url(await pgSha256(data));
}

export function pgRandomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  crypto.getRandomValues(out);
  return out;
}

export function randomId(prefix: string, byteLength = 16): string {
  return `${prefix}_${toBase64Url(pgRandomBytes(byteLength))}`;
}

/**
 * RFC 7638 JWK Thumbprint (SHA-256) for OKP (Ed25519) and EC (P-256) public keys.
 */
export async function computeJwkThumbprint(jwk: PublicJwk): Promise<string> {
  let canonicalInput: Record<string, string>;
  if (jwk.kty === "OKP") {
    if (!jwk.crv || !jwk.x) throw new Error("Invalid OKP JWK: missing crv or x");
    canonicalInput = { crv: jwk.crv, kty: "OKP", x: jwk.x };
  } else if (jwk.kty === "EC") {
    if (!jwk.crv || !jwk.x || !jwk.y) throw new Error("Invalid EC JWK: missing crv, x, or y");
    canonicalInput = { crv: jwk.crv, kty: "EC", x: jwk.x, y: jwk.y };
  } else {
    throw new Error(`Unsupported JWK kty for thumbprint: ${String((jwk as { kty?: unknown }).kty)}`);
  }
  return sha256Base64Url(canonicalizeJson(canonicalInput));
}

export function normalizePublicJwk(jwk: unknown): PublicJwk {
  if (!jwk || typeof jwk !== "object" || Array.isArray(jwk)) {
    throw new Error("Public JWK must be an object");
  }
  const obj = jwk as Record<string, unknown>;
  if (
    obj.kty === "OKP" &&
    obj.crv === "Ed25519" &&
    typeof obj.x === "string" &&
    fromBase64Url(obj.x).byteLength === 32
  ) {
    return { kty: "OKP", crv: "Ed25519", x: obj.x };
  }
  if (
    obj.kty === "EC" &&
    obj.crv === "P-256" &&
    typeof obj.x === "string" &&
    typeof obj.y === "string" &&
    fromBase64Url(obj.x).byteLength === 32 &&
    fromBase64Url(obj.y).byteLength === 32
  ) {
    return { kty: "EC", crv: "P-256", x: obj.x, y: obj.y };
  }
  throw new Error(`Unsupported public JWK: kty=${String(obj.kty)} crv=${String(obj.crv)}`);
}

export async function generateAgentKeyPair(
  algorithm: AgentKeyAlgorithm = "Ed25519",
): Promise<AgentKeyPair> {
  let pair: CryptoKeyPair;
  if (algorithm === "Ed25519") {
    pair = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
  } else if (algorithm === "ES256") {
    pair = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
  } else {
    throw new Error(`Unsupported agent key algorithm: ${String(algorithm)}`);
  }

  const rawJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const publicJwk = normalizePublicJwk(rawJwk);
  const jkt = await computeJwkThumbprint(publicJwk);
  return {
    algorithm,
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    publicJwk,
    jkt,
  };
}

export async function importPublicJwk(
  jwk: PublicJwk,
): Promise<{ key: CryptoKey; algorithm: AgentKeyAlgorithm }> {
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519") {
    const key = await crypto.subtle.importKey(
      "jwk",
      { kty: "OKP", crv: "Ed25519", x: jwk.x, ext: true },
      "Ed25519",
      true,
      ["verify"],
    );
    return { key, algorithm: "Ed25519" };
  }
  if (jwk.kty === "EC" && jwk.crv === "P-256" && jwk.y) {
    const key = await crypto.subtle.importKey(
      "jwk",
      { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, ext: true },
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["verify"],
    );
    return { key, algorithm: "ES256" };
  }
  throw new Error(`Unsupported public JWK: ${jwk.kty}/${jwk.crv}`);
}

export async function signWithAgentKey(
  privateKey: CryptoKey,
  algorithm: AgentKeyAlgorithm,
  message: Uint8Array,
): Promise<Uint8Array> {
  if (algorithm === "Ed25519") {
    const sig = await crypto.subtle.sign("Ed25519", privateKey, toArrayBufferCopy(message));
    return new Uint8Array(sig);
  }
  if (algorithm === "ES256") {
    const sig = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      privateKey,
      toArrayBufferCopy(message),
    );
    return new Uint8Array(sig);
  }
  throw new Error(`Unsupported signing algorithm: ${String(algorithm)}`);
}

export async function verifyWithPublicJwk(
  publicJwk: PublicJwk,
  signature: Uint8Array,
  message: Uint8Array,
): Promise<boolean> {
  const { key, algorithm } = await importPublicJwk(publicJwk);
  if (algorithm === "Ed25519") {
    if (signature.length !== 64) return false;
    return crypto.subtle.verify(
      "Ed25519",
      key,
      toArrayBufferCopy(signature),
      toArrayBufferCopy(message),
    );
  }
  if (algorithm === "ES256") {
    if (signature.length !== 64) return false;
    return crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      toArrayBufferCopy(signature),
      toArrayBufferCopy(message),
    );
  }
  return false;
}

export function mandateSigningInput(payload: MandatePayload): Uint8Array {
  return utf8(`${DOMAIN_MANDATE_V1}${canonicalizeJson(payload)}`);
}

export async function computeMandateDigest(payload: MandatePayload): Promise<string> {
  return sha256Base64Url(mandateSigningInput(payload));
}

export function actionDigestSigningInput(input: ActionDigestInput): Uint8Array {
  return utf8(`${DOMAIN_ACTION_V1}${canonicalizeJson(input)}`);
}

export async function computeActionDigest(input: ActionDigestInput): Promise<string> {
  return sha256Base64Url(actionDigestSigningInput(input));
}

export async function computeRevokeChallenge(mandateId: string): Promise<string> {
  return sha256Base64Url(`${DOMAIN_REVOKE_V1}${mandateId}`);
}

/**
 * Derives a deterministic 8-character human verification code (XXXX-XXXX)
 * from a digest per Passgrant v0.1 Section 2.3.
 */
export async function deriveVerificationCode(digest: string): Promise<string> {
  const hash = await pgSha256(`${DOMAIN_VCODE_V1}${digest}`);
  let bits = 0n;
  for (let i = 0; i < 5; i++) {
    bits = (bits << 8n) | BigInt(hash[i] as number);
  }
  let chars = "";
  for (let i = 7; i >= 0; i--) {
    const idx = Number((bits >> BigInt(i * 5)) & 31n);
    chars += VCODE_ALPHABET[idx] as string;
  }
  return `${chars.slice(0, 4)}-${chars.slice(4, 8)}`;
}
