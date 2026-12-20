import { fromBase64Url, toBase64Url } from "../base64url.ts";
import { utf8, utf8Decode } from "../encode.ts";
import {
  DOMAIN_DPOP_V1,
  randomId,
  sha256Base64Url,
  signWithAgentKey,
  verifyWithPublicJwk,
} from "./crypto.ts";
import { canonicalizeJson } from "./jcs.ts";
import {
  type AgentKeyPair,
  type DpopPayload,
  PassgrantError,
  type PassgrantJtiStore,
  type PublicJwk,
} from "./types.ts";

export const DEFAULT_DPOP_MAX_AGE_SECONDS = 60;
export const DEFAULT_DPOP_CLOCK_SKEW_SECONDS = 15;

export function normalizeHtu(rawUrl: string): string {
  const url = new URL(rawUrl);
  url.hash = "";
  return `${url.origin}${url.pathname}${url.search}`;
}

export async function computeBodyHash(body?: Uint8Array | string | null): Promise<string> {
  if (!body || (body instanceof Uint8Array && body.byteLength === 0)) {
    return sha256Base64Url(new Uint8Array(0));
  }
  return sha256Base64Url(body);
}

export function dpopSigningInput(payload: DpopPayload): Uint8Array {
  return utf8(`${DOMAIN_DPOP_V1}${canonicalizeJson(payload)}`);
}

export async function createDpopProof(params: {
  keyPair: AgentKeyPair;
  method: string;
  url: string;
  body?: Uint8Array | string | null;
  iat?: number;
  jti?: string;
}): Promise<{ proof: string; payload: DpopPayload }> {
  const payload: DpopPayload = {
    htm: params.method.toUpperCase(),
    htu: normalizeHtu(params.url),
    iat: params.iat ?? Math.floor(Date.now() / 1000),
    jti: params.jti ?? randomId("jti", 16),
    bodyHash: await computeBodyHash(params.body),
  };

  const canonical = canonicalizeJson(payload);
  const signingBytes = utf8(`${DOMAIN_DPOP_V1}${canonical}`);
  const signature = await signWithAgentKey(
    params.keyPair.privateKey,
    params.keyPair.algorithm,
    signingBytes,
  );
  const proof = `${toBase64Url(utf8(canonical))}.${toBase64Url(signature)}`;
  return { proof, payload };
}

export async function verifyDpopProof(params: {
  proof: string;
  expectedMethod: string;
  expectedUrl: string;
  expectedBodyHash: string;
  publicJwk: PublicJwk;
  agentJkt: string;
  jtiStore: PassgrantJtiStore;
  now?: number;
  maxAgeSeconds?: number;
  clockSkewSeconds?: number;
}): Promise<DpopPayload> {
  const now = params.now ?? Math.floor(Date.now() / 1000);
  const maxAge = params.maxAgeSeconds ?? DEFAULT_DPOP_MAX_AGE_SECONDS;
  const clockSkew = params.clockSkewSeconds ?? DEFAULT_DPOP_CLOCK_SKEW_SECONDS;

  const parts = params.proof.trim().split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    throw new PassgrantError("invalid_dpop", "Malformed DPoP proof format", 401);
  }

  let payload: DpopPayload;
  try {
    const jsonStr = utf8Decode(fromBase64Url(parts[0]));
    const parsed = JSON.parse(jsonStr) as Record<string, unknown>;
    if (
      typeof parsed.htm !== "string" ||
      typeof parsed.htu !== "string" ||
      typeof parsed.iat !== "number" ||
      !Number.isInteger(parsed.iat) ||
      typeof parsed.jti !== "string" ||
      parsed.jti.length < 8 ||
      typeof parsed.bodyHash !== "string"
    ) {
      throw new Error("Missing DPoP fields");
    }
    payload = {
      htm: parsed.htm,
      htu: parsed.htu,
      iat: parsed.iat,
      jti: parsed.jti,
      bodyHash: parsed.bodyHash,
    };
  } catch {
    throw new PassgrantError("invalid_dpop", "Malformed DPoP payload", 401);
  }

  if (payload.htm.toUpperCase() !== params.expectedMethod.toUpperCase()) {
    throw new PassgrantError("dpop_method_mismatch", "DPoP htm does not match HTTP method", 401);
  }
  const normalizedExpectedUrl = normalizeHtu(params.expectedUrl);
  if (normalizeHtu(payload.htu) !== normalizedExpectedUrl) {
    throw new PassgrantError("dpop_htu_mismatch", "DPoP htu does not match request URL", 401);
  }
  if (payload.bodyHash !== params.expectedBodyHash) {
    throw new PassgrantError(
      "dpop_body_hash_mismatch",
      "DPoP bodyHash does not match request body",
      401,
    );
  }
  if (payload.iat > now + clockSkew) {
    throw new PassgrantError("dpop_future_iat", "DPoP iat is too far in the future", 401);
  }
  if (now - payload.iat > maxAge) {
    throw new PassgrantError("dpop_expired", "DPoP proof has expired", 401);
  }

  let sigBytes: Uint8Array;
  try {
    sigBytes = fromBase64Url(parts[1]);
  } catch {
    throw new PassgrantError("invalid_dpop", "Malformed DPoP signature", 401);
  }

  const signingBytes = dpopSigningInput(payload);
  const valid = await verifyWithPublicJwk(params.publicJwk, sigBytes, signingBytes);
  if (!valid) {
    throw new PassgrantError("dpop_invalid_signature", "DPoP signature verification failed", 401);
  }

  const jtiKey = `${params.agentJkt}:${payload.jti}`;
  const fresh = await params.jtiStore.consumeJti(jtiKey, payload.iat + maxAge + clockSkew, now);
  if (!fresh) {
    throw new PassgrantError("dpop_replay", "DPoP jti replay detected", 401);
  }

  return payload;
}
