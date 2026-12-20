/**
 * Zero-dependency Passgrant v0.1 client primitives for Node.js 22+ (ESM).
 * Implements RFC 8785 JCS, RFC 7638 JWK Thumbprint, Ed25519/ES256 DPoP proofs,
 * offline Monotonic Attenuation Sub-Mandates, and @passgrant/prf-vault ECDH unwrap.
 */

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

export const DOMAIN_MANDATE_V1 = "passgrant:mandate:v1:";
export const DOMAIN_DPOP_V1 = "passgrant:dpop:v1:";
export const ECDH_PAIRING_INFO_PREFIX = "passgrant:ecdh-pair:v1:";

const B64_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B64_MAP = new Map(Array.from(B64_ALPHA, (c, i) => [c, i]));

export function toBase64Url(bytes) {
  let out = "";
  for (let i = 0; i < bytes.byteLength; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < bytes.byteLength ? bytes[i + 1] : undefined;
    const b2 = i + 2 < bytes.byteLength ? bytes[i + 2] : undefined;
    out += B64_ALPHA[b0 >> 2];
    out += B64_ALPHA[((b0 & 0x03) << 4) | ((b1 ?? 0) >> 4)];
    if (b1 === undefined) break;
    out += B64_ALPHA[((b1 & 0x0f) << 2) | ((b2 ?? 0) >> 6)];
    if (b2 === undefined) break;
    out += B64_ALPHA[b2 & 0x3f];
  }
  return out;
}

export function fromBase64Url(input) {
  if (typeof input !== "string" || input.length === 0) return new Uint8Array(0);
  if (/[^A-Za-z0-9_-]/.test(input) || input.length % 4 === 1) {
    throw new TypeError("invalid base64url");
  }
  const out = [];
  for (let i = 0; i < input.length; i += 4) {
    const c0 = B64_MAP.get(input[i]);
    const c1 = B64_MAP.get(input[i + 1]);
    const c2 = i + 2 < input.length ? B64_MAP.get(input[i + 2]) : undefined;
    const c3 = i + 3 < input.length ? B64_MAP.get(input[i + 3]) : undefined;
    if (c0 === undefined || c1 === undefined) throw new TypeError("invalid base64url");
    out.push((c0 << 2) | (c1 >> 4));
    if (c2 === undefined) break;
    out.push(((c1 & 0x0f) << 4) | (c2 >> 2));
    if (c3 === undefined) break;
    out.push(((c2 & 0x03) << 6) | c3);
  }
  const bytes = new Uint8Array(out);
  if (toBase64Url(bytes) !== input) {
    throw new TypeError("non-canonical base64url");
  }
  return bytes;
}

export function randomId(prefix, byteLength = 16) {
  return `${prefix}_${toBase64Url(crypto.getRandomValues(new Uint8Array(byteLength)))}`;
}

export async function sha256Base64Url(data) {
  const bytes = typeof data === "string" ? encoder.encode(data) : data;
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return toBase64Url(new Uint8Array(digest));
}

function compareUtf16(a, b) {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const diff = a.charCodeAt(i) - b.charCodeAt(i);
    if (diff !== 0) return diff;
  }
  return a.length - b.length;
}

export function canonicalizeJson(value) {
  if (value === null) return "null";
  const type = typeof value;
  if (type === "boolean") return value ? "true" : "false";
  if (type === "number") {
    if (!Number.isFinite(value)) throw new Error("RFC 8785 JCS rejects NaN/Infinity");
    if (Object.is(value, -0)) return "0";
    return JSON.stringify(value);
  }
  if (type === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? "null" : canonicalizeJson(item))).join(",")}]`;
  }
  if (type === "object") {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort(compareUtf16);
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(value[k])}`).join(",")}}`;
  }
  throw new Error(`Unsupported JCS type: ${type}`);
}

export async function computeJwkThumbprint(jwk) {
  let canonicalInput;
  if (jwk.kty === "OKP") {
    canonicalInput = { crv: jwk.crv, kty: "OKP", x: jwk.x };
  } else if (jwk.kty === "EC") {
    canonicalInput = { crv: jwk.crv, kty: "EC", x: jwk.x, y: jwk.y };
  } else {
    throw new Error(`Unsupported JWK kty: ${jwk.kty}`);
  }
  return sha256Base64Url(canonicalizeJson(canonicalInput));
}

export async function generateAgentKeyPair(algorithm = "Ed25519") {
  let pair;
  if (algorithm === "Ed25519") {
    pair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  } else if (algorithm === "ES256") {
    pair = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
  } else {
    throw new Error(`Unsupported algorithm: ${algorithm}`);
  }
  const pubRaw = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const privateJwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  const publicJwk =
    algorithm === "Ed25519"
      ? { kty: "OKP", crv: "Ed25519", x: pubRaw.x }
      : { kty: "EC", crv: "P-256", x: pubRaw.x, y: pubRaw.y };
  const jkt = await computeJwkThumbprint(publicJwk);
  return {
    algorithm,
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    publicJwk,
    privateJwk,
    jkt,
  };
}

export async function importAgentPrivateJwk(jwk) {
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519" && jwk.x && jwk.d) {
    const privateKey = await crypto.subtle.importKey("jwk", jwk, "Ed25519", true, ["sign"]);
    const publicJwk = { kty: "OKP", crv: "Ed25519", x: jwk.x };
    const jkt = await computeJwkThumbprint(publicJwk);
    return { algorithm: "Ed25519", privateKey, publicJwk, privateJwk: jwk, jkt };
  }
  if (jwk.kty === "EC" && jwk.crv === "P-256" && jwk.x && jwk.y && jwk.d) {
    const privateKey = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign"],
    );
    const publicJwk = { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y };
    const jkt = await computeJwkThumbprint(publicJwk);
    return { algorithm: "ES256", privateKey, publicJwk, privateJwk: jwk, jkt };
  }
  throw new Error("Unsupported agent private JWK");
}

async function signBytes(privateKey, algorithm, bytes) {
  if (algorithm === "Ed25519") {
    return new Uint8Array(await crypto.subtle.sign("Ed25519", privateKey, bytes));
  }
  if (algorithm === "ES256") {
    return new Uint8Array(
      await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, bytes),
    );
  }
  throw new Error(`Unsupported algorithm: ${algorithm}`);
}

export function normalizeHtu(rawUrl) {
  const u = new URL(rawUrl);
  u.hash = "";
  return `${u.origin}${u.pathname}${u.search}`;
}

export async function createDpopProof({ keyPair, method, url, body = null, iat, jti }) {
  const bodyBytes =
    body === null || body === undefined
      ? new Uint8Array(0)
      : typeof body === "string"
        ? encoder.encode(body)
        : body;
  const payload = {
    htm: method.toUpperCase(),
    htu: normalizeHtu(url),
    iat: iat ?? Math.floor(Date.now() / 1000),
    jti: jti ?? randomId("jti", 16),
    bodyHash: await sha256Base64Url(bodyBytes),
  };
  const canonical = canonicalizeJson(payload);
  const signingBytes = encoder.encode(`${DOMAIN_DPOP_V1}${canonical}`);
  const sig = await signBytes(keyPair.privateKey, keyPair.algorithm, signingBytes);
  return {
    proof: `${toBase64Url(encoder.encode(canonical))}.${toBase64Url(sig)}`,
    payload,
  };
}

export function encodeMandateChainHeader(chain) {
  return toBase64Url(encoder.encode(JSON.stringify(chain)));
}

export async function issueSubMandate({
  parent,
  parentKeyPair,
  childAgentPublicKey,
  scopes,
  stepUpScopes = [],
  constraints,
  maxDepth,
  issuedAt,
  expiresAt,
}) {
  const parentPayload = parent.payload;
  const childJkt = await computeJwkThumbprint(childAgentPublicKey);
  const depth = parentPayload.depth + 1;
  const nowSec = issuedAt ?? Math.floor(Date.now() / 1000);
  const effectiveMaxDepth = maxDepth ?? parentPayload.maxDepth;

  if (depth > parentPayload.maxDepth) {
    throw new Error(`Cannot attenuate beyond parent maxDepth (${parentPayload.maxDepth})`);
  }
  if (effectiveMaxDepth > parentPayload.maxDepth || effectiveMaxDepth < 0) {
    throw new Error("Child maxDepth cannot exceed parent maxDepth");
  }
  if (expiresAt <= nowSec || expiresAt > parentPayload.expiresAt) {
    throw new Error("Child expiresAt must be > issuedAt and <= parent expiresAt");
  }
  const parentScopes = new Set(parentPayload.scopes);
  for (const s of scopes) {
    if (!parentScopes.has(s)) {
      throw new Error(`Scope '${s}' is not granted by parent mandate`);
    }
  }
  const parentStepUp = new Set(parentPayload.stepUpScopes);
  for (const s of stepUpScopes) {
    if (!parentStepUp.has(s)) {
      throw new Error(`Step-up scope '${s}' is not granted by parent mandate`);
    }
  }

  const payload = {
    v: 1,
    mandateId: randomId("sub"),
    rootMandateId: parentPayload.rootMandateId,
    parentMandateId: parentPayload.mandateId,
    depth,
    subject: parentPayload.subject,
    rpId: parentPayload.rpId,
    agentJkt: childJkt,
    scopes: Array.from(new Set(scopes)).sort(),
    stepUpScopes: Array.from(new Set(stepUpScopes)).sort(),
    constraints: constraints ?? { ...(parentPayload.constraints || {}) },
    maxDepth: effectiveMaxDepth,
    issuedAt: nowSec,
    expiresAt,
  };

  const signingBytes = encoder.encode(`${DOMAIN_MANDATE_V1}${canonicalizeJson(payload)}`);
  const sig = await signBytes(parentKeyPair.privateKey, parentKeyPair.algorithm, signingBytes);

  return {
    payload,
    agentPublicKey: childAgentPublicKey,
    proof: {
      type: "agent",
      alg: parentKeyPair.algorithm,
      signature: toBase64Url(sig),
    },
  };
}

export async function generateEcdhPairingKeyPair() {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"],
  );
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const privateJwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  return {
    publicKeyRaw: toBase64Url(rawPub),
    privateJwk,
    privateKey: pair.privateKey,
  };
}

export async function importEcdhPrivateJwk(privateJwk) {
  return crypto.subtle.importKey(
    "jwk",
    privateJwk,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    ["deriveBits"],
  );
}

export async function unwrapSecretFromEcdhEnvelope({
  recipientPrivateKey,
  envelope,
  expectedContext,
}) {
  if (!envelope || envelope.v !== 1 || envelope.alg !== "ECDH-P256+HKDF-SHA256+AES-256-GCM") {
    throw new Error("Unsupported ECDH envelope version/algorithm");
  }
  if (expectedContext !== undefined && envelope.aad !== expectedContext) {
    throw new Error("ECDH envelope context (AAD) mismatch");
  }
  const ephPubBytes = fromBase64Url(envelope.ephemeralPublicKey);
  const ephPub = await crypto.subtle.importKey(
    "raw",
    ephPubBytes,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );
  const sharedBits = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "ECDH", public: ephPub }, recipientPrivateKey, 256),
  );
  const salt = fromBase64Url(envelope.salt);
  const iv = fromBase64Url(envelope.iv);
  const ct = fromBase64Url(envelope.ciphertext);

  const hkdfBase = await crypto.subtle.importKey("raw", sharedBits, "HKDF", false, ["deriveKey"]);
  const aesKey = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info: encoder.encode(`${ECDH_PAIRING_INFO_PREFIX}${envelope.aad}`),
    },
    hkdfBase,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );
  const pt = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: encoder.encode(envelope.aad),
    },
    aesKey,
    ct,
  );
  return new Uint8Array(pt);
}

export function decodeUtf8(bytes) {
  return decoder.decode(bytes);
}
