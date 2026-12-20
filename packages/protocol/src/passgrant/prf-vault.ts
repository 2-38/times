/**
 * @passgrant/prf-vault compatible ECDH P-256 + HKDF-SHA256 + AES-256-GCM key wrapping
 * for zero-knowledge Vault Master Key (VMK) handoff to delegated AI agents.
 */

import { fromBase64Url, toBase64Url } from "../base64url.ts";
import { utf8 } from "../encode.ts";
import { pgRandomBytes, toArrayBufferCopy } from "./crypto.ts";
import type { EcdhWrappedEnvelope } from "./types.ts";

export const ECDH_PAIRING_INFO_PREFIX = "passgrant:ecdh-pair:v1:";

export interface EcdhPairingKeyPair {
  publicKeyRaw: string; // base64url 65-byte uncompressed P-256 point
  privateKey: CryptoKey;
  publicKey: CryptoKey;
}

export async function generateEcdhPairingKeyPair(): Promise<EcdhPairingKeyPair> {
  const pair = (await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"],
  )) as CryptoKeyPair;
  const rawPub = new Uint8Array(
    (await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer,
  );
  return {
    publicKeyRaw: toBase64Url(rawPub),
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
  };
}

export async function validateEcdhPublicKeyRaw(publicKeyRaw: unknown): Promise<string> {
  if (typeof publicKeyRaw !== "string" || publicKeyRaw.length === 0) {
    throw new TypeError("ecdhPublicKeyRaw must be a base64url string");
  }
  const bytes = fromBase64Url(publicKeyRaw);
  if (bytes.byteLength !== 65 || bytes[0] !== 0x04) {
    throw new TypeError("ecdhPublicKeyRaw must be a 65-byte uncompressed P-256 point");
  }
  await crypto.subtle.importKey(
    "raw",
    toArrayBufferCopy(bytes),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );
  return publicKeyRaw;
}

export async function wrapSecretForEcdhRecipient(params: {
  recipientPublicKeyRaw: string;
  plaintext: Uint8Array | string;
  context: string;
}): Promise<EcdhWrappedEnvelope> {
  const recipientPubBytes = fromBase64Url(params.recipientPublicKeyRaw);
  const recipientPub = await crypto.subtle.importKey(
    "raw",
    toArrayBufferCopy(recipientPubBytes),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );

  const eph = await generateEcdhPairingKeyPair();
  const sharedBits = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "ECDH", public: recipientPub } as unknown as Parameters<SubtleCrypto["deriveBits"]>[0],
      eph.privateKey,
      256,
    ),
  );

  const salt = pgRandomBytes(32);
  const iv = pgRandomBytes(12);
  const hkdfBase = await crypto.subtle.importKey(
    "raw",
    toArrayBufferCopy(sharedBits),
    "HKDF",
    false,
    ["deriveKey"],
  );
  const aesKey = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: toArrayBufferCopy(salt),
      info: toArrayBufferCopy(utf8(`${ECDH_PAIRING_INFO_PREFIX}${params.context}`)),
    },
    hkdfBase,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );

  const ptBytes =
    typeof params.plaintext === "string" ? utf8(params.plaintext) : params.plaintext;
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: toArrayBufferCopy(iv),
        additionalData: toArrayBufferCopy(utf8(params.context)),
      },
      aesKey,
      toArrayBufferCopy(ptBytes),
    ),
  );

  return {
    v: 1,
    alg: "ECDH-P256+HKDF-SHA256+AES-256-GCM",
    ephemeralPublicKey: eph.publicKeyRaw,
    salt: toBase64Url(salt),
    iv: toBase64Url(iv),
    aad: params.context,
    ciphertext: toBase64Url(ct),
  };
}

export async function unwrapSecretFromEcdhEnvelope(params: {
  recipientPrivateKey: CryptoKey;
  envelope: EcdhWrappedEnvelope;
  expectedContext?: string;
}): Promise<Uint8Array> {
  if (params.envelope.v !== 1 || params.envelope.alg !== "ECDH-P256+HKDF-SHA256+AES-256-GCM") {
    throw new Error("Unsupported ECDH envelope version/algorithm");
  }
  if (params.expectedContext !== undefined && params.envelope.aad !== params.expectedContext) {
    throw new Error("ECDH envelope context (AAD) mismatch");
  }

  const ephPubBytes = fromBase64Url(params.envelope.ephemeralPublicKey);
  const ephPub = await crypto.subtle.importKey(
    "raw",
    toArrayBufferCopy(ephPubBytes),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );

  const sharedBits = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "ECDH", public: ephPub } as unknown as Parameters<SubtleCrypto["deriveBits"]>[0],
      params.recipientPrivateKey,
      256,
    ),
  );

  const salt = fromBase64Url(params.envelope.salt);
  const iv = fromBase64Url(params.envelope.iv);
  const ct = fromBase64Url(params.envelope.ciphertext);

  const hkdfBase = await crypto.subtle.importKey(
    "raw",
    toArrayBufferCopy(sharedBits),
    "HKDF",
    false,
    ["deriveKey"],
  );
  const aesKey = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: toArrayBufferCopy(salt),
      info: toArrayBufferCopy(utf8(`${ECDH_PAIRING_INFO_PREFIX}${params.envelope.aad}`)),
    },
    hkdfBase,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );

  const pt = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: toArrayBufferCopy(iv),
      additionalData: toArrayBufferCopy(utf8(params.envelope.aad)),
    },
    aesKey,
    toArrayBufferCopy(ct),
  );
  return new Uint8Array(pt);
}

export function validateEcdhWrappedEnvelope(
  value: unknown,
  expectedContext?: string,
): EcdhWrappedEnvelope {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError("wrappedVmkEnvelope must be an object");
  }
  const obj = value as Record<string, unknown>;
  if (
    obj.v !== 1 ||
    obj.alg !== "ECDH-P256+HKDF-SHA256+AES-256-GCM" ||
    typeof obj.ephemeralPublicKey !== "string" ||
    typeof obj.salt !== "string" ||
    typeof obj.iv !== "string" ||
    typeof obj.aad !== "string" ||
    typeof obj.ciphertext !== "string"
  ) {
    throw new TypeError("invalid wrappedVmkEnvelope structure");
  }
  const ephBytes = fromBase64Url(obj.ephemeralPublicKey);
  if (ephBytes.byteLength !== 65 || ephBytes[0] !== 0x04) {
    throw new TypeError("invalid wrappedVmkEnvelope.ephemeralPublicKey");
  }
  if (fromBase64Url(obj.salt).byteLength !== 32) {
    throw new TypeError("invalid wrappedVmkEnvelope.salt");
  }
  if (fromBase64Url(obj.iv).byteLength !== 12) {
    throw new TypeError("invalid wrappedVmkEnvelope.iv");
  }
  const ct = fromBase64Url(obj.ciphertext);
  if (ct.byteLength !== 48) {
    // 32-byte VMK + 16-byte GCM tag
    throw new TypeError("invalid wrappedVmkEnvelope.ciphertext length");
  }
  if (expectedContext !== undefined && obj.aad !== expectedContext) {
    throw new TypeError("wrappedVmkEnvelope.aad mismatch");
  }
  return {
    v: 1,
    alg: "ECDH-P256+HKDF-SHA256+AES-256-GCM",
    ephemeralPublicKey: obj.ephemeralPublicKey,
    salt: obj.salt,
    iv: obj.iv,
    aad: obj.aad,
    ciphertext: obj.ciphertext,
  };
}
