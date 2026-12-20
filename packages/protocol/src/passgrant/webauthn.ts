import { fromBase64Url, toBase64Url } from "../base64url.ts";
import { utf8, utf8Decode } from "../encode.ts";
import { decodeCbor } from "./cbor.ts";
import {
  concatBytes,
  pgConstantTimeEqual,
  importPublicJwk,
  pgSha256,
  toArrayBufferCopy,
} from "./crypto.ts";
import {
  type CoseAlgorithm,
  PassgrantError,
  type PublicJwk,
  type StoredPassgrantCredential,
  type WebAuthnAssertionPayload,
} from "./types.ts";

const FLAG_UP = 0x01;
const FLAG_UV = 0x04;

export interface VerifiedWebAuthnAssertion {
  credentialId: string;
  signCount: number;
  userPresent: boolean;
  userVerified: boolean;
  rpIdHash: Uint8Array;
}

interface ParsedClientData {
  type: string;
  challenge: string;
  origin: string;
  crossOrigin?: boolean;
}

function parseClientDataJson(clientDataBytes: Uint8Array): ParsedClientData {
  let parsed: unknown;
  try {
    parsed = JSON.parse(utf8Decode(clientDataBytes));
  } catch {
    throw new PassgrantError("invalid_client_data", "Malformed WebAuthn clientDataJSON", 400);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new PassgrantError("invalid_client_data", "clientDataJSON must be an object", 400);
  }
  const obj = parsed as Record<string, unknown>;
  if (
    typeof obj.type !== "string" ||
    typeof obj.challenge !== "string" ||
    typeof obj.origin !== "string"
  ) {
    throw new PassgrantError("invalid_client_data", "Missing required clientDataJSON fields", 400);
  }
  if (obj.crossOrigin === true) {
    throw new PassgrantError("cross_origin_not_allowed", "Cross-origin WebAuthn is not allowed", 403);
  }
  return {
    type: obj.type,
    challenge: obj.challenge,
    origin: obj.origin,
    crossOrigin: obj.crossOrigin as boolean | undefined,
  };
}

function parseAuthDataHeader(authData: Uint8Array): {
  rpIdHash: Uint8Array;
  flags: number;
  signCount: number;
} {
  if (authData.length < 37) {
    throw new PassgrantError("invalid_auth_data", "authenticatorData is shorter than 37 bytes", 400);
  }
  const rpIdHash = authData.subarray(0, 32);
  const flags = authData[32] as number;
  const signCount =
    (((authData[33] as number) << 24) |
      ((authData[34] as number) << 16) |
      ((authData[35] as number) << 8) |
      (authData[36] as number)) >>>
    0;
  return { rpIdHash, flags, signCount };
}

/**
 * Decodes a COSE_Key CBOR blob (as stored in times `credentials.public_key`) into a Passgrant JWK + COSE alg.
 */
export function cosePublicKeyToJwk(coseBytes: Uint8Array): {
  alg: CoseAlgorithm;
  publicKeyJwk: PublicJwk;
} {
  const { value } = decodeCbor(coseBytes);
  if (!(value instanceof Map)) {
    throw new PassgrantError("invalid_cose_key", "COSE public key must be a CBOR map", 400);
  }
  const kty = value.get(1);
  const alg = value.get(3);
  const crv = value.get(-1);
  const x = value.get(-2);

  if (kty === 2 && alg === -7 && crv === 1) {
    const y = value.get(-3);
    if (
      !(x instanceof Uint8Array) ||
      !(y instanceof Uint8Array) ||
      x.length !== 32 ||
      y.length !== 32
    ) {
      throw new PassgrantError("invalid_cose_key", "Invalid ES256 COSE key coordinates", 400);
    }
    return {
      alg: -7,
      publicKeyJwk: {
        kty: "EC",
        crv: "P-256",
        x: toBase64Url(x),
        y: toBase64Url(y),
      },
    };
  }

  if (kty === 2 && alg === -35 && crv === 2) {
    const y = value.get(-3);
    if (
      !(x instanceof Uint8Array) ||
      !(y instanceof Uint8Array) ||
      x.length !== 48 ||
      y.length !== 48
    ) {
      throw new PassgrantError("invalid_cose_key", "Invalid ES384 COSE key coordinates", 400);
    }
    return {
      alg: -35,
      publicKeyJwk: {
        kty: "EC",
        crv: "P-384",
        x: toBase64Url(x),
        y: toBase64Url(y),
      },
    };
  }

  if (kty === 1 && alg === -8 && crv === 6) {
    if (!(x instanceof Uint8Array) || x.length !== 32) {
      throw new PassgrantError("invalid_cose_key", "Invalid EdDSA COSE key coordinate", 400);
    }
    return {
      alg: -8,
      publicKeyJwk: {
        kty: "OKP",
        crv: "Ed25519",
        x: toBase64Url(x),
      },
    };
  }

  throw new PassgrantError(
    "unsupported_cose_alg",
    `Unsupported COSE key parameters: kty=${String(kty)} alg=${String(alg)} crv=${String(crv)}`,
    400,
  );
}

/**
 * Strict ASN.1 DER ECDSA signature -> 64-byte IEEE P1363 (r || s) converter for P-256.
 */
export function derToP1363(der: Uint8Array, componentLength = 32): Uint8Array {
  if (der.length < 8 || der[0] !== 0x30) {
    throw new PassgrantError("invalid_signature", "Invalid DER ECDSA signature header", 403);
  }
  let offset = 1;
  let seqLen = der[offset++] as number;
  if (seqLen & 0x80) {
    const lenBytes = seqLen & 0x7f;
    if (lenBytes === 0 || lenBytes > 2 || offset + lenBytes > der.length) {
      throw new PassgrantError("invalid_signature", "Invalid DER sequence length", 403);
    }
    seqLen = 0;
    for (let i = 0; i < lenBytes; i++) {
      seqLen = (seqLen << 8) | (der[offset++] as number);
    }
  }
  if (offset + seqLen !== der.length) {
    throw new PassgrantError("invalid_signature", "DER signature length mismatch", 403);
  }

  const readInt = (): Uint8Array => {
    if (offset >= der.length || der[offset++] !== 0x02) {
      throw new PassgrantError("invalid_signature", "Expected DER INTEGER tag", 403);
    }
    if (offset >= der.length) {
      throw new PassgrantError("invalid_signature", "Truncated DER INTEGER length", 403);
    }
    const len = der[offset++] as number;
    if (len === 0 || offset + len > der.length) {
      throw new PassgrantError("invalid_signature", "Invalid DER INTEGER length", 403);
    }
    let slice = der.subarray(offset, offset + len);
    offset += len;

    if (slice.length > 1 && slice[0] === 0x00) {
      if (((slice[1] as number) & 0x80) === 0) {
        throw new PassgrantError("invalid_signature", "Non-canonical DER integer padding", 403);
      }
      slice = slice.subarray(1);
    }
    if (slice.length > componentLength) {
      throw new PassgrantError("invalid_signature", "DER integer exceeds field size", 403);
    }
    const padded = new Uint8Array(componentLength);
    padded.set(slice, componentLength - slice.length);
    return padded;
  };

  const r = readInt();
  const s = readInt();
  if (offset !== der.length) {
    throw new PassgrantError("invalid_signature", "Trailing bytes in DER ECDSA signature", 403);
  }
  return concatBytes(r, s);
}

export function p1363ToDer(raw: Uint8Array): Uint8Array {
  if (raw.length !== 64) {
    throw new Error("Expected 64-byte P-256 P1363 signature");
  }
  const encodeInt = (bytes: Uint8Array): Uint8Array => {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0) start++;
    let trimmed = bytes.subarray(start);
    if (((trimmed[0] as number) & 0x80) !== 0) {
      trimmed = concatBytes(new Uint8Array([0x00]), trimmed);
    }
    return concatBytes(new Uint8Array([0x02, trimmed.length]), trimmed);
  };
  const rDer = encodeInt(raw.subarray(0, 32));
  const sDer = encodeInt(raw.subarray(32, 64));
  const seqBody = concatBytes(rDer, sDer);
  return concatBytes(new Uint8Array([0x30, seqBody.length]), seqBody);
}

export async function verifyPassgrantWebAuthnAssertion(params: {
  assertion: WebAuthnAssertionPayload;
  credential: StoredPassgrantCredential;
  expectedChallenge: string;
  expectedRpId: string;
  expectedOrigins: string[];
}): Promise<VerifiedWebAuthnAssertion> {
  if (params.assertion.credentialId !== params.credential.credentialId) {
    throw new PassgrantError("credential_mismatch", "Credential ID mismatch", 403);
  }
  if (params.credential.rpId !== params.expectedRpId) {
    throw new PassgrantError("rpid_mismatch", "Credential rpId mismatch", 403);
  }

  let clientDataBytes: Uint8Array;
  let authData: Uint8Array;
  let rawSig: Uint8Array;
  try {
    clientDataBytes = fromBase64Url(params.assertion.clientDataJSON);
    authData = fromBase64Url(params.assertion.authenticatorData);
    rawSig = fromBase64Url(params.assertion.signature);
  } catch {
    throw new PassgrantError("invalid_assertion", "Malformed base64url in WebAuthn assertion", 400);
  }

  const clientData = parseClientDataJson(clientDataBytes);
  if (clientData.type !== "webauthn.get") {
    throw new PassgrantError("invalid_client_data_type", "Expected webauthn.get", 400);
  }
  if (!pgConstantTimeEqual(utf8(clientData.challenge), utf8(params.expectedChallenge))) {
    throw new PassgrantError("challenge_mismatch", "WebAuthn challenge mismatch", 403);
  }
  if (!params.expectedOrigins.includes(clientData.origin)) {
    throw new PassgrantError("origin_mismatch", `Origin ${clientData.origin} not allowed`, 403);
  }

  const { rpIdHash, flags, signCount } = parseAuthDataHeader(authData);
  const expectedRpIdHash = await pgSha256(params.expectedRpId);
  if (!pgConstantTimeEqual(rpIdHash, expectedRpIdHash)) {
    throw new PassgrantError("rpid_mismatch", "WebAuthn rpIdHash mismatch", 403);
  }

  const userPresent = (flags & FLAG_UP) !== 0;
  const userVerified = (flags & FLAG_UV) !== 0;
  if (!userPresent) {
    throw new PassgrantError("up_required", "User Presence (UP=1) is required", 403);
  }
  if (!userVerified) {
    throw new PassgrantError("uv_required", "User Verification (UV=1) is required", 403);
  }

  if (
    (params.credential.signCount > 0 || signCount > 0) &&
    signCount <= params.credential.signCount
  ) {
    throw new PassgrantError(
      "sign_count_regression",
      `Authenticator signCount regression: ${signCount} <= ${params.credential.signCount}`,
      403,
    );
  }

  const clientDataHash = await pgSha256(clientDataBytes);
  const signedData = concatBytes(authData, clientDataHash);

  let valid = false;

  if (params.credential.alg === -7) {
    const { key, algorithm } = await importPublicJwk(params.credential.publicKeyJwk);
    if (algorithm !== "ES256") {
      throw new PassgrantError("unsupported_cose_alg", "Credential algorithm mismatch", 403);
    }
    const p1363Sig = derToP1363(rawSig, 32);
    valid = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      toArrayBufferCopy(p1363Sig),
      toArrayBufferCopy(signedData),
    );
  } else if (params.credential.alg === -35) {
    const jwk = params.credential.publicKeyJwk;
    if (jwk.kty !== "EC" || jwk.crv !== "P-384" || !jwk.y) {
      throw new PassgrantError("unsupported_cose_alg", "Credential algorithm mismatch", 403);
    }
    const key = await crypto.subtle.importKey(
      "jwk",
      { kty: "EC", crv: "P-384", x: jwk.x, y: jwk.y, ext: true },
      { name: "ECDSA", namedCurve: "P-384" },
      true,
      ["verify"],
    );
    const p1363Sig = derToP1363(rawSig, 48);
    valid = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-384" },
      key,
      toArrayBufferCopy(p1363Sig),
      toArrayBufferCopy(signedData),
    );
  } else if (params.credential.alg === -8) {
    const { key, algorithm } = await importPublicJwk(params.credential.publicKeyJwk);
    if (algorithm !== "Ed25519") {
      throw new PassgrantError("unsupported_cose_alg", "Credential algorithm mismatch", 403);
    }
    if (rawSig.length !== 64) {
      throw new PassgrantError("invalid_signature", "EdDSA signature must be 64 bytes", 403);
    }
    valid = await crypto.subtle.verify(
      "Ed25519",
      key,
      toArrayBufferCopy(rawSig),
      toArrayBufferCopy(signedData),
    );
  } else {
    throw new PassgrantError("unsupported_cose_alg", "Credential algorithm mismatch", 403);
  }

  if (!valid) {
    throw new PassgrantError("invalid_signature", "WebAuthn signature verification failed", 403);
  }

  return {
    credentialId: params.credential.credentialId,
    signCount,
    userPresent,
    userVerified,
    rpIdHash,
  };
}
