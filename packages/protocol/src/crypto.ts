/**
 * Zero-knowledge cryptographic contract for times.2-38.com.
 *
 * - Master key (VMK): 256-bit random key generated client-side.
 * - Passkey wrapping: WebAuthn PRF output -> HKDF-SHA256 KEK -> AES-256-GCM wrapped VMK.
 * - Recovery key (`TMS1.`): 256-bit random seed -> HKDF-SHA256 auth + wrap keys.
 * - Item encryption: Random 256-bit DEK per item, wrapped with VMK; item payload JSON
 *   and every attachment binary are encrypted under DEK (attachments via HKDF subkeys).
 * - AAD always binds (origin, accountId, itemId, kind, version) to prevent cross-origin,
 *   cross-account, cross-item, or cross-purpose ciphertext substitution.
 * - CLI device linking: ECDH P-256 + HKDF-SHA256 + AES-256-GCM wraps VMK directly to the
 *   CLI's device public key so the server never sees VMK or plaintext.
 */

import { fromBase64Url, toBase64Url } from "./base64url.ts";
import { bytesToUuid, encode, utf8, utf8Decode, uuidToBytes } from "./encode.ts";
import {
  FORMAT_VERSION,
  KEY_BYTES,
  NONCE_BYTES,
  NONCE_PREFIX_BYTES,
  TAG_BYTES,
} from "./limits.ts";

export async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", bytes as BufferSource);
  return new Uint8Array(digest);
}

/** Fixed public WebAuthn PRF input for times.2-38.com (v1). */
export const PRF_INPUT_V1 = await sha256(utf8("times.2-38.com/prf-input/v1"));

export function randomBytes(length: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(length));
}

export async function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  length = KEY_BYTES,
): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", ikm as BufferSource, "HKDF", false, [
    "deriveBits",
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: salt as BufferSource, info: info as BufferSource },
    key,
    length * 8,
  );
  return new Uint8Array(bits);
}

export async function aesGcmEncrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array> {
  if (key.byteLength !== KEY_BYTES) throw new RangeError("AES-256-GCM key must be 32 bytes");
  if (nonce.byteLength !== NONCE_BYTES) throw new RangeError("AES-256-GCM nonce must be 12 bytes");
  const cryptoKey = await crypto.subtle.importKey("raw", key as BufferSource, "AES-GCM", false, [
    "encrypt",
  ]);
  const out = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce as BufferSource, additionalData: aad as BufferSource, tagLength: 128 },
    cryptoKey,
    plaintext as BufferSource,
  );
  return new Uint8Array(out);
}

export async function aesGcmDecrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertextAndTag: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array> {
  if (key.byteLength !== KEY_BYTES) throw new RangeError("AES-256-GCM key must be 32 bytes");
  if (nonce.byteLength !== NONCE_BYTES) throw new RangeError("AES-256-GCM nonce must be 12 bytes");
  if (ciphertextAndTag.byteLength < TAG_BYTES) {
    throw new RangeError("AES-256-GCM ciphertext shorter than tag");
  }
  const cryptoKey = await crypto.subtle.importKey("raw", key as BufferSource, "AES-GCM", false, [
    "decrypt",
  ]);
  const out = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: nonce as BufferSource, additionalData: aad as BufferSource, tagLength: 128 },
    cryptoKey,
    ciphertextAndTag as BufferSource,
  );
  return new Uint8Array(out);
}

/* ------------------------------------------------------------------ */
/* Passkey PRF -> KEK -> Wrapped VMK                                   */
/* ------------------------------------------------------------------ */

export function derivePasskeyKek(params: {
  prfOutput: Uint8Array;
  wrapSalt: Uint8Array;
  origin: string;
  accountId: string;
  credentialId: Uint8Array;
}): Promise<Uint8Array> {
  if (params.wrapSalt.byteLength !== KEY_BYTES) {
    throw new RangeError("wrapSalt must be 32 bytes");
  }
  return hkdfSha256(
    params.prfOutput,
    params.wrapSalt,
    encode("times/v1/passkey-wrap", params.origin, uuidToBytes(params.accountId), params.credentialId),
    KEY_BYTES,
  );
}

export function passkeyVmkAad(params: {
  origin: string;
  accountId: string;
  credentialId: Uint8Array;
  keyVersion: number;
  formatVersion?: number;
}): Uint8Array {
  return encode(
    "times/v1/vmk-wrap",
    params.origin,
    uuidToBytes(params.accountId),
    params.credentialId,
    "passkey",
    params.keyVersion,
    params.formatVersion ?? FORMAT_VERSION,
  );
}

export async function wrapVmkWithPasskey(params: {
  vmk: Uint8Array;
  prfOutput: Uint8Array;
  origin: string;
  accountId: string;
  credentialId: Uint8Array;
  keyVersion: number;
  wrapSalt?: Uint8Array;
  nonce?: Uint8Array;
}): Promise<{ wrapSalt: Uint8Array; nonce: Uint8Array; wrappedVmk: Uint8Array }> {
  if (params.vmk.byteLength !== KEY_BYTES) throw new RangeError("VMK must be 32 bytes");
  const wrapSalt = params.wrapSalt ?? randomBytes(KEY_BYTES);
  const nonce = params.nonce ?? randomBytes(NONCE_BYTES);
  const kek = await derivePasskeyKek({
    prfOutput: params.prfOutput,
    wrapSalt,
    origin: params.origin,
    accountId: params.accountId,
    credentialId: params.credentialId,
  });
  const aad = passkeyVmkAad({
    origin: params.origin,
    accountId: params.accountId,
    credentialId: params.credentialId,
    keyVersion: params.keyVersion,
  });
  const wrappedVmk = await aesGcmEncrypt(kek, nonce, params.vmk, aad);
  return { wrapSalt, nonce, wrappedVmk };
}

export async function unwrapVmkWithPasskey(params: {
  prfOutput: Uint8Array;
  wrapSalt: Uint8Array;
  nonce: Uint8Array;
  wrappedVmk: Uint8Array;
  origin: string;
  accountId: string;
  credentialId: Uint8Array;
  keyVersion: number;
}): Promise<Uint8Array> {
  const kek = await derivePasskeyKek({
    prfOutput: params.prfOutput,
    wrapSalt: params.wrapSalt,
    origin: params.origin,
    accountId: params.accountId,
    credentialId: params.credentialId,
  });
  const aad = passkeyVmkAad({
    origin: params.origin,
    accountId: params.accountId,
    credentialId: params.credentialId,
    keyVersion: params.keyVersion,
  });
  const vmk = await aesGcmDecrypt(kek, params.nonce, params.wrappedVmk, aad);
  if (vmk.byteLength !== KEY_BYTES) throw new RangeError("unwrapped VMK must be 32 bytes");
  return vmk;
}

/* ------------------------------------------------------------------ */
/* Recovery Key (`TMS1.<accountId>.<seed>.<checksum>`)                 */
/* ------------------------------------------------------------------ */

export function deriveRecoveryAuth(
  seed: Uint8Array,
  origin: string,
  accountId: string,
): Promise<Uint8Array> {
  return hkdfSha256(
    seed,
    uuidToBytes(accountId),
    encode("times/v1/recovery-auth", origin),
    KEY_BYTES,
  );
}

export function deriveRecoveryKek(
  seed: Uint8Array,
  origin: string,
  accountId: string,
): Promise<Uint8Array> {
  return hkdfSha256(
    seed,
    uuidToBytes(accountId),
    encode("times/v1/recovery-wrap", origin),
    KEY_BYTES,
  );
}

export function recoveryVmkAad(params: {
  origin: string;
  accountId: string;
  recoveryVersion: number;
  keyVersion: number;
}): Uint8Array {
  return encode(
    "times/v1/vmk-wrap",
    params.origin,
    uuidToBytes(params.accountId),
    params.recoveryVersion,
    "recovery",
    params.keyVersion,
    FORMAT_VERSION,
  );
}

export async function wrapVmkWithRecovery(params: {
  vmk: Uint8Array;
  seed: Uint8Array;
  origin: string;
  accountId: string;
  recoveryVersion: number;
  keyVersion: number;
  nonce?: Uint8Array;
}): Promise<{ authToken: Uint8Array; authHash: Uint8Array; nonce: Uint8Array; wrappedVmk: Uint8Array }> {
  if (params.vmk.byteLength !== KEY_BYTES) throw new RangeError("VMK must be 32 bytes");
  if (params.seed.byteLength !== KEY_BYTES) throw new RangeError("recovery seed must be 32 bytes");
  const authToken = await deriveRecoveryAuth(params.seed, params.origin, params.accountId);
  const authHash = await sha256(authToken);
  const kek = await deriveRecoveryKek(params.seed, params.origin, params.accountId);
  const nonce = params.nonce ?? randomBytes(NONCE_BYTES);
  const aad = recoveryVmkAad({
    origin: params.origin,
    accountId: params.accountId,
    recoveryVersion: params.recoveryVersion,
    keyVersion: params.keyVersion,
  });
  const wrappedVmk = await aesGcmEncrypt(kek, nonce, params.vmk, aad);
  return { authToken, authHash, nonce, wrappedVmk };
}

export async function unwrapVmkWithRecovery(params: {
  seed: Uint8Array;
  origin: string;
  accountId: string;
  recoveryVersion: number;
  keyVersion: number;
  nonce: Uint8Array;
  wrappedVmk: Uint8Array;
}): Promise<Uint8Array> {
  const kek = await deriveRecoveryKek(params.seed, params.origin, params.accountId);
  const aad = recoveryVmkAad({
    origin: params.origin,
    accountId: params.accountId,
    recoveryVersion: params.recoveryVersion,
    keyVersion: params.keyVersion,
  });
  const vmk = await aesGcmDecrypt(kek, params.nonce, params.wrappedVmk, aad);
  if (vmk.byteLength !== KEY_BYTES) throw new RangeError("unwrapped VMK must be 32 bytes");
  return vmk;
}

export async function formatRecoveryKey(accountId: string, seed: Uint8Array): Promise<string> {
  const body = `TMS1.${toBase64Url(uuidToBytes(accountId))}.${toBase64Url(seed)}`;
  const checksum = (await sha256(utf8(body))).slice(0, 4);
  return `${body}.${toBase64Url(checksum)}`;
}

export async function parseRecoveryKey(
  text: string,
): Promise<{ accountId: string; seed: Uint8Array }> {
  const parts = text.trim().split(".");
  if (parts.length !== 4) throw new Error("recovery key: expected 4 segments");
  const [prefix, accountB64, seedB64, checksumB64] = parts as [string, string, string, string];
  if (prefix !== "TMS1") throw new Error("recovery key: invalid prefix");
  const body = `TMS1.${accountB64}.${seedB64}`;
  const expected = (await sha256(utf8(body))).slice(0, 4);
  const actual = fromBase64Url(checksumB64);
  if (actual.byteLength !== 4) throw new Error("recovery key: invalid checksum length");
  for (let i = 0; i < 4; i++) {
    if (actual[i] !== expected[i]) throw new Error("recovery key: checksum mismatch");
  }
  const accountBytes = fromBase64Url(accountB64);
  if (accountBytes.byteLength !== 16) throw new Error("recovery key: invalid account id");
  const seed = fromBase64Url(seedB64);
  if (seed.byteLength !== KEY_BYTES) throw new Error("recovery key: invalid seed length");
  return { accountId: bytesToUuid(accountBytes), seed };
}

/* ------------------------------------------------------------------ */
/* Per-Item DEK + Body + Attachment Encryption                         */
/* ------------------------------------------------------------------ */

export interface AttachmentMeta {
  attachmentId: string;
  name: string;
  mime: string;
  plainBytes: number;
  /** base64url: 12B nonce for single-blob (chunkCount omitted), or 8B noncePrefix when chunked. */
  nonce: string;
  /** Present for chunked attachments (> 4 MiB): plaintext chunk size in bytes. */
  chunkBytes?: number;
  /** Present for chunked attachments (> 4 MiB): total number of chunks. */
  chunkCount?: number;
}

export interface ItemPayloadV1 {
  v: 1;
  text: string;
  attachments: AttachmentMeta[];
}

export interface ItemAadContext {
  origin: string;
  accountId: string;
  itemId: string;
  version?: number;
}

export function itemAad(
  ctx: ItemAadContext,
  kind: "dek" | "body" | "attachment",
  attachmentId?: string,
): Uint8Array {
  const version = ctx.version ?? FORMAT_VERSION;
  if (kind === "attachment") {
    if (!attachmentId) throw new TypeError("itemAad: attachmentId is required for attachment");
    return encode(
      "times/v1/item",
      ctx.origin,
      uuidToBytes(ctx.accountId),
      uuidToBytes(ctx.itemId),
      kind,
      version,
      uuidToBytes(attachmentId),
    );
  }
  return encode(
    "times/v1/item",
    ctx.origin,
    uuidToBytes(ctx.accountId),
    uuidToBytes(ctx.itemId),
    kind,
    version,
  );
}

export async function wrapItemDek(
  vmk: Uint8Array,
  dek: Uint8Array,
  ctx: ItemAadContext,
  nonce = randomBytes(NONCE_BYTES),
): Promise<{ nonce: Uint8Array; wrappedDek: Uint8Array }> {
  if (dek.byteLength !== KEY_BYTES) throw new RangeError("DEK must be 32 bytes");
  const aad = itemAad(ctx, "dek");
  const wrappedDek = await aesGcmEncrypt(vmk, nonce, dek, aad);
  return { nonce, wrappedDek };
}

export async function unwrapItemDek(
  vmk: Uint8Array,
  nonce: Uint8Array,
  wrappedDek: Uint8Array,
  ctx: ItemAadContext,
): Promise<Uint8Array> {
  const aad = itemAad(ctx, "dek");
  const dek = await aesGcmDecrypt(vmk, nonce, wrappedDek, aad);
  if (dek.byteLength !== KEY_BYTES) throw new RangeError("unwrapped DEK must be 32 bytes");
  return dek;
}

export async function encryptItemBody(
  dek: Uint8Array,
  payload: ItemPayloadV1,
  ctx: ItemAadContext,
  nonce = randomBytes(NONCE_BYTES),
): Promise<{ nonce: Uint8Array; ciphertext: Uint8Array }> {
  const aad = itemAad(ctx, "body");
  const plaintext = utf8(JSON.stringify(payload));
  const ciphertext = await aesGcmEncrypt(dek, nonce, plaintext, aad);
  return { nonce, ciphertext };
}

export async function decryptItemBody(
  dek: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  ctx: ItemAadContext,
): Promise<ItemPayloadV1> {
  const aad = itemAad(ctx, "body");
  const plain = await aesGcmDecrypt(dek, nonce, ciphertext, aad);
  const parsed = JSON.parse(utf8Decode(plain)) as Partial<ItemPayloadV1>;
  if (parsed.v !== 1 || typeof parsed.text !== "string" || !Array.isArray(parsed.attachments)) {
    throw new Error("item payload: invalid structure");
  }
  return {
    v: 1,
    text: parsed.text,
    attachments: parsed.attachments.filter(
      (a): a is AttachmentMeta =>
        typeof a === "object" &&
        a !== null &&
        typeof a.attachmentId === "string" &&
        typeof a.name === "string" &&
        typeof a.mime === "string" &&
        typeof a.plainBytes === "number" &&
        typeof a.nonce === "string",
    ),
  };
}

export function deriveAttachmentKey(
  dek: Uint8Array,
  ctx: ItemAadContext,
  attachmentId: string,
): Promise<Uint8Array> {
  return hkdfSha256(
    dek,
    uuidToBytes(attachmentId),
    encode(
      "times/v1/attachment-key",
      ctx.origin,
      uuidToBytes(ctx.accountId),
      uuidToBytes(ctx.itemId),
      ctx.version ?? FORMAT_VERSION,
    ),
    KEY_BYTES,
  );
}

export async function encryptAttachment(
  dek: Uint8Array,
  plainBytes: Uint8Array,
  ctx: ItemAadContext,
  attachmentId: string,
  nonce = randomBytes(NONCE_BYTES),
): Promise<{ nonce: Uint8Array; ciphertext: Uint8Array }> {
  const attKey = await deriveAttachmentKey(dek, ctx, attachmentId);
  const aad = itemAad(ctx, "attachment", attachmentId);
  const ciphertext = await aesGcmEncrypt(attKey, nonce, plainBytes, aad);
  return { nonce, ciphertext };
}

export async function decryptAttachment(
  dek: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  ctx: ItemAadContext,
  attachmentId: string,
): Promise<Uint8Array> {
  const attKey = await deriveAttachmentKey(dek, ctx, attachmentId);
  const aad = itemAad(ctx, "attachment", attachmentId);
  return aesGcmDecrypt(attKey, nonce, ciphertext, aad);
}

/** Builds a unique 12-byte GCM nonce from an 8-byte prefix and uint32 BE chunk index. */
export function attachmentChunkNonce(noncePrefix: Uint8Array, chunkIndex: number): Uint8Array {
  if (noncePrefix.byteLength !== NONCE_PREFIX_BYTES) {
    throw new RangeError("attachmentChunkNonce: noncePrefix must be 8 bytes");
  }
  if (!Number.isInteger(chunkIndex) || chunkIndex < 0 || chunkIndex > 0xffffffff) {
    throw new RangeError("attachmentChunkNonce: invalid chunkIndex");
  }
  const out = new Uint8Array(NONCE_BYTES);
  out.set(noncePrefix, 0);
  new DataView(out.buffer).setUint32(8, chunkIndex, false);
  return out;
}

export function attachmentChunkAad(
  ctx: ItemAadContext,
  attachmentId: string,
  chunkIndex: number,
  chunkCount: number,
  totalPlainBytes: number,
  chunkPlainBytes: number,
): Uint8Array {
  return encode(
    "times/v1/item",
    ctx.origin,
    uuidToBytes(ctx.accountId),
    uuidToBytes(ctx.itemId),
    "attachment-chunk",
    ctx.version ?? FORMAT_VERSION,
    uuidToBytes(attachmentId),
    chunkIndex,
    chunkCount,
    totalPlainBytes,
    chunkPlainBytes,
  );
}

export async function encryptAttachmentChunk(params: {
  dek: Uint8Array;
  ctx: ItemAadContext;
  attachmentId: string;
  noncePrefix: Uint8Array;
  chunkIndex: number;
  chunkCount: number;
  totalPlainBytes: number;
  chunkPlain: Uint8Array;
}): Promise<Uint8Array> {
  const attKey = await deriveAttachmentKey(params.dek, params.ctx, params.attachmentId);
  const nonce = attachmentChunkNonce(params.noncePrefix, params.chunkIndex);
  const aad = attachmentChunkAad(
    params.ctx,
    params.attachmentId,
    params.chunkIndex,
    params.chunkCount,
    params.totalPlainBytes,
    params.chunkPlain.byteLength,
  );
  return aesGcmEncrypt(attKey, nonce, params.chunkPlain, aad);
}

export async function decryptAttachmentChunk(params: {
  dek: Uint8Array;
  ctx: ItemAadContext;
  attachmentId: string;
  noncePrefix: Uint8Array;
  chunkIndex: number;
  chunkCount: number;
  totalPlainBytes: number;
  chunkCipher: Uint8Array;
}): Promise<Uint8Array> {
  if (params.chunkCipher.byteLength < TAG_BYTES) {
    throw new RangeError("chunk ciphertext shorter than tag");
  }
  const attKey = await deriveAttachmentKey(params.dek, params.ctx, params.attachmentId);
  const nonce = attachmentChunkNonce(params.noncePrefix, params.chunkIndex);
  const expectedPlainBytes = params.chunkCipher.byteLength - TAG_BYTES;
  const aad = attachmentChunkAad(
    params.ctx,
    params.attachmentId,
    params.chunkIndex,
    params.chunkCount,
    params.totalPlainBytes,
    expectedPlainBytes,
  );
  return aesGcmDecrypt(attKey, nonce, params.chunkCipher, aad);
}

/* ------------------------------------------------------------------ */
/* CLI Device Pairing (ECDH P-256 + HKDF-SHA256 + AES-256-GCM)         */
/* ------------------------------------------------------------------ */

export interface EcPublicKeyJwk {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
}

export function validateEcPublicKeyJwk(value: unknown): EcPublicKeyJwk {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new TypeError("invalid EC public key JWK");
  }
  const jwk = value as Record<string, unknown>;
  if (
    jwk.kty !== "EC" ||
    jwk.crv !== "P-256" ||
    typeof jwk.x !== "string" ||
    typeof jwk.y !== "string" ||
    fromBase64Url(jwk.x).byteLength !== 32 ||
    fromBase64Url(jwk.y).byteLength !== 32
  ) {
    throw new TypeError("invalid P-256 public key JWK");
  }
  return { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y };
}

export async function publicKeyFingerprint(jwk: EcPublicKeyJwk): Promise<string> {
  const canonical = encode("times/v1/ecdh-p256-pub", jwk.x, jwk.y);
  const digest = await sha256(canonical);
  return Array.from(digest.slice(0, 4), (b) => b.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
}

export async function generateLinkKeyPair(): Promise<{
  publicKeyJwk: EcPublicKeyJwk;
  privateKey: CryptoKey;
  fingerprint: string;
}> {
  const pair = (await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    false,
    ["deriveBits"],
  )) as CryptoKeyPair;
  const exported = (await crypto.subtle.exportKey(
    "jwk",
    pair.publicKey,
  )) as unknown as Record<string, unknown>;
  const publicKeyJwk = validateEcPublicKeyJwk(exported);
  const fingerprint = await publicKeyFingerprint(publicKeyJwk);
  return { publicKeyJwk, privateKey: pair.privateKey, fingerprint };
}

async function deriveCliLinkKey(params: {
  privateKey: CryptoKey;
  peerPublicKeyJwk: EcPublicKeyJwk;
  salt: Uint8Array;
  origin: string;
  accountId: string;
  deviceId: string;
  linkId: string;
}): Promise<Uint8Array> {
  const peerKey = await crypto.subtle.importKey(
    "jwk",
    params.peerPublicKeyJwk,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );
  const sharedBits = await crypto.subtle.deriveBits(
    { name: "ECDH", public: peerKey } as unknown as Parameters<SubtleCrypto["deriveBits"]>[0],
    params.privateKey,
    256,
  );
  return hkdfSha256(
    new Uint8Array(sharedBits),
    params.salt,
    encode(
      "times/v1/cli-link-key",
      params.origin,
      uuidToBytes(params.accountId),
      uuidToBytes(params.deviceId),
      uuidToBytes(params.linkId),
    ),
    KEY_BYTES,
  );
}

function cliLinkAad(params: {
  origin: string;
  accountId: string;
  deviceId: string;
  linkId: string;
  keyVersion: number;
}): Uint8Array {
  return encode(
    "times/v1/cli-link-vmk",
    params.origin,
    uuidToBytes(params.accountId),
    uuidToBytes(params.deviceId),
    uuidToBytes(params.linkId),
    "cli-link",
    params.keyVersion,
    FORMAT_VERSION,
  );
}

export async function wrapVmkForCli(params: {
  vmk: Uint8Array;
  cliPublicKeyJwk: EcPublicKeyJwk;
  origin: string;
  accountId: string;
  deviceId: string;
  linkId: string;
  keyVersion: number;
}): Promise<{
  ephemeralPublicKeyJwk: EcPublicKeyJwk;
  salt: Uint8Array;
  nonce: Uint8Array;
  wrappedVmk: Uint8Array;
}> {
  if (params.vmk.byteLength !== KEY_BYTES) throw new RangeError("VMK must be 32 bytes");
  const eph = await generateLinkKeyPair();
  const salt = randomBytes(KEY_BYTES);
  const nonce = randomBytes(NONCE_BYTES);
  const linkKey = await deriveCliLinkKey({
    privateKey: eph.privateKey,
    peerPublicKeyJwk: validateEcPublicKeyJwk(params.cliPublicKeyJwk),
    salt,
    origin: params.origin,
    accountId: params.accountId,
    deviceId: params.deviceId,
    linkId: params.linkId,
  });
  const aad = cliLinkAad(params);
  const wrappedVmk = await aesGcmEncrypt(linkKey, nonce, params.vmk, aad);
  return {
    ephemeralPublicKeyJwk: eph.publicKeyJwk,
    salt,
    nonce,
    wrappedVmk,
  };
}

export async function unwrapVmkForCli(params: {
  cliPrivateKey: CryptoKey;
  ephemeralPublicKeyJwk: EcPublicKeyJwk;
  salt: Uint8Array;
  nonce: Uint8Array;
  wrappedVmk: Uint8Array;
  origin: string;
  accountId: string;
  deviceId: string;
  linkId: string;
  keyVersion: number;
}): Promise<Uint8Array> {
  const linkKey = await deriveCliLinkKey({
    privateKey: params.cliPrivateKey,
    peerPublicKeyJwk: validateEcPublicKeyJwk(params.ephemeralPublicKeyJwk),
    salt: params.salt,
    origin: params.origin,
    accountId: params.accountId,
    deviceId: params.deviceId,
    linkId: params.linkId,
  });
  const aad = cliLinkAad(params);
  const vmk = await aesGcmDecrypt(linkKey, params.nonce, params.wrappedVmk, aad);
  if (vmk.byteLength !== KEY_BYTES) throw new RangeError("unwrapped VMK must be 32 bytes");
  return vmk;
}
