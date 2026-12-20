/**
 * WebAuthn client & PRF extension handling.
 *
 * - Evaluates WebAuthn PRF with `PRF_INPUT_V1`; PRF output stays strictly in memory
 *   and is never serialized to the server (`clientExtensionResults` is excluded from DTOs).
 * - Gracefully reports `prfOutput: null` when an authenticator/browser lacks PRF support
 *   so the UI can present the explicit Recovery Key fallback.
 */

import { fromBase64Url, toBase64Url } from "../../../../packages/protocol/src/base64url.ts";
import { PRF_INPUT_V1 } from "../../../../packages/protocol/src/crypto.ts";
import type { WebAuthnAssertionPayload } from "../../../../packages/protocol/src/passgrant/types.ts";
import { t } from "./i18n.ts";

export interface CreationOptionsJson {
  challenge: string;
  rp: { id: string; name: string };
  user: { id: string; name: string; displayName: string };
  pubKeyCredParams: Array<{ type: string; alg: number }>;
  excludeCredentials?: Array<{ id: string; type: string; transports?: string[] }>;
  authenticatorSelection?: Record<string, unknown>;
  attestation?: string;
}

export interface RequestOptionsJson {
  challenge: string;
  rpId: string;
  allowCredentials?: Array<{ id: string; type: string; transports?: string[] }>;
  userVerification?: string;
}

export class WebAuthnClientError extends Error {
  readonly kind: "unsupported" | "cancelled" | "failed";

  constructor(kind: WebAuthnClientError["kind"], message: string) {
    super(message);
    this.name = "WebAuthnClientError";
    this.kind = kind;
  }
}

export function isWebAuthnAvailable(): boolean {
  if (typeof window === "undefined" || typeof window.PublicKeyCredential === "undefined") {
    return false;
  }
  return (
    location.protocol === "https:" ||
    location.hostname === "localhost" ||
    location.hostname === "127.0.0.1"
  );
}

function toArrayBuffer(b64url: string): ArrayBuffer {
  const bytes = fromBase64Url(b64url);
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

function classifyError(error: unknown): WebAuthnClientError {
  if (error instanceof WebAuthnClientError) return error;
  if (error instanceof DOMException) {
    if (error.name === "NotAllowedError") {
      return new WebAuthnClientError("cancelled", t().errWebAuthnCancelled);
    }
    if (error.name === "NotSupportedError") {
      return new WebAuthnClientError("unsupported", t().errWebAuthnUnsupported);
    }
  }
  return new WebAuthnClientError(
    "failed",
    (error as Error)?.message ?? t().errWebAuthnFailed,
  );
}

function readPrfOutput(credential: PublicKeyCredential): Uint8Array | null {
  const ext = credential.getClientExtensionResults() as {
    prf?: { results?: { first?: ArrayBuffer } };
  };
  const first = ext?.prf?.results?.first;
  if (!first || first.byteLength === 0) return null;
  return new Uint8Array(first);
}

function credentialToDto(credential: PublicKeyCredential): Record<string, unknown> {
  const res = credential.response;
  if (res instanceof AuthenticatorAttestationResponse) {
    return {
      id: credential.id,
      rawId: toBase64Url(new Uint8Array(credential.rawId)),
      type: credential.type,
      response: {
        clientDataJSON: toBase64Url(new Uint8Array(res.clientDataJSON)),
        attestationObject: toBase64Url(new Uint8Array(res.attestationObject)),
        transports: typeof res.getTransports === "function" ? res.getTransports() : [],
      },
    };
  }
  const assertion = res as AuthenticatorAssertionResponse;
  const response: Record<string, unknown> = {
    clientDataJSON: toBase64Url(new Uint8Array(assertion.clientDataJSON)),
    authenticatorData: toBase64Url(new Uint8Array(assertion.authenticatorData)),
    signature: toBase64Url(new Uint8Array(assertion.signature)),
  };
  if (assertion.userHandle) {
    response.userHandle = toBase64Url(new Uint8Array(assertion.userHandle));
  }
  return {
    id: credential.id,
    rawId: toBase64Url(new Uint8Array(credential.rawId)),
    type: credential.type,
    response,
  };
}

export interface PasskeyCreateResult {
  credentialIdRaw: Uint8Array;
  prfOutput: Uint8Array | null;
  dto: Record<string, unknown>;
}

export interface PasskeyAssertResult {
  credentialIdRaw: Uint8Array;
  prfOutput: Uint8Array | null;
  dto: Record<string, unknown>;
}

export async function createPasskeyWithPrf(
  optionsJson: CreationOptionsJson,
): Promise<PasskeyCreateResult> {
  if (!isWebAuthnAvailable()) {
    throw new WebAuthnClientError("unsupported", t().errWebAuthnUnsupported);
  }
  let credential: PublicKeyCredential | null;
  try {
    credential = (await navigator.credentials.create({
      publicKey: {
        challenge: toArrayBuffer(optionsJson.challenge),
        rp: { id: optionsJson.rp.id, name: optionsJson.rp.name },
        user: {
          id: toArrayBuffer(optionsJson.user.id),
          name: optionsJson.user.name,
          displayName: optionsJson.user.displayName,
        },
        pubKeyCredParams: optionsJson.pubKeyCredParams.map((p) => ({
          type: "public-key",
          alg: p.alg,
        })),
        excludeCredentials: optionsJson.excludeCredentials?.map((c) => ({
          id: toArrayBuffer(c.id),
          type: "public-key",
          transports: c.transports as AuthenticatorTransport[] | undefined,
        })),
        authenticatorSelection: optionsJson.authenticatorSelection as AuthenticatorSelectionCriteria,
        attestation: (optionsJson.attestation ?? "none") as AttestationConveyancePreference,
        extensions: {
          prf: { eval: { first: PRF_INPUT_V1 as BufferSource } },
        } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;
  } catch (error) {
    throw classifyError(error);
  }
  if (!credential) {
    throw new WebAuthnClientError("cancelled", t().errWebAuthnCreateIncomplete);
  }

  let prfOutput = readPrfOutput(credential);
  if (!prfOutput) {
    // Some authenticators only evaluate PRF during `credentials.get()`. Try one assertion.
    try {
      const asserted = await assertPasskeyWithPrf({
        challenge: optionsJson.challenge,
        rpId: optionsJson.rp.id,
        allowCredentials: [
          { id: toBase64Url(new Uint8Array(credential.rawId)), type: "public-key" },
        ],
        userVerification: "required",
      });
      prfOutput = asserted.prfOutput;
    } catch {
      prfOutput = null;
    }
  }

  return {
    credentialIdRaw: new Uint8Array(credential.rawId),
    prfOutput,
    dto: credentialToDto(credential),
  };
}

export async function assertPasskeyWithPrf(
  optionsJson: RequestOptionsJson,
): Promise<PasskeyAssertResult> {
  if (!isWebAuthnAvailable()) {
    throw new WebAuthnClientError("unsupported", t().errWebAuthnUnsupported);
  }
  let credential: PublicKeyCredential | null;
  try {
    credential = (await navigator.credentials.get({
      publicKey: {
        challenge: toArrayBuffer(optionsJson.challenge),
        rpId: optionsJson.rpId,
        allowCredentials: optionsJson.allowCredentials?.map((c) => ({
          id: toArrayBuffer(c.id),
          type: "public-key",
          transports: c.transports as AuthenticatorTransport[] | undefined,
        })),
        userVerification: (optionsJson.userVerification ?? "required") as UserVerificationRequirement,
        extensions: {
          prf: { eval: { first: PRF_INPUT_V1 as BufferSource } },
        } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;
  } catch (error) {
    throw classifyError(error);
  }
  if (!credential) {
    throw new WebAuthnClientError("cancelled", t().errWebAuthnAssertIncomplete);
  }
  return {
    credentialIdRaw: new Uint8Array(credential.rawId),
    prfOutput: readPrfOutput(credential),
    dto: credentialToDto(credential),
  };
}

/**
 * Performs a WebAuthn assertion (UV=1) over a Passgrant challenge (mandateDigest or actionDigest)
 * and returns the normative Passgrant WebAuthnAssertionPayload.
 */
export async function assertPasskeyForPassgrant(
  optionsJson: RequestOptionsJson,
): Promise<WebAuthnAssertionPayload> {
  if (!isWebAuthnAvailable()) {
    throw new WebAuthnClientError("unsupported", t().errWebAuthnUnsupported);
  }
  let credential: PublicKeyCredential | null;
  try {
    credential = (await navigator.credentials.get({
      publicKey: {
        challenge: toArrayBuffer(optionsJson.challenge),
        rpId: optionsJson.rpId,
        allowCredentials: optionsJson.allowCredentials?.map((c) => ({
          id: toArrayBuffer(c.id),
          type: "public-key",
          transports: c.transports as AuthenticatorTransport[] | undefined,
        })),
        userVerification: "required",
      },
    })) as PublicKeyCredential | null;
  } catch (error) {
    throw classifyError(error);
  }
  if (!credential) {
    throw new WebAuthnClientError("cancelled", t().errWebAuthnAssertIncomplete);
  }
  const assertion = credential.response as AuthenticatorAssertionResponse;
  const payload: WebAuthnAssertionPayload = {
    credentialId: toBase64Url(new Uint8Array(credential.rawId)),
    clientDataJSON: toBase64Url(new Uint8Array(assertion.clientDataJSON)),
    authenticatorData: toBase64Url(new Uint8Array(assertion.authenticatorData)),
    signature: toBase64Url(new Uint8Array(assertion.signature)),
  };
  if (assertion.userHandle) {
    payload.userHandle = toBase64Url(new Uint8Array(assertion.userHandle));
  }
  return payload;
}
