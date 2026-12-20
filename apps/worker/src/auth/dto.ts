/**
 * WebAuthn DTO sanitization.
 *
 * Strips all client extension outputs so WebAuthn PRF results are never
 * accepted, stored, or logged by the server.
 */

import { badRequest } from "../errors.ts";

const BASE64URL = /^[A-Za-z0-9_-]+$/;

function requireB64(value: unknown, field: string): string {
  if (typeof value !== "string" || value.length === 0 || value.length > 65_536) {
    throw badRequest(`response.${field} is required`);
  }
  if (!BASE64URL.test(value)) {
    throw badRequest(`response.${field} must be base64url`);
  }
  return value;
}

export interface RegistrationResponseDto {
  id: string;
  rawId: string;
  type: "public-key";
  response: {
    clientDataJSON: string;
    attestationObject: string;
    transports?: string[];
  };
  clientExtensionResults: Record<string, never>;
}

export interface AuthenticationResponseDto {
  id: string;
  rawId: string;
  type: "public-key";
  response: {
    clientDataJSON: string;
    authenticatorData: string;
    signature: string;
    userHandle?: string;
  };
  clientExtensionResults: Record<string, never>;
}

function baseFields(response: unknown): {
  id: string;
  rawId: string;
  inner: Record<string, unknown>;
} {
  if (typeof response !== "object" || response === null || Array.isArray(response)) {
    throw badRequest("response is required");
  }
  const obj = response as Record<string, unknown>;
  const inner = obj["response"];
  if (typeof inner !== "object" || inner === null || Array.isArray(inner)) {
    throw badRequest("response.response must be an object");
  }
  const id = requireB64(obj["id"], "id");
  const rawId = typeof obj["rawId"] === "string" ? requireB64(obj["rawId"], "rawId") : id;
  if (obj["type"] !== undefined && obj["type"] !== "public-key") {
    throw badRequest("response.type must be public-key");
  }
  return { id, rawId, inner: inner as Record<string, unknown> };
}

export function sanitizeRegistrationResponse(credential: unknown): RegistrationResponseDto {
  const { id, rawId, inner } = baseFields(credential);
  const transportsRaw = inner["transports"];
  const transports = Array.isArray(transportsRaw)
    ? transportsRaw.filter((t): t is string => typeof t === "string").slice(0, 8)
    : undefined;
  return {
    id,
    rawId,
    type: "public-key",
    clientExtensionResults: {},
    response: {
      clientDataJSON: requireB64(inner["clientDataJSON"], "response.clientDataJSON"),
      attestationObject: requireB64(inner["attestationObject"], "response.attestationObject"),
      ...(transports ? { transports } : {}),
    },
  };
}

export function sanitizeAuthenticationResponse(credential: unknown): AuthenticationResponseDto {
  const { id, rawId, inner } = baseFields(credential);
  const dto: AuthenticationResponseDto = {
    id,
    rawId,
    type: "public-key",
    clientExtensionResults: {},
    response: {
      clientDataJSON: requireB64(inner["clientDataJSON"], "response.clientDataJSON"),
      authenticatorData: requireB64(inner["authenticatorData"], "response.authenticatorData"),
      signature: requireB64(inner["signature"], "response.signature"),
    },
  };
  if (typeof inner["userHandle"] === "string" && inner["userHandle"].length > 0) {
    dto.response.userHandle = requireB64(inner["userHandle"], "response.userHandle");
  }
  return dto;
}

export function challengeFromClientData(clientDataJSON: string): string {
  const normalized = clientDataJSON.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  let binary: string;
  try {
    binary = atob(padded);
  } catch {
    throw badRequest("clientDataJSON is not base64url");
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  let parsed: { challenge?: unknown };
  try {
    parsed = JSON.parse(new TextDecoder().decode(bytes)) as { challenge?: unknown };
  } catch {
    throw badRequest("clientDataJSON is not valid JSON");
  }
  if (typeof parsed.challenge !== "string" || parsed.challenge.length === 0) {
    throw badRequest("clientDataJSON has no challenge");
  }
  return parsed.challenge;
}
