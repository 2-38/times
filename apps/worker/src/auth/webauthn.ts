/**
 * WebAuthn ceremonies for times.2-38.com.
 *
 * - No email, phone, or password fields.
 * - Resident (discoverable) passkeys with `userVerification: "required"` and
 *   `attestationType: "none"`.
 * - Single-use 5-minute challenges bound to purpose and client fingerprint.
 */

import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import type {
  AuthenticationResponseJSON,
  AuthenticatorTransport,
  RegistrationResponseJSON,
} from "@simplewebauthn/server";

import { CHALLENGE_TTL_MS } from "../../../../packages/protocol/src/limits.ts";
import type { Env } from "../types.ts";
import { badRequest, conflict, notFound, unauthorized } from "../errors.ts";
import {
  constantTimeEqualBytes,
  nowMs,
  randomBytes,
  sha256,
  toArrayBuffer,
  uuid,
} from "../util.ts";
import { challengeFromClientData } from "./dto.ts";

export type ChallengePurpose =
  | "register"
  | "login"
  | "stepup"
  | "credential-add"
  | "credential-activate";

export interface ChallengeRow {
  id: string;
  challenge_hash32: ArrayBuffer;
  purpose: ChallengePurpose;
  account_id: string | null;
  credential_id: string | null;
  binding_hash32: ArrayBuffer;
  context: string;
  created_at: number;
  expires_at: number;
  consumed_at: number | null;
}

export function randomDisplayLabel(): string {
  const bytes = randomBytes(4);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `times-${hex.toUpperCase()}`;
}

export function newUserHandle(): Uint8Array {
  return randomBytes(32);
}

export function expectedOriginsFor(env: Env, request: Request): string[] {
  const origin = request.headers.get("origin");
  if (
    env.APP_ORIGIN.startsWith("http://") &&
    origin &&
    (origin.startsWith("http://localhost:") || origin.startsWith("http://127.0.0.1:"))
  ) {
    return Array.from(new Set([env.APP_ORIGIN, origin]));
  }
  return [env.APP_ORIGIN];
}

export async function bindingHash(
  request: Request,
  purpose: ChallengePurpose,
): Promise<ArrayBuffer> {
  const ua = request.headers.get("user-agent") ?? "";
  const lang = request.headers.get("accept-language") ?? "";
  const hint = request.headers.get("sec-ch-ua") ?? "";
  const digest = await sha256(new TextEncoder().encode(`${purpose}\n${ua}\n${lang}\n${hint}`));
  return toArrayBuffer(digest);
}

export async function storeChallenge(
  env: Env,
  options: {
    purpose: ChallengePurpose;
    challenge: string;
    accountId?: string | null;
    credentialId?: string | null;
    binding: ArrayBuffer;
    context?: Record<string, unknown>;
  },
): Promise<string> {
  const id = uuid();
  const challengeHash = await sha256(new TextEncoder().encode(options.challenge));
  const now = nowMs();
  await env.DB.prepare(
    `INSERT INTO challenges
       (id, challenge_hash32, purpose, account_id, credential_id, binding_hash32,
        context, created_at, expires_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)`,
  )
    .bind(
      id,
      toArrayBuffer(challengeHash),
      options.purpose,
      options.accountId ?? null,
      options.credentialId ?? null,
      options.binding,
      JSON.stringify(options.context ?? {}),
      now,
      now + CHALLENGE_TTL_MS,
    )
    .run();
  return id;
}

export async function consumeChallenge(
  env: Env,
  options: {
    purpose: ChallengePurpose;
    responseClientDataJSON: string;
    binding: ArrayBuffer;
  },
): Promise<ChallengeRow> {
  const challenge = challengeFromClientData(options.responseClientDataJSON);
  const challengeHash = await sha256(new TextEncoder().encode(challenge));
  const now = nowMs();
  const row = await env.DB.prepare(
    `SELECT id, challenge_hash32, purpose, account_id, credential_id,
            binding_hash32, context, created_at, expires_at, consumed_at
       FROM challenges
      WHERE challenge_hash32 = ?1 AND purpose = ?2`,
  )
    .bind(toArrayBuffer(challengeHash), options.purpose)
    .first<ChallengeRow>();
  if (!row) throw badRequest("unknown or consumed challenge");
  if (row.consumed_at !== null) throw conflict("challenge already consumed");
  if (row.expires_at <= now) throw badRequest("challenge expired");
  if (!constantTimeEqualBytes(row.binding_hash32, options.binding)) {
    throw badRequest("challenge bound to different client");
  }
  const res = await env.DB.prepare(
    `UPDATE challenges SET consumed_at = ?1 WHERE id = ?2 AND consumed_at IS NULL`,
  )
    .bind(now, row.id)
    .run();
  if ((res.meta.changes ?? 0) !== 1) {
    throw conflict("challenge already consumed");
  }
  return row;
}

export async function buildRegistrationOptions(
  env: Env,
  options: {
    userHandle: Uint8Array;
    displayLabel: string;
    existingCredentialIds: string[];
  },
): Promise<ReturnType<typeof generateRegistrationOptions>> {
  return generateRegistrationOptions({
    rpName: env.WEBAUTHN_RP_NAME,
    rpID: env.WEBAUTHN_RP_ID,
    userID: new Uint8Array(options.userHandle),
    userName: options.displayLabel,
    userDisplayName: options.displayLabel,
    attestationType: "none",
    supportedAlgorithmIDs: [-7, -8, -35, -257],
    excludeCredentials: options.existingCredentialIds.map((id) => ({ id })),
    authenticatorSelection: {
      residentKey: "required",
      userVerification: "required",
    },
    extensions: { prf: {} },
  }) as ReturnType<typeof generateRegistrationOptions>;
}

export async function verifyRegistration(
  env: Env,
  request: Request,
  options: { response: RegistrationResponseJSON; expectedChallenge: string },
): Promise<{
  credentialId: string;
  publicKey: Uint8Array;
  counter: number;
  transports: string[];
  deviceType: string;
  backedUp: boolean;
}> {
  let verification: Awaited<ReturnType<typeof verifyRegistrationResponse>>;
  try {
    verification = await verifyRegistrationResponse({
      response: options.response,
      expectedChallenge: options.expectedChallenge,
      expectedOrigin: expectedOriginsFor(env, request),
      expectedRPID: env.WEBAUTHN_RP_ID,
      requireUserVerification: true,
    });
  } catch (error) {
    throw badRequest(`registration verification failed: ${(error as Error).message}`);
  }
  if (!verification.verified || !verification.registrationInfo) {
    throw badRequest("registration not verified");
  }
  const info = verification.registrationInfo;
  return {
    credentialId: info.credential.id,
    publicKey: info.credential.publicKey,
    counter: info.credential.counter,
    transports: (info.credential.transports ?? []) as string[],
    deviceType: info.credentialDeviceType,
    backedUp: info.credentialBackedUp,
  };
}

export async function buildLoginOptions(
  env: Env,
  options: { allowCredentialIds?: string[] } = {},
): Promise<ReturnType<typeof generateAuthenticationOptions>> {
  return generateAuthenticationOptions({
    rpID: env.WEBAUTHN_RP_ID,
    allowCredentials:
      options.allowCredentialIds && options.allowCredentialIds.length > 0
        ? options.allowCredentialIds.map((id) => ({ id }))
        : [],
    userVerification: "required",
    extensions: { prf: {} },
  }) as ReturnType<typeof generateAuthenticationOptions>;
}

export async function loadCredential(
  env: Env,
  credentialId: string,
): Promise<{
  credential_id: string;
  account_id: string;
  public_key: ArrayBuffer;
  counter: number;
  transports: string;
  status: string;
  account_status: string;
  auth_epoch: number;
} | null> {
  return env.DB.prepare(
    `SELECT c.credential_id, c.account_id, c.public_key, c.counter, c.transports, c.status,
            a.status AS account_status, a.auth_epoch
       FROM credentials c
       JOIN accounts a ON a.id = c.account_id
      WHERE c.credential_id = ?1`,
  )
    .bind(credentialId)
    .first();
}

export async function verifyAuthentication(
  env: Env,
  request: Request,
  options: {
    response: AuthenticationResponseJSON;
    expectedChallenge: string;
    credential: {
      credential_id: string;
      public_key: ArrayBuffer;
      counter: number;
      transports: string;
    };
  },
): Promise<{ newCounter: number; userVerified: boolean; backedUp: boolean }> {
  let verification: Awaited<ReturnType<typeof verifyAuthenticationResponse>>;
  try {
    verification = await verifyAuthenticationResponse({
      response: options.response,
      expectedChallenge: options.expectedChallenge,
      expectedOrigin: expectedOriginsFor(env, request),
      expectedRPID: env.WEBAUTHN_RP_ID,
      requireUserVerification: true,
      credential: {
        id: options.credential.credential_id,
        publicKey: new Uint8Array(options.credential.public_key),
        counter: options.credential.counter,
        transports: JSON.parse(options.credential.transports || "[]") as AuthenticatorTransport[],
      },
    });
  } catch (error) {
    throw unauthorized(`authentication verification failed: ${(error as Error).message}`);
  }
  if (!verification.verified) throw unauthorized("authentication not verified");
  return {
    newCounter: verification.authenticationInfo.newCounter,
    userVerified: verification.authenticationInfo.userVerified,
    backedUp: verification.authenticationInfo.credentialBackedUp,
  };
}

export async function requireCredential(env: Env, credentialId: string) {
  const row = await loadCredential(env, credentialId);
  if (!row) throw notFound("credential not found");
  return row;
}
