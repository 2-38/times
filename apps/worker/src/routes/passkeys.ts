/**
 * Passkey & recovery key management routes (multi-device passkey support).
 */

import { Hono } from "hono";

import { FORMAT_VERSION, KEY_BYTES, NONCE_BYTES, TAG_BYTES } from "../../../../packages/protocol/src/limits.ts";
import type { AppBindings } from "../context.ts";
import { enforceRateLimit, rateLimitScale, requireAuth } from "../context.ts";
import { badRequest, conflict, notFound } from "../errors.ts";
import { assertSecretsConfigured } from "../security.ts";
import {
  assertWriteRequestAllowed,
  requireActiveScope,
  requireStepUp,
} from "../auth/sessions.ts";
import {
  bindingHash,
  buildRegistrationOptions,
  consumeChallenge,
  storeChallenge,
  verifyRegistration,
} from "../auth/webauthn.ts";
import { challengeFromClientData, sanitizeRegistrationResponse } from "../auth/dto.ts";
import { base64UrlToBytes, bytesToBase64Url, nowMs, readJson, toArrayBuffer } from "../util.ts";

export const passkeyRoutes = new Hono<AppBindings>();

/** GET /api/v1/passkeys */
passkeyRoutes.get("/passkeys", async (c) => {
  const auth = await requireAuth(c);
  requireActiveScope(auth);

  const rows = await c.env.DB.prepare(
    `SELECT c.credential_id, c.label, c.device_type, c.backup_state, c.created_at, c.last_used_at,
            CASE WHEN k.credential_id IS NOT NULL THEN 1 ELSE 0 END AS has_envelope
       FROM credentials c
       LEFT JOIN key_envelopes k
         ON k.credential_id = c.credential_id AND k.account_id = c.account_id
      WHERE c.account_id = ?1 AND c.status = 'active'
      ORDER BY c.created_at ASC`,
  )
    .bind(auth.accountId)
    .all<{
      credential_id: string;
      label: string;
      device_type: string;
      backup_state: number;
      created_at: number;
      last_used_at: number | null;
      has_envelope: number;
    }>();

  return c.json({
    passkeys: (rows.results ?? []).map((r) => ({
      credentialId: r.credential_id,
      label: r.label,
      deviceType: r.device_type,
      backedUp: r.backup_state === 1,
      hasPrfEnvelope: r.has_envelope === 1,
      createdAt: r.created_at,
      lastUsedAt: r.last_used_at,
    })),
  });
});

/** POST /api/v1/passkeys/add/options */
passkeyRoutes.post("/passkeys/add/options", async (c) => {
  assertSecretsConfigured(c.env);
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  assertWriteRequestAllowed(c.req.raw, auth.via, c.env);
  requireStepUp(auth);
  await enforceRateLimit(c, {
    scope: "passkey:add",
    limit: 30 * rateLimitScale(c.env),
    windowMs: 60 * 60 * 1000,
  });

  const account = await c.env.DB.prepare(
    `SELECT user_handle, display_label FROM accounts WHERE id = ?1`,
  )
    .bind(auth.accountId)
    .first<{ user_handle: ArrayBuffer; display_label: string }>();
  if (!account) throw notFound("account not found");

  const existing = await c.env.DB.prepare(
    `SELECT credential_id FROM credentials WHERE account_id = ?1 AND status != 'revoked'`,
  )
    .bind(auth.accountId)
    .all<{ credential_id: string }>();

  const options = await buildRegistrationOptions(c.env, {
    userHandle: new Uint8Array(account.user_handle),
    displayLabel: account.display_label,
    existingCredentialIds: (existing.results ?? []).map((r) => r.credential_id),
  });

  const binding = await bindingHash(c.req.raw, "credential-add");
  await storeChallenge(c.env, {
    purpose: "credential-add",
    challenge: options.challenge,
    accountId: auth.accountId,
    binding,
  });

  return c.json({ options });
});

/** POST /api/v1/passkeys/add/verify */
passkeyRoutes.post("/passkeys/add/verify", async (c) => {
  assertSecretsConfigured(c.env);
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  assertWriteRequestAllowed(c.req.raw, auth.via, c.env);
  requireStepUp(auth);

  const body = await readJson<Record<string, unknown>>(c.req.raw, 64 * 1024);
  const dto = sanitizeRegistrationResponse(body["response"]);
  const label =
    typeof body["label"] === "string" && body["label"].trim().length > 0
      ? body["label"].trim().slice(0, 64)
      : "Passkey";

  const binding = await bindingHash(c.req.raw, "credential-add");
  const challenge = await consumeChallenge(c.env, {
    purpose: "credential-add",
    responseClientDataJSON: dto.response.clientDataJSON,
    binding,
  });
  if (challenge.account_id !== auth.accountId) {
    throw badRequest("challenge account mismatch");
  }

  const verified = await verifyRegistration(c.env, c.req.raw, {
    response: dto,
    expectedChallenge: challengeFromClientData(dto.response.clientDataJSON),
  });

  const account = await c.env.DB.prepare(`SELECT key_version FROM accounts WHERE id = ?1`)
    .bind(auth.accountId)
    .first<{ key_version: number }>();
  if (!account) throw notFound("account not found");

  const now = nowMs();
  const statements: D1PreparedStatement[] = [
    c.env.DB.prepare(
      `INSERT INTO credentials
         (credential_id, account_id, public_key, counter, transports, backup_eligible,
          backup_state, device_type, label, status, created_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'active', ?10)`,
    ).bind(
      verified.credentialId,
      auth.accountId,
      toArrayBuffer(verified.publicKey),
      verified.counter,
      JSON.stringify(verified.transports),
      verified.backedUp ? 1 : 0,
      verified.backedUp ? 1 : 0,
      verified.deviceType,
      label,
      now,
    ),
  ];

  const envRaw = body["passkeyEnvelope"];
  if (envRaw !== undefined && envRaw !== null) {
    if (typeof envRaw !== "object" || Array.isArray(envRaw)) {
      throw badRequest("passkeyEnvelope must be an object");
    }
    const pk = envRaw as Record<string, unknown>;
    const wrapSalt = base64UrlToBytes(pk["wrapSalt"], "passkeyEnvelope.wrapSalt", KEY_BYTES);
    const nonce = base64UrlToBytes(pk["nonce"], "passkeyEnvelope.nonce", NONCE_BYTES);
    const wrappedVmk = base64UrlToBytes(
      pk["wrappedVmk"],
      "passkeyEnvelope.wrappedVmk",
      KEY_BYTES + TAG_BYTES,
    );
    statements.push(
      c.env.DB.prepare(
        `INSERT INTO key_envelopes
           (credential_id, account_id, format_version, key_version, wrap_salt32, nonce, wrapped_key, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`,
      ).bind(
        verified.credentialId,
        auth.accountId,
        FORMAT_VERSION,
        account.key_version,
        toArrayBuffer(wrapSalt),
        toArrayBuffer(nonce),
        toArrayBuffer(wrappedVmk),
        now,
      ),
    );
  }

  try {
    await c.env.DB.batch(statements);
  } catch {
    throw conflict("credential already exists");
  }

  return c.json({ ok: true, credentialId: verified.credentialId, label });
});

/** DELETE /api/v1/passkeys/:id */
passkeyRoutes.delete("/passkeys/:id", async (c) => {
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  assertWriteRequestAllowed(c.req.raw, auth.via, c.env);
  requireStepUp(auth);

  const credentialId = c.req.param("id");
  const activeCount = await c.env.DB.prepare(
    `SELECT COUNT(*) AS cnt FROM credentials WHERE account_id = ?1 AND status = 'active'`,
  )
    .bind(auth.accountId)
    .first<{ cnt: number }>();

  if ((activeCount?.cnt ?? 0) <= 1) {
    throw conflict("cannot revoke the last active passkey", "LAST_CREDENTIAL");
  }

  const res = await c.env.DB.prepare(
    `UPDATE credentials SET status = 'revoked'
      WHERE credential_id = ?1 AND account_id = ?2 AND status = 'active'`,
  )
    .bind(credentialId, auth.accountId)
    .run();

  if ((res.meta.changes ?? 0) !== 1) {
    throw notFound("passkey not found");
  }

  await c.env.DB.prepare(
    `DELETE FROM key_envelopes WHERE credential_id = ?1 AND account_id = ?2`,
  )
    .bind(credentialId, auth.accountId)
    .run();

  return c.json({ ok: true });
});

/** PUT /api/v1/recovery — rotates the recovery key envelope. */
passkeyRoutes.put("/recovery", async (c) => {
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  assertWriteRequestAllowed(c.req.raw, auth.via, c.env);
  requireStepUp(auth);

  const body = await readJson<Record<string, unknown>>(c.req.raw, 16 * 1024);
  const authHash = base64UrlToBytes(body["authHash"], "authHash", KEY_BYTES);
  const nonce = base64UrlToBytes(body["nonce"], "nonce", NONCE_BYTES);
  const wrappedVmk = base64UrlToBytes(body["wrappedVmk"], "wrappedVmk", KEY_BYTES + TAG_BYTES);

  const existing = await c.env.DB.prepare(
    `SELECT recovery_version, key_version FROM recovery WHERE account_id = ?1`,
  )
    .bind(auth.accountId)
    .first<{ recovery_version: number; key_version: number }>();

  const nextVersion = (existing?.recovery_version ?? 0) + 1;
  const keyVersion = existing?.key_version ?? 1;
  const now = nowMs();

  await c.env.DB.prepare(
    `INSERT INTO recovery (account_id, recovery_version, key_version, auth_hash32, nonce, wrapped_key, created_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
     ON CONFLICT(account_id) DO UPDATE SET
       recovery_version = excluded.recovery_version,
       key_version = excluded.key_version,
       auth_hash32 = excluded.auth_hash32,
       nonce = excluded.nonce,
       wrapped_key = excluded.wrapped_key,
       created_at = excluded.created_at`,
  )
    .bind(
      auth.accountId,
      nextVersion,
      keyVersion,
      toArrayBuffer(authHash),
      toArrayBuffer(nonce),
      toArrayBuffer(wrappedVmk),
      now,
    )
    .run();

  return c.json({ ok: true, recoveryVersion: nextVersion, keyVersion });
});

/** GET /api/v1/recovery/meta — returns current recovery version (no secret material). */
passkeyRoutes.get("/recovery/meta", async (c) => {
  const auth = await requireAuth(c);
  requireActiveScope(auth);

  const row = await c.env.DB.prepare(
    `SELECT recovery_version, key_version, created_at FROM recovery WHERE account_id = ?1`,
  )
    .bind(auth.accountId)
    .first<{ recovery_version: number; key_version: number; created_at: number }>();

  return c.json({
    recoveryVersion: row?.recovery_version ?? 0,
    keyVersion: row?.key_version ?? 1,
    createdAt: row?.created_at ?? null,
  });
});

/** GET /api/v1/keys/envelope?credentialId=... */
passkeyRoutes.get("/keys/envelope", async (c) => {
  const auth = await requireAuth(c);
  requireActiveScope(auth);

  const credentialId = c.req.query("credentialId");
  if (!credentialId) throw badRequest("credentialId query param is required");

  const row = await c.env.DB.prepare(
    `SELECT format_version, key_version, wrap_salt32, nonce, wrapped_key
       FROM key_envelopes
      WHERE credential_id = ?1 AND account_id = ?2
      ORDER BY key_version DESC LIMIT 1`,
  )
    .bind(credentialId, auth.accountId)
    .first<{
      format_version: number;
      key_version: number;
      wrap_salt32: ArrayBuffer;
      nonce: ArrayBuffer;
      wrapped_key: ArrayBuffer;
    }>();

  if (!row) throw notFound("envelope not found");

  return c.json({
    formatVersion: row.format_version,
    keyVersion: row.key_version,
    wrapSalt: bytesToBase64Url(row.wrap_salt32),
    nonce: bytesToBase64Url(row.nonce),
    wrappedVmk: bytesToBase64Url(row.wrapped_key),
  });
});
