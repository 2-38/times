/**
 * Zero-knowledge CLI device pairing & revocation routes.
 *
 * Flow:
 * 1. CLI calls POST /api/v1/devices/link/start with its ECDH P-256 public key + pollSecretHash.
 * 2. Browser (authenticated with passkey PRF) calls POST /api/v1/devices/link/inspect with userCode,
 *    verifies fingerprint, performs passkey step-up, wraps VMK using ECDH+HKDF+AES-GCM, and calls
 *    POST /api/v1/devices/link/approve.
 * 3. CLI calls POST /api/v1/devices/link/poll with linkId + pollSecret; server atomically consumes
 *    the envelope, deletes it from D1, and issues a scoped CLI Bearer token.
 */

import { Hono } from "hono";

import {
  DEVICE_LINK_TTL_MS,
  KEY_BYTES,
  NONCE_BYTES,
  TAG_BYTES,
} from "../../../../packages/protocol/src/limits.ts";
import {
  publicKeyFingerprint,
  validateEcPublicKeyJwk,
} from "../../../../packages/protocol/src/crypto.ts";
import { isUuid } from "../../../../packages/protocol/src/encode.ts";
import type { AppBindings } from "../context.ts";
import { enforceRateLimit, rateLimitScale, requireAuth } from "../context.ts";
import { badRequest, conflict, forbidden, notFound } from "../errors.ts";
import { assertSecretsConfigured } from "../security.ts";
import {
  assertWriteRequestAllowed,
  issueSession,
  requireActiveScope,
  requireStepUp,
} from "../auth/sessions.ts";
import {
  base64UrlToBytes,
  bytesToBase64Url,
  constantTimeEqualBytes,
  generateUserCode,
  normalizeUserCode,
  nowMs,
  readJson,
  sha256,
  toArrayBuffer,
  uuid,
} from "../util.ts";

export const deviceRoutes = new Hono<AppBindings>();

/** POST /api/v1/devices/link/start — CLI-only initiation. */
deviceRoutes.post("/devices/link/start", async (c) => {
  assertSecretsConfigured(c.env);
  // Reject browser-originated requests to this CLI-only endpoint.
  if (c.req.header("origin") !== undefined) {
    throw forbidden("CLI pairing start cannot be called from a browser origin");
  }
  await enforceRateLimit(c, {
    scope: "device:link:start",
    limit: 30 * rateLimitScale(c.env),
    windowMs: 60 * 60 * 1000,
  });

  const body = await readJson<Record<string, unknown>>(c.req.raw, 16 * 1024);
  const rawName = typeof body["deviceName"] === "string" ? body["deviceName"].trim() : "";
  const deviceName = (rawName || "CLI").slice(0, 64);

  let publicKeyJwk;
  try {
    publicKeyJwk = validateEcPublicKeyJwk(body["publicKeyJwk"]);
  } catch {
    throw badRequest("valid P-256 publicKeyJwk is required");
  }

  const pollSecretHash = base64UrlToBytes(body["pollSecretHash"], "pollSecretHash", KEY_BYTES);
  const fingerprint = await publicKeyFingerprint(publicKeyJwk);

  const linkId = uuid();
  const userCode = generateUserCode();
  const normalizedCode = normalizeUserCode(userCode);
  const codeHash = await sha256(new TextEncoder().encode(normalizedCode));
  const now = nowMs();
  const expiresAt = now + DEVICE_LINK_TTL_MS;

  await c.env.DB.prepare(
    `INSERT INTO device_link_requests
       (id, user_code_hash32, poll_secret_hash32, device_name, cli_public_key_jwk,
        fingerprint, status, created_at, expires_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', ?7, ?8)`,
  )
    .bind(
      linkId,
      toArrayBuffer(codeHash),
      toArrayBuffer(pollSecretHash),
      deviceName,
      JSON.stringify(publicKeyJwk),
      fingerprint,
      now,
      expiresAt,
    )
    .run();

  const approveUrl = `${c.env.APP_ORIGIN}/?link=${encodeURIComponent(userCode)}`;
  return c.json({
    linkId,
    deviceId: linkId,
    userCode,
    approveUrl,
    fingerprint,
    expiresAt,
  });
});

/** POST /api/v1/devices/link/inspect — authenticated web user looks up a pairing code. */
deviceRoutes.post("/devices/link/inspect", async (c) => {
  assertSecretsConfigured(c.env);
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  assertWriteRequestAllowed(c.req.raw, auth.via, c.env);
  if (auth.clientKind !== "web") {
    throw forbidden("only web sessions may approve CLI devices");
  }
  await enforceRateLimit(c, {
    scope: "device:link:inspect",
    limit: 60 * rateLimitScale(c.env),
    windowMs: 60 * 60 * 1000,
  });

  const body = await readJson<Record<string, unknown>>(c.req.raw, 4 * 1024);
  const rawCode = typeof body["userCode"] === "string" ? normalizeUserCode(body["userCode"]) : "";
  if (rawCode.length !== 8) {
    throw badRequest("invalid pairing code");
  }
  const codeHash = await sha256(new TextEncoder().encode(rawCode));
  const now = nowMs();

  const row = await c.env.DB.prepare(
    `SELECT id, device_name, cli_public_key_jwk, fingerprint, status, expires_at
       FROM device_link_requests
      WHERE user_code_hash32 = ?1`,
  )
    .bind(toArrayBuffer(codeHash))
    .first<{
      id: string;
      device_name: string;
      cli_public_key_jwk: string;
      fingerprint: string;
      status: string;
      expires_at: number;
    }>();

  if (!row || row.status !== "pending" || row.expires_at <= now) {
    throw notFound("pairing request not found or expired");
  }

  return c.json({
    linkId: row.id,
    deviceId: row.id,
    deviceName: row.device_name,
    publicKeyJwk: JSON.parse(row.cli_public_key_jwk),
    fingerprint: row.fingerprint,
    expiresAt: row.expires_at,
  });
});

/** POST /api/v1/devices/link/approve — browser wraps VMK for CLI after passkey step-up. */
deviceRoutes.post("/devices/link/approve", async (c) => {
  assertSecretsConfigured(c.env);
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  assertWriteRequestAllowed(c.req.raw, auth.via, c.env);
  requireStepUp(auth);

  const body = await readJson<Record<string, unknown>>(c.req.raw, 16 * 1024);
  const rawCode = typeof body["userCode"] === "string" ? normalizeUserCode(body["userCode"]) : "";
  if (rawCode.length !== 8) throw badRequest("invalid pairing code");

  let ephPub;
  try {
    ephPub = validateEcPublicKeyJwk(body["ephemeralPublicKeyJwk"]);
  } catch {
    throw badRequest("valid ephemeralPublicKeyJwk is required");
  }

  const salt = base64UrlToBytes(body["salt"], "salt", KEY_BYTES);
  const nonce = base64UrlToBytes(body["nonce"], "nonce", NONCE_BYTES);
  const wrappedVmk = base64UrlToBytes(body["wrappedVmk"], "wrappedVmk", KEY_BYTES + TAG_BYTES);
  const keyVersion = typeof body["keyVersion"] === "number" ? body["keyVersion"] : 1;
  if (!Number.isInteger(keyVersion) || keyVersion < 1) {
    throw badRequest("invalid keyVersion");
  }

  const codeHash = await sha256(new TextEncoder().encode(rawCode));
  const now = nowMs();

  const row = await c.env.DB.prepare(
    `SELECT id, device_name, fingerprint, status, expires_at
       FROM device_link_requests
      WHERE user_code_hash32 = ?1`,
  )
    .bind(toArrayBuffer(codeHash))
    .first<{
      id: string;
      device_name: string;
      fingerprint: string;
      status: string;
      expires_at: number;
    }>();

  if (!row || row.status !== "pending" || row.expires_at <= now) {
    throw notFound("pairing request not found or expired");
  }

  const deviceId = row.id;
  await c.env.DB.batch([
    c.env.DB.prepare(
      `INSERT INTO cli_devices (id, account_id, name, public_key_fingerprint, created_at)
       VALUES (?1, ?2, ?3, ?4, ?5)`,
    ).bind(deviceId, auth.accountId, row.device_name, row.fingerprint, now),
    c.env.DB.prepare(
      `UPDATE device_link_requests
          SET status = 'approved',
              account_id = ?1,
              device_id = ?2,
              key_version = ?3,
              ephemeral_public_key_jwk = ?4,
              salt = ?5,
              nonce = ?6,
              wrapped_vmk = ?7
        WHERE id = ?8 AND status = 'pending'`,
    ).bind(
      auth.accountId,
      deviceId,
      keyVersion,
      JSON.stringify(ephPub),
      toArrayBuffer(salt),
      toArrayBuffer(nonce),
      toArrayBuffer(wrappedVmk),
      row.id,
    ),
  ]);

  return c.json({ ok: true, deviceId, deviceName: row.device_name });
});

/** POST /api/v1/devices/link/poll — CLI-only one-time pickup of wrapped VMK + Bearer token. */
deviceRoutes.post("/devices/link/poll", async (c) => {
  assertSecretsConfigured(c.env);
  if (c.req.header("origin") !== undefined) {
    throw forbidden("CLI pairing poll cannot be called from a browser origin");
  }
  await enforceRateLimit(c, {
    scope: "device:link:poll",
    limit: 300 * rateLimitScale(c.env),
    windowMs: 60 * 60 * 1000,
  });

  const body = await readJson<Record<string, unknown>>(c.req.raw, 8 * 1024);
  const linkId = body["linkId"];
  if (typeof linkId !== "string" || !isUuid(linkId)) {
    throw badRequest("invalid linkId");
  }
  const pollSecret = base64UrlToBytes(body["pollSecret"], "pollSecret", KEY_BYTES);
  const pollSecretHash = await sha256(pollSecret);
  const now = nowMs();

  const row = await c.env.DB.prepare(
    `SELECT id, poll_secret_hash32, status, account_id, device_id, key_version,
            ephemeral_public_key_jwk, salt, nonce, wrapped_vmk, expires_at
       FROM device_link_requests
      WHERE id = ?1`,
  )
    .bind(linkId)
    .first<{
      id: string;
      poll_secret_hash32: ArrayBuffer;
      status: string;
      account_id: string | null;
      device_id: string | null;
      key_version: number | null;
      ephemeral_public_key_jwk: string | null;
      salt: ArrayBuffer | null;
      nonce: ArrayBuffer | null;
      wrapped_vmk: ArrayBuffer | null;
      expires_at: number;
    }>();

  if (!row || !constantTimeEqualBytes(pollSecretHash, row.poll_secret_hash32)) {
    throw notFound("pairing request not found");
  }
  if (row.expires_at <= now) {
    throw notFound("pairing request expired");
  }
  if (row.status === "pending") {
    return c.json({ status: "pending" });
  }
  if (
    row.status !== "approved" ||
    !row.account_id ||
    !row.device_id ||
    !row.ephemeral_public_key_jwk ||
    !row.salt ||
    !row.nonce ||
    !row.wrapped_vmk
  ) {
    throw conflict("pairing request already consumed");
  }

  // Atomically consume and erase wrapped VMK from D1
  const consumed = await c.env.DB.prepare(
    `UPDATE device_link_requests
        SET status = 'consumed',
            ephemeral_public_key_jwk = NULL,
            salt = NULL,
            nonce = NULL,
            wrapped_vmk = NULL
      WHERE id = ?1 AND status = 'approved'`,
  )
    .bind(linkId)
    .run();

  if ((consumed.meta.changes ?? 0) !== 1) {
    throw conflict("pairing request already consumed");
  }

  const account = await c.env.DB.prepare(`SELECT auth_epoch FROM accounts WHERE id = ?1`)
    .bind(row.account_id)
    .first<{ auth_epoch: number }>();
  if (!account) throw notFound("account not found");

  const session = await issueSession(c.env, {
    accountId: row.account_id,
    clientKind: "cli",
    deviceId: row.device_id,
    scope: "active",
    authEpoch: account.auth_epoch,
  });

  return c.json({
    status: "approved",
    accountId: row.account_id,
    deviceId: row.device_id,
    token: session.token,
    expiresAt: session.expiresAt,
    keyVersion: row.key_version ?? 1,
    ephemeralPublicKeyJwk: JSON.parse(row.ephemeral_public_key_jwk),
    salt: bytesToBase64Url(row.salt),
    nonce: bytesToBase64Url(row.nonce),
    wrappedVmk: bytesToBase64Url(row.wrapped_vmk),
  });
});

/** GET /api/v1/devices — lists active CLI devices. */
deviceRoutes.get("/devices", async (c) => {
  const auth = await requireAuth(c);
  requireActiveScope(auth);

  const rows = await c.env.DB.prepare(
    `SELECT id, name, public_key_fingerprint, created_at, last_used_at
       FROM cli_devices
      WHERE account_id = ?1 AND revoked_at IS NULL
      ORDER BY created_at DESC`,
  )
    .bind(auth.accountId)
    .all<{
      id: string;
      name: string;
      public_key_fingerprint: string;
      created_at: number;
      last_used_at: number | null;
    }>();

  return c.json({
    devices: (rows.results ?? []).map((r) => ({
      id: r.id,
      name: r.name,
      fingerprint: r.public_key_fingerprint,
      createdAt: r.created_at,
      lastUsedAt: r.last_used_at,
    })),
  });
});

/** DELETE /api/v1/devices/:id — revokes a CLI device immediately. */
deviceRoutes.delete("/devices/:id", async (c) => {
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  assertWriteRequestAllowed(c.req.raw, auth.via, c.env);

  const deviceId = c.req.param("id");
  if (!isUuid(deviceId)) throw badRequest("invalid device id");

  // A CLI device may only revoke itself; a web session may revoke any device on the account.
  if (auth.clientKind === "cli" && auth.deviceId !== deviceId) {
    throw forbidden("CLI device can only revoke itself");
  }

  const now = nowMs();
  const updated = await c.env.DB.prepare(
    `UPDATE cli_devices SET revoked_at = ?1
      WHERE id = ?2 AND account_id = ?3 AND revoked_at IS NULL`,
  )
    .bind(now, deviceId, auth.accountId)
    .run();

  if ((updated.meta.changes ?? 0) !== 1) {
    throw notFound("device not found");
  }

  await c.env.DB.prepare(
    `UPDATE sessions SET revoked_at = ?1 WHERE device_id = ?2 AND account_id = ?3`,
  )
    .bind(now, deviceId, auth.accountId)
    .run();

  return c.json({ ok: true });
});
