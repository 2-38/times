/**
 * Authentication routes: WebAuthn passkey register/login/step-up, bootstrap,
 * recovery login (also PRF-unsupported fallback), and session management.
 */

import { Hono } from "hono";

import { FORMAT_VERSION, KEY_BYTES, NONCE_BYTES, TAG_BYTES } from "../../../../packages/protocol/src/limits.ts";
import { isUuid } from "../../../../packages/protocol/src/encode.ts";
import type { AppBindings } from "../context.ts";
import { enforceRateLimit, getAuth, rateLimitScale, requireAuth } from "../context.ts";
import { badRequest, conflict, notFound, unauthorized } from "../errors.ts";
import { assertSecretsConfigured, positiveIntEnv } from "../security.ts";
import {
  assertSameOriginRequest,
  assertWriteRequestAllowed,
  clearSessionCookie,
  issueSession,
  sessionCookie,
  touchSession,
} from "../auth/sessions.ts";
import {
  bindingHash,
  buildLoginOptions,
  buildRegistrationOptions,
  consumeChallenge,
  loadCredential,
  newUserHandle,
  randomDisplayLabel,
  storeChallenge,
  verifyAuthentication,
  verifyRegistration,
} from "../auth/webauthn.ts";
import {
  challengeFromClientData,
  sanitizeAuthenticationResponse,
  sanitizeRegistrationResponse,
} from "../auth/dto.ts";
import {
  base64UrlToBytes,
  bytesToBase64Url,
  constantTimeEqualBytes,
  nowMs,
  readJson,
  sha256,
  toArrayBuffer,
  uuid,
} from "../util.ts";

export const authRoutes = new Hono<AppBindings>();
export const sessionRoutes = new Hono<AppBindings>();

/** POST /api/v1/auth/register/options */
authRoutes.post("/register/options", async (c) => {
  assertSecretsConfigured(c.env);
  assertSameOriginRequest(c.req.raw, c.env);
  await enforceRateLimit(c, {
    scope: "register:options",
    limit: 30 * rateLimitScale(c.env),
    windowMs: 60 * 60 * 1000,
  });

  if (c.env.REGISTRATION_MODE === "closed") {
    throw conflict("registration is closed", "REGISTRATION_CLOSED");
  }

  await readJson(c.req.raw, 8 * 1024);

  const accountId = uuid();
  const userHandle = newUserHandle();
  const label = randomDisplayLabel();
  const now = nowMs();
  const maxBytes = positiveIntEnv(c.env.ACCOUNT_MAX_BYTES);
  const maxItems = positiveIntEnv(c.env.ACCOUNT_MAX_ITEMS);

  await c.env.DB.batch([
    c.env.DB.prepare(
      `INSERT INTO accounts (id, user_handle, display_label, status, auth_epoch, key_version, created_at)
       VALUES (?1, ?2, ?3, 'pending', 0, 1, ?4)`,
    ).bind(accountId, toArrayBuffer(userHandle), label, now),
    c.env.DB.prepare(
      `INSERT INTO storage_usage (account_id, used_bytes, item_count, max_bytes, max_items)
       VALUES (?1, 0, 0, ?2, ?3)`,
    ).bind(accountId, maxBytes, maxItems),
  ]);

  const options = await buildRegistrationOptions(c.env, {
    userHandle,
    displayLabel: label,
    existingCredentialIds: [],
  });
  const binding = await bindingHash(c.req.raw, "register");
  await storeChallenge(c.env, {
    purpose: "register",
    challenge: options.challenge,
    accountId,
    binding,
    context: { label },
  });

  return c.json({ accountId, displayLabel: label, options });
});

/** POST /api/v1/auth/register/verify */
authRoutes.post("/register/verify", async (c) => {
  assertSecretsConfigured(c.env);
  assertSameOriginRequest(c.req.raw, c.env);
  await enforceRateLimit(c, {
    scope: "register:verify",
    limit: 60 * rateLimitScale(c.env),
    windowMs: 60 * 60 * 1000,
  });

  const body = await readJson<Record<string, unknown>>(c.req.raw, 64 * 1024);
  const dto = sanitizeRegistrationResponse(body["response"]);
  const labelRaw = typeof body["label"] === "string" ? body["label"].trim().slice(0, 64) : "";

  const binding = await bindingHash(c.req.raw, "register");
  const challenge = await consumeChallenge(c.env, {
    purpose: "register",
    responseClientDataJSON: dto.response.clientDataJSON,
    binding,
  });
  if (!challenge.account_id) throw badRequest("challenge missing account");

  const verified = await verifyRegistration(c.env, c.req.raw, {
    response: dto,
    expectedChallenge: challengeFromClientData(dto.response.clientDataJSON),
  });

  const now = nowMs();
  const inserted = await c.env.DB.prepare(
    `INSERT INTO credentials
       (credential_id, account_id, public_key, counter, transports, backup_eligible,
        backup_state, device_type, label, status, created_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'pending', ?10)
     ON CONFLICT(credential_id) DO NOTHING`,
  )
    .bind(
      verified.credentialId,
      challenge.account_id,
      toArrayBuffer(verified.publicKey),
      verified.counter,
      JSON.stringify(verified.transports),
      verified.backedUp ? 1 : 0,
      verified.backedUp ? 1 : 0,
      verified.deviceType,
      labelRaw || "Passkey",
      now,
    )
    .run();

  if ((inserted.meta.changes ?? 0) !== 1) {
    throw conflict("credential already registered");
  }

  const account = await c.env.DB.prepare(`SELECT auth_epoch, key_version FROM accounts WHERE id = ?1`)
    .bind(challenge.account_id)
    .first<{ auth_epoch: number; key_version: number }>();
  if (!account) throw notFound("account not found");

  const session = await issueSession(c.env, {
    accountId: challenge.account_id,
    clientKind: "web",
    scope: "pending",
    authEpoch: account.auth_epoch,
  });

  c.header("set-cookie", sessionCookie(session.token, c.env));
  return c.json({
    accountId: challenge.account_id,
    credentialId: verified.credentialId,
    keyVersion: account.key_version,
    scope: "pending",
    expiresAt: session.expiresAt,
  });
});

/**
 * POST /api/v1/auth/bootstrap
 * Atomically activates a newly registered account with its wrapped VMK envelope(s).
 */
authRoutes.post("/bootstrap", async (c) => {
  assertSecretsConfigured(c.env);
  const auth = await requireAuth(c);
  assertWriteRequestAllowed(c.req.raw, auth.via, c.env);
  if (auth.scope !== "pending") {
    throw conflict("account is already active");
  }

  const body = await readJson<Record<string, unknown>>(c.req.raw, 32 * 1024);
  const credentialId = body["credentialId"];
  if (typeof credentialId !== "string" || credentialId.length === 0) {
    throw badRequest("credentialId is required");
  }

  const cred = await c.env.DB.prepare(
    `SELECT credential_id FROM credentials
      WHERE credential_id = ?1 AND account_id = ?2 AND status = 'pending'`,
  )
    .bind(credentialId, auth.accountId)
    .first<{ credential_id: string }>();
  if (!cred) throw notFound("pending credential not found");

  const recRaw = body["recoveryEnvelope"];
  if (typeof recRaw !== "object" || recRaw === null || Array.isArray(recRaw)) {
    throw badRequest("recoveryEnvelope is required");
  }
  const rec = recRaw as Record<string, unknown>;
  const authHash = base64UrlToBytes(rec["authHash"], "recoveryEnvelope.authHash", KEY_BYTES);
  const recNonce = base64UrlToBytes(rec["nonce"], "recoveryEnvelope.nonce", NONCE_BYTES);
  const recWrapped = base64UrlToBytes(
    rec["wrappedVmk"],
    "recoveryEnvelope.wrappedVmk",
    KEY_BYTES + TAG_BYTES,
  );

  const now = nowMs();
  const statements: D1PreparedStatement[] = [
    c.env.DB.prepare(
      `UPDATE accounts SET status = 'active', activated_at = ?1 WHERE id = ?2 AND status = 'pending'`,
    ).bind(now, auth.accountId),
    c.env.DB.prepare(
      `UPDATE credentials SET status = 'active', last_used_at = ?1
        WHERE credential_id = ?2 AND account_id = ?3`,
    ).bind(now, credentialId, auth.accountId),
    c.env.DB.prepare(
      `INSERT INTO recovery (account_id, recovery_version, key_version, auth_hash32, nonce, wrapped_key, created_at)
       VALUES (?1, 1, 1, ?2, ?3, ?4, ?5)`,
    ).bind(
      auth.accountId,
      toArrayBuffer(authHash),
      toArrayBuffer(recNonce),
      toArrayBuffer(recWrapped),
      now,
    ),
    c.env.DB.prepare(`UPDATE sessions SET scope = 'active', stepup_at = ?1 WHERE sid = ?2`).bind(
      now,
      auth.session.sid,
    ),
  ];

  // Passkey PRF envelope is optional ONLY for explicit non-PRF fallback devices
  const pkRaw = body["passkeyEnvelope"];
  if (pkRaw !== undefined && pkRaw !== null) {
    if (typeof pkRaw !== "object" || Array.isArray(pkRaw)) {
      throw badRequest("passkeyEnvelope must be an object");
    }
    const pk = pkRaw as Record<string, unknown>;
    const wrapSalt = base64UrlToBytes(pk["wrapSalt"], "passkeyEnvelope.wrapSalt", KEY_BYTES);
    const pkNonce = base64UrlToBytes(pk["nonce"], "passkeyEnvelope.nonce", NONCE_BYTES);
    const pkWrapped = base64UrlToBytes(
      pk["wrappedVmk"],
      "passkeyEnvelope.wrappedVmk",
      KEY_BYTES + TAG_BYTES,
    );
    statements.push(
      c.env.DB.prepare(
        `INSERT INTO key_envelopes
           (credential_id, account_id, format_version, key_version, wrap_salt32, nonce, wrapped_key, created_at)
         VALUES (?1, ?2, ?3, 1, ?4, ?5, ?6, ?7)`,
      ).bind(
        credentialId,
        auth.accountId,
        FORMAT_VERSION,
        toArrayBuffer(wrapSalt),
        toArrayBuffer(pkNonce),
        toArrayBuffer(pkWrapped),
        now,
      ),
    );
  }

  await c.env.DB.batch(statements);
  return c.json({ ok: true, accountId: auth.accountId, keyVersion: 1, scope: "active" });
});

/** POST /api/v1/auth/login/options */
authRoutes.post("/login/options", async (c) => {
  assertSecretsConfigured(c.env);
  assertSameOriginRequest(c.req.raw, c.env);
  await enforceRateLimit(c, {
    scope: "login:options",
    limit: 120 * rateLimitScale(c.env),
    windowMs: 60 * 60 * 1000,
  });

  await readJson(c.req.raw, 8 * 1024).catch(() => ({}));
  const options = await buildLoginOptions(c.env, {});
  const binding = await bindingHash(c.req.raw, "login");
  await storeChallenge(c.env, { purpose: "login", challenge: options.challenge, binding });
  return c.json({ options });
});

/** POST /api/v1/auth/login/verify */
authRoutes.post("/login/verify", async (c) => {
  assertSecretsConfigured(c.env);
  assertSameOriginRequest(c.req.raw, c.env);
  await enforceRateLimit(c, {
    scope: "login:verify",
    limit: 120 * rateLimitScale(c.env),
    windowMs: 60 * 60 * 1000,
  });

  const body = await readJson<Record<string, unknown>>(c.req.raw, 64 * 1024);
  const dto = sanitizeAuthenticationResponse(body["response"]);

  const binding = await bindingHash(c.req.raw, "login");
  await consumeChallenge(c.env, {
    purpose: "login",
    responseClientDataJSON: dto.response.clientDataJSON,
    binding,
  });

  const stored = await loadCredential(c.env, dto.id);
  if (!stored || stored.status !== "active" || stored.account_status !== "active") {
    throw unauthorized("unknown or inactive credential");
  }

  const verified = await verifyAuthentication(c.env, c.req.raw, {
    response: dto,
    expectedChallenge: challengeFromClientData(dto.response.clientDataJSON),
    credential: stored,
  });

  const now = nowMs();
  await c.env.DB.prepare(
    `UPDATE credentials SET counter = ?1, last_used_at = ?2 WHERE credential_id = ?3`,
  )
    .bind(verified.newCounter, now, stored.credential_id)
    .run();

  const account = await c.env.DB.prepare(
    `SELECT auth_epoch, key_version, display_label FROM accounts WHERE id = ?1`,
  )
    .bind(stored.account_id)
    .first<{ auth_epoch: number; key_version: number; display_label: string }>();
  if (!account) throw unauthorized("account unavailable");

  const session = await issueSession(c.env, {
    accountId: stored.account_id,
    clientKind: "web",
    scope: "active",
    authEpoch: account.auth_epoch,
  });
  // Fresh login counts as recent passkey verification
  await c.env.DB.prepare(`UPDATE sessions SET stepup_at = ?1 WHERE sid = ?2`)
    .bind(now, session.sid)
    .run();

  const envRow = await c.env.DB.prepare(
    `SELECT format_version, key_version, wrap_salt32, nonce, wrapped_key
       FROM key_envelopes
      WHERE credential_id = ?1 AND account_id = ?2 AND key_version = ?3`,
  )
    .bind(stored.credential_id, stored.account_id, account.key_version)
    .first<{
      format_version: number;
      key_version: number;
      wrap_salt32: ArrayBuffer;
      nonce: ArrayBuffer;
      wrapped_key: ArrayBuffer;
    }>();

  c.header("set-cookie", sessionCookie(session.token, c.env));
  return c.json({
    accountId: stored.account_id,
    displayLabel: account.display_label,
    credentialId: stored.credential_id,
    keyVersion: account.key_version,
    scope: "active",
    expiresAt: session.expiresAt,
    envelope: envRow
      ? {
          formatVersion: envRow.format_version,
          keyVersion: envRow.key_version,
          wrapSalt: bytesToBase64Url(envRow.wrap_salt32),
          nonce: bytesToBase64Url(envRow.nonce),
          wrappedVmk: bytesToBase64Url(envRow.wrapped_key),
        }
      : null,
  });
});

/**
 * POST /api/v1/auth/recovery/login
 * Authenticates with a Recovery Key (`TMS1.`) — used both for recovery and
 * as an explicit zero-knowledge fallback on browsers/devices without WebAuthn PRF.
 */
authRoutes.post("/recovery/login", async (c) => {
  assertSecretsConfigured(c.env);
  assertSameOriginRequest(c.req.raw, c.env);
  await enforceRateLimit(c, {
    scope: "recovery:login",
    limit: 20 * rateLimitScale(c.env),
    windowMs: 60 * 60 * 1000,
  });

  const body = await readJson<Record<string, unknown>>(c.req.raw, 16 * 1024);
  const accountId = body["accountId"];
  if (typeof accountId !== "string" || !isUuid(accountId)) {
    throw unauthorized("invalid recovery credentials");
  }
  const authToken = base64UrlToBytes(body["authToken"], "authToken", KEY_BYTES);
  const computedHash = await sha256(authToken);

  const row = await c.env.DB.prepare(
    `SELECT r.recovery_version, r.key_version, r.auth_hash32, r.nonce, r.wrapped_key,
            a.auth_epoch, a.status, a.display_label
       FROM recovery r
       JOIN accounts a ON a.id = r.account_id
      WHERE r.account_id = ?1`,
  )
    .bind(accountId)
    .first<{
      recovery_version: number;
      key_version: number;
      auth_hash32: ArrayBuffer;
      nonce: ArrayBuffer;
      wrapped_key: ArrayBuffer;
      auth_epoch: number;
      status: string;
      display_label: string;
    }>();

  if (!row || row.status !== "active" || !constantTimeEqualBytes(computedHash, row.auth_hash32)) {
    throw unauthorized("invalid recovery credentials");
  }

  const session = await issueSession(c.env, {
    accountId,
    clientKind: "web",
    scope: "active",
    authEpoch: row.auth_epoch,
  });

  c.header("set-cookie", sessionCookie(session.token, c.env));
  return c.json({
    accountId,
    displayLabel: row.display_label,
    keyVersion: row.key_version,
    recoveryVersion: row.recovery_version,
    scope: "active",
    expiresAt: session.expiresAt,
    recoveryEnvelope: {
      recoveryVersion: row.recovery_version,
      keyVersion: row.key_version,
      nonce: bytesToBase64Url(row.nonce),
      wrappedVmk: bytesToBase64Url(row.wrapped_key),
    },
  });
});

/** POST /api/v1/auth/stepup/options */
authRoutes.post("/stepup/options", async (c) => {
  assertSecretsConfigured(c.env);
  const auth = await requireAuth(c);
  assertWriteRequestAllowed(c.req.raw, auth.via, c.env);

  const rows = await c.env.DB.prepare(
    `SELECT credential_id FROM credentials WHERE account_id = ?1 AND status = 'active'`,
  )
    .bind(auth.accountId)
    .all<{ credential_id: string }>();

  const allowCredentialIds = (rows.results ?? []).map((r) => r.credential_id);
  if (allowCredentialIds.length === 0) {
    throw conflict("no active passkeys available");
  }

  const options = await buildLoginOptions(c.env, { allowCredentialIds });
  const binding = await bindingHash(c.req.raw, "stepup");
  await storeChallenge(c.env, {
    purpose: "stepup",
    challenge: options.challenge,
    accountId: auth.accountId,
    binding,
  });
  return c.json({ options });
});

/** POST /api/v1/auth/stepup/verify */
authRoutes.post("/stepup/verify", async (c) => {
  assertSecretsConfigured(c.env);
  const auth = await requireAuth(c);
  assertWriteRequestAllowed(c.req.raw, auth.via, c.env);
  await enforceRateLimit(c, {
    scope: "stepup:verify",
    limit: 60 * rateLimitScale(c.env),
    windowMs: 60 * 60 * 1000,
  });

  const body = await readJson<Record<string, unknown>>(c.req.raw, 64 * 1024);
  const dto = sanitizeAuthenticationResponse(body["response"]);

  const binding = await bindingHash(c.req.raw, "stepup");
  const challenge = await consumeChallenge(c.env, {
    purpose: "stepup",
    responseClientDataJSON: dto.response.clientDataJSON,
    binding,
  });
  if (challenge.account_id !== auth.accountId) {
    throw unauthorized("challenge account mismatch");
  }

  const stored = await loadCredential(c.env, dto.id);
  if (!stored || stored.account_id !== auth.accountId || stored.status !== "active") {
    throw unauthorized("credential does not belong to this account");
  }

  const verified = await verifyAuthentication(c.env, c.req.raw, {
    response: dto,
    expectedChallenge: challengeFromClientData(dto.response.clientDataJSON),
    credential: stored,
  });

  const now = nowMs();
  await c.env.DB.batch([
    c.env.DB.prepare(
      `UPDATE credentials SET counter = ?1, last_used_at = ?2 WHERE credential_id = ?3`,
    ).bind(verified.newCounter, now, stored.credential_id),
    c.env.DB.prepare(`UPDATE sessions SET stepup_at = ?1 WHERE sid = ?2`).bind(
      now,
      auth.session.sid,
    ),
  ]);

  return c.json({ ok: true, stepupAt: now, credentialId: stored.credential_id });
});

/** GET /api/v1/session */
sessionRoutes.get("/session", async (c) => {
  const auth = await getAuth(c);
  if (!auth) {
    return c.json({ authenticated: false });
  }
  await touchSession(c.env, auth);
  const account = await c.env.DB.prepare(
    `SELECT display_label, status, key_version FROM accounts WHERE id = ?1`,
  )
    .bind(auth.accountId)
    .first<{ display_label: string; status: string; key_version: number }>();

  return c.json({
    authenticated: true,
    accountId: auth.accountId,
    displayLabel: account?.display_label ?? null,
    accountStatus: account?.status ?? "unknown",
    keyVersion: account?.key_version ?? 1,
    scope: auth.scope,
    clientKind: auth.clientKind,
    deviceId: auth.deviceId,
    stepupAt: auth.session.stepup_at,
    expiresAt: auth.session.absolute_expires_at,
  });
});

/** DELETE /api/v1/session */
sessionRoutes.delete("/session", async (c) => {
  const auth = await requireAuth(c);
  assertWriteRequestAllowed(c.req.raw, auth.via, c.env);
  await c.env.DB.prepare(`UPDATE sessions SET revoked_at = ?1 WHERE sid = ?2`)
    .bind(nowMs(), auth.session.sid)
    .run();
  if (auth.via === "cookie") {
    c.header("set-cookie", clearSessionCookie(c.env));
  }
  return c.json({ ok: true });
});
