/**
 * Browser-authenticated Passgrant v0.1 operator routes (`/api/v1/passgrant/*`).
 *
 * - Inspect / prepare / approve / reject agent delegation requests (Passkey UV=1 Root Mandate + ECDH VMK wrap).
 * - List active Root Mandates & trigger O(1) Root Kill Switch in 1 tap.
 * - Inspect & decide asynchronous WYSIWYS Step-Up approvals (`challenge = actionDigest`, UV=1).
 */

import { Hono } from "hono";

import {
  TIMES_AGENT_SCOPES,
  type PublicJwk,
  type RootMandatePayload,
  type WebAuthnAssertionPayload,
  buildRootMandateEnvelope,
  computeMandateDigest,
  computeRevokeChallenge,
  createRootMandatePayload,
  validateEcdhWrappedEnvelope,
  verifyMandateChain,
  verifyPassgrantWebAuthnAssertion,
} from "../../../../packages/protocol/src/passgrant/index.ts";
import type { AppBindings } from "../context.ts";
import { enforceRateLimit, rateLimitScale, requireAuth } from "../context.ts";
import { badRequest, conflict, forbidden, notFound } from "../errors.ts";
import { assertSecretsConfigured } from "../security.ts";
import { assertWriteRequestAllowed, requireActiveScope } from "../auth/sessions.ts";
import { expectedOriginsFor } from "../auth/webauthn.ts";
import {
  MAX_DELEGATION_DEPTH,
  MAX_DELEGATION_TTL_SECONDS,
  MIN_DELEGATION_TTL_SECONDS,
  createD1CredentialLookup,
  createD1RevocationLookup,
  decideStepUpApprovalD1,
  mapPassgrantError,
  revokeMandateO1,
} from "../auth/passgrant.ts";
import { normalizeUserCode, nowMs, readJson } from "../util.ts";

export const passgrantRoutes = new Hono<AppBindings>();

const ALLOWED_SCOPE_SET = new Set<string>(TIMES_AGENT_SCOPES);

function requireWebOperator(auth: { clientKind: "web" | "cli" }): void {
  if (auth.clientKind !== "web") {
    throw forbidden("only web passkey sessions may manage Passgrant delegations");
  }
}

function sanitizeAssertion(raw: unknown): WebAuthnAssertionPayload {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw badRequest("assertion object is required");
  }
  const obj = raw as Record<string, unknown>;
  if (
    typeof obj.credentialId !== "string" ||
    typeof obj.clientDataJSON !== "string" ||
    typeof obj.authenticatorData !== "string" ||
    typeof obj.signature !== "string"
  ) {
    throw badRequest("assertion missing required WebAuthn fields");
  }
  const out: WebAuthnAssertionPayload = {
    credentialId: obj.credentialId,
    clientDataJSON: obj.clientDataJSON,
    authenticatorData: obj.authenticatorData,
    signature: obj.signature,
  };
  if (typeof obj.userHandle === "string" && obj.userHandle.length > 0) {
    out.userHandle = obj.userHandle;
  }
  return out;
}

function parseScopesOverride(raw: unknown, fallback: string[]): string[] {
  if (raw === undefined) return fallback;
  if (!Array.isArray(raw)) throw badRequest("scopes must be an array");
  const out: string[] = [];
  for (const s of raw) {
    if (typeof s !== "string" || !ALLOWED_SCOPE_SET.has(s)) {
      throw badRequest(`unsupported scope: ${String(s)}`);
    }
    out.push(s);
  }
  return Array.from(new Set(out)).sort();
}

async function listActiveAccountCredentialIds(
  env: { DB: D1Database },
  accountId: string,
): Promise<string[]> {
  const rows = await env.DB.prepare(
    `SELECT credential_id FROM credentials WHERE account_id = ?1 AND status = 'active'`,
  )
    .bind(accountId)
    .all<{ credential_id: string }>();
  return (rows.results ?? []).map((r) => r.credential_id);
}

/** GET /api/v1/passgrant/delegations/:id — Inspect a pending agent delegation request. */
passgrantRoutes.get("/delegations/:id", async (c) => {
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  requireWebOperator(auth);

  const delegationId = c.req.param("id");
  const now = nowMs();

  const row = await c.env.DB.prepare(
    `SELECT id, agent_name, agent_public_key_jwk, agent_jkt, ecdh_public_key_raw,
            requested_scopes_json, requested_step_up_scopes_json, requested_max_depth,
            requested_ttl_seconds, verification_code, status, expires_at
       FROM passgrant_delegation_requests
      WHERE id = ?1`,
  )
    .bind(delegationId)
    .first<{
      id: string;
      agent_name: string;
      agent_public_key_jwk: string;
      agent_jkt: string;
      ecdh_public_key_raw: string;
      requested_scopes_json: string;
      requested_step_up_scopes_json: string;
      requested_max_depth: number;
      requested_ttl_seconds: number;
      verification_code: string;
      status: string;
      expires_at: number;
    }>();

  if (!row || row.status !== "pending" || row.expires_at <= now) {
    throw notFound("delegation request not found or expired");
  }

  return c.json({
    delegationId: row.id,
    agentName: row.agent_name,
    agentPublicKey: JSON.parse(row.agent_public_key_jwk),
    agentJkt: row.agent_jkt,
    ecdhPublicKeyRaw: row.ecdh_public_key_raw,
    scopes: JSON.parse(row.requested_scopes_json),
    stepUpScopes: JSON.parse(row.requested_step_up_scopes_json),
    maxDepth: row.requested_max_depth,
    ttlSeconds: row.requested_ttl_seconds,
    verificationCode: row.verification_code,
    expiresAt: row.expires_at,
  });
});

/** POST /api/v1/passgrant/delegations/inspect — Lookup pending delegation by ID or verificationCode. */
passgrantRoutes.post("/delegations/inspect", async (c) => {
  assertSecretsConfigured(c.env);
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  assertWriteRequestAllowed(c.req.raw, auth.via, c.env);
  requireWebOperator(auth);
  await enforceRateLimit(c, {
    scope: "passgrant:delegation:inspect",
    limit: 60 * rateLimitScale(c.env),
    windowMs: 60 * 60 * 1000,
  });

  const body = await readJson<Record<string, unknown>>(c.req.raw, 4 * 1024);
  const rawQuery = typeof body["code"] === "string" ? body["code"].trim() : "";
  if (!rawQuery) throw badRequest("delegation ID or verification code is required");

  const now = nowMs();
  let row;
  if (rawQuery.startsWith("dlg_")) {
    row = await c.env.DB.prepare(
      `SELECT id, agent_name, agent_public_key_jwk, agent_jkt, ecdh_public_key_raw,
              requested_scopes_json, requested_step_up_scopes_json, requested_max_depth,
              requested_ttl_seconds, verification_code, status, expires_at
         FROM passgrant_delegation_requests
        WHERE id = ?1`,
    )
      .bind(rawQuery)
      .first<{
        id: string;
        agent_name: string;
        agent_public_key_jwk: string;
        agent_jkt: string;
        ecdh_public_key_raw: string;
        requested_scopes_json: string;
        requested_step_up_scopes_json: string;
        requested_max_depth: number;
        requested_ttl_seconds: number;
        verification_code: string;
        status: string;
        expires_at: number;
      }>();
  } else {
    const normalized = normalizeUserCode(rawQuery);
    if (normalized.length !== 8) throw badRequest("invalid verification code");
    const formatted = `${normalized.slice(0, 4)}-${normalized.slice(4, 8)}`;
    row = await c.env.DB.prepare(
      `SELECT id, agent_name, agent_public_key_jwk, agent_jkt, ecdh_public_key_raw,
              requested_scopes_json, requested_step_up_scopes_json, requested_max_depth,
              requested_ttl_seconds, verification_code, status, expires_at
         FROM passgrant_delegation_requests
        WHERE verification_code = ?1 AND status = 'pending' AND expires_at > ?2
        ORDER BY created_at DESC
        LIMIT 1`,
    )
      .bind(formatted, now)
      .first<{
        id: string;
        agent_name: string;
        agent_public_key_jwk: string;
        agent_jkt: string;
        ecdh_public_key_raw: string;
        requested_scopes_json: string;
        requested_step_up_scopes_json: string;
        requested_max_depth: number;
        requested_ttl_seconds: number;
        verification_code: string;
        status: string;
        expires_at: number;
      }>();
  }

  if (!row || row.status !== "pending" || row.expires_at <= now) {
    throw notFound("delegation request not found or expired");
  }

  return c.json({
    delegationId: row.id,
    agentName: row.agent_name,
    agentPublicKey: JSON.parse(row.agent_public_key_jwk),
    agentJkt: row.agent_jkt,
    ecdhPublicKeyRaw: row.ecdh_public_key_raw,
    scopes: JSON.parse(row.requested_scopes_json),
    stepUpScopes: JSON.parse(row.requested_step_up_scopes_json),
    maxDepth: row.requested_max_depth,
    ttlSeconds: row.requested_ttl_seconds,
    verificationCode: row.verification_code,
    expiresAt: row.expires_at,
  });
});

/**
 * POST /api/v1/passgrant/delegations/:id/prepare
 * Constructs the normative RootMandatePayload and returns `challenge = computeMandateDigest(payload)`
 * so the browser signs the exact Root Mandate with WebAuthn `UV=1`.
 */
passgrantRoutes.post("/delegations/:id/prepare", async (c) => {
  assertSecretsConfigured(c.env);
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  assertWriteRequestAllowed(c.req.raw, auth.via, c.env);
  requireWebOperator(auth);

  const delegationId = c.req.param("id");
  const now = nowMs();
  const row = await c.env.DB.prepare(
    `SELECT id, agent_jkt, ecdh_public_key_raw, requested_scopes_json,
            requested_step_up_scopes_json, requested_max_depth, requested_ttl_seconds,
            status, expires_at
       FROM passgrant_delegation_requests
      WHERE id = ?1`,
  )
    .bind(delegationId)
    .first<{
      id: string;
      agent_jkt: string;
      ecdh_public_key_raw: string;
      requested_scopes_json: string;
      requested_step_up_scopes_json: string;
      requested_max_depth: number;
      requested_ttl_seconds: number;
      status: string;
      expires_at: number;
    }>();

  if (!row || row.status !== "pending" || row.expires_at <= now) {
    throw notFound("delegation request not found or expired");
  }

  const body = await readJson<Record<string, unknown>>(c.req.raw, 8 * 1024);
  const scopes = parseScopesOverride(body["scopes"], JSON.parse(row.requested_scopes_json));
  const stepUpScopes = parseScopesOverride(
    body["stepUpScopes"],
    JSON.parse(row.requested_step_up_scopes_json),
  );
  if (scopes.length === 0 && stepUpScopes.length === 0) {
    throw badRequest("at least one scope or stepUpScope must be granted");
  }

  const maxDepth =
    typeof body["maxDepth"] === "number" ? body["maxDepth"] : row.requested_max_depth;
  if (!Number.isInteger(maxDepth) || maxDepth < 0 || maxDepth > MAX_DELEGATION_DEPTH) {
    throw badRequest(`maxDepth must be 0..${MAX_DELEGATION_DEPTH}`);
  }

  const ttlSeconds =
    typeof body["ttlSeconds"] === "number" ? body["ttlSeconds"] : row.requested_ttl_seconds;
  if (
    !Number.isInteger(ttlSeconds) ||
    ttlSeconds < MIN_DELEGATION_TTL_SECONDS ||
    ttlSeconds > MAX_DELEGATION_TTL_SECONDS
  ) {
    throw badRequest("ttlSeconds out of range");
  }

  const allowCredentialIds = await listActiveAccountCredentialIds(c.env, auth.accountId);
  if (allowCredentialIds.length === 0) {
    throw conflict("no active passkeys registered on this account");
  }

  const issuedAt = Math.floor(now / 1000);
  const payload = createRootMandatePayload({
    subject: auth.accountId,
    rpId: c.env.WEBAUTHN_RP_ID,
    agentJkt: row.agent_jkt,
    scopes,
    stepUpScopes,
    constraints: {},
    maxDepth,
    issuedAt,
    expiresAt: issuedAt + ttlSeconds,
  });

  const challenge = await computeMandateDigest(payload);
  const wrapContext = `times:passgrant:vmk:v1:${row.id}:${auth.accountId}:${payload.mandateId}`;

  return c.json({
    payload,
    challenge,
    wrapContext,
    ecdhPublicKeyRaw: row.ecdh_public_key_raw,
    webauthnOptions: {
      rpId: c.env.WEBAUTHN_RP_ID,
      challenge,
      userVerification: "required",
      allowCredentials: allowCredentialIds.map((id) => ({ id, type: "public-key" })),
    },
  });
});

/**
 * POST /api/v1/passgrant/delegations/:id/approve
 * Verifies the Passkey UV=1 WebAuthn Root Mandate signature and stores the ECDH-wrapped VMK
 * for one-time pickup by the agent.
 */
passgrantRoutes.post("/delegations/:id/approve", async (c) => {
  assertSecretsConfigured(c.env);
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  assertWriteRequestAllowed(c.req.raw, auth.via, c.env);
  requireWebOperator(auth);

  const delegationId = c.req.param("id");
  const now = nowMs();
  const row = await c.env.DB.prepare(
    `SELECT id, agent_name, agent_public_key_jwk, agent_jkt, status, expires_at
       FROM passgrant_delegation_requests
      WHERE id = ?1`,
  )
    .bind(delegationId)
    .first<{
      id: string;
      agent_name: string;
      agent_public_key_jwk: string;
      agent_jkt: string;
      status: string;
      expires_at: number;
    }>();

  if (!row || row.status !== "pending" || row.expires_at <= now) {
    throw notFound("delegation request not found or expired");
  }

  const body = await readJson<Record<string, unknown>>(c.req.raw, 32 * 1024);
  const payload = body["payload"] as RootMandatePayload | undefined;
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw badRequest("payload is required");
  }
  if (
    payload.v !== 1 ||
    payload.depth !== 0 ||
    payload.subject !== auth.accountId ||
    payload.rpId !== c.env.WEBAUTHN_RP_ID ||
    payload.agentJkt !== row.agent_jkt
  ) {
    throw badRequest("RootMandatePayload subject, rpId, or agentJkt mismatch");
  }

  const assertion = sanitizeAssertion(body["assertion"]);
  const keyVersion = typeof body["keyVersion"] === "number" ? body["keyVersion"] : 1;
  if (!Number.isInteger(keyVersion) || keyVersion < 1) {
    throw badRequest("invalid keyVersion");
  }

  const expectedWrapContext = `times:passgrant:vmk:v1:${row.id}:${auth.accountId}:${payload.mandateId}`;
  let wrappedVmkEnvelope;
  try {
    wrappedVmkEnvelope = validateEcdhWrappedEnvelope(
      body["wrappedVmkEnvelope"],
      expectedWrapContext,
    );
  } catch (err) {
    throw badRequest((err as Error).message);
  }

  const agentPublicKey = JSON.parse(row.agent_public_key_jwk) as PublicJwk;
  const envelope = buildRootMandateEnvelope({
    payload,
    agentPublicKey,
    assertion,
  });

  // Verify full Passgrant v0.1 Root Mandate (WebAuthn ES256/EdDSA UV=1, challenge == mandateDigest)
  try {
    await verifyMandateChain({
      chain: [envelope],
      expectedRpId: c.env.WEBAUTHN_RP_ID,
      expectedOrigins: expectedOriginsFor(c.env, c.req.raw),
      credentialStore: createD1CredentialLookup(c.env),
      revocationStore: createD1RevocationLookup(c.env),
      now: Math.floor(now / 1000),
      updateSignCount: true,
    });
  } catch (err) {
    throw mapPassgrantError(err);
  }

  await c.env.DB.batch([
    c.env.DB.prepare(
      `INSERT INTO passgrant_mandates
         (mandate_id, root_mandate_id, account_id, agent_name, agent_jkt,
          scopes_json, step_up_scopes_json, constraints_json, max_depth,
          issued_at, expires_at, envelope_json, created_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)`,
    ).bind(
      payload.mandateId,
      payload.rootMandateId,
      auth.accountId,
      row.agent_name,
      payload.agentJkt,
      JSON.stringify(payload.scopes),
      JSON.stringify(payload.stepUpScopes),
      JSON.stringify(payload.constraints ?? {}),
      payload.maxDepth,
      payload.issuedAt,
      payload.expiresAt,
      JSON.stringify(envelope),
      now,
    ),
    c.env.DB.prepare(
      `UPDATE passgrant_delegation_requests
          SET status = 'approved',
              account_id = ?1,
              root_mandate_id = ?2,
              mandate_envelope_json = ?3,
              key_version = ?4,
              wrapped_vmk_envelope_json = ?5
        WHERE id = ?6 AND status = 'pending'`,
    ).bind(
      auth.accountId,
      payload.rootMandateId,
      JSON.stringify(envelope),
      keyVersion,
      JSON.stringify(wrappedVmkEnvelope),
      row.id,
    ),
  ]);

  return c.json({
    ok: true,
    mandateId: payload.mandateId,
    agentName: row.agent_name,
    expiresAt: payload.expiresAt,
  });
});

/** POST /api/v1/passgrant/delegations/:id/reject — Reject a pending delegation request. */
passgrantRoutes.post("/delegations/:id/reject", async (c) => {
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  assertWriteRequestAllowed(c.req.raw, auth.via, c.env);
  requireWebOperator(auth);

  const delegationId = c.req.param("id");
  const updated = await c.env.DB.prepare(
    `UPDATE passgrant_delegation_requests
        SET status = 'rejected'
      WHERE id = ?1 AND status = 'pending'`,
  )
    .bind(delegationId)
    .run();

  if ((updated.meta.changes ?? 0) !== 1) {
    throw notFound("pending delegation request not found");
  }
  return c.json({ ok: true });
});

/** GET /api/v1/passgrant/mandates — Lists active Root Mandates + pending Step-Up approvals. */
passgrantRoutes.get("/mandates", async (c) => {
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  requireWebOperator(auth);

  const nowSec = Math.floor(nowMs() / 1000);
  const [mandatesRes, approvalsRes] = await Promise.all([
    c.env.DB.prepare(
      `SELECT mandate_id, agent_name, agent_jkt, scopes_json, step_up_scopes_json,
              max_depth, issued_at, expires_at, created_at, last_used_at, revoked_at
         FROM passgrant_mandates
        WHERE account_id = ?1 AND revoked_at IS NULL
        ORDER BY created_at DESC`,
    )
      .bind(auth.accountId)
      .all<{
        mandate_id: string;
        agent_name: string;
        agent_jkt: string;
        scopes_json: string;
        step_up_scopes_json: string;
        max_depth: number;
        issued_at: number;
        expires_at: number;
        created_at: number;
        last_used_at: number | null;
        revoked_at: number | null;
      }>(),
    c.env.DB.prepare(
      `SELECT approval_id, root_mandate_id, agent_name, verification_code,
              action_digest, scope, summary_json, created_at, expires_at
         FROM passgrant_approvals
        WHERE account_id = ?1 AND status = 'pending' AND expires_at > ?2
        ORDER BY created_at DESC`,
    )
      .bind(auth.accountId, nowSec)
      .all<{
        approval_id: string;
        root_mandate_id: string;
        agent_name: string | null;
        verification_code: string;
        action_digest: string;
        scope: string;
        summary_json: string;
        created_at: number;
        expires_at: number;
      }>(),
  ]);

  return c.json({
    mandates: (mandatesRes.results ?? []).map((r) => ({
      mandateId: r.mandate_id,
      agentName: r.agent_name,
      agentJkt: r.agent_jkt,
      scopes: JSON.parse(r.scopes_json) as string[],
      stepUpScopes: JSON.parse(r.step_up_scopes_json) as string[],
      maxDepth: r.max_depth,
      issuedAt: r.issued_at,
      expiresAt: r.expires_at,
      expired: r.expires_at <= nowSec,
      createdAt: r.created_at,
      lastUsedAt: r.last_used_at,
    })),
    pendingApprovals: (approvalsRes.results ?? []).map((a) => ({
      approvalId: a.approval_id,
      rootMandateId: a.root_mandate_id,
      agentName: a.agent_name ?? "AI Agent",
      verificationCode: a.verification_code,
      actionDigest: a.action_digest,
      scope: a.scope,
      summary: JSON.parse(a.summary_json),
      createdAt: a.created_at,
      expiresAt: a.expires_at,
    })),
  });
});

/**
 * POST /api/v1/passgrant/mandates/:id/revoke — O(1) Root Kill Switch (1-tap).
 * Immediately invalidates the Root Mandate and every offline-issued descendant Sub-Mandate.
 */
passgrantRoutes.post("/mandates/:id/revoke", async (c) => {
  assertSecretsConfigured(c.env);
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  assertWriteRequestAllowed(c.req.raw, auth.via, c.env);
  requireWebOperator(auth);

  const mandateId = c.req.param("id");
  const body = await readJson<Record<string, unknown>>(c.req.raw, 16 * 1024).catch(
    () => ({} as Record<string, unknown>),
  );

  // If a WebAuthn assertion is provided, verify it against `passgrant:revoke:v1:<mandateId>`
  if (body["assertion"] !== undefined) {
    const assertion = sanitizeAssertion(body["assertion"]);
    const credLookup = createD1CredentialLookup(c.env);
    const credential = await credLookup.getCredential(assertion.credentialId);
    if (!credential || credential.subject !== auth.accountId) {
      throw forbidden("credential does not belong to this account");
    }
    try {
      const challenge = await computeRevokeChallenge(mandateId);
      const verified = await verifyPassgrantWebAuthnAssertion({
        assertion,
        credential,
        expectedChallenge: challenge,
        expectedRpId: c.env.WEBAUTHN_RP_ID,
        expectedOrigins: expectedOriginsFor(c.env, c.req.raw),
      });
      await credLookup.updateCredentialSignCount?.(
        credential.credentialId,
        verified.signCount,
        Math.floor(nowMs() / 1000),
      );
    } catch (err) {
      throw mapPassgrantError(err);
    }
  }

  const reason = typeof body["reason"] === "string" ? body["reason"].slice(0, 120) : undefined;
  const result = await revokeMandateO1({
    env: c.env,
    accountId: auth.accountId,
    mandateId,
    reason,
  });

  return c.json({ ok: true, ...result });
});

/** GET /api/v1/passgrant/approvals/:id — Inspect a Step-Up approval with WebAuthn WYSIWYS challenge. */
passgrantRoutes.get("/approvals/:id", async (c) => {
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  requireWebOperator(auth);

  const approvalId = c.req.param("id");
  const row = await c.env.DB.prepare(
    `SELECT approval_id, root_mandate_id, mandate_id, agent_jkt, agent_name,
            action_digest, verification_code, method, path, scope, summary_json,
            status, created_at, expires_at
       FROM passgrant_approvals
      WHERE approval_id = ?1 AND account_id = ?2`,
  )
    .bind(approvalId, auth.accountId)
    .first<{
      approval_id: string;
      root_mandate_id: string;
      mandate_id: string;
      agent_jkt: string;
      agent_name: string | null;
      action_digest: string;
      verification_code: string;
      method: string;
      path: string;
      scope: string;
      summary_json: string;
      status: string;
      created_at: number;
      expires_at: number;
    }>();

  if (!row) throw notFound("approval request not found");

  const nowSec = Math.floor(nowMs() / 1000);
  const status = row.status === "pending" && row.expires_at <= nowSec ? "expired" : row.status;
  const allowCredentialIds = await listActiveAccountCredentialIds(c.env, auth.accountId);

  return c.json({
    approvalId: row.approval_id,
    rootMandateId: row.root_mandate_id,
    mandateId: row.mandate_id,
    agentJkt: row.agent_jkt,
    agentName: row.agent_name ?? "AI Agent",
    actionDigest: row.action_digest,
    verificationCode: row.verification_code,
    method: row.method,
    path: row.path,
    scope: row.scope,
    summary: JSON.parse(row.summary_json),
    status,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    webauthnOptions: {
      rpId: c.env.WEBAUTHN_RP_ID,
      challenge: row.action_digest,
      userVerification: "required",
      allowCredentials: allowCredentialIds.map((id) => ({ id, type: "public-key" })),
    },
  });
});

/** POST /api/v1/passgrant/approvals/:id/decide — Approve (Passkey UV=1 over actionDigest) or Reject. */
passgrantRoutes.post("/approvals/:id/decide", async (c) => {
  assertSecretsConfigured(c.env);
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  assertWriteRequestAllowed(c.req.raw, auth.via, c.env);
  requireWebOperator(auth);

  const approvalId = c.req.param("id");
  const body = await readJson<Record<string, unknown>>(c.req.raw, 32 * 1024);
  const decision = body["decision"];
  if (decision !== "approve" && decision !== "reject") {
    throw badRequest("decision must be 'approve' or 'reject'");
  }

  const assertion =
    body["assertion"] !== undefined ? sanitizeAssertion(body["assertion"]) : undefined;

  const decided = await decideStepUpApprovalD1({
    env: c.env,
    accountId: auth.accountId,
    approvalId,
    decision,
    assertion,
    expectedOrigins: expectedOriginsFor(c.env, c.req.raw),
  });

  // Emergency kill switch option when rejecting a suspicious request
  if (decision === "reject" && body["revokeMandate"] === true) {
    await revokeMandateO1({
      env: c.env,
      accountId: auth.accountId,
      mandateId: decided.rootMandateId,
      reason: "emergency_revoke_during_stepup",
    }).catch(() => {});
  }

  return c.json({ ok: true, ...decided });
});
