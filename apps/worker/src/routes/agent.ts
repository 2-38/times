/**
 * Passgrant v0.1 Agent API routes (`/api/agent/*`).
 *
 * - Delegation start & one-time poll (ECDH P-256 VMK handoff; server never sees VMK or plaintext).
 * - Sender-constrained DPoP + Mandate Chain verification on every data/status route.
 * - Asynchronous WYSIWYS Step-Up (`HTTP 428` -> polling -> single-use `Approval-Proof`) on `times:delete`.
 */

import { Hono } from "hono";

import {
  ATTACHMENT_CHUNK_CIPHER_BYTES,
  DEFAULT_LIST_LIMIT,
  KEY_BYTES,
  MAX_ITEM_BODY_CIPHER_BYTES,
  MAX_SINGLE_ATTACHMENT_CIPHER_BYTES,
} from "../../../../packages/protocol/src/limits.ts";
import {
  DOMAIN_ACTION_V1,
  TIMES_AGENT_SCOPES,
  canonicalizeJson,
  computeJwkThumbprint,
  deriveVerificationCode,
  normalizePublicJwk,
  randomId,
  sha256Base64Url,
  validateEcdhPublicKeyRaw,
} from "../../../../packages/protocol/src/passgrant/index.ts";
import { isUuid } from "../../../../packages/protocol/src/encode.ts";
import type { AppBindings, AppContext } from "../context.ts";
import { enforceRateLimit, rateLimitScale } from "../context.ts";
import {
  badRequest,
  conflict,
  forbidden,
  notFound,
  unsupportedMediaType,
} from "../errors.ts";
import { assertSecretsConfigured } from "../security.ts";
import {
  DEFAULT_DELEGATION_TTL_SECONDS,
  DELEGATION_REQUEST_TTL_MS,
  MAX_DELEGATION_DEPTH,
  MAX_DELEGATION_TTL_SECONDS,
  MIN_DELEGATION_TTL_SECONDS,
  verifyAgentRequest,
} from "../auth/passgrant.ts";
import {
  createAccountItem,
  deleteAccountItem,
  downloadChunkedAttachment,
  downloadSingleAttachment,
  getAccountItem,
  listAccountItems,
  uploadChunkedAttachment,
  uploadSingleAttachment,
} from "./items.ts";
import {
  base64UrlToBytes,
  constantTimeEqualBytes,
  nowMs,
  readBoundedBytes,
  readJson,
  sha256,
  toArrayBuffer,
} from "../util.ts";

export const agentRoutes = new Hono<AppBindings>();

const ALLOWED_SCOPE_SET = new Set<string>(TIMES_AGENT_SCOPES);

function parseRequestedScopes(raw: unknown, fallback: string[]): string[] {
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

/** POST /api/agent/delegations/start — Agent initiates Passgrant delegation + ECDH VMK pairing. */
agentRoutes.post("/delegations/start", async (c) => {
  assertSecretsConfigured(c.env);
  if (c.req.header("origin") !== undefined) {
    throw forbidden("agent delegation start cannot be called from a browser origin");
  }
  await enforceRateLimit(c, {
    scope: "agent:delegation:start",
    limit: 30 * rateLimitScale(c.env),
    windowMs: 60 * 60 * 1000,
  });

  const body = await readJson<Record<string, unknown>>(c.req.raw, 16 * 1024);
  const rawName = typeof body["agentName"] === "string" ? body["agentName"].trim() : "";
  const agentName = (rawName || "AI Agent").slice(0, 64);

  let agentPublicKey;
  let agentJkt: string;
  try {
    agentPublicKey = normalizePublicJwk(body["agentPublicKey"]);
    agentJkt = await computeJwkThumbprint(agentPublicKey);
  } catch {
    throw badRequest("valid Ed25519 or P-256 agentPublicKey JWK is required");
  }

  let ecdhPublicKeyRaw: string;
  try {
    ecdhPublicKeyRaw = await validateEcdhPublicKeyRaw(body["ecdhPublicKeyRaw"]);
  } catch {
    throw badRequest("valid 65-byte P-256 ecdhPublicKeyRaw is required");
  }

  const pollSecretHash = base64UrlToBytes(body["pollSecretHash"], "pollSecretHash", KEY_BYTES);

  const scopes = parseRequestedScopes(body["scopes"], ["times:post", "times:read"]);
  const stepUpScopes = parseRequestedScopes(body["stepUpScopes"], ["times:delete"]);
  if (scopes.length === 0 && stepUpScopes.length === 0) {
    throw badRequest("at least one scope or stepUpScope is required");
  }

  const rawMaxDepth = body["maxDepth"] ?? 1;
  if (
    typeof rawMaxDepth !== "number" ||
    !Number.isInteger(rawMaxDepth) ||
    rawMaxDepth < 0 ||
    rawMaxDepth > MAX_DELEGATION_DEPTH
  ) {
    throw badRequest(`maxDepth must be an integer between 0 and ${MAX_DELEGATION_DEPTH}`);
  }

  const rawTtl = body["ttlSeconds"] ?? DEFAULT_DELEGATION_TTL_SECONDS;
  if (
    typeof rawTtl !== "number" ||
    !Number.isInteger(rawTtl) ||
    rawTtl < MIN_DELEGATION_TTL_SECONDS ||
    rawTtl > MAX_DELEGATION_TTL_SECONDS
  ) {
    throw badRequest(
      `ttlSeconds must be between ${MIN_DELEGATION_TTL_SECONDS} and ${MAX_DELEGATION_TTL_SECONDS}`,
    );
  }

  const delegationId = randomId("dlg", 16);
  const requestDigest = await sha256Base64Url(
    `${DOMAIN_ACTION_V1}${canonicalizeJson({
      kind: "times_delegation",
      rpId: c.env.WEBAUTHN_RP_ID,
      delegationId,
      agentJkt,
      ecdhPublicKeyRaw,
      scopes,
      stepUpScopes,
      maxDepth: rawMaxDepth,
      ttlSeconds: rawTtl,
    })}`,
  );
  const verificationCode = await deriveVerificationCode(requestDigest);

  const now = nowMs();
  const expiresAt = now + DELEGATION_REQUEST_TTL_MS;

  await c.env.DB.prepare(
    `INSERT INTO passgrant_delegation_requests
       (id, poll_secret_hash32, agent_name, agent_public_key_jwk, agent_jkt,
        ecdh_public_key_raw, requested_scopes_json, requested_step_up_scopes_json,
        requested_max_depth, requested_ttl_seconds, request_digest, verification_code,
        status, created_at, expires_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'pending', ?13, ?14)`,
  )
    .bind(
      delegationId,
      toArrayBuffer(pollSecretHash),
      agentName,
      JSON.stringify(agentPublicKey),
      agentJkt,
      ecdhPublicKeyRaw,
      JSON.stringify(scopes),
      JSON.stringify(stepUpScopes),
      rawMaxDepth,
      rawTtl,
      requestDigest,
      verificationCode,
      now,
      expiresAt,
    )
    .run();

  const origin = c.env.APP_ORIGIN.replace(/\/+$/, "");
  const approvalUrl = `${origin}/?delegate=${encodeURIComponent(delegationId)}`;

  return c.json(
    {
      delegationId,
      verificationCode,
      approvalUrl,
      agentName,
      agentJkt,
      scopes,
      stepUpScopes,
      maxDepth: rawMaxDepth,
      ttlSeconds: rawTtl,
      expiresAt,
    },
    201,
  );
});

/** POST /api/agent/delegations/poll — Agent one-time pickup of Root Mandate + ECDH-wrapped VMK. */
agentRoutes.post("/delegations/poll", async (c) => {
  assertSecretsConfigured(c.env);
  if (c.req.header("origin") !== undefined) {
    throw forbidden("agent delegation poll cannot be called from a browser origin");
  }
  await enforceRateLimit(c, {
    scope: "agent:delegation:poll",
    limit: 300 * rateLimitScale(c.env),
    windowMs: 60 * 60 * 1000,
  });

  const body = await readJson<Record<string, unknown>>(c.req.raw, 8 * 1024);
  const delegationId = body["delegationId"];
  if (typeof delegationId !== "string" || !delegationId.startsWith("dlg_")) {
    throw badRequest("invalid delegationId");
  }
  const pollSecret = base64UrlToBytes(body["pollSecret"], "pollSecret", KEY_BYTES);
  const pollSecretHash = await sha256(pollSecret);
  const now = nowMs();

  const row = await c.env.DB.prepare(
    `SELECT id, poll_secret_hash32, status, account_id, root_mandate_id,
            mandate_envelope_json, key_version, wrapped_vmk_envelope_json, expires_at
       FROM passgrant_delegation_requests
      WHERE id = ?1`,
  )
    .bind(delegationId)
    .first<{
      id: string;
      poll_secret_hash32: ArrayBuffer;
      status: string;
      account_id: string | null;
      root_mandate_id: string | null;
      mandate_envelope_json: string | null;
      key_version: number | null;
      wrapped_vmk_envelope_json: string | null;
      expires_at: number;
    }>();

  if (!row || !constantTimeEqualBytes(pollSecretHash, row.poll_secret_hash32)) {
    throw notFound("delegation request not found");
  }
  if (row.expires_at <= now && row.status === "pending") {
    throw notFound("delegation request expired");
  }
  if (row.status === "pending") {
    return c.json({ status: "pending" });
  }
  if (row.status === "rejected") {
    return c.json({ status: "rejected" });
  }
  if (
    row.status !== "approved" ||
    !row.account_id ||
    !row.root_mandate_id ||
    !row.mandate_envelope_json ||
    !row.wrapped_vmk_envelope_json
  ) {
    throw conflict("delegation request already consumed");
  }

  // Atomically consume and erase wrapped VMK envelope from D1
  const consumed = await c.env.DB.prepare(
    `UPDATE passgrant_delegation_requests
        SET status = 'consumed',
            mandate_envelope_json = NULL,
            wrapped_vmk_envelope_json = NULL
      WHERE id = ?1 AND status = 'approved'`,
  )
    .bind(delegationId)
    .run();

  if ((consumed.meta.changes ?? 0) !== 1) {
    throw conflict("delegation request already consumed");
  }

  return c.json({
    status: "approved",
    accountId: row.account_id,
    rpId: c.env.WEBAUTHN_RP_ID,
    keyVersion: row.key_version ?? 1,
    rootMandateId: row.root_mandate_id,
    rootMandate: JSON.parse(row.mandate_envelope_json),
    wrappedVmkEnvelope: JSON.parse(row.wrapped_vmk_envelope_json),
  });
});

/** GET /api/agent/whoami — Verifies Mandate Chain + DPoP and returns active authority metadata. */
agentRoutes.get("/whoami", async (c) => {
  const res = await verifyAgentRequest(c);
  if (!res.ok) return res.response;
  const { mandate, accountId, agentName } = res.auth;
  return c.json({
    ok: true,
    accountId,
    rpId: mandate.rpId,
    agentName,
    rootMandateId: mandate.rootMandateId,
    leafMandateId: mandate.leafMandateId,
    depth: mandate.depth,
    leafAgentJkt: mandate.leafAgentJkt,
    scopes: mandate.scopes,
    stepUpScopes: mandate.stepUpScopes,
    expiresAt: mandate.expiresAt,
  });
});

/** GET /api/agent/items — Lists opaque encrypted items (requires `times:read`). */
agentRoutes.get("/items", async (c) => {
  const res = await verifyAgentRequest(c, { requiredScope: "times:read" });
  if (!res.ok) return res.response;

  const limitParam = Number(c.req.query("limit") ?? DEFAULT_LIST_LIMIT);
  const beforeParam = c.req.query("before");
  const before = beforeParam && /^\d+$/.test(beforeParam) ? Number(beforeParam) : null;

  return c.json(await listAccountItems(c.env, res.auth.accountId, { limit: limitParam, before }));
});

/** GET /api/agent/items/:id — Fetches one opaque encrypted item (requires `times:read`). */
agentRoutes.get("/items/:id", async (c) => {
  const res = await verifyAgentRequest(c, { requiredScope: "times:read" });
  if (!res.ok) return res.response;
  return c.json(await getAccountItem(c.env, res.auth.accountId, c.req.param("id")));
});

/** GET /api/agent/attachments/:id — Streams single-blob encrypted attachment (requires `times:read`). */
agentRoutes.get("/attachments/:id", async (c) => {
  const res = await verifyAgentRequest(c, { requiredScope: "times:read" });
  if (!res.ok) return res.response;
  return downloadSingleAttachment(c.env, res.auth.accountId, c.req.param("id"));
});

/** GET /api/agent/attachments/:id/chunks/:index — Streams encrypted chunk (requires `times:read`). */
agentRoutes.get("/attachments/:id/chunks/:index", async (c) => {
  const res = await verifyAgentRequest(c, { requiredScope: "times:read" });
  if (!res.ok) return res.response;
  return downloadChunkedAttachment(
    c.env,
    res.auth.accountId,
    c.req.param("id"),
    c.req.param("index"),
  );
});

/** POST /api/agent/items — Creates encrypted item (requires `times:post`). */
agentRoutes.post("/items", async (c) => {
  assertSecretsConfigured(c.env);
  await enforceRateLimit(c, {
    scope: "agent:item:create",
    limit: 300 * rateLimitScale(c.env),
    windowMs: 60 * 60 * 1000,
  });

  const maxBytes = Math.ceil((MAX_ITEM_BODY_CIPHER_BYTES * 4) / 3) + 16_384;
  const rawBody = await readBoundedBytes(c.req.raw, maxBytes);

  const res = await verifyAgentRequest(c, {
    requiredScope: "times:post",
    rawBody,
  });
  if (!res.ok) return res.response;

  let parsed: Record<string, unknown>;
  try {
    const obj = JSON.parse(
      new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(rawBody),
    );
    if (typeof obj !== "object" || obj === null || Array.isArray(obj)) {
      throw new Error("not object");
    }
    parsed = obj as Record<string, unknown>;
  } catch {
    throw badRequest("invalid JSON body");
  }

  return c.json(await createAccountItem(c.env, res.auth.accountId, parsed), 201);
});

async function handleAgentSingleAttachmentUpload(c: AppContext) {
  assertSecretsConfigured(c.env);
  await enforceRateLimit(c, {
    scope: "agent:attachment:upload",
    limit: 600 * rateLimitScale(c.env),
    windowMs: 60 * 60 * 1000,
  });

  const contentType = c.req.header("content-type") ?? "";
  if (!contentType.toLowerCase().startsWith("application/octet-stream")) {
    throw unsupportedMediaType("attachment upload requires application/octet-stream");
  }

  const cipherBytes = await readBoundedBytes(c.req.raw, MAX_SINGLE_ATTACHMENT_CIPHER_BYTES);
  const res = await verifyAgentRequest(c, {
    requiredScope: "times:post",
    rawBody: cipherBytes,
  });
  if (!res.ok) return res.response;

  const result = await uploadSingleAttachment(c.env, res.auth.accountId, {
    attachmentId: c.req.param("id") ?? "",
    itemId: c.req.query("itemId") ?? "",
    cipherBytes,
  });
  return c.json(result, 201);
}

/** POST & PUT /api/agent/attachments/:id?itemId=<uuid> (requires `times:post`). */
agentRoutes.post("/attachments/:id", handleAgentSingleAttachmentUpload);
agentRoutes.put("/attachments/:id", handleAgentSingleAttachmentUpload);

async function handleAgentChunkUpload(c: AppContext) {
  assertSecretsConfigured(c.env);
  await enforceRateLimit(c, {
    scope: "agent:attachment:chunk",
    limit: 2000 * rateLimitScale(c.env),
    windowMs: 60 * 60 * 1000,
  });

  const contentType = c.req.header("content-type") ?? "";
  if (!contentType.toLowerCase().startsWith("application/octet-stream")) {
    throw unsupportedMediaType("chunk upload requires application/octet-stream");
  }

  const indexRaw = c.req.param("index") ?? "";
  const chunkCountRaw = c.req.query("chunkCount") ?? "";
  if (!/^\d+$/.test(indexRaw) || !/^\d+$/.test(chunkCountRaw)) {
    throw badRequest("valid chunk index and chunkCount are required");
  }

  const cipherBytes = await readBoundedBytes(c.req.raw, ATTACHMENT_CHUNK_CIPHER_BYTES);
  const res = await verifyAgentRequest(c, {
    requiredScope: "times:post",
    rawBody: cipherBytes,
  });
  if (!res.ok) return res.response;

  const result = await uploadChunkedAttachment(c.env, res.auth.accountId, {
    attachmentId: c.req.param("id") ?? "",
    itemId: c.req.query("itemId") ?? "",
    chunkIndex: Number(indexRaw),
    chunkCount: Number(chunkCountRaw),
    cipherBytes,
  });
  return c.json(result, 201);
}

/** POST & PUT /api/agent/attachments/:id/chunks/:index?itemId=<uuid>&chunkCount=<N> (requires `times:post`). */
agentRoutes.post("/attachments/:id/chunks/:index", handleAgentChunkUpload);
agentRoutes.put("/attachments/:id/chunks/:index", handleAgentChunkUpload);

/**
 * DELETE /api/agent/items/:id — Physical deletion (requires `times:delete`).
 * When `times:delete` is in `stepUpScopes`, returns HTTP 428 Precondition Required
 * and requires WYSIWYS Passkey approval + one-time `Approval-Proof` resume.
 */
agentRoutes.delete("/items/:id", async (c) => {
  assertSecretsConfigured(c.env);
  const itemId = c.req.param("id");
  if (!isUuid(itemId)) throw badRequest("invalid item id");

  const res = await verifyAgentRequest(c, {
    requiredScope: "times:delete",
    buildStepUpSummary: ({ agentName, path }) => ({
      title: `Delete #times item`,
      description: `Permanently delete encrypted item and attached files.`,
      agentName,
      resource: path,
      risk: "high",
      fields: [
        { label: "Item ID", value: itemId },
        { label: "Action", value: "Physical delete (D1 + R2)" },
      ],
    }),
  });
  if (!res.ok) return res.response;

  const deleted = await deleteAccountItem(c.env, res.auth.accountId, itemId);
  return c.json({
    ...deleted,
    ...(res.auth.approvalId ? { approvalId: res.auth.approvalId } : {}),
  });
});

/**
 * GET /api/agent/approvals/:id/status — Agent polls Step-Up approval decision.
 * Verifies DPoP + Mandate Chain and ensures caller matches `(leafAgentJkt, rootMandateId)`.
 */
agentRoutes.get("/approvals/:id/status", async (c) => {
  const res = await verifyAgentRequest(c);
  if (!res.ok) return res.response;

  const approvalId = c.req.param("id");
  const row = await c.env.DB.prepare(
    `SELECT approval_id, root_mandate_id, account_id, agent_jkt, status,
            expires_at, decided_at, approval_proof
       FROM passgrant_approvals
      WHERE approval_id = ?1`,
  )
    .bind(approvalId)
    .first<{
      approval_id: string;
      root_mandate_id: string;
      account_id: string;
      agent_jkt: string;
      status: string;
      expires_at: number;
      decided_at: number | null;
      approval_proof: string | null;
    }>();

  if (
    !row ||
    row.account_id !== res.auth.accountId ||
    row.root_mandate_id !== res.auth.mandate.rootMandateId ||
    row.agent_jkt !== res.auth.mandate.leafAgentJkt
  ) {
    throw notFound("approval request not found");
  }

  const nowSec = Math.floor(nowMs() / 1000);
  if (row.status === "pending" && row.expires_at <= nowSec) {
    await c.env.DB.prepare(
      `UPDATE passgrant_approvals SET status = 'expired' WHERE approval_id = ?1 AND status = 'pending'`,
    )
      .bind(approvalId)
      .run();
    return c.json({
      approvalId: row.approval_id,
      status: "expired",
      expiresAt: row.expires_at,
    });
  }

  return c.json({
    approvalId: row.approval_id,
    status: row.status,
    expiresAt: row.expires_at,
    ...(row.decided_at ? { decidedAt: row.decided_at } : {}),
    ...(row.status === "approved" && row.approval_proof
      ? { approvalProof: row.approval_proof }
      : {}),
  });
});
