/**
 * Cloudflare D1-backed Passgrant v0.1 verifier, O(1) Kill Switch,
 * DPoP replay store, and asynchronous WYSIWYS Step-Up engine for times.2-38.com.
 */

import {
  type ActionSummary,
  type ApprovalRequiredPayload,
  type PassgrantCredentialLookup,
  PassgrantError,
  type PassgrantJtiStore,
  type PassgrantRevocationLookup,
  type StoredPassgrantCredential,
  type VerifiedMandateChain,
  type WebAuthnAssertionPayload,
  computeActionDigest,
  computeBodyHash,
  cosePublicKeyToJwk,
  decodeMandateChainHeader,
  deriveVerificationCode,
  enforceMandateRequestConstraints,
  randomId,
  sha256Base64Url,
  verifyDpopProof,
  verifyMandateChain,
  verifyPassgrantWebAuthnAssertion,
} from "../../../../packages/protocol/src/passgrant/index.ts";
import type { AppContext } from "../context.ts";
import { ApiError, badRequest, forbidden, unauthorized } from "../errors.ts";
import { applySecurityHeaders } from "../security.ts";
import type { Env } from "../types.ts";
import { nowMs } from "../util.ts";

export const STEPUP_APPROVAL_TTL_SECONDS = 300;
export const STEPUP_PROOF_TTL_SECONDS = 120;
export const STEPUP_RETRY_AFTER_MS = 2000;
export const DELEGATION_REQUEST_TTL_MS = 10 * 60 * 1000;
export const DEFAULT_DELEGATION_TTL_SECONDS = 30 * 24 * 60 * 60; // 30 days
export const MIN_DELEGATION_TTL_SECONDS = 300; // 5 minutes
export const MAX_DELEGATION_TTL_SECONDS = 90 * 24 * 60 * 60; // 90 days
export const MAX_DELEGATION_DEPTH = 4;

export function expectedAgentWebAuthnOrigins(env: Env): string[] {
  const origin = env.APP_ORIGIN;
  if (origin.startsWith("http://")) {
    try {
      const parsed = new URL(origin);
      const port = parsed.port ? `:${parsed.port}` : "";
      return Array.from(
        new Set([origin, `http://localhost${port}`, `http://127.0.0.1${port}`]),
      );
    } catch {
      return [origin];
    }
  }
  return [origin];
}

export function createD1CredentialLookup(env: Env): PassgrantCredentialLookup {
  return {
    async getCredential(credentialId: string): Promise<StoredPassgrantCredential | null> {
      const row = await env.DB.prepare(
        `SELECT c.credential_id, c.account_id, c.public_key, c.counter, c.status,
                a.status AS account_status
           FROM credentials c
           JOIN accounts a ON a.id = c.account_id
          WHERE c.credential_id = ?1`,
      )
        .bind(credentialId)
        .first<{
          credential_id: string;
          account_id: string;
          public_key: ArrayBuffer;
          counter: number;
          status: string;
          account_status: string;
        }>();

      if (!row || row.status !== "active" || row.account_status !== "active") {
        return null;
      }

      const { alg, publicKeyJwk } = cosePublicKeyToJwk(new Uint8Array(row.public_key));
      return {
        credentialId: row.credential_id,
        subject: row.account_id,
        rpId: env.WEBAUTHN_RP_ID,
        alg,
        publicKeyJwk,
        signCount: row.counter,
      };
    },

    async updateCredentialSignCount(
      credentialId: string,
      signCount: number,
      lastUsedAtSec: number,
    ): Promise<void> {
      await env.DB.prepare(
        `UPDATE credentials SET counter = ?1, last_used_at = ?2 WHERE credential_id = ?3`,
      )
        .bind(signCount, lastUsedAtSec * 1000, credentialId)
        .run();
    },
  };
}

export function createD1RevocationLookup(env: Env): PassgrantRevocationLookup {
  return {
    async isRevoked(mandateId: string): Promise<boolean> {
      const row = await env.DB.prepare(
        `SELECT mandate_id FROM passgrant_revocations WHERE mandate_id = ?1`,
      )
        .bind(mandateId)
        .first<{ mandate_id: string }>();
      return row !== null;
    },
  };
}

export function createD1JtiStore(env: Env): PassgrantJtiStore {
  return {
    async consumeJti(jtiKey: string, expiresAtSec: number): Promise<boolean> {
      const res = await env.DB.prepare(
        `INSERT INTO passgrant_jti_replay (jti_key, expires_at)
         VALUES (?1, ?2)
         ON CONFLICT(jti_key) DO NOTHING`,
      )
        .bind(jtiKey, expiresAtSec)
        .run();
      return (res.meta.changes ?? 0) === 1;
    },
  };
}

export function mapPassgrantError(err: unknown): ApiError {
  if (err instanceof ApiError) return err;
  if (err instanceof PassgrantError) {
    return new ApiError(err.status, err.code.toUpperCase(), err.message);
  }
  return new ApiError(403, "PASSGRANT_ERROR", (err as Error)?.message ?? "passgrant error");
}

export interface AgentAuthResult {
  mandate: VerifiedMandateChain;
  accountId: string;
  agentName: string;
  bodyHash: string;
  approvalId?: string;
}

export type AgentVerificationOutcome =
  | { ok: true; auth: AgentAuthResult }
  | { ok: false; response: Response };

/**
 * Verifies an incoming `/api/agent/*` request using Passgrant v0.1:
 * - Rejects browser `Origin` header
 * - Verifies `X-Passgrant-Mandate` chain (WebAuthn ES256/EdDSA UV=1, Monotonic Attenuation, O(1) Kill Switch)
 * - Verifies `DPoP` sender-constrained proof (`htm`, `htu`, `iat`, `jti` replay, `bodyHash`)
 * - Checks scope & handles asynchronous Step-Up `HTTP 428` / atomic one-time `Approval-Proof` resume
 */
export async function verifyAgentRequest(
  c: AppContext,
  options: {
    requiredScope?: string;
    rawBody?: Uint8Array | null;
    alwaysStepUp?: boolean;
    buildStepUpSummary?: (ctx: {
      mandate: VerifiedMandateChain;
      agentName: string;
      method: string;
      path: string;
    }) => ActionSummary;
  } = {},
): Promise<AgentVerificationOutcome> {
  if (c.req.header("origin") !== undefined) {
    throw forbidden("agent API cannot be called from a browser origin", "AGENT_ORIGIN_REJECTED");
  }

  const mandateHeader = c.req.header("x-passgrant-mandate");
  const dpopHeader = c.req.header("dpop");
  if (!mandateHeader) {
    throw unauthorized("missing X-Passgrant-Mandate header", "MISSING_MANDATE");
  }
  if (!dpopHeader) {
    throw unauthorized("missing DPoP header", "MISSING_DPOP");
  }

  const nowSec = Math.floor(nowMs() / 1000);
  const url = new URL(c.req.url);
  const method = c.req.method.toUpperCase();
  const pathWithQuery = `${url.pathname}${url.search}`;
  const bodyHash = await computeBodyHash(options.rawBody ?? null);

  let verified: VerifiedMandateChain;
  try {
    const chain = decodeMandateChainHeader(mandateHeader);
    verified = await verifyMandateChain({
      chain,
      expectedRpId: c.env.WEBAUTHN_RP_ID,
      expectedOrigins: expectedAgentWebAuthnOrigins(c.env),
      credentialStore: createD1CredentialLookup(c.env),
      revocationStore: createD1RevocationLookup(c.env),
      now: nowSec,
      updateSignCount: false,
    });

    await verifyDpopProof({
      proof: dpopHeader,
      expectedMethod: method,
      expectedUrl: c.req.url,
      expectedBodyHash: bodyHash,
      publicJwk: verified.leafAgentPublicKey,
      agentJkt: verified.leafAgentJkt,
      jtiStore: createD1JtiStore(c.env),
      now: nowSec,
    });

    enforceMandateRequestConstraints(verified.constraints, {
      host: url.hostname,
      method,
      path: url.pathname,
    });
  } catch (err) {
    throw mapPassgrantError(err);
  }

  // Ensure the root mandate was registered on this server (and fetch agent_name + check account)
  const rootRow = await c.env.DB.prepare(
    `SELECT m.agent_name, m.revoked_at, a.status AS account_status
       FROM passgrant_mandates m
       JOIN accounts a ON a.id = m.account_id
      WHERE m.mandate_id = ?1 AND m.account_id = ?2`,
  )
    .bind(verified.rootMandateId, verified.subject)
    .first<{ agent_name: string; revoked_at: number | null; account_status: string }>();

  if (!rootRow || rootRow.account_status !== "active") {
    throw unauthorized("mandate is not active on this service", "UNKNOWN_MANDATE");
  }
  if (rootRow.revoked_at !== null) {
    throw unauthorized("Root Mandate has been revoked", "MANDATE_REVOKED");
  }

  // Touch last_used_at asynchronously (fast single update)
  await c.env.DB.prepare(`UPDATE passgrant_mandates SET last_used_at = ?1 WHERE mandate_id = ?2`)
    .bind(nowMs(), verified.rootMandateId)
    .run();

  const agentName = rootRow.agent_name;

  if (!options.requiredScope) {
    return {
      ok: true,
      auth: {
        mandate: verified,
        accountId: verified.subject,
        agentName,
        bodyHash,
      },
    };
  }

  const hasDirect = verified.scopes.includes(options.requiredScope);
  const hasStepUp = verified.stepUpScopes.includes(options.requiredScope);
  if (!hasDirect && !hasStepUp) {
    throw forbidden(
      `mandate does not grant scope '${options.requiredScope}'`,
      "INSUFFICIENT_SCOPE",
    );
  }

  const needsStepUp = options.alwaysStepUp || (!hasDirect && hasStepUp);
  if (!needsStepUp) {
    return {
      ok: true,
      auth: {
        mandate: verified,
        accountId: verified.subject,
        agentName,
        bodyHash,
      },
    };
  }

  // Step-Up WYSIWYS flow
  const summary: ActionSummary = options.buildStepUpSummary
    ? options.buildStepUpSummary({
        mandate: verified,
        agentName,
        method,
        path: pathWithQuery,
      })
    : {
        title: `${method} ${url.pathname}`,
        agentName,
        resource: url.pathname,
        risk: "high",
      };

  const approvalProof = c.req.header("approval-proof");
  const incomingIdk = c.req.header("idempotency-key")?.trim();

  if (approvalProof) {
    if (!incomingIdk) {
      throw badRequest(
        "Idempotency-Key header is required with Approval-Proof",
        "MISSING_IDEMPOTENCY_KEY",
      );
    }

    const actionDigest = await computeActionDigest({
      rpId: c.env.WEBAUTHN_RP_ID,
      method,
      path: pathWithQuery,
      bodyHash,
      summary,
      agentJkt: verified.leafAgentJkt,
      rootMandateId: verified.rootMandateId,
      idempotencyKey: incomingIdk,
    });
    const proofHash = await sha256Base64Url(approvalProof.trim());

    const consumed = await c.env.DB.prepare(
      `UPDATE passgrant_approval_proofs
          SET consumed_at = ?1
        WHERE proof_hash = ?2
          AND action_digest = ?3
          AND agent_jkt = ?4
          AND idempotency_key = ?5
          AND consumed_at IS NULL
          AND expires_at > ?1
       RETURNING approval_id`,
    )
      .bind(nowSec, proofHash, actionDigest, verified.leafAgentJkt, incomingIdk)
      .first<{ approval_id: string }>();

    if (!consumed) {
      throw forbidden(
        "Approval-Proof is invalid, expired, mismatched, or already consumed",
        "INVALID_OR_CONSUMED_APPROVAL_PROOF",
      );
    }

    // Clear stored proof plaintext from approval status record once consumed
    await c.env.DB.prepare(
      `UPDATE passgrant_approvals SET approval_proof = NULL WHERE approval_id = ?1`,
    )
      .bind(consumed.approval_id)
      .run();

    return {
      ok: true,
      auth: {
        mandate: verified,
        accountId: verified.subject,
        agentName,
        bodyHash,
        approvalId: consumed.approval_id,
      },
    };
  }

  // No Approval-Proof: issue HTTP 428 Precondition Required
  const idempotencyKey = incomingIdk && incomingIdk.length >= 8 ? incomingIdk : randomId("idk", 16);
  const actionDigest = await computeActionDigest({
    rpId: c.env.WEBAUTHN_RP_ID,
    method,
    path: pathWithQuery,
    bodyHash,
    summary,
    agentJkt: verified.leafAgentJkt,
    rootMandateId: verified.rootMandateId,
    idempotencyKey,
  });
  const verificationCode = await deriveVerificationCode(actionDigest);
  const approvalId = randomId("apr", 16);
  const expiresAt = nowSec + STEPUP_APPROVAL_TTL_SECONDS;

  await c.env.DB.prepare(
    `INSERT INTO passgrant_approvals
       (approval_id, root_mandate_id, mandate_id, account_id, rp_id, agent_jkt, agent_name,
        idempotency_key, action_digest, verification_code, method, path, body_hash, scope,
        summary_json, status, created_at, expires_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, 'pending', ?16, ?17)`,
  )
    .bind(
      approvalId,
      verified.rootMandateId,
      verified.leafMandateId,
      verified.subject,
      c.env.WEBAUTHN_RP_ID,
      verified.leafAgentJkt,
      agentName,
      idempotencyKey,
      actionDigest,
      verificationCode,
      method,
      pathWithQuery,
      bodyHash,
      options.requiredScope,
      JSON.stringify(summary),
      nowSec,
      expiresAt,
    )
    .run();

  const origin = c.env.APP_ORIGIN.replace(/\/+$/, "");
  const payload: ApprovalRequiredPayload = {
    error: "approval_required",
    approvalId,
    approvalUrl: `${origin}/?approve=${encodeURIComponent(approvalId)}`,
    verificationCode,
    actionDigest,
    summary,
    expiresAt,
    pollUrl: `${origin}/api/agent/approvals/${encodeURIComponent(approvalId)}/status`,
    retryAfterMs: STEPUP_RETRY_AFTER_MS,
    idempotencyKey,
  };

  const res = new Response(JSON.stringify(payload), {
    status: 428,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "idempotency-key": idempotencyKey,
      "retry-after": String(Math.max(1, Math.ceil(STEPUP_RETRY_AFTER_MS / 1000))),
    },
  });
  applySecurityHeaders(res.headers, "api");
  return { ok: false, response: res };
}

/**
 * Decides a pending Step-Up approval.
 * Approval strictly requires a WebAuthn assertion (UV=1) whose challenge === record.actionDigest.
 */
export async function decideStepUpApprovalD1(params: {
  env: Env;
  accountId: string;
  approvalId: string;
  decision: "approve" | "reject";
  assertion?: WebAuthnAssertionPayload;
  expectedOrigins: string[];
}): Promise<{
  approvalId: string;
  status: "approved" | "rejected";
  rootMandateId: string;
}> {
  const nowSec = Math.floor(nowMs() / 1000);
  const row = await params.env.DB.prepare(
    `SELECT approval_id, root_mandate_id, account_id, rp_id, agent_jkt,
            idempotency_key, action_digest, status, expires_at
       FROM passgrant_approvals
      WHERE approval_id = ?1 AND account_id = ?2`,
  )
    .bind(params.approvalId, params.accountId)
    .first<{
      approval_id: string;
      root_mandate_id: string;
      account_id: string;
      rp_id: string;
      agent_jkt: string;
      idempotency_key: string;
      action_digest: string;
      status: string;
      expires_at: number;
    }>();

  if (!row) {
    throw new ApiError(404, "APPROVAL_NOT_FOUND", "approval request not found");
  }
  if (row.rp_id !== params.env.WEBAUTHN_RP_ID) {
    throw forbidden("approval rpId mismatch", "RPID_MISMATCH");
  }
  if (row.status !== "pending") {
    throw new ApiError(409, "APPROVAL_ALREADY_DECIDED", `approval is already ${row.status}`);
  }
  if (row.expires_at <= nowSec) {
    await params.env.DB.prepare(
      `UPDATE passgrant_approvals SET status = 'expired' WHERE approval_id = ?1 AND status = 'pending'`,
    )
      .bind(row.approval_id)
      .run();
    throw new ApiError(410, "APPROVAL_EXPIRED", "approval request has expired");
  }

  let decidedCredId: string | null = null;
  if (params.decision === "approve" || params.assertion) {
    if (!params.assertion) {
      throw badRequest("WebAuthn assertion is required to approve", "ASSERTION_REQUIRED");
    }
    const credLookup = createD1CredentialLookup(params.env);
    const credential = await credLookup.getCredential(params.assertion.credentialId);
    if (!credential || credential.subject !== params.accountId) {
      throw unauthorized("passkey credential does not belong to this account", "UNKNOWN_CREDENTIAL");
    }
    try {
      const verified = await verifyPassgrantWebAuthnAssertion({
        assertion: params.assertion,
        credential,
        expectedChallenge: row.action_digest,
        expectedRpId: params.env.WEBAUTHN_RP_ID,
        expectedOrigins: params.expectedOrigins,
      });
      await credLookup.updateCredentialSignCount?.(
        credential.credentialId,
        verified.signCount,
        nowSec,
      );
      decidedCredId = credential.credentialId;
    } catch (err) {
      throw mapPassgrantError(err);
    }
  }

  if (params.decision === "reject") {
    const updated = await params.env.DB.prepare(
      `UPDATE passgrant_approvals
          SET status = 'rejected',
              decided_at = ?1,
              decided_credential_id = ?2,
              approval_proof = NULL
        WHERE approval_id = ?3 AND status = 'pending'`,
    )
      .bind(nowSec, decidedCredId, row.approval_id)
      .run();
    if ((updated.meta.changes ?? 0) !== 1) {
      throw new ApiError(409, "APPROVAL_ALREADY_DECIDED", "approval already decided");
    }
    return { approvalId: row.approval_id, status: "rejected", rootMandateId: row.root_mandate_id };
  }

  // Approve: generate single-use approvalProof and store SHA-256 hash in passgrant_approval_proofs
  const approvalProof = randomId("apf", 32);
  const proofHash = await sha256Base64Url(approvalProof);
  const proofExpiresAt = nowSec + STEPUP_PROOF_TTL_SECONDS;

  const res = await params.env.DB.prepare(
    `UPDATE passgrant_approvals
        SET status = 'approved',
            decided_at = ?1,
            decided_credential_id = ?2,
            approval_proof = ?3
      WHERE approval_id = ?4 AND status = 'pending'`,
  )
    .bind(nowSec, decidedCredId, approvalProof, row.approval_id)
    .run();

  if ((res.meta.changes ?? 0) !== 1) {
    throw new ApiError(409, "APPROVAL_ALREADY_DECIDED", "approval already decided");
  }

  await params.env.DB.prepare(
    `INSERT INTO passgrant_approval_proofs
       (proof_hash, approval_id, action_digest, agent_jkt, idempotency_key, expires_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
  )
    .bind(
      proofHash,
      row.approval_id,
      row.action_digest,
      row.agent_jkt,
      row.idempotency_key,
      proofExpiresAt,
    )
    .run();

  return { approvalId: row.approval_id, status: "approved", rootMandateId: row.root_mandate_id };
}

/**
 * O(1) Root Kill Switch: revokes rootMandateId and immediately invalidates
 * all offline-issued descendant Sub-Mandates and pending approvals.
 */
export async function revokeMandateO1(params: {
  env: Env;
  accountId: string;
  mandateId: string;
  reason?: string;
}): Promise<{ mandateId: string; revokedAt: number }> {
  const existing = await params.env.DB.prepare(
    `SELECT mandate_id, root_mandate_id FROM passgrant_mandates
      WHERE mandate_id = ?1 AND account_id = ?2`,
  )
    .bind(params.mandateId, params.accountId)
    .first<{ mandate_id: string; root_mandate_id: string }>();

  if (!existing) {
    throw new ApiError(404, "MANDATE_NOT_FOUND", "mandate not found");
  }

  const now = nowMs();
  const nowSec = Math.floor(now / 1000);
  await params.env.DB.batch([
    params.env.DB.prepare(
      `INSERT INTO passgrant_revocations (mandate_id, account_id, revoked_at, reason)
       VALUES (?1, ?2, ?3, ?4)
       ON CONFLICT(mandate_id) DO NOTHING`,
    ).bind(existing.mandate_id, params.accountId, nowSec, params.reason ?? "operator_revoked"),
    params.env.DB.prepare(
      `UPDATE passgrant_mandates SET revoked_at = COALESCE(revoked_at, ?1)
        WHERE mandate_id = ?2 AND account_id = ?3`,
    ).bind(now, existing.mandate_id, params.accountId),
    params.env.DB.prepare(
      `UPDATE passgrant_approvals
          SET status = 'rejected', decided_at = ?1, approval_proof = NULL
        WHERE root_mandate_id = ?2 AND account_id = ?3 AND status = 'pending'`,
    ).bind(nowSec, existing.root_mandate_id, params.accountId),
  ]);

  return { mandateId: existing.mandate_id, revokedAt: now };
}
