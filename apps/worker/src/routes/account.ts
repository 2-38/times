/**
 * Account deletion route — immediate physical deletion of all D1 rows and R2 ciphertexts
 * (both single-blob and chunked attachments).
 */

import { Hono } from "hono";

import type { AppBindings } from "../context.ts";
import { deleteR2OrQueue, requireAuth } from "../context.ts";
import {
  assertWriteRequestAllowed,
  clearSessionCookie,
  requireActiveScope,
  requireStepUp,
} from "../auth/sessions.ts";

export const accountRoutes = new Hono<AppBindings>();

/** DELETE /api/v1/account */
accountRoutes.delete("/account", async (c) => {
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  assertWriteRequestAllowed(c.req.raw, auth.via, c.env);
  requireStepUp(auth);

  const [usage, attachments, chunks] = await Promise.all([
    c.env.DB.prepare(`SELECT used_bytes FROM storage_usage WHERE account_id = ?1`)
      .bind(auth.accountId)
      .first<{ used_bytes: number }>(),
    c.env.DB.prepare(`SELECT object_key FROM attachments WHERE account_id = ?1`)
      .bind(auth.accountId)
      .all<{ object_key: string }>(),
    c.env.DB.prepare(`SELECT object_key FROM attachment_chunks WHERE account_id = ?1`)
      .bind(auth.accountId)
      .all<{ object_key: string }>(),
  ]);

  const releasedBytes = usage?.used_bytes ?? 0;
  const objectKeys = [
    ...(attachments.results ?? []).map((r) => r.object_key),
    ...(chunks.results ?? []).map((r) => r.object_key),
  ];

  await c.env.DB.batch([
    c.env.DB.prepare(
      `DELETE FROM passgrant_approval_proofs
        WHERE approval_id IN (SELECT approval_id FROM passgrant_approvals WHERE account_id = ?1)`,
    ).bind(auth.accountId),
    c.env.DB.prepare(`DELETE FROM accounts WHERE id = ?1`).bind(auth.accountId),
    c.env.DB.prepare(
      `UPDATE global_usage SET used_bytes = MAX(0, used_bytes - ?1) WHERE id = 1`,
    ).bind(releasedBytes),
  ]);

  await deleteR2OrQueue(c.env, objectKeys);

  if (auth.via === "cookie") {
    c.header("set-cookie", clearSessionCookie(c.env));
  }
  return c.json({ ok: true });
});
