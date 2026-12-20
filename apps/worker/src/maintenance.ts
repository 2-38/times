/**
 * Periodic GC & cleanup job (runs via Cloudflare Cron Trigger).
 *
 * 1. Retries any R2 object deletions that failed during synchronous item/account deletion.
 * 2. Purges uncommitted orphan attachments (and their chunks) older than 1 hour from R2 + D1.
 * 3. Cleans expired challenges, device link requests, rate-limit windows, and abandoned pending accounts.
 */

import type { Env } from "./types.ts";
import { nowMs } from "./util.ts";

const ORPHAN_ATTACHMENT_GRACE_MS = 60 * 60 * 1000;
const PENDING_ACCOUNT_GRACE_MS = 60 * 60 * 1000;

export async function runMaintenance(env: Env): Promise<{
  retriedR2: number;
  orphansCleaned: number;
}> {
  const now = nowMs();
  let retriedR2 = 0;
  let orphansCleaned = 0;

  // 1. Retry pending R2 physical deletions
  const pendingDeletes = await env.DB.prepare(
    `SELECT object_key FROM pending_r2_deletes ORDER BY created_at ASC LIMIT 100`,
  ).all<{ object_key: string }>();

  for (const row of pendingDeletes.results ?? []) {
    try {
      await env.MEDIA.delete(row.object_key);
      await env.DB.prepare(`DELETE FROM pending_r2_deletes WHERE object_key = ?1`)
        .bind(row.object_key)
        .run();
      retriedR2++;
    } catch {
      await env.DB.prepare(
        `UPDATE pending_r2_deletes SET attempts = attempts + 1, last_attempt_at = ?1 WHERE object_key = ?2`,
      )
        .bind(now, row.object_key)
        .run();
    }
  }

  // 2. Purge uncommitted orphan attachments (both single-blob and chunked) older than 1 hour
  const orphanCutoff = now - ORPHAN_ATTACHMENT_GRACE_MS;
  const orphans = await env.DB.prepare(
    `SELECT id, account_id, object_key, cipher_bytes
       FROM attachments
      WHERE state = 'uploaded' AND created_at < ?1
      LIMIT 100`,
  )
    .bind(orphanCutoff)
    .all<{ id: string; account_id: string; object_key: string; cipher_bytes: number }>();

  for (const orphan of orphans.results ?? []) {
    const chunkRows = await env.DB.prepare(
      `SELECT object_key FROM attachment_chunks WHERE attachment_id = ?1`,
    )
      .bind(orphan.id)
      .all<{ object_key: string }>();

    const keys = [orphan.object_key, ...(chunkRows.results ?? []).map((r) => r.object_key)];
    for (const key of keys) {
      try {
        await env.MEDIA.delete(key);
      } catch {
        await env.DB.prepare(
          `INSERT INTO pending_r2_deletes (object_key, attempts, created_at, last_attempt_at)
           VALUES (?1, 1, ?2, ?2)
           ON CONFLICT(object_key) DO NOTHING`,
        )
          .bind(key, now)
          .run();
      }
    }

    await env.DB.batch([
      env.DB.prepare(`DELETE FROM attachments WHERE id = ?1 AND state = 'uploaded'`).bind(orphan.id),
      env.DB.prepare(
        `UPDATE storage_usage SET used_bytes = MAX(0, used_bytes - ?1) WHERE account_id = ?2`,
      ).bind(orphan.cipher_bytes, orphan.account_id),
      env.DB.prepare(
        `UPDATE global_usage SET used_bytes = MAX(0, used_bytes - ?1) WHERE id = 1`,
      ).bind(orphan.cipher_bytes),
    ]);
    orphansCleaned++;
  }

  // 3. Clean expired ephemeral records
  const nowSec = Math.floor(now / 1000);
  await env.DB.batch([
    env.DB.prepare(`DELETE FROM challenges WHERE expires_at < ?1`).bind(now),
    env.DB.prepare(`DELETE FROM device_link_requests WHERE expires_at < ?1`).bind(now),
    env.DB.prepare(`DELETE FROM rate_limits WHERE expires_at < ?1`).bind(now),
    env.DB.prepare(`DELETE FROM accounts WHERE status = 'pending' AND created_at < ?1`).bind(
      now - PENDING_ACCOUNT_GRACE_MS,
    ),
    env.DB.prepare(`DELETE FROM passgrant_delegation_requests WHERE expires_at < ?1`).bind(now),
    env.DB.prepare(`DELETE FROM passgrant_jti_replay WHERE expires_at < ?1`).bind(nowSec),
    env.DB.prepare(`DELETE FROM passgrant_approval_proofs WHERE expires_at < ?1`).bind(nowSec),
    env.DB.prepare(
      `UPDATE passgrant_approvals SET status = 'expired', approval_proof = NULL
        WHERE status = 'pending' AND expires_at < ?1`,
    ).bind(nowSec),
    env.DB.prepare(
      `DELETE FROM passgrant_approvals WHERE expires_at < ?1`,
    ).bind(nowSec - 7 * 24 * 60 * 60),
  ]);

  return { retriedR2, orphansCleaned };
}
