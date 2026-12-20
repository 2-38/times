/**
 * Zero-knowledge items & encrypted attachments routes.
 *
 * The server only handles opaque IDs, timestamps, byte counts, and AEAD ciphertexts.
 * Plaintext body text, search queries, filenames, and MIME types never enter this worker.
 */

import { Hono } from "hono";

import {
  DEFAULT_LIST_LIMIT,
  FORMAT_VERSION,
  KEY_BYTES,
  MAX_ATTACHMENT_CIPHER_BYTES,
  MAX_ATTACHMENTS_PER_ITEM,
  MAX_ITEM_BODY_CIPHER_BYTES,
  MAX_LIST_LIMIT,
  NONCE_BYTES,
  TAG_BYTES,
} from "../../../../packages/protocol/src/limits.ts";
import { isUuid } from "../../../../packages/protocol/src/encode.ts";
import type { AppBindings } from "../context.ts";
import { deleteR2OrQueue, enforceRateLimit, rateLimitScale, requireAuth } from "../context.ts";
import { badRequest, conflict, notFound, payloadTooLarge, unsupportedMediaType } from "../errors.ts";
import { assertSecretsConfigured, positiveIntEnv } from "../security.ts";
import {
  assertWriteRequestAllowed,
  requireActiveScope,
  touchSession,
} from "../auth/sessions.ts";
import {
  base64UrlToBytes,
  bytesToBase64Url,
  nowMs,
  readBoundedBytes,
  readJson,
  toArrayBuffer,
} from "../util.ts";

export const itemRoutes = new Hono<AppBindings>();

function attachmentObjectKey(accountId: string, attachmentId: string): string {
  return `acc/${accountId}/att/${attachmentId}`;
}

/** GET /api/v1/items — lists opaque encrypted items newest-first. */
itemRoutes.get("/items", async (c) => {
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  await touchSession(c.env, auth);

  const limitParam = Number(c.req.query("limit") ?? DEFAULT_LIST_LIMIT);
  const limit = Number.isInteger(limitParam)
    ? Math.max(1, Math.min(MAX_LIST_LIMIT, limitParam))
    : DEFAULT_LIST_LIMIT;

  const beforeParam = c.req.query("before");
  const before = beforeParam && /^\d+$/.test(beforeParam) ? Number(beforeParam) : null;

  const query = before !== null
    ? c.env.DB.prepare(
        `SELECT id, format_version, key_version, dek_nonce, wrapped_dek, body_nonce,
                body_ciphertext, cipher_bytes, created_at
           FROM items
          WHERE account_id = ?1 AND created_at < ?2
          ORDER BY created_at DESC, id DESC
          LIMIT ?3`,
      ).bind(auth.accountId, before, limit)
    : c.env.DB.prepare(
        `SELECT id, format_version, key_version, dek_nonce, wrapped_dek, body_nonce,
                body_ciphertext, cipher_bytes, created_at
           FROM items
          WHERE account_id = ?1
          ORDER BY created_at DESC, id DESC
          LIMIT ?2`,
      ).bind(auth.accountId, limit);

  const [itemsRes, usage] = await Promise.all([
    query.all<{
      id: string;
      format_version: number;
      key_version: number;
      dek_nonce: ArrayBuffer;
      wrapped_dek: ArrayBuffer;
      body_nonce: ArrayBuffer;
      body_ciphertext: ArrayBuffer;
      cipher_bytes: number;
      created_at: number;
    }>(),
    c.env.DB.prepare(
      `SELECT used_bytes, item_count, max_bytes, max_items FROM storage_usage WHERE account_id = ?1`,
    )
      .bind(auth.accountId)
      .first<{ used_bytes: number; item_count: number; max_bytes: number; max_items: number }>(),
  ]);

  const rows = itemsRes.results ?? [];
  return c.json({
    items: rows.map((row) => ({
      id: row.id,
      formatVersion: row.format_version,
      keyVersion: row.key_version,
      dekNonce: bytesToBase64Url(row.dek_nonce),
      wrappedDek: bytesToBase64Url(row.wrapped_dek),
      bodyNonce: bytesToBase64Url(row.body_nonce),
      bodyCiphertext: bytesToBase64Url(row.body_ciphertext),
      cipherBytes: row.cipher_bytes,
      createdAt: row.created_at,
    })),
    usage: usage
      ? {
          usedBytes: usage.used_bytes,
          itemCount: usage.item_count,
          maxBytes: usage.max_bytes,
          maxItems: usage.max_items,
        }
      : null,
  });
});

/** GET /api/v1/items/:id */
itemRoutes.get("/items/:id", async (c) => {
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  await touchSession(c.env, auth);

  const itemId = c.req.param("id");
  if (!isUuid(itemId)) throw badRequest("invalid item id");

  const row = await c.env.DB.prepare(
    `SELECT id, format_version, key_version, dek_nonce, wrapped_dek, body_nonce,
            body_ciphertext, cipher_bytes, created_at
       FROM items
      WHERE id = ?1 AND account_id = ?2`,
  )
    .bind(itemId, auth.accountId)
    .first<{
      id: string;
      format_version: number;
      key_version: number;
      dek_nonce: ArrayBuffer;
      wrapped_dek: ArrayBuffer;
      body_nonce: ArrayBuffer;
      body_ciphertext: ArrayBuffer;
      cipher_bytes: number;
      created_at: number;
    }>();

  if (!row) throw notFound("item not found");

  return c.json({
    item: {
      id: row.id,
      formatVersion: row.format_version,
      keyVersion: row.key_version,
      dekNonce: bytesToBase64Url(row.dek_nonce),
      wrappedDek: bytesToBase64Url(row.wrapped_dek),
      bodyNonce: bytesToBase64Url(row.body_nonce),
      bodyCiphertext: bytesToBase64Url(row.body_ciphertext),
      cipherBytes: row.cipher_bytes,
      createdAt: row.created_at,
    },
  });
});

/** PUT /api/v1/attachments/:id?itemId=<uuid> — uploads opaque ciphertext to private R2. */
itemRoutes.put("/attachments/:id", async (c) => {
  assertSecretsConfigured(c.env);
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  assertWriteRequestAllowed(c.req.raw, auth.via, c.env);
  await enforceRateLimit(c, {
    scope: "attachment:upload",
    limit: 120 * rateLimitScale(c.env),
    windowMs: 60 * 60 * 1000,
  });

  const contentType = c.req.header("content-type") ?? "";
  if (!contentType.toLowerCase().startsWith("application/octet-stream")) {
    throw unsupportedMediaType("attachment upload requires application/octet-stream");
  }

  const attachmentId = c.req.param("id");
  const itemId = c.req.query("itemId") ?? "";
  if (!isUuid(attachmentId) || !isUuid(itemId)) {
    throw badRequest("valid attachment id and itemId UUIDs are required");
  }

  const cipherBytes = await readBoundedBytes(c.req.raw, MAX_ATTACHMENT_CIPHER_BYTES);
  if (cipherBytes.byteLength < TAG_BYTES + 1) {
    throw badRequest("attachment ciphertext is too small");
  }

  const globalMaxBytes = positiveIntEnv(c.env.GLOBAL_MAX_BYTES);
  const [usage, globalRow] = await Promise.all([
    c.env.DB.prepare(
      `SELECT used_bytes, max_bytes FROM storage_usage WHERE account_id = ?1`,
    )
      .bind(auth.accountId)
      .first<{ used_bytes: number; max_bytes: number }>(),
    c.env.DB.prepare(`SELECT used_bytes FROM global_usage WHERE id = 1`).first<{
      used_bytes: number;
    }>(),
  ]);

  if (!usage) throw notFound("account storage usage not found");
  if (usage.used_bytes + cipherBytes.byteLength > usage.max_bytes) {
    throw payloadTooLarge("account storage quota exceeded", "QUOTA_EXCEEDED");
  }
  if ((globalRow?.used_bytes ?? 0) + cipherBytes.byteLength > globalMaxBytes) {
    throw payloadTooLarge("service storage quota exceeded", "GLOBAL_QUOTA_EXCEEDED");
  }

  const objectKey = attachmentObjectKey(auth.accountId, attachmentId);
  const now = nowMs();

  // Store strictly opaque bytes in private R2 — zero filename or original MIME metadata.
  await c.env.MEDIA.put(objectKey, cipherBytes, {
    httpMetadata: { contentType: "application/octet-stream" },
  });

  try {
    await c.env.DB.batch([
      c.env.DB.prepare(
        `INSERT INTO attachments (id, item_id, account_id, object_key, cipher_bytes, state, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 'uploaded', ?6)`,
      ).bind(attachmentId, itemId, auth.accountId, objectKey, cipherBytes.byteLength, now),
      c.env.DB.prepare(
        `UPDATE storage_usage SET used_bytes = used_bytes + ?1 WHERE account_id = ?2`,
      ).bind(cipherBytes.byteLength, auth.accountId),
      c.env.DB.prepare(
        `UPDATE global_usage SET used_bytes = used_bytes + ?1 WHERE id = 1`,
      ).bind(cipherBytes.byteLength),
    ]);
  } catch {
    await deleteR2OrQueue(c.env, [objectKey]);
    throw conflict("attachment id already exists");
  }

  return c.json({ ok: true, id: attachmentId, cipherBytes: cipherBytes.byteLength }, 201);
});

/** GET /api/v1/attachments/:id — streams opaque ciphertext to authenticated owner only. */
itemRoutes.get("/attachments/:id", async (c) => {
  const auth = await requireAuth(c);
  requireActiveScope(auth);

  const attachmentId = c.req.param("id");
  if (!isUuid(attachmentId)) throw badRequest("invalid attachment id");

  const row = await c.env.DB.prepare(
    `SELECT object_key FROM attachments WHERE id = ?1 AND account_id = ?2`,
  )
    .bind(attachmentId, auth.accountId)
    .first<{ object_key: string }>();

  if (!row) throw notFound("attachment not found");

  const obj = await c.env.MEDIA.get(row.object_key);
  if (!obj) throw notFound("attachment data not found");

  return new Response(obj.body, {
    status: 200,
    headers: {
      "content-type": "application/octet-stream",
      "content-length": String(obj.size),
    },
  });
});

/** POST /api/v1/items — stores a new opaque encrypted item and commits its attachments. */
itemRoutes.post("/items", async (c) => {
  assertSecretsConfigured(c.env);
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  assertWriteRequestAllowed(c.req.raw, auth.via, c.env);
  await enforceRateLimit(c, {
    scope: "item:create",
    limit: 300 * rateLimitScale(c.env),
    windowMs: 60 * 60 * 1000,
  });

  const body = await readJson<Record<string, unknown>>(
    c.req.raw,
    Math.ceil((MAX_ITEM_BODY_CIPHER_BYTES * 4) / 3) + 16_384,
  );

  const id = body["id"];
  if (typeof id !== "string" || !isUuid(id)) {
    throw badRequest("valid UUID id is required");
  }

  const formatVersion = body["formatVersion"] ?? FORMAT_VERSION;
  const keyVersion = body["keyVersion"] ?? 1;
  if (formatVersion !== FORMAT_VERSION) throw badRequest("unsupported formatVersion");
  if (typeof keyVersion !== "number" || !Number.isInteger(keyVersion) || keyVersion < 1) {
    throw badRequest("invalid keyVersion");
  }

  const dekNonce = base64UrlToBytes(body["dekNonce"], "dekNonce", NONCE_BYTES);
  const wrappedDek = base64UrlToBytes(body["wrappedDek"], "wrappedDek", KEY_BYTES + TAG_BYTES);
  const bodyNonce = base64UrlToBytes(body["bodyNonce"], "bodyNonce", NONCE_BYTES);
  const bodyCiphertext = base64UrlToBytes(body["bodyCiphertext"], "bodyCiphertext");

  if (bodyCiphertext.byteLength < TAG_BYTES + 1) {
    throw badRequest("bodyCiphertext is too short");
  }
  if (bodyCiphertext.byteLength > MAX_ITEM_BODY_CIPHER_BYTES) {
    throw payloadTooLarge("bodyCiphertext exceeds limit");
  }

  const rawAttachmentIds = body["attachmentIds"] ?? [];
  if (!Array.isArray(rawAttachmentIds) || rawAttachmentIds.length > MAX_ATTACHMENTS_PER_ITEM) {
    throw badRequest("invalid attachmentIds");
  }
  const attachmentIds: string[] = [];
  for (const attId of rawAttachmentIds) {
    if (typeof attId !== "string" || !isUuid(attId)) {
      throw badRequest("attachmentIds must contain UUIDs");
    }
    attachmentIds.push(attId);
  }
  const uniqueAttachmentIds = Array.from(new Set(attachmentIds));

  // Verify all referenced attachments exist for this (account, itemId)
  if (uniqueAttachmentIds.length > 0) {
    const placeholders = uniqueAttachmentIds.map((_, i) => `?${i + 3}`).join(",");
    const attRows = await c.env.DB.prepare(
      `SELECT id FROM attachments
        WHERE account_id = ?1 AND item_id = ?2 AND state = 'uploaded' AND id IN (${placeholders})`,
    )
      .bind(auth.accountId, id, ...uniqueAttachmentIds)
      .all<{ id: string }>();

    if ((attRows.results?.length ?? 0) !== uniqueAttachmentIds.length) {
      throw badRequest("one or more attachments were not uploaded for this item");
    }
  }

  const globalMaxBytes = positiveIntEnv(c.env.GLOBAL_MAX_BYTES);
  const [usage, globalRow] = await Promise.all([
    c.env.DB.prepare(
      `SELECT used_bytes, item_count, max_bytes, max_items FROM storage_usage WHERE account_id = ?1`,
    )
      .bind(auth.accountId)
      .first<{ used_bytes: number; item_count: number; max_bytes: number; max_items: number }>(),
    c.env.DB.prepare(`SELECT used_bytes FROM global_usage WHERE id = 1`).first<{
      used_bytes: number;
    }>(),
  ]);

  if (!usage) throw notFound("account storage usage not found");
  if (usage.item_count + 1 > usage.max_items) {
    throw payloadTooLarge("account item limit exceeded", "QUOTA_EXCEEDED");
  }
  if (usage.used_bytes + bodyCiphertext.byteLength > usage.max_bytes) {
    throw payloadTooLarge("account storage quota exceeded", "QUOTA_EXCEEDED");
  }
  if ((globalRow?.used_bytes ?? 0) + bodyCiphertext.byteLength > globalMaxBytes) {
    throw payloadTooLarge("service storage quota exceeded", "GLOBAL_QUOTA_EXCEEDED");
  }

  const now = nowMs();
  const statements: D1PreparedStatement[] = [
    c.env.DB.prepare(
      `INSERT INTO items
         (id, account_id, format_version, key_version, dek_nonce, wrapped_dek,
          body_nonce, body_ciphertext, cipher_bytes, created_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)`,
    ).bind(
      id,
      auth.accountId,
      formatVersion,
      keyVersion,
      toArrayBuffer(dekNonce),
      toArrayBuffer(wrappedDek),
      toArrayBuffer(bodyNonce),
      toArrayBuffer(bodyCiphertext),
      bodyCiphertext.byteLength,
      now,
    ),
    c.env.DB.prepare(
      `UPDATE storage_usage
          SET used_bytes = used_bytes + ?1,
              item_count = item_count + 1
        WHERE account_id = ?2`,
    ).bind(bodyCiphertext.byteLength, auth.accountId),
    c.env.DB.prepare(`UPDATE global_usage SET used_bytes = used_bytes + ?1 WHERE id = 1`).bind(
      bodyCiphertext.byteLength,
    ),
  ];

  for (const attId of uniqueAttachmentIds) {
    statements.push(
      c.env.DB.prepare(
        `UPDATE attachments SET state = 'committed'
          WHERE id = ?1 AND account_id = ?2 AND item_id = ?3`,
      ).bind(attId, auth.accountId, id),
    );
  }

  try {
    await c.env.DB.batch(statements);
  } catch {
    throw conflict("item id already exists");
  }

  return c.json(
    {
      ok: true,
      item: {
        id,
        formatVersion,
        keyVersion,
        dekNonce: bytesToBase64Url(dekNonce),
        wrappedDek: bytesToBase64Url(wrappedDek),
        bodyNonce: bytesToBase64Url(bodyNonce),
        bodyCiphertext: bytesToBase64Url(bodyCiphertext),
        cipherBytes: bodyCiphertext.byteLength,
        createdAt: now,
      },
    },
    201,
  );
});

/** DELETE /api/v1/items/:id — immediate physical deletion in D1 + R2 (with GC retry on failure). */
itemRoutes.delete("/items/:id", async (c) => {
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  assertWriteRequestAllowed(c.req.raw, auth.via, c.env);

  const itemId = c.req.param("id");
  if (!isUuid(itemId)) throw badRequest("invalid item id");

  const item = await c.env.DB.prepare(
    `SELECT cipher_bytes FROM items WHERE id = ?1 AND account_id = ?2`,
  )
    .bind(itemId, auth.accountId)
    .first<{ cipher_bytes: number }>();

  if (!item) throw notFound("item not found");

  const attachments = await c.env.DB.prepare(
    `SELECT object_key, cipher_bytes FROM attachments WHERE item_id = ?1 AND account_id = ?2`,
  )
    .bind(itemId, auth.accountId)
    .all<{ object_key: string; cipher_bytes: number }>();

  const attRows = attachments.results ?? [];
  const totalBytes =
    item.cipher_bytes + attRows.reduce((sum, r) => sum + r.cipher_bytes, 0);

  await c.env.DB.batch([
    c.env.DB.prepare(`DELETE FROM attachments WHERE item_id = ?1 AND account_id = ?2`).bind(
      itemId,
      auth.accountId,
    ),
    c.env.DB.prepare(`DELETE FROM items WHERE id = ?1 AND account_id = ?2`).bind(
      itemId,
      auth.accountId,
    ),
    c.env.DB.prepare(
      `UPDATE storage_usage
          SET used_bytes = MAX(0, used_bytes - ?1),
              item_count = MAX(0, item_count - 1)
        WHERE account_id = ?2`,
    ).bind(totalBytes, auth.accountId),
    c.env.DB.prepare(
      `UPDATE global_usage SET used_bytes = MAX(0, used_bytes - ?1) WHERE id = 1`,
    ).bind(totalBytes),
  ]);

  await deleteR2OrQueue(
    c.env,
    attRows.map((r) => r.object_key),
  );

  return c.json({ ok: true, deletedId: itemId });
});
