/**
 * Zero-knowledge items & encrypted attachments routes + shared storage helpers.
 *
 * - Supports single-blob encrypted uploads (<= 4 MiB + tag) and 4 MiB chunked
 *   encrypted uploads up to 100 MiB (25 chunks) so large images/files never hit
 *   Cloudflare Workers' single-request body limit.
 * - The server only handles opaque IDs, timestamps, byte counts, and AEAD ciphertexts.
 *   Plaintext body text, search queries, filenames, and MIME types never enter this worker.
 */

import { Hono } from "hono";

import {
  ATTACHMENT_CHUNK_CIPHER_BYTES,
  DEFAULT_LIST_LIMIT,
  FORMAT_VERSION,
  KEY_BYTES,
  MAX_ATTACHMENTS_PER_ITEM,
  MAX_ATTACHMENT_CHUNKS,
  MAX_ITEM_BODY_CIPHER_BYTES,
  MAX_LIST_LIMIT,
  MAX_SINGLE_ATTACHMENT_CIPHER_BYTES,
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
import type { Env } from "../types.ts";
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

function attachmentChunkObjectKey(
  accountId: string,
  attachmentId: string,
  chunkIndex: number,
): string {
  return `acc/${accountId}/att/${attachmentId}/c/${chunkIndex}`;
}

export async function listAccountItems(
  env: Env,
  accountId: string,
  options: { limit?: number; before?: number | null },
) {
  const limit =
    options.limit !== undefined && Number.isInteger(options.limit)
      ? Math.max(1, Math.min(MAX_LIST_LIMIT, options.limit))
      : DEFAULT_LIST_LIMIT;
  const before = options.before ?? null;

  const query =
    before !== null
      ? env.DB.prepare(
          `SELECT id, format_version, key_version, dek_nonce, wrapped_dek, body_nonce,
                  body_ciphertext, cipher_bytes, created_at
             FROM items
            WHERE account_id = ?1 AND created_at < ?2
            ORDER BY created_at DESC, id DESC
            LIMIT ?3`,
        ).bind(accountId, before, limit)
      : env.DB.prepare(
          `SELECT id, format_version, key_version, dek_nonce, wrapped_dek, body_nonce,
                  body_ciphertext, cipher_bytes, created_at
             FROM items
            WHERE account_id = ?1
            ORDER BY created_at DESC, id DESC
            LIMIT ?2`,
        ).bind(accountId, limit);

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
    env.DB.prepare(
      `SELECT used_bytes, item_count, max_bytes, max_items FROM storage_usage WHERE account_id = ?1`,
    )
      .bind(accountId)
      .first<{ used_bytes: number; item_count: number; max_bytes: number; max_items: number }>(),
  ]);

  const rows = itemsRes.results ?? [];
  return {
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
  };
}

export async function getAccountItem(env: Env, accountId: string, itemId: string) {
  if (!isUuid(itemId)) throw badRequest("invalid item id");

  const row = await env.DB.prepare(
    `SELECT id, format_version, key_version, dek_nonce, wrapped_dek, body_nonce,
            body_ciphertext, cipher_bytes, created_at
       FROM items
      WHERE id = ?1 AND account_id = ?2`,
  )
    .bind(itemId, accountId)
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

  return {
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
  };
}

export async function uploadSingleAttachment(
  env: Env,
  accountId: string,
  params: { attachmentId: string; itemId: string; cipherBytes: Uint8Array },
) {
  const { attachmentId, itemId, cipherBytes } = params;
  if (!isUuid(attachmentId) || !isUuid(itemId)) {
    throw badRequest("valid attachment id and itemId UUIDs are required");
  }
  if (cipherBytes.byteLength < TAG_BYTES + 1) {
    throw badRequest("attachment ciphertext is too small");
  }
  if (cipherBytes.byteLength > MAX_SINGLE_ATTACHMENT_CIPHER_BYTES) {
    throw payloadTooLarge(`body exceeds ${MAX_SINGLE_ATTACHMENT_CIPHER_BYTES} bytes`);
  }

  const globalMaxBytes = positiveIntEnv(env.GLOBAL_MAX_BYTES);
  const [usage, globalRow] = await Promise.all([
    env.DB.prepare(`SELECT used_bytes, max_bytes FROM storage_usage WHERE account_id = ?1`)
      .bind(accountId)
      .first<{ used_bytes: number; max_bytes: number }>(),
    env.DB.prepare(`SELECT used_bytes FROM global_usage WHERE id = 1`).first<{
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

  const objectKey = attachmentObjectKey(accountId, attachmentId);
  const now = nowMs();

  await env.MEDIA.put(objectKey, cipherBytes, {
    httpMetadata: { contentType: "application/octet-stream" },
  });

  try {
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO attachments (id, item_id, account_id, object_key, cipher_bytes, chunk_count, state, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 1, 'uploaded', ?6)`,
      ).bind(attachmentId, itemId, accountId, objectKey, cipherBytes.byteLength, now),
      env.DB.prepare(
        `UPDATE storage_usage SET used_bytes = used_bytes + ?1 WHERE account_id = ?2`,
      ).bind(cipherBytes.byteLength, accountId),
      env.DB.prepare(`UPDATE global_usage SET used_bytes = used_bytes + ?1 WHERE id = 1`).bind(
        cipherBytes.byteLength,
      ),
    ]);
  } catch {
    await deleteR2OrQueue(env, [objectKey]);
    throw conflict("attachment id already exists");
  }

  return { ok: true, id: attachmentId, cipherBytes: cipherBytes.byteLength };
}

export async function uploadChunkedAttachment(
  env: Env,
  accountId: string,
  params: {
    attachmentId: string;
    itemId: string;
    chunkIndex: number;
    chunkCount: number;
    cipherBytes: Uint8Array;
  },
) {
  const { attachmentId, itemId, chunkIndex, chunkCount, cipherBytes } = params;
  if (!isUuid(attachmentId) || !isUuid(itemId)) {
    throw badRequest("valid attachment id and itemId UUIDs are required");
  }
  if (
    !Number.isInteger(chunkCount) ||
    chunkCount < 1 ||
    chunkCount > MAX_ATTACHMENT_CHUNKS ||
    !Number.isInteger(chunkIndex) ||
    chunkIndex < 0 ||
    chunkIndex >= chunkCount
  ) {
    throw badRequest("chunk index or chunkCount out of allowed range");
  }
  if (cipherBytes.byteLength < TAG_BYTES + 1) {
    throw badRequest("chunk ciphertext is too small");
  }
  if (cipherBytes.byteLength > ATTACHMENT_CHUNK_CIPHER_BYTES) {
    throw payloadTooLarge(`body exceeds ${ATTACHMENT_CHUNK_CIPHER_BYTES} bytes`);
  }

  const globalMaxBytes = positiveIntEnv(env.GLOBAL_MAX_BYTES);
  const [usage, globalRow, existingAtt] = await Promise.all([
    env.DB.prepare(`SELECT used_bytes, max_bytes FROM storage_usage WHERE account_id = ?1`)
      .bind(accountId)
      .first<{ used_bytes: number; max_bytes: number }>(),
    env.DB.prepare(`SELECT used_bytes FROM global_usage WHERE id = 1`).first<{
      used_bytes: number;
    }>(),
    env.DB.prepare(`SELECT item_id, account_id, chunk_count, state FROM attachments WHERE id = ?1`)
      .bind(attachmentId)
      .first<{ item_id: string; account_id: string; chunk_count: number; state: string }>(),
  ]);

  if (!usage) throw notFound("account storage usage not found");
  if (usage.used_bytes + cipherBytes.byteLength > usage.max_bytes) {
    throw payloadTooLarge("account storage quota exceeded", "QUOTA_EXCEEDED");
  }
  if ((globalRow?.used_bytes ?? 0) + cipherBytes.byteLength > globalMaxBytes) {
    throw payloadTooLarge("service storage quota exceeded", "GLOBAL_QUOTA_EXCEEDED");
  }

  if (existingAtt) {
    if (
      existingAtt.account_id !== accountId ||
      existingAtt.item_id !== itemId ||
      existingAtt.state !== "uploaded" ||
      existingAtt.chunk_count !== chunkCount
    ) {
      throw conflict("attachment metadata conflict");
    }
  }

  const chunkKey = attachmentChunkObjectKey(accountId, attachmentId, chunkIndex);
  const parentObjectKey = attachmentObjectKey(accountId, attachmentId);
  const now = nowMs();

  await env.MEDIA.put(chunkKey, cipherBytes, {
    httpMetadata: { contentType: "application/octet-stream" },
  });

  try {
    const statements: D1PreparedStatement[] = [];
    if (!existingAtt) {
      statements.push(
        env.DB.prepare(
          `INSERT INTO attachments (id, item_id, account_id, object_key, cipher_bytes, chunk_count, state, created_at)
           VALUES (?1, ?2, ?3, ?4, 0, ?5, 'uploaded', ?6)
           ON CONFLICT(id) DO NOTHING`,
        ).bind(attachmentId, itemId, accountId, parentObjectKey, chunkCount, now),
      );
    }
    statements.push(
      env.DB.prepare(
        `INSERT INTO attachment_chunks (attachment_id, chunk_index, account_id, object_key, cipher_bytes, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
      ).bind(attachmentId, chunkIndex, accountId, chunkKey, cipherBytes.byteLength, now),
      env.DB.prepare(
        `UPDATE attachments SET cipher_bytes = cipher_bytes + ?1 WHERE id = ?2 AND account_id = ?3`,
      ).bind(cipherBytes.byteLength, attachmentId, accountId),
      env.DB.prepare(
        `UPDATE storage_usage SET used_bytes = used_bytes + ?1 WHERE account_id = ?2`,
      ).bind(cipherBytes.byteLength, accountId),
      env.DB.prepare(`UPDATE global_usage SET used_bytes = used_bytes + ?1 WHERE id = 1`).bind(
        cipherBytes.byteLength,
      ),
    );
    await env.DB.batch(statements);
  } catch {
    await deleteR2OrQueue(env, [chunkKey]);
    throw conflict("chunk already uploaded");
  }

  return { ok: true, id: attachmentId, chunkIndex, cipherBytes: cipherBytes.byteLength };
}

export async function downloadSingleAttachment(
  env: Env,
  accountId: string,
  attachmentId: string,
): Promise<Response> {
  if (!isUuid(attachmentId)) throw badRequest("invalid attachment id");

  const row = await env.DB.prepare(
    `SELECT object_key FROM attachments WHERE id = ?1 AND account_id = ?2`,
  )
    .bind(attachmentId, accountId)
    .first<{ object_key: string }>();

  if (!row) throw notFound("attachment not found");

  const obj = await env.MEDIA.get(row.object_key);
  if (!obj) throw notFound("attachment data not found");

  return new Response(obj.body, {
    status: 200,
    headers: {
      "content-type": "application/octet-stream",
      "content-length": String(obj.size),
    },
  });
}

export async function downloadChunkedAttachment(
  env: Env,
  accountId: string,
  attachmentId: string,
  indexRaw: string,
): Promise<Response> {
  if (!isUuid(attachmentId) || !/^\d+$/.test(indexRaw)) {
    throw badRequest("invalid attachment id or chunk index");
  }
  const chunkIndex = Number(indexRaw);

  const row = await env.DB.prepare(
    `SELECT object_key FROM attachment_chunks
      WHERE attachment_id = ?1 AND chunk_index = ?2 AND account_id = ?3`,
  )
    .bind(attachmentId, chunkIndex, accountId)
    .first<{ object_key: string }>();

  if (!row) throw notFound("attachment chunk not found");

  const obj = await env.MEDIA.get(row.object_key);
  if (!obj) throw notFound("attachment chunk data not found");

  return new Response(obj.body, {
    status: 200,
    headers: {
      "content-type": "application/octet-stream",
      "content-length": String(obj.size),
    },
  });
}

export async function createAccountItem(
  env: Env,
  accountId: string,
  body: Record<string, unknown>,
) {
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

  if (uniqueAttachmentIds.length > 0) {
    const placeholders = uniqueAttachmentIds.map((_, i) => `?${i + 3}`).join(",");
    const attRows = await env.DB.prepare(
      `SELECT a.id, a.chunk_count,
              (SELECT COUNT(*) FROM attachment_chunks ac WHERE ac.attachment_id = a.id) AS uploaded_chunks
         FROM attachments a
        WHERE a.account_id = ?1 AND a.item_id = ?2 AND a.state = 'uploaded' AND a.id IN (${placeholders})`,
    )
      .bind(accountId, id, ...uniqueAttachmentIds)
      .all<{ id: string; chunk_count: number; uploaded_chunks: number }>();

    const results = attRows.results ?? [];
    if (results.length !== uniqueAttachmentIds.length) {
      throw badRequest("one or more attachments were not uploaded for this item");
    }
    for (const row of results) {
      if (row.chunk_count > 1 && row.uploaded_chunks !== row.chunk_count) {
        throw badRequest("attachment upload incomplete: missing chunks");
      }
    }
  }

  const globalMaxBytes = positiveIntEnv(env.GLOBAL_MAX_BYTES);
  const [usage, globalRow] = await Promise.all([
    env.DB.prepare(
      `SELECT used_bytes, item_count, max_bytes, max_items FROM storage_usage WHERE account_id = ?1`,
    )
      .bind(accountId)
      .first<{ used_bytes: number; item_count: number; max_bytes: number; max_items: number }>(),
    env.DB.prepare(`SELECT used_bytes FROM global_usage WHERE id = 1`).first<{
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
    env.DB.prepare(
      `INSERT INTO items
         (id, account_id, format_version, key_version, dek_nonce, wrapped_dek,
          body_nonce, body_ciphertext, cipher_bytes, created_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)`,
    ).bind(
      id,
      accountId,
      formatVersion,
      keyVersion,
      toArrayBuffer(dekNonce),
      toArrayBuffer(wrappedDek),
      toArrayBuffer(bodyNonce),
      toArrayBuffer(bodyCiphertext),
      bodyCiphertext.byteLength,
      now,
    ),
    env.DB.prepare(
      `UPDATE storage_usage
          SET used_bytes = used_bytes + ?1,
              item_count = item_count + 1
        WHERE account_id = ?2`,
    ).bind(bodyCiphertext.byteLength, accountId),
    env.DB.prepare(`UPDATE global_usage SET used_bytes = used_bytes + ?1 WHERE id = 1`).bind(
      bodyCiphertext.byteLength,
    ),
  ];

  for (const attId of uniqueAttachmentIds) {
    statements.push(
      env.DB.prepare(
        `UPDATE attachments SET state = 'committed'
          WHERE id = ?1 AND account_id = ?2 AND item_id = ?3`,
      ).bind(attId, accountId, id),
    );
  }

  try {
    await env.DB.batch(statements);
  } catch {
    throw conflict("item id already exists");
  }

  return {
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
  };
}

export async function deleteAccountItem(env: Env, accountId: string, itemId: string) {
  if (!isUuid(itemId)) throw badRequest("invalid item id");

  const item = await env.DB.prepare(
    `SELECT cipher_bytes FROM items WHERE id = ?1 AND account_id = ?2`,
  )
    .bind(itemId, accountId)
    .first<{ cipher_bytes: number }>();

  if (!item) throw notFound("item not found");

  const [attachments, chunks] = await Promise.all([
    env.DB.prepare(
      `SELECT id, object_key, cipher_bytes FROM attachments WHERE item_id = ?1 AND account_id = ?2`,
    )
      .bind(itemId, accountId)
      .all<{ id: string; object_key: string; cipher_bytes: number }>(),
    env.DB.prepare(
      `SELECT ac.object_key
         FROM attachment_chunks ac
         JOIN attachments a ON a.id = ac.attachment_id
        WHERE a.item_id = ?1 AND a.account_id = ?2`,
    )
      .bind(itemId, accountId)
      .all<{ object_key: string }>(),
  ]);

  const attRows = attachments.results ?? [];
  const chunkRows = chunks.results ?? [];
  const totalBytes = item.cipher_bytes + attRows.reduce((sum, r) => sum + r.cipher_bytes, 0);

  await env.DB.batch([
    env.DB.prepare(`DELETE FROM attachments WHERE item_id = ?1 AND account_id = ?2`).bind(
      itemId,
      accountId,
    ),
    env.DB.prepare(`DELETE FROM items WHERE id = ?1 AND account_id = ?2`).bind(itemId, accountId),
    env.DB.prepare(
      `UPDATE storage_usage
          SET used_bytes = MAX(0, used_bytes - ?1),
              item_count = MAX(0, item_count - 1)
        WHERE account_id = ?2`,
    ).bind(totalBytes, accountId),
    env.DB.prepare(
      `UPDATE global_usage SET used_bytes = MAX(0, used_bytes - ?1) WHERE id = 1`,
    ).bind(totalBytes),
  ]);

  const r2Keys = [...attRows.map((r) => r.object_key), ...chunkRows.map((r) => r.object_key)];
  await deleteR2OrQueue(env, r2Keys);

  return { ok: true, deletedId: itemId };
}

/** GET /api/v1/items — lists opaque encrypted items newest-first. */
itemRoutes.get("/items", async (c) => {
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  await touchSession(c.env, auth);

  const limitParam = Number(c.req.query("limit") ?? DEFAULT_LIST_LIMIT);
  const beforeParam = c.req.query("before");
  const before = beforeParam && /^\d+$/.test(beforeParam) ? Number(beforeParam) : null;

  return c.json(await listAccountItems(c.env, auth.accountId, { limit: limitParam, before }));
});

/** GET /api/v1/items/:id */
itemRoutes.get("/items/:id", async (c) => {
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  await touchSession(c.env, auth);

  return c.json(await getAccountItem(c.env, auth.accountId, c.req.param("id")));
});

/** PUT /api/v1/attachments/:id?itemId=<uuid> — uploads single-blob opaque ciphertext (<= 4 MiB). */
itemRoutes.put("/attachments/:id", async (c) => {
  assertSecretsConfigured(c.env);
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  assertWriteRequestAllowed(c.req.raw, auth.via, c.env);
  await enforceRateLimit(c, {
    scope: "attachment:upload",
    limit: 600 * rateLimitScale(c.env),
    windowMs: 60 * 60 * 1000,
  });

  const contentType = c.req.header("content-type") ?? "";
  if (!contentType.toLowerCase().startsWith("application/octet-stream")) {
    throw unsupportedMediaType("attachment upload requires application/octet-stream");
  }

  const cipherBytes = await readBoundedBytes(c.req.raw, MAX_SINGLE_ATTACHMENT_CIPHER_BYTES);
  const result = await uploadSingleAttachment(c.env, auth.accountId, {
    attachmentId: c.req.param("id"),
    itemId: c.req.query("itemId") ?? "",
    cipherBytes,
  });
  return c.json(result, 201);
});

/**
 * PUT /api/v1/attachments/:id/chunks/:index?itemId=<uuid>&chunkCount=<N>
 * Uploads one encrypted 4 MiB chunk (for attachments up to 100 MiB).
 */
itemRoutes.put("/attachments/:id/chunks/:index", async (c) => {
  assertSecretsConfigured(c.env);
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  assertWriteRequestAllowed(c.req.raw, auth.via, c.env);
  await enforceRateLimit(c, {
    scope: "attachment:chunk",
    limit: 2000 * rateLimitScale(c.env),
    windowMs: 60 * 60 * 1000,
  });

  const contentType = c.req.header("content-type") ?? "";
  if (!contentType.toLowerCase().startsWith("application/octet-stream")) {
    throw unsupportedMediaType("chunk upload requires application/octet-stream");
  }

  const indexRaw = c.req.param("index");
  const chunkCountRaw = c.req.query("chunkCount") ?? "";
  if (!/^\d+$/.test(indexRaw) || !/^\d+$/.test(chunkCountRaw)) {
    throw badRequest("valid chunk index and chunkCount are required");
  }

  const cipherBytes = await readBoundedBytes(c.req.raw, ATTACHMENT_CHUNK_CIPHER_BYTES);
  const result = await uploadChunkedAttachment(c.env, auth.accountId, {
    attachmentId: c.req.param("id"),
    itemId: c.req.query("itemId") ?? "",
    chunkIndex: Number(indexRaw),
    chunkCount: Number(chunkCountRaw),
    cipherBytes,
  });
  return c.json(result, 201);
});

/** GET /api/v1/attachments/:id — streams single-blob opaque ciphertext to authenticated owner. */
itemRoutes.get("/attachments/:id", async (c) => {
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  return downloadSingleAttachment(c.env, auth.accountId, c.req.param("id"));
});

/** GET /api/v1/attachments/:id/chunks/:index — streams one chunk to authenticated owner. */
itemRoutes.get("/attachments/:id/chunks/:index", async (c) => {
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  return downloadChunkedAttachment(c.env, auth.accountId, c.req.param("id"), c.req.param("index"));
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
  return c.json(await createAccountItem(c.env, auth.accountId, body), 201);
});

/** DELETE /api/v1/items/:id — immediate physical deletion in D1 + R2 (single & chunked). */
itemRoutes.delete("/items/:id", async (c) => {
  const auth = await requireAuth(c);
  requireActiveScope(auth);
  assertWriteRequestAllowed(c.req.raw, auth.via, c.env);
  return c.json(await deleteAccountItem(c.env, auth.accountId, c.req.param("id")));
});
