import { env, SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import worker from "../../apps/worker/src/index.ts";
import { runMaintenance } from "../../apps/worker/src/maintenance.ts";
import type { Env } from "../../apps/worker/src/types.ts";
import {
  encryptAttachment,
  encryptAttachmentChunk,
  encryptItemBody,
  randomBytes,
  sha256,
  toBase64Url,
  wrapItemDek,
  wrapVmkWithRecovery,
} from "../../packages/protocol/src/index.ts";

const ORIGIN = "https://times.2-38.com";
const testEnv = env as unknown as Env;

async function createSeededAccount(options?: {
  maxBytes?: number;
  maxItems?: number;
}): Promise<{
  accountId: string;
  vmk: Uint8Array;
  cookie: string;
  recoverySeed: Uint8Array;
}> {
  const accountId = crypto.randomUUID();
  const userHandle = randomBytes(32);
  const vmk = randomBytes(32);
  const recoverySeed = randomBytes(32);
  const recWrapped = await wrapVmkWithRecovery({
    vmk,
    seed: recoverySeed,
    origin: ORIGIN,
    accountId,
    recoveryVersion: 1,
    keyVersion: 1,
  });

  const now = Date.now();
  await testEnv.DB.batch([
    testEnv.DB.prepare(
      `INSERT INTO accounts (id, user_handle, display_label, status, auth_epoch, key_version, created_at, activated_at)
       VALUES (?1, ?2, 'times-TEST', 'active', 0, 1, ?3, ?3)`,
    ).bind(accountId, userHandle.buffer, now),
    testEnv.DB.prepare(
      `INSERT INTO storage_usage (account_id, used_bytes, item_count, max_bytes, max_items)
       VALUES (?1, 0, 0, ?2, ?3)`,
    ).bind(accountId, options?.maxBytes ?? 1024 * 1024 * 10, options?.maxItems ?? 50),
    testEnv.DB.prepare(
      `INSERT INTO recovery (account_id, recovery_version, key_version, auth_hash32, nonce, wrapped_key, created_at)
       VALUES (?1, 1, 1, ?2, ?3, ?4, ?5)`,
    ).bind(
      accountId,
      recWrapped.authHash.buffer,
      recWrapped.nonce.buffer,
      recWrapped.wrappedVmk.buffer,
      now,
    ),
  ]);

  // Log in via recovery endpoint to obtain a real __Host-times_session cookie
  const res = await SELF.fetch(`${ORIGIN}/api/v1/auth/recovery/login`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin: ORIGIN,
      "x-times-request": "1",
      "cf-connecting-ip": "203.0.113.42",
    },
    body: JSON.stringify({
      accountId,
      authToken: toBase64Url(recWrapped.authToken),
    }),
  });
  expect(res.status).toBe(200);
  const setCookie = res.headers.get("set-cookie") ?? "";
  expect(setCookie).toContain("__Host-times_session=");
  expect(setCookie).toContain("HttpOnly");
  expect(setCookie).toContain("Secure");
  expect(setCookie).toContain("SameSite=Strict");
  const cookiePair = setCookie.split(";")[0] ?? "";

  return { accountId, vmk, cookie: cookiePair, recoverySeed };
}

describe("HTTP security headers, CSP/Trusted Types, CORS, and host allowlist", () => {
  it("enforces full A++ security headers on HTML and API responses", async () => {
    const htmlRes = await SELF.fetch(`${ORIGIN}/`);
    expect(htmlRes.status).toBe(200);
    const htmlCsp = htmlRes.headers.get("content-security-policy") ?? "";
    expect(htmlCsp).toContain("default-src 'self'");
    expect(htmlCsp).toContain("script-src 'self'");
    expect(htmlCsp).toContain("style-src 'self'");
    expect(htmlCsp).toContain("img-src 'self' blob:");
    expect(htmlCsp).toContain("frame-ancestors 'none'");
    expect(htmlCsp).toContain("object-src 'none'");
    expect(htmlCsp).toContain("form-action 'none'");
    expect(htmlCsp).toContain("require-trusted-types-for 'script'");
    expect(htmlCsp).toContain("trusted-types times-app");
    expect(htmlCsp).not.toContain("unsafe-inline");
    expect(htmlCsp).not.toContain("unsafe-eval");
    expect(htmlRes.headers.get("strict-transport-security")).toBe(
      "max-age=63072000; includeSubDomains",
    );
    expect(htmlRes.headers.get("cross-origin-opener-policy")).toBe("same-origin");
    expect(htmlRes.headers.get("cross-origin-resource-policy")).toBe("same-origin");
    expect(htmlRes.headers.get("referrer-policy")).toBe("no-referrer");
    expect(htmlRes.headers.get("x-content-type-options")).toBe("nosniff");
    expect(htmlRes.headers.get("x-frame-options")).toBe("DENY");
    expect(htmlRes.headers.get("cache-control")).toBe("no-store, no-transform");
    expect(htmlRes.headers.get("access-control-allow-origin")).toBeNull();

    const pp = htmlRes.headers.get("permissions-policy") ?? "";
    expect(pp).toContain("publickey-credentials-create=(self)");
    expect(pp).toContain("publickey-credentials-get=(self)");
    expect(pp).toContain("clipboard-write=(self)");
    expect(pp).toContain("camera=()");
    expect(pp).toContain("geolocation=()");

    const apiRes = await SELF.fetch(`${ORIGIN}/api/health`);
    expect(apiRes.status).toBe(200);
    expect(apiRes.headers.get("cache-control")).toBe("no-store, no-transform");
    expect(apiRes.headers.get("content-security-policy")).toContain("default-src 'none'");
    expect(apiRes.headers.get("access-control-allow-origin")).toBeNull();
  });

  it("rejects CORS preflight, unknown hosts, and *.workers.dev", async () => {
    const preflight = await SELF.fetch(`${ORIGIN}/api/v1/items`, {
      method: "OPTIONS",
      headers: { origin: "https://evil.example" },
    });
    expect(preflight.status).toBe(403);
    expect(preflight.headers.get("access-control-allow-origin")).toBeNull();

    const workersDev = await SELF.fetch("https://times.account.workers.dev/api/health");
    expect(workersDev.status).toBe(404);
  });

  it("fails closed with 503 when RATE_LIMIT_SECRET is missing", async () => {
    const brokenEnv: Env = { ...testEnv, RATE_LIMIT_SECRET: undefined };
    const ctx = { waitUntil() {}, passThroughOnException() {}, props: {} } as unknown as ExecutionContext;
    const healthRes = await worker.fetch(new Request(`${ORIGIN}/api/health`), brokenEnv, ctx);
    expect(healthRes.status).toBe(503);

    const regRes = await worker.fetch(
      new Request(`${ORIGIN}/api/v1/auth/register/options`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: ORIGIN,
          "x-times-request": "1",
        },
        body: "{}",
      }),
      brokenEnv,
      ctx,
    );
    expect(regRes.status).toBe(503);
  });
});

describe("CSRF protection, daily HMAC rate limiting, zero plaintext in D1/R2, quotas & physical deletion", () => {
  it("rejects cross-origin and missing-marker cookie writes", async () => {
    const { cookie } = await createSeededAccount();

    const badOrigin = await SELF.fetch(`${ORIGIN}/api/v1/items`, {
      method: "POST",
      headers: {
        cookie,
        "content-type": "application/json",
        origin: "https://attacker.example",
        "x-times-request": "1",
      },
      body: "{}",
    });
    expect(badOrigin.status).toBe(403);

    const missingMarker = await SELF.fetch(`${ORIGIN}/api/v1/items`, {
      method: "POST",
      headers: {
        cookie,
        "content-type": "application/json",
        origin: ORIGIN,
      },
      body: "{}",
    });
    expect(missingMarker.status).toBe(403);

    const crossSite = await SELF.fetch(`${ORIGIN}/api/v1/items`, {
      method: "POST",
      headers: {
        cookie,
        "content-type": "application/json",
        origin: ORIGIN,
        "x-times-request": "1",
        "sec-fetch-site": "cross-site",
      },
      body: "{}",
    });
    expect(crossSite.status).toBe(403);
  });

  it("never stores raw IPs in D1 rate_limits", async () => {
    const rawIp = "198.51.100.77";
    await SELF.fetch(`${ORIGIN}/api/v1/auth/login/options`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: ORIGIN,
        "x-times-request": "1",
        "cf-connecting-ip": rawIp,
      },
      body: "{}",
    });

    const rows = await testEnv.DB.prepare(`SELECT bucket FROM rate_limits`).all<{ bucket: string }>();
    expect((rows.results ?? []).length).toBeGreaterThan(0);
    for (const row of rows.results ?? []) {
      expect(row.bucket).not.toContain(rawIp);
    }
  });

  it("stores zero plaintext, zero filenames, and zero original MIME types in D1 and R2; deletes physically", async () => {
    const { accountId, vmk, cookie } = await createSeededAccount();
    const itemId = crypto.randomUUID();
    const attachmentId = crypto.randomUUID();
    const dek = randomBytes(32);
    const ctx = { origin: ORIGIN, accountId, itemId, version: 1 };

    const fixtureText = "PLAINTEXT_MEMO_ASSERTION_987654";
    const fixtureFileName = "private-receipt-2026.png";
    const fixtureFileBody = new TextEncoder().encode("BINARY_IMAGE_PAYLOAD_ASSERTION_999");

    const attEnc = await encryptAttachment(dek, fixtureFileBody, ctx, attachmentId);
    const putRes = await SELF.fetch(
      `${ORIGIN}/api/v1/attachments/${attachmentId}?itemId=${itemId}`,
      {
        method: "PUT",
        headers: {
          cookie,
          origin: ORIGIN,
          "x-times-request": "1",
          "content-type": "application/octet-stream",
          "cf-connecting-ip": "203.0.113.55",
        },
        body: attEnc.ciphertext,
      },
    );
    expect(putRes.status).toBe(201);

    const wrappedDek = await wrapItemDek(vmk, dek, ctx);
    const bodyEnc = await encryptItemBody(
      dek,
      {
        v: 1,
        text: fixtureText,
        attachments: [
          {
            attachmentId,
            name: fixtureFileName,
            mime: "image/png",
            plainBytes: fixtureFileBody.byteLength,
            nonce: toBase64Url(attEnc.nonce),
          },
        ],
      },
      ctx,
    );

    const postRes = await SELF.fetch(`${ORIGIN}/api/v1/items`, {
      method: "POST",
      headers: {
        cookie,
        origin: ORIGIN,
        "x-times-request": "1",
        "content-type": "application/json",
        "cf-connecting-ip": "203.0.113.55",
      },
      body: JSON.stringify({
        id: itemId,
        formatVersion: 1,
        keyVersion: 1,
        dekNonce: toBase64Url(wrappedDek.nonce),
        wrappedDek: toBase64Url(wrappedDek.wrappedDek),
        bodyNonce: toBase64Url(bodyEnc.nonce),
        bodyCiphertext: toBase64Url(bodyEnc.ciphertext),
        attachmentIds: [attachmentId],
      }),
    });
    expect(postRes.status).toBe(201);

    // Direct D1 zero-plaintext assertion across items & attachments tables
    const itemRow = await testEnv.DB.prepare(`SELECT * FROM items WHERE id = ?1`)
      .bind(itemId)
      .first<Record<string, unknown>>();
    expect(itemRow).not.toBeNull();
    const bodyBlobStr = new TextDecoder("latin1").decode(
      new Uint8Array(itemRow!.body_ciphertext as ArrayBuffer),
    );
    const serializedRow = JSON.stringify({ ...itemRow, body_ciphertext: bodyBlobStr });
    expect(serializedRow).not.toContain(fixtureText);
    expect(serializedRow).not.toContain(fixtureFileName);
    expect(serializedRow).not.toContain("image/png");

    // Direct R2 zero-plaintext & zero-metadata assertion
    const objectKey = `acc/${accountId}/att/${attachmentId}`;
    const r2Obj = await testEnv.MEDIA.get(objectKey);
    expect(r2Obj).not.toBeNull();
    expect(r2Obj!.httpMetadata?.contentType).toBe("application/octet-stream");
    expect(r2Obj!.customMetadata ?? {}).toEqual({});
    const r2Bytes = new Uint8Array(await r2Obj!.arrayBuffer());
    const r2Str = new TextDecoder("latin1").decode(r2Bytes);
    expect(r2Str).not.toContain("BINARY_IMAGE_PAYLOAD_ASSERTION_999");
    expect(r2Str).not.toContain(fixtureFileName);

    // Immediate physical deletion from both D1 and R2
    const delRes = await SELF.fetch(`${ORIGIN}/api/v1/items/${itemId}`, {
      method: "DELETE",
      headers: {
        cookie,
        origin: ORIGIN,
        "x-times-request": "1",
      },
    });
    expect(delRes.status).toBe(200);

    const deletedItem = await testEnv.DB.prepare(`SELECT id FROM items WHERE id = ?1`)
      .bind(itemId)
      .first();
    expect(deletedItem).toBeNull();

    const deletedAtt = await testEnv.DB.prepare(`SELECT id FROM attachments WHERE id = ?1`)
      .bind(attachmentId)
      .first();
    expect(deletedAtt).toBeNull();

    const deletedR2 = await testEnv.MEDIA.get(objectKey);
    expect(deletedR2).toBeNull();
  });

  it("enforces per-account item & byte quotas and retries failed R2 deletes in GC", async () => {
    const { accountId, vmk, cookie } = await createSeededAccount({
      maxBytes: 1024 * 1024,
      maxItems: 1,
    });

    const makeItem = async () => {
      const id = crypto.randomUUID();
      const dek = randomBytes(32);
      const ctx = { origin: ORIGIN, accountId, itemId: id, version: 1 };
      const wd = await wrapItemDek(vmk, dek, ctx);
      const enc = await encryptItemBody(dek, { v: 1, text: "hi", attachments: [] }, ctx);
      return SELF.fetch(`${ORIGIN}/api/v1/items`, {
        method: "POST",
        headers: {
          cookie,
          origin: ORIGIN,
          "x-times-request": "1",
          "content-type": "application/json",
          "cf-connecting-ip": "203.0.113.88",
        },
        body: JSON.stringify({
          id,
          formatVersion: 1,
          keyVersion: 1,
          dekNonce: toBase64Url(wd.nonce),
          wrappedDek: toBase64Url(wd.wrappedDek),
          bodyNonce: toBase64Url(enc.nonce),
          bodyCiphertext: toBase64Url(enc.ciphertext),
          attachmentIds: [],
        }),
      });
    };

    expect((await makeItem()).status).toBe(201);
    expect((await makeItem()).status).toBe(413);

    // Queue a pending R2 delete and verify cron maintenance removes the object
    const strayKey = `acc/${accountId}/att/${crypto.randomUUID()}`;
    await testEnv.MEDIA.put(strayKey, new Uint8Array([1, 2, 3]));
    await testEnv.DB.prepare(
      `INSERT INTO pending_r2_deletes (object_key, attempts, created_at) VALUES (?1, 1, ?2)`,
    )
      .bind(strayKey, Date.now())
      .run();

    const gcRes = await runMaintenance(testEnv);
    expect(gcRes.retriedR2).toBeGreaterThanOrEqual(1);
    expect(await testEnv.MEDIA.get(strayKey)).toBeNull();
  });

  it("enforces rate limits on repeated requests", async () => {
    // Seed rate_limits right at the limit to verify 429 enforcement cleanly
    const now = Date.now();
    const windowMs = 60 * 60 * 1000;
    const windowStart = Math.floor(now / windowMs) * windowMs;
    const scope = "login:options";
    const ip = "203.0.113.200";
    const day = new Date(now).toISOString().slice(0, 10);
    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(testEnv.RATE_LIMIT_SECRET!),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const sig = new Uint8Array(
      await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${day}\n${scope}\n${ip}`)),
    );
    const hex = Array.from(sig, (b) => b.toString(16).padStart(2, "0")).join("").slice(0, 32);
    const bucket = `${scope}:${day}:${hex}`;

    await testEnv.DB.prepare(
      `INSERT INTO rate_limits (bucket, window_start, count, expires_at) VALUES (?1, ?2, 120, ?3)`,
    )
      .bind(bucket, windowStart, windowStart + windowMs)
      .run();

    const res = await SELF.fetch(`${ORIGIN}/api/v1/auth/login/options`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: ORIGIN,
        "x-times-request": "1",
        "cf-connecting-ip": ip,
      },
      body: "{}",
    });
    expect(res.status).toBe(429);
    // Reference sha256 to keep unused import clean if needed
    expect((await sha256(new Uint8Array([1]))).byteLength).toBe(32);
  });

  it("handles multi-chunk encrypted attachments (up to 100 MiB design), rejects incomplete commits, and physically deletes all chunks", async () => {
    const { accountId, vmk, cookie } = await createSeededAccount({
      maxBytes: 5 * 1024 * 1024 * 1024,
      maxItems: 50,
    });
    const itemId = crypto.randomUUID();
    const attachmentId = crypto.randomUUID();
    const dek = randomBytes(32);
    const noncePrefix = randomBytes(8);
    const ctx = { origin: ORIGIN, accountId, itemId, version: 1 };

    const c0Plain = new TextEncoder().encode("CHUNK_0_BINARY_DATA_A");
    const c1Plain = new TextEncoder().encode("CHUNK_1_BINARY_DATA_B");
    const totalPlainBytes = c0Plain.byteLength + c1Plain.byteLength;

    const c0Cipher = await encryptAttachmentChunk({
      dek,
      ctx,
      attachmentId,
      noncePrefix,
      chunkIndex: 0,
      chunkCount: 2,
      totalPlainBytes,
      chunkPlain: c0Plain,
    });
    const c1Cipher = await encryptAttachmentChunk({
      dek,
      ctx,
      attachmentId,
      noncePrefix,
      chunkIndex: 1,
      chunkCount: 2,
      totalPlainBytes,
      chunkPlain: c1Plain,
    });

    // Upload chunk 0 only -> item commit must be rejected as incomplete
    const put0 = await SELF.fetch(
      `${ORIGIN}/api/v1/attachments/${attachmentId}/chunks/0?itemId=${itemId}&chunkCount=2`,
      {
        method: "PUT",
        headers: {
          cookie,
          origin: ORIGIN,
          "x-times-request": "1",
          "content-type": "application/octet-stream",
          "cf-connecting-ip": "203.0.113.90",
        },
        body: c0Cipher,
      },
    );
    expect(put0.status).toBe(201);

    const wrappedDek = await wrapItemDek(vmk, dek, ctx);
    const bodyEnc = await encryptItemBody(
      dek,
      {
        v: 1,
        text: "chunked attachment item",
        attachments: [
          {
            attachmentId,
            name: "big-video.bin",
            mime: "application/octet-stream",
            plainBytes: totalPlainBytes,
            nonce: toBase64Url(noncePrefix),
            chunkBytes: 4 * 1024 * 1024,
            chunkCount: 2,
          },
        ],
      },
      ctx,
    );
    const itemPayload = JSON.stringify({
      id: itemId,
      formatVersion: 1,
      keyVersion: 1,
      dekNonce: toBase64Url(wrappedDek.nonce),
      wrappedDek: toBase64Url(wrappedDek.wrappedDek),
      bodyNonce: toBase64Url(bodyEnc.nonce),
      bodyCiphertext: toBase64Url(bodyEnc.ciphertext),
      attachmentIds: [attachmentId],
    });

    const incompleteRes = await SELF.fetch(`${ORIGIN}/api/v1/items`, {
      method: "POST",
      headers: {
        cookie,
        origin: ORIGIN,
        "x-times-request": "1",
        "content-type": "application/json",
        "cf-connecting-ip": "203.0.113.90",
      },
      body: itemPayload,
    });
    expect(incompleteRes.status).toBe(400);

    // Upload chunk 1 -> item commit succeeds
    const put1 = await SELF.fetch(
      `${ORIGIN}/api/v1/attachments/${attachmentId}/chunks/1?itemId=${itemId}&chunkCount=2`,
      {
        method: "PUT",
        headers: {
          cookie,
          origin: ORIGIN,
          "x-times-request": "1",
          "content-type": "application/octet-stream",
          "cf-connecting-ip": "203.0.113.90",
        },
        body: c1Cipher,
      },
    );
    expect(put1.status).toBe(201);

    const commitRes = await SELF.fetch(`${ORIGIN}/api/v1/items`, {
      method: "POST",
      headers: {
        cookie,
        origin: ORIGIN,
        "x-times-request": "1",
        "content-type": "application/json",
        "cf-connecting-ip": "203.0.113.90",
      },
      body: itemPayload,
    });
    expect(commitRes.status).toBe(201);

    // Download both chunks and confirm exact ciphertext roundtrip
    const get0 = await SELF.fetch(`${ORIGIN}/api/v1/attachments/${attachmentId}/chunks/0`, {
      headers: { cookie, "x-times-request": "1" },
    });
    expect(get0.status).toBe(200);
    expect(new Uint8Array(await get0.arrayBuffer())).toEqual(c0Cipher);

    const get1 = await SELF.fetch(`${ORIGIN}/api/v1/attachments/${attachmentId}/chunks/1`, {
      headers: { cookie, "x-times-request": "1" },
    });
    expect(get1.status).toBe(200);
    expect(new Uint8Array(await get1.arrayBuffer())).toEqual(c1Cipher);

    // Deleting item physically removes BOTH chunk objects from R2
    const delRes = await SELF.fetch(`${ORIGIN}/api/v1/items/${itemId}`, {
      method: "DELETE",
      headers: { cookie, origin: ORIGIN, "x-times-request": "1" },
    });
    expect(delRes.status).toBe(200);

    expect(await testEnv.MEDIA.get(`acc/${accountId}/att/${attachmentId}/c/0`)).toBeNull();
    expect(await testEnv.MEDIA.get(`acc/${accountId}/att/${attachmentId}/c/1`)).toBeNull();
  });
});

describe("GET /api/v1/items list query validation", () => {
  async function list(cookie: string, query: string): Promise<Response> {
    return SELF.fetch(`${ORIGIN}/api/v1/items${query}`, {
      headers: { cookie, origin: ORIGIN, "x-times-request": "1", "cf-connecting-ip": "203.0.113.71" },
    });
  }

  it("rejects malformed limit/before instead of silently returning the newest page (pagination loop guard)", async () => {
    const { cookie } = await createSeededAccount();

    for (const bad of [
      "?before=abc",
      "?before=-5",
      "?before=1.5",
      "?before=99999999999999999999",
      "?limit=abc",
      "?limit=0",
      "?limit=-1",
      "?limit=1.5",
      "?limit=1e2",
      "?limit=",
    ]) {
      const res = await list(cookie, bad);
      expect(res.status, bad).toBe(400);
      const body = (await res.json()) as { error?: { code?: string } | string; code?: string };
      expect(JSON.stringify(body), bad).toContain("BAD_REQUEST");
    }
  });

  it("keeps accepting valid and absent/empty values (backward compatible)", async () => {
    const { cookie } = await createSeededAccount();
    for (const ok of ["", "?limit=1", "?limit=100", "?limit=500", "?before=0", "?before=1790000000000&limit=5", "?before="]) {
      const res = await list(cookie, ok);
      expect(res.status, ok).toBe(200);
      const body = (await res.json()) as { items: unknown[] };
      expect(Array.isArray(body.items), ok).toBe(true);
    }
  });

  it("validates the agent list query before touching Passgrant verification (no approval consumed)", async () => {
    // No credentials at all: a malformed query must fail with 400 before auth/Step-Up handling,
    // while a well-formed query still reaches verification and is refused as unauthenticated.
    const bad = await SELF.fetch(`${ORIGIN}/api/agent/items?before=abc`, {
      headers: { "cf-connecting-ip": "203.0.113.72" },
    });
    expect(bad.status).toBe(400);
    const good = await SELF.fetch(`${ORIGIN}/api/agent/items?limit=5`, {
      headers: { "cf-connecting-ip": "203.0.113.72" },
    });
    expect([401, 403, 428]).toContain(good.status);
  });
});
