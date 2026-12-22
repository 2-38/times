import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  FORMAT_VERSION,
  KEY_BYTES,
  NONCE_BYTES,
  NONCE_PREFIX_BYTES,
  TAG_BYTES,
  aesGcmEncrypt,
  attachmentChunkAad,
  attachmentChunkNonce,
  deriveAttachmentKey,
  downloadAndDecryptAttachment,
  itemAad,
  readBoundedResponseBytes,
  safeWriteAttachmentOutput,
  searchAgentItems,
  toBase64Url,
  validateAttachmentDownloadMeta,
} from "../../bin/lib/core.mjs";
import { generateAgentKeyPair } from "../../bin/lib/passgrant.mjs";

const REPO_ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "../..");
const MCP_BIN = path.join(REPO_ROOT, "bin/times-mcp.mjs");

const cleanups: Array<() => Promise<void>> = [];
afterEach(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop();
    if (fn) await fn();
  }
});

describe("CLI & MCP attachment download, cursor, and JSON-RPC hardening", () => {
  it("validates attachment metadata and rejects crafted chunkCount/plainBytes/nonce lengths", () => {
    const baseAtt = {
      attachmentId: "00000000-0000-4000-8000-000000000010",
      name: "secret.bin",
      mime: "application/octet-stream",
      plainBytes: 100,
      nonce: toBase64Url(new Uint8Array(NONCE_PREFIX_BYTES).fill(1)),
      chunkBytes: 64,
      chunkCount: 2,
    };
    expect(validateAttachmentDownloadMeta(baseAtt).chunked).toBe(true);

    expect(() =>
      validateAttachmentDownloadMeta({ ...baseAtt, chunkCount: 5 }),
    ).toThrow(/chunkCount 5 does not match plainBytes 100/);

    expect(() =>
      validateAttachmentDownloadMeta({ ...baseAtt, plainBytes: 0, chunkCount: 0 }),
    ).toThrow(/plainBytes out of range/);

    expect(() =>
      validateAttachmentDownloadMeta({
        ...baseAtt,
        chunkCount: 0,
        nonce: toBase64Url(new Uint8Array(8)),
      }),
    ).toThrow(/nonce length mismatch/);

    expect(() =>
      validateAttachmentDownloadMeta({
        ...baseAtt,
        nonce: toBase64Url(new Uint8Array(NONCE_BYTES)),
      }),
    ).toThrow(/chunk nonce prefix length mismatch/);
  });

  it("streams attachment bodies with an exact byte cap and cancels oversized responses", async () => {
    let cancelled = false;
    let pulls = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulls++;
        controller.enqueue(new Uint8Array(64).fill(0xaa));
      },
      cancel() {
        cancelled = true;
      },
    });
    const oversizedRes = new Response(stream, { status: 200 });
    await expect(readBoundedResponseBytes(oversizedRes, 32, "Attachment chunk 0")).rejects.toThrow(
      /exceeds expected size \(32 bytes\)/,
    );
    expect(cancelled).toBe(true);
    expect(pulls).toBe(1);

    const declaredTooBig = new Response(new Uint8Array(8), {
      status: 200,
      headers: { "content-length": "999999" },
    });
    await expect(readBoundedResponseBytes(declaredTooBig, 32, "Attachment")).rejects.toThrow(
      /exceeds expected size \(32 bytes\)/,
    );

    const truncated = new Response(new Uint8Array(4), { status: 200 });
    await expect(readBoundedResponseBytes(truncated, 26, "Attachment chunk 0")).rejects.toThrow(
      /size mismatch \(expected 26 bytes, got 4\)/,
    );
  });

  it("round-trips valid chunked attachments and rejects truncated chunks before AAD/decrypt", async () => {
    const ctx = {
      origin: "https://times.2-38.com",
      accountId: "00000000-0000-4000-8000-000000000001",
      itemId: "00000000-0000-4000-8000-000000000002",
      version: FORMAT_VERSION,
    };
    const attachmentId = "00000000-0000-4000-8000-000000000003";
    const dek = crypto.getRandomValues(new Uint8Array(KEY_BYTES));
    const attKey = await deriveAttachmentKey(dek, ctx, attachmentId);
    const noncePrefix = crypto.getRandomValues(new Uint8Array(NONCE_PREFIX_BYTES));
    const plain = new TextEncoder().encode("0123456789abcdefghij"); // 20 bytes
    const chunkBytes = 12;
    const chunk0 = plain.subarray(0, 12);
    const chunk1 = plain.subarray(12, 20);
    const cipher0 = await aesGcmEncrypt(
      attKey,
      attachmentChunkNonce(noncePrefix, 0),
      chunk0,
      attachmentChunkAad(ctx, attachmentId, 0, 2, plain.byteLength, chunk0.byteLength),
    );
    const cipher1 = await aesGcmEncrypt(
      attKey,
      attachmentChunkNonce(noncePrefix, 1),
      chunk1,
      attachmentChunkAad(ctx, attachmentId, 1, 2, plain.byteLength, chunk1.byteLength),
    );
    const att = {
      attachmentId,
      name: "chunked.txt",
      mime: "text/plain",
      plainBytes: plain.byteLength,
      nonce: toBase64Url(noncePrefix),
      chunkBytes,
      chunkCount: 2,
    };

    const decrypted = await downloadAndDecryptAttachment(
      att,
      attKey,
      ctx,
      async ({ chunkIndex }: { chunkIndex: number }) =>
        new Response(chunkIndex === 0 ? cipher0 : cipher1, { status: 200 }),
    );
    expect(decrypted).toEqual(plain);

    // Truncated chunk (< TAG_BYTES) must fail fast with size mismatch rather than negative AAD wrap
    await expect(
      downloadAndDecryptAttachment(att, attKey, ctx, async () => new Response(new Uint8Array(4), { status: 200 })),
    ).rejects.toThrow(`Attachment chunk 0 response size mismatch (expected ${12 + TAG_BYTES} bytes, got 4)`);
  });

  it("writes attachments with 0600 mode, supports directory targets, and refuses dangling symlinks", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "times-out-hardening-"));
    cleanups.push(() => fs.rm(tmpDir, { recursive: true, force: true }));

    const bytes = new TextEncoder().encode("private-times-payload");
    const explicitFile = path.join(tmpDir, "explicit.txt");
    const savedFile = await safeWriteAttachmentOutput(explicitFile, "ignored.txt", bytes);
    expect(savedFile.savedPath).toBe(path.resolve(explicitFile));
    const fileStat = await fs.stat(explicitFile);
    expect(fileStat.mode & 0o777).toBe(0o600);

    const outDir = path.join(tmpDir, "dir-target");
    await fs.mkdir(outDir);
    const savedInDir = await safeWriteAttachmentOutput(outDir, "../escape.txt", bytes);
    expect(path.dirname(savedInDir.savedPath)).toBe(await fs.realpath(outDir));
    expect(savedInDir.safeName).toBe("escape.txt");
    expect((await fs.stat(savedInDir.savedPath)).mode & 0o777).toBe(0o600);

    // Dangling symlink must be refused before creating the target file
    const outsideTarget = path.join(tmpDir, "must-not-create.txt");
    const danglingLink = path.join(tmpDir, "dangling.txt");
    await fs.symlink(outsideTarget, danglingLink);
    await expect(safeWriteAttachmentOutput(danglingLink, "a.txt", bytes)).rejects.toThrow(
      /Refusing to write decrypted attachment through symlink/,
    );
    await expect(fs.lstat(outsideTarget)).rejects.toThrow();
  });

  it("stops searchAgentItems pagination when the server returns a non-advancing cursor", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "times-search-cursor-"));
    cleanups.push(() => fs.rm(tmpDir, { recursive: true, force: true }));

    const accountId = "00000000-0000-4000-8000-000000000001";
    const itemId = "00000000-0000-4000-8000-000000000002";
    const vmk = crypto.getRandomValues(new Uint8Array(KEY_BYTES));
    const dek = crypto.getRandomValues(new Uint8Array(KEY_BYTES));
    const keyPair = await generateAgentKeyPair("Ed25519");

    let requestCount = 0;
    const server = http.createServer((req, res) => {
      requestCount++;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ items: [cachedDto] }));
    });
    let cachedDto: Record<string, unknown> = {};
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    cleanups.push(() => new Promise<void>((resolve) => server.close(() => resolve())));
    const addr = server.address() as { port: number };
    const origin = `http://127.0.0.1:${addr.port}`;

    const ctx = { origin, accountId, itemId, version: FORMAT_VERSION };
    const dekNonce = crypto.getRandomValues(new Uint8Array(NONCE_BYTES));
    const bodyNonce = crypto.getRandomValues(new Uint8Array(NONCE_BYTES));
    const wrappedDek = await aesGcmEncrypt(vmk, dekNonce, dek, itemAad(ctx, "dek"));
    const bodyCiphertext = await aesGcmEncrypt(
      dek,
      bodyNonce,
      new TextEncoder().encode(JSON.stringify({ v: 1, text: "no match here", attachments: [] })),
      itemAad(ctx, "body"),
    );
    cachedDto = {
      id: itemId,
      createdAt: 1_700_000_000_000,
      formatVersion: FORMAT_VERSION,
      dekNonce: toBase64Url(dekNonce),
      wrappedDek: toBase64Url(wrappedDek),
      bodyNonce: toBase64Url(bodyNonce),
      bodyCiphertext: toBase64Url(bodyCiphertext),
    };

    const credsPath = path.join(tmpDir, "agent-credentials.json");
    await fs.writeFile(
      credsPath,
      JSON.stringify({
        version: 1,
        kind: "passgrant",
        origin,
        accountId,
        agentPrivateJwk: keyPair.privateJwk,
        agentPublicJwk: keyPair.publicJwk,
        agentJkt: keyPair.jkt,
        mandateChain: [{ payload: { rootMandateId: "mnd_1" }, sig: "sig" }],
        vmk: toBase64Url(vmk),
      }),
      { mode: 0o600 },
    );

    // pageLimit = 1 on first page so page.length === pageLimit (1), forcing a cursor check.
    // On page 2 the server returns the exact same createdAt cursor; search must terminate instead of spinning.
    const result = await searchAgentItems({
      query: "needle",
      limit: 5,
      maxScan: 1,
      credentialsPath: credsPath,
      verifyOptions: { allowUnverifiedLocal: true },
    });
    expect(result.scanned).toBe(1);
    expect(requestCount).toBe(1);

    // Server ignores `before` cursor and always returns `limit` items with identical createdAt;
    // searchAgentItems must break after observing the non-advancing cursor (2 requests, not infinite).
    requestCount = 0;
    const serverRepeat = http.createServer((req, res) => {
      requestCount++;
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      const reqLimit = Math.max(1, Number(url.searchParams.get("limit") ?? "2"));
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ items: Array.from({ length: reqLimit }, () => cachedDto) }));
    });
    await new Promise<void>((resolve) => serverRepeat.listen(0, "127.0.0.1", resolve));
    cleanups.push(() => new Promise<void>((resolve) => serverRepeat.close(() => resolve())));
    const addr2 = serverRepeat.address() as { port: number };
    const origin2 = `http://127.0.0.1:${addr2.port}`;
    const ctx2 = { origin: origin2, accountId, itemId, version: FORMAT_VERSION };
    const wrappedDek2 = await aesGcmEncrypt(vmk, dekNonce, dek, itemAad(ctx2, "dek"));
    const bodyCiphertext2 = await aesGcmEncrypt(
      dek,
      bodyNonce,
      new TextEncoder().encode(JSON.stringify({ v: 1, text: "no match here", attachments: [] })),
      itemAad(ctx2, "body"),
    );
    cachedDto = {
      ...cachedDto,
      wrappedDek: toBase64Url(wrappedDek2),
      bodyCiphertext: toBase64Url(bodyCiphertext2),
    };
    const credsPath2 = path.join(tmpDir, "agent-credentials-2.json");
    await fs.writeFile(
      credsPath2,
      JSON.stringify({
        version: 1,
        kind: "passgrant",
        origin: origin2,
        accountId,
        agentPrivateJwk: keyPair.privateJwk,
        agentPublicJwk: keyPair.publicJwk,
        agentJkt: keyPair.jkt,
        mandateChain: [{ payload: { rootMandateId: "mnd_1" }, sig: "sig" }],
        vmk: toBase64Url(vmk),
      }),
      { mode: 0o600 },
    );

    const repeated = await searchAgentItems({
      query: "needle",
      limit: 5,
      maxScan: 10,
      credentialsPath: credsPath2,
      verifyOptions: { allowUnverifiedLocal: true },
    });
    expect(repeated.scanned).toBe(1);
    expect(requestCount).toBe(2);
  });

  it("handles non-object JSON-RPC requests and rejects non-integer MCP numeric params cleanly", async () => {
    const responses = await new Promise<Array<Record<string, unknown>>>((resolvePromise, reject) => {
      const child = spawn(process.execPath, [MCP_BIN], {
        stdio: ["pipe", "pipe", "pipe"],
      });
      let buf = "";
      let stderr = "";
      const out: Array<Record<string, unknown>> = [];
      child.stdout.on("data", (d) => {
        buf += d.toString("utf8");
        const lines = buf.split("\n");
        buf = lines.pop() ?? "";
        for (const line of lines) {
          if (!line.trim()) continue;
          out.push(JSON.parse(line) as Record<string, unknown>);
          if (out.length >= 4) child.stdin.end();
        }
      });
      child.stderr.on("data", (d) => {
        stderr += d.toString("utf8");
      });
      child.on("close", (code) => {
        if (out.length < 4) {
          reject(new Error(`times-mcp exited early (${code}): ${stderr}`));
        } else {
          resolvePromise(out);
        }
      });

      child.stdin.write("null\n");
      child.stdin.write(
        `${JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: {
            name: "times_pair_complete",
            arguments: { delegationId: "dlg_test", waitSeconds: "forever" },
          },
        })}\n`,
      );
      child.stdin.write(
        `${JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: {
            name: "times_list",
            arguments: { limit: 1.5 },
          },
        })}\n`,
      );
      child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 4, method: "ping" })}\n`);
    });

    expect((responses[0]?.error as { code: number }).code).toBe(-32600);
    expect((responses[1]?.result as { isError: boolean }).isError).toBe(true);
    expect(
      ((responses[1]?.result as { content: Array<{ text: string }> }).content[0]?.text ?? ""),
    ).toContain("waitSeconds must be an integer between 0 and 30");
    expect((responses[2]?.result as { isError: boolean }).isError).toBe(true);
    expect(
      ((responses[2]?.result as { content: Array<{ text: string }> }).content[0]?.text ?? ""),
    ).toContain("limit must be an integer between 1 and 100");
    expect(responses[3]?.id).toBe(4);
    expect(responses[3]?.result).toEqual({});
  });
});
