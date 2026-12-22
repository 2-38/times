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
  safeWriteFileInDir,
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

    // 140,000 one-byte chunks must assemble cleanly without hitting JS argument-count limits
    const fragmentCount = 140_000;
    let emitted = 0;
    const fragmentedStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (emitted >= fragmentCount) {
          controller.close();
          return;
        }
        controller.enqueue(new Uint8Array([emitted & 0xff]));
        emitted++;
      },
    });
    const assembled = await readBoundedResponseBytes(
      new Response(fragmentedStream, { status: 200 }),
      fragmentCount,
      "Fragmented attachment",
    );
    expect(assembled.byteLength).toBe(fragmentCount);
    expect(assembled[0]).toBe(0);
    expect(assembled[fragmentCount - 1]).toBe((fragmentCount - 1) & 0xff);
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

    // Existing world-readable 0644 file must be restricted to 0600 before writing plaintext
    const existingLoose = path.join(tmpDir, "existing-loose.txt");
    await fs.writeFile(existingLoose, "stale", { mode: 0o644 });
    await fs.chmod(existingLoose, 0o644);
    expect((await fs.stat(existingLoose)).mode & 0o777).toBe(0o644);
    await safeWriteAttachmentOutput(existingLoose, "ignored.txt", bytes);
    expect((await fs.stat(existingLoose)).mode & 0o777).toBe(0o600);
    expect(await fs.readFile(existingLoose)).toEqual(Buffer.from(bytes));

    const outDir = path.join(tmpDir, "dir-target");
    await fs.mkdir(outDir);
    const savedInDir = await safeWriteAttachmentOutput(outDir, "../escape.txt", bytes);
    expect(path.dirname(savedInDir.savedPath)).toBe(await fs.realpath(outDir));
    expect(savedInDir.safeName).toBe("escape.txt");
    expect((await fs.stat(savedInDir.savedPath)).mode & 0o777).toBe(0o600);

    // Directory identity check refuses writing if target directory inode no longer matches
    const swappedDir = path.join(tmpDir, "swapped-dir");
    await fs.mkdir(swappedDir);
    const origDirStat = await fs.lstat(outDir);
    await expect(
      safeWriteFileInDir(swappedDir, "secret.txt", bytes, {
        expectedDir: { dev: origDirStat.dev, ino: origDirStat.ino },
      }),
    ).rejects.toThrow(/target directory changed/);
    expect(await fs.readdir(swappedDir)).toEqual([]);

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

    // Server repeats the same item ID while strictly decreasing `createdAt` across full pages;
    // searchAgentItems must bound examined entries independently of deduplicated counts.
    requestCount = 0;
    let decreasingTs = 1_700_000_000_000;
    const serverRepeat = http.createServer((req, res) => {
      requestCount++;
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      const reqLimit = Math.max(1, Number(url.searchParams.get("limit") ?? "2"));
      const items = Array.from({ length: reqLimit }, () => {
        decreasingTs -= 1000;
        return { ...cachedDto, createdAt: decreasingTs };
      });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ items }));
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

    const repeatedSmall = await searchAgentItems({
      query: "needle",
      limit: 5,
      maxScan: 2,
      credentialsPath: credsPath2,
      verifyOptions: { allowUnverifiedLocal: true },
    });
    expect(repeatedSmall.scanned).toBe(1);
    expect(requestCount).toBe(1);

    // Even with a large scan budget spanning >1 page, a page contributing no new IDs stops pagination immediately.
    requestCount = 0;
    const repeatedMultiPage = await searchAgentItems({
      query: "needle",
      limit: 5,
      maxScan: 300,
      credentialsPath: credsPath2,
      verifyOptions: { allowUnverifiedLocal: true },
    });
    expect(repeatedMultiPage.scanned).toBe(1);
    expect(requestCount).toBe(2);
  });

  it("handles non-object JSON-RPC requests, id-less invalid requests, notifications, and non-integer params cleanly", async () => {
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
          const msg = JSON.parse(line) as Record<string, unknown>;
          out.push(msg);
          if (msg.id === 4) child.stdin.end();
        }
      });
      child.stderr.on("data", (d) => {
        stderr += d.toString("utf8");
      });
      child.on("close", (code) => {
        if (!out.some((m) => m.id === 4)) {
          reject(new Error(`times-mcp exited early (${code}): ${stderr}`));
        } else {
          resolvePromise(out);
        }
      });

      child.stdin.write("null\n");
      child.stdin.write("{}\n");
      child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0" })}\n`);
      // Notifications (no id, valid method string) must not produce any JSON-RPC response
      child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "ping" })}\n`);
      child.stdin.write(
        `${JSON.stringify({
          jsonrpc: "2.0",
          method: "tools/call",
          params: { name: "times_list", arguments: "not-an-object" },
        })}\n`,
      );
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

    expect(responses).toHaveLength(6);
    expect(responses[0]?.id).toBeNull();
    expect((responses[0]?.error as { code: number }).code).toBe(-32600);
    expect(responses[1]?.id).toBeNull();
    expect((responses[1]?.error as { code: number }).code).toBe(-32600);
    expect(responses[2]?.id).toBeNull();
    expect((responses[2]?.error as { code: number }).code).toBe(-32600);
    expect(responses[3]?.id).toBe(2);
    expect((responses[3]?.result as { isError: boolean }).isError).toBe(true);
    expect(
      ((responses[3]?.result as { content: Array<{ text: string }> }).content[0]?.text ?? ""),
    ).toContain("waitSeconds must be an integer between 0 and 30");
    expect(responses[4]?.id).toBe(3);
    expect((responses[4]?.result as { isError: boolean }).isError).toBe(true);
    expect(
      ((responses[4]?.result as { content: Array<{ text: string }> }).content[0]?.text ?? ""),
    ).toContain("limit must be an integer between 1 and 100");
    expect(responses[5]?.id).toBe(4);
    expect(responses[5]?.result).toEqual({});
  });
});
