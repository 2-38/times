import { expect, test } from "@playwright/test";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { installVirtualAuthenticator } from "./helpers/authenticator.ts";

const REPO_ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "../..");
const MCP_BIN = path.join(REPO_ROOT, "bin/times-mcp.mjs");
const MANIFEST_PATH = path.join(REPO_ROOT, "apps/web/dist/.well-known/build-manifest.json");
const BASE_URL = process.env.TIMES_BASE_URL ?? "http://localhost:8798";
const SCREENSHOT_DIR = process.env.TIMES_E2E_SCREENSHOT_DIR ?? "";

function pngWithMetadata(): Buffer {
  const basePng = Buffer.from(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
    "base64",
  );
  const textPayload = Buffer.from("Author\0PG_E2E_EXIF_SECRET", "latin1");
  const chunkLen = Buffer.alloc(4);
  chunkLen.writeUInt32BE(textPayload.length, 0);
  const chunkType = Buffer.from("tEXt", "ascii");
  const fakeCrc = Buffer.from([0x12, 0x34, 0x56, 0x78]);
  return Buffer.concat([
    basePng.subarray(0, 33),
    chunkLen,
    chunkType,
    textPayload,
    fakeCrc,
    basePng.subarray(33),
  ]);
}

class StdioMcpClient {
  private proc: ChildProcessWithoutNullStreams;
  private nextId = 1;
  private pending = new Map<number, (msg: Record<string, unknown>) => void>();
  private buf = "";

  constructor(env: NodeJS.ProcessEnv) {
    this.proc = spawn(process.execPath, [MCP_BIN], {
      env,
      stdio: ["pipe", "pipe", "pipe"],
    });
    this.proc.stdout.on("data", (chunk: Buffer) => {
      this.buf += chunk.toString("utf8");
      const lines = this.buf.split("\n");
      this.buf = lines.pop() ?? "";
      for (const line of lines) {
        if (!line.trim()) continue;
        const parsed = JSON.parse(line) as Record<string, unknown>;
        const cb = this.pending.get(parsed.id as number);
        if (cb) {
          this.pending.delete(parsed.id as number);
          cb(parsed);
        }
      }
    });
  }

  rpc(method: string, params: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`MCP timeout on ${method}`)), 15_000);
      this.pending.set(id, (msg) => {
        clearTimeout(timer);
        resolve(msg);
      });
      this.proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    });
  }

  async callTool<T = Record<string, unknown>>(
    name: string,
    args: Record<string, unknown> = {},
  ): Promise<{ isError: boolean; data: T }> {
    const res = await this.rpc("tools/call", { name, arguments: args });
    const result = res.result as { isError?: boolean; content: Array<{ text: string }> };
    return {
      isError: Boolean(result.isError),
      data: JSON.parse(result.content[0]!.text) as T,
    };
  }

  close(): void {
    this.proc.kill();
  }
}

test.describe("Passgrant v0.1 full E2E (Passkey UV=1 delegation, ECDH VMK wrap, local MCP, Sub-Mandate, Step-Up 428, 1-tap Kill Switch)", () => {
  test("mobile 375px + desktop 1280px: full Passgrant & local stdio MCP journey with 0 overflow, 0 console errors, 0 CSP violations", async ({
    browser,
  }) => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "times-pg-e2e-"));
    const cfgDir = path.join(tmpDir, "cfg");
    const outDir = path.join(tmpDir, "received");
    const childCredsPath = path.join(tmpDir, "child-reader.json");
    const pngPath = path.join(tmpDir, "agent-shot.png");
    await fs.writeFile(pngPath, pngWithMetadata());

    const mcp = new StdioMcpClient({
      ...process.env,
      TIMES_CONFIG_DIR: cfgDir,
      TIMES_MANIFEST_PATH: MANIFEST_PATH,
    });

    const context = await browser.newContext({
      viewport: { width: 375, height: 812 },
      locale: "ja-JP",
      permissions: ["clipboard-read", "clipboard-write"],
    });
    const page = await context.newPage();

    const consoleErrors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error") consoleErrors.push(msg.text());
    });
    page.on("pageerror", (err) => consoleErrors.push(err.message));
    await page.addInitScript(() => {
      document.addEventListener("securitypolicyviolation", (e) => {
        (window as unknown as { __cspViolations?: string[] }).__cspViolations ??= [];
        (window as unknown as { __cspViolations: string[] }).__cspViolations.push(
          `${e.violatedDirective}: ${e.blockedURI}`,
        );
      });
    });

    try {
      await installVirtualAuthenticator(page, { hasPrf: true });
      await page.goto(BASE_URL);

      // 1. Register with Passkey PRF and post initial item
      await page.getByRole("button", { name: "はじめる（パスキーを作成）" }).click();
      await expect(page.locator("#dialog")).toBeVisible();
      await page.locator("#dialog").getByRole("button", { name: "閉じる" }).click();
      await expect(page.locator("#app")).toBeVisible();

      await page.locator("#composer-input").fill("ブラウザからの最初の投稿 #passgrant-target");
      await page.locator("#send-button").click();
      await expect(page.locator(".item", { hasText: "#passgrant-target" })).toBeVisible();

      // 2. Local stdio MCP starts Passgrant delegation (Fail-Closed manifest verified!)
      const initRes = await mcp.rpc("initialize");
      expect((initRes.result as { serverInfo: { name: string } }).serverInfo.name).toBe(
        "times-local-mcp",
      );

      const pairStart = await mcp.callTool<{
        delegationId: string;
        approvalUrl: string;
        verificationCode: string;
        scopes: string[];
        stepUpScopes: string[];
      }>("times_pair_start", {
        origin: BASE_URL,
        agentName: "Ninomiya-E2E-Agent",
        scopes: ["times:read", "times:post"],
        stepUpScopes: ["times:delete"],
        maxDepth: 1,
        ttlSeconds: 86400,
      });
      expect(pairStart.isError).toBe(false);
      expect(pairStart.data.delegationId).toMatch(/^dlg_/);
      expect(pairStart.data.verificationCode).toMatch(/^[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}$/);

      // 3. Open approvalUrl in 375px mobile browser -> unlock with Passkey -> verify delegation dialog & screenshot
      await page.goto(pairStart.data.approvalUrl);
      await expect(page.locator("#gate")).toBeVisible();
      await page.getByRole("button", { name: "パスキーで開く" }).click();

      await expect(page.locator("#dialog")).toBeVisible();
      await expect(page.locator("#pg-verification-code")).toHaveText(
        pairStart.data.verificationCode,
      );
      await expect(page.locator("#dialog")).toContainText("Ninomiya-E2E-Agent");
      await expect(page.locator("#dialog")).toContainText("times:read");
      await expect(page.locator("#dialog")).toContainText("times:post");
      await expect(page.locator("#dialog")).toContainText("times:delete (step-up)");

      const delegateOverflow = await page.evaluate(
        () => document.documentElement.scrollWidth - window.innerWidth,
      );
      expect(delegateOverflow).toBeLessThanOrEqual(0);

      if (SCREENSHOT_DIR) {
        await fs.mkdir(SCREENSHOT_DIR, { recursive: true });
        await page.screenshot({
          path: path.join(SCREENSHOT_DIR, "times-passgrant-delegate-375px.png"),
        });
      }

      // Sign Root Mandate with real Passkey UV=1 + ECDH VMK wrap!
      await page.locator("#dialog").getByRole("button", { name: "パスキーで承認" }).click();
      await expect(page.locator("#dialog")).toBeHidden();

      // 4. Local MCP completes pairing and unwraps VMK locally
      const pairComplete = await mcp.callTool<{
        status: string;
        mandateId: string;
        credentialsPath: string;
      }>("times_pair_complete", {
        delegationId: pairStart.data.delegationId,
        waitSeconds: 5,
      });
      expect(pairComplete.isError).toBe(false);
      expect(pairComplete.data.status).toBe("approved");
      const credStat = await fs.stat(pairComplete.data.credentialsPath);
      expect(credStat.mode & 0o777).toBe(0o600);

      // 5. Agent checks status, lists, searches locally, posts with EXIF-stripped PNG, and downloads attachment safely
      const status = await mcp.callTool<{
        paired: boolean;
        active: boolean;
        verification: { verified: boolean };
      }>("times_status");
      expect(status.isError).toBe(false);
      expect(status.data.paired).toBe(true);
      expect(status.data.active).toBe(true);
      expect(status.data.verification.verified).toBe(true);

      const listRes = await mcp.callTool<{
        items: Array<{ id: string; text: string }>;
        untrustedContent: boolean;
      }>("times_list", { limit: 10 });
      expect(listRes.isError).toBe(false);
      expect(listRes.data.untrustedContent).toBe(true);
      expect(listRes.data.items.some((i) => i.text.includes("#passgrant-target"))).toBe(true);

      const searchRes = await mcp.callTool<{
        matchCount: number;
        items: Array<{ id: string; text: string }>;
        untrustedContent: boolean;
      }>("times_search", { query: "passgrant-target" });
      expect(searchRes.isError).toBe(false);
      expect(searchRes.data.untrustedContent).toBe(true);
      expect(searchRes.data.matchCount).toBe(1);

      const postRes = await mcp.callTool<{ ok: boolean; itemId: string; attachmentsCount: number }>(
        "times_post",
        {
          text: "AI エージェントからのゼロ知識暗号化投稿",
          filePaths: [pngPath],
        },
      );
      expect(postRes.isError).toBe(false);
      expect(postRes.data.ok).toBe(true);
      expect(postRes.data.attachmentsCount).toBe(1);
      const agentItemId = postRes.data.itemId;

      // Download & decrypt attachment via MCP into outputDir -> confirm EXIF stripped & confined
      const attRes = await mcp.callTool<{
        savedPath: string;
        untrustedContent: boolean;
      }>("times_get_attachment", {
        itemId: agentItemId,
        outputDir: outDir,
      });
      expect(attRes.isError).toBe(false);
      expect(attRes.data.untrustedContent).toBe(true);
      const savedBytes = await fs.readFile(attRes.data.savedPath);
      expect(savedBytes.toString("latin1")).not.toContain("PG_E2E_EXIF_SECRET");

      // Reload browser and confirm agent's encrypted post decrypts seamlessly
      await page.reload();
      await page.getByRole("button", { name: "パスキーで開く" }).click();
      await expect(
        page.locator(".item", { hasText: "AI エージェントからのゼロ知識暗号化投稿" }),
      ).toBeVisible();

      // 6. Offline Monotonic Attenuation: issue read-only Sub-Mandate (`times:read` only)
      const attenRes = await mcp.callTool<{
        mandateId: string;
        depth: number;
        scopes: string[];
        savedPath: string;
      }>("times_attenuate", {
        scopes: ["times:read"],
        stepUpScopes: [],
        ttlSeconds: 3600,
        agentName: "ReadOnly-SubAgent",
        outputCredentialsPath: childCredsPath,
      });
      expect(attenRes.isError).toBe(false);
      expect(attenRes.data.depth).toBe(1);
      expect(attenRes.data.scopes).toEqual(["times:read"]);

      // Sub-agent READ succeeds
      const childList = await mcp.callTool<{ items: Array<{ id: string }> }>("times_list", {
        limit: 5,
        credentialsPath: childCredsPath,
      });
      expect(childList.isError).toBe(false);
      expect(childList.data.items.length).toBeGreaterThanOrEqual(2);

      // Sub-agent POST is rejected (403 INSUFFICIENT_SCOPE)
      const childPost = await mcp.callTool<{ error: string }>("times_post", {
        text: "unauthorized write from read-only sub-agent",
        credentialsPath: childCredsPath,
      });
      expect(childPost.isError).toBe(true);
      expect(childPost.data.error).toMatch(/scope|forbidden|403/i);

      // 7. Asynchronous Step-Up (HTTP 428) on times_delete -> browser Passkey UV=1 approve -> resume succeeds!
      const delStart = await mcp.callTool<{
        status: string;
        approvalId: string;
        approvalUrl: string;
        verificationCode: string;
      }>("times_delete", { itemId: agentItemId });
      expect(delStart.isError).toBe(false);
      expect(delStart.data.status).toBe("approval_required");
      expect(delStart.data.approvalId).toMatch(/^apr_/);

      // Open Step-Up approvalUrl in 375px mobile browser
      await page.goto(delStart.data.approvalUrl);
      await page.getByRole("button", { name: "パスキーで開く" }).click();
      await expect(page.locator("#dialog")).toBeVisible();
      await expect(page.locator("#pg-verification-code")).toHaveText(
        delStart.data.verificationCode,
      );
      await expect(page.locator("#dialog")).toContainText(agentItemId);

      const stepUpOverflow = await page.evaluate(
        () => document.documentElement.scrollWidth - window.innerWidth,
      );
      expect(stepUpOverflow).toBeLessThanOrEqual(0);

      if (SCREENSHOT_DIR) {
        await page.screenshot({
          path: path.join(SCREENSHOT_DIR, "times-passgrant-stepup-375px.png"),
        });
      }

      // Approve Step-Up with Passkey UV=1
      await page.locator("#dialog").getByRole("button", { name: "パスキーで承認" }).click();
      await expect(page.locator("#dialog")).toBeHidden();

      // Resume deletion with approvalId -> succeeds!
      const delResume = await mcp.callTool<{ status: string; deleted: boolean; itemId: string }>(
        "times_delete",
        { approvalId: delStart.data.approvalId, waitSeconds: 5 },
      );
      expect(delResume.isError).toBe(false);
      expect(delResume.data.deleted).toBe(true);
      expect(delResume.data.itemId).toBe(agentItemId);

      // 8. Open Agent Access in 375px mobile browser -> verify EN/JA + screenshot -> 1-tap O(1) Kill Switch!
      await page.locator("#more-button").click();
      await page.locator("#menu-agents").click();
      await expect(page.locator("#dialog")).toBeVisible();
      await expect(page.locator("#dialog")).toContainText("Ninomiya-E2E-Agent");

      const agentsOverflow = await page.evaluate(
        () => document.documentElement.scrollWidth - window.innerWidth,
      );
      expect(agentsOverflow).toBeLessThanOrEqual(0);

      if (SCREENSHOT_DIR) {
        await page.screenshot({
          path: path.join(SCREENSHOT_DIR, "times-passgrant-agents-375px.png"),
        });
      }

      // Click 1-tap Kill Switch ("即時失効")
      await page
        .locator(`#dialog [data-revoke-mandate="${pairComplete.data.mandateId}"]`)
        .click();
      await expect(page.locator("#dialog")).toContainText("連携中の AI エージェントはありません");
      await page.locator("#dialog").getByRole("button", { name: "閉じる" }).click();

      // Verify BOTH Root Agent AND offline-attenuated Sub-Agent are IMMEDIATELY revoked!
      const rootAfterRevoke = await mcp.callTool<{ error: string }>("times_list", { limit: 5 });
      expect(rootAfterRevoke.isError).toBe(true);
      expect(rootAfterRevoke.data.error).toMatch(/revoked|401/i);

      const childAfterRevoke = await mcp.callTool<{ error: string }>("times_list", {
        limit: 5,
        credentialsPath: childCredsPath,
      });
      expect(childAfterRevoke.isError).toBe(true);
      expect(childAfterRevoke.data.error).toMatch(/revoked|401/i);

      // Verify EN desktop 1280px Agent Access dialog also renders cleanly with 0 overflow
      await page.setViewportSize({ width: 1280, height: 800 });
      await page.locator("#more-button").click();
      await page.locator("#menu-lang").click();
      await page.locator("#more-button").click();
      await page.locator("#menu-agents").click();
      await expect(page.locator("#dialog-title")).toHaveText("Agent access");
      const desktopEnOverflow = await page.evaluate(
        () => document.documentElement.scrollWidth - window.innerWidth,
      );
      expect(desktopEnOverflow).toBeLessThanOrEqual(0);
      await page.locator("#dialog").getByRole("button", { name: "Close" }).click();

      // Verify remote read-only SEP-2640 endpoints from dev server
      const [skillRes, wkRes, mcpRes] = await Promise.all([
        page.request.get(`${BASE_URL}/SKILL.md`),
        page.request.get(`${BASE_URL}/.well-known/mcp.json`),
        page.request.post(`${BASE_URL}/mcp`, {
          data: { jsonrpc: "2.0", id: 1, method: "skills/get", params: { name: "times" } },
        }),
      ]);
      expect(skillRes.status()).toBe(200);
      expect(wkRes.status()).toBe(200);
      expect(mcpRes.status()).toBe(200);

      // Assert 0 console errors & 0 CSP violations
      const pageCsp = await page.evaluate(
        () => (window as unknown as { __cspViolations?: string[] }).__cspViolations ?? [],
      );
      expect(consoleErrors).toEqual([]);
      expect(pageCsp).toEqual([]);
    } finally {
      mcp.close();
      await context.close();
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});
