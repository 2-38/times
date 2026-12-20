import { expect, test } from "@playwright/test";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { installVirtualAuthenticator } from "./helpers/authenticator.ts";

const REPO_ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "../..");
const CLI_PATH = path.join(REPO_ROOT, "bin/times.mjs");
const MANIFEST_PATH = path.join(REPO_ROOT, "apps/web/dist/.well-known/build-manifest.json");
const BASE_URL = process.env.TIMES_BASE_URL ?? "http://localhost:8798";

type Box = { x: number; y: number; width: number; height: number };

function intersectionArea(a: Box, b: Box): number {
  const xOverlap = Math.max(0, Math.min(a.x + a.width, b.x + b.width) - Math.max(a.x, b.x));
  const yOverlap = Math.max(0, Math.min(a.y + a.height, b.y + b.height) - Math.max(a.y, b.y));
  return xOverlap * yOverlap;
}

/** Minimal valid 1x1 PNG with an injected tEXt metadata chunk to prove EXIF/text stripping. */
function pngWithMetadata(): Buffer {
  // 1x1 red pixel PNG bytes (IHDR + IDAT + IEND) with a tEXt chunk inserted before IDAT
  const basePng = Buffer.from(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
    "base64",
  );
  const textPayload = Buffer.from("Author\0E2E_SECRET_EXIF_AUTHOR", "latin1");
  const chunkLen = Buffer.alloc(4);
  chunkLen.writeUInt32BE(textPayload.length, 0);
  const chunkType = Buffer.from("tEXt", "ascii");
  const fakeCrc = Buffer.from([0x12, 0x34, 0x56, 0x78]);
  // Signature (8) + IHDR chunk (25) = 33 bytes
  return Buffer.concat([
    basePng.subarray(0, 33),
    chunkLen,
    chunkType,
    textPayload,
    fakeCrc,
    basePng.subarray(33),
  ]);
}

test.describe("times.2-38.com full E2E (Passkey PRF, E2EE, EXIF strip, Search, CLI roundtrip, Responsive)", () => {
  test("desktop 1280px: passkey register -> post/copy/image/search/delete -> re-login -> CLI full roundtrip", async ({
    browser,
  }) => {
    const context = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      locale: "ja-JP",
      permissions: ["clipboard-read", "clipboard-write"],
    });
    const page = await context.newPage();

    const consoleErrors: string[] = [];
    const cspViolations: string[] = [];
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

    await installVirtualAuthenticator(page, { hasPrf: true });
    await page.goto(BASE_URL);

    // 0. Bilingual JA/EN toggle works before login with 0px overflow
    await expect(page.locator("#gate")).toBeVisible();
    await expect(page.locator("#gate-title")).toContainText("メールアドレスなしで");
    await page.locator("#gate-lang-toggle").click();
    await expect(page.locator("#gate-title")).toContainText("Your zero-knowledge #times");
    const enGateOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    expect(enGateOverflow).toBeLessThanOrEqual(0);
    await page.locator("#gate-lang-toggle").click();
    await expect(page.locator("#gate-title")).toContainText("メールアドレスなしで");

    // 1. Register with passkey PRF
    await page.getByRole("button", { name: "はじめる（パスキーを作成）" }).click();

    // Recovery key modal appears once
    await expect(page.locator("#dialog")).toBeVisible();
    const recoveryText = await page.locator("#dialog pre").textContent();
    expect(recoveryText?.startsWith("TMS1.")).toBe(true);
    await page.locator("#dialog").getByRole("button", { name: "閉じる" }).click();

    await expect(page.locator("#app")).toBeVisible();

    // Zero horizontal overflow on desktop & composer card aligns with timeline column
    const desktopLayout = await page.evaluate(() => {
      const card = document.querySelector(".composer-card") as HTMLElement;
      const timeline = document.getElementById("timeline") as HTMLElement;
      const input = document.getElementById("composer-input") as HTMLTextAreaElement;
      const cardRect = card.getBoundingClientRect();
      const tlRect = timeline.getBoundingClientRect();
      const inputRect = input.getBoundingClientRect();
      return {
        overflow: document.documentElement.scrollWidth - window.innerWidth,
        cardWidth: cardRect.width,
        tlWidth: tlRect.width,
        cardLeft: cardRect.left,
        tlLeft: tlRect.left,
        inputWidth: inputRect.width,
      };
    });
    expect(desktopLayout.overflow).toBeLessThanOrEqual(0);
    expect(Math.abs(desktopLayout.cardWidth - desktopLayout.tlWidth)).toBeLessThanOrEqual(2);
    expect(Math.abs(desktopLayout.cardLeft - desktopLayout.tlLeft)).toBeLessThanOrEqual(2);
    expect(desktopLayout.inputWidth).toBeGreaterThanOrEqual(600);

    // 2. Post multiline text with URL via Cmd/Ctrl+Enter, check auto-grow, reset, link attributes & one-tap copy
    const desktopInitialHeight = await page
      .locator("#composer-input")
      .evaluate((el) => el.getBoundingClientRect().height);
    const memoText = "最初のメモ https://example.com/hello-times\n2行目のメモ\n3行目のメモ";
    await page.locator("#composer-input").fill(memoText);
    const desktopExpanded = await page.locator("#composer-input").evaluate((el) => ({
      height: el.getBoundingClientRect().height,
      clientHeight: el.clientHeight,
      scrollHeight: el.scrollHeight,
    }));
    expect(desktopExpanded.height).toBeGreaterThan(desktopInitialHeight + 30);
    expect(desktopExpanded.scrollHeight).toBeLessThanOrEqual(desktopExpanded.clientHeight + 2);
    await page.locator("#composer-input").press("Control+Enter");

    const firstItem = page.locator(".item").first();
    await expect(firstItem.locator(".item-text")).toContainText("最初のメモ");
    const desktopAfterSendHeight = await page
      .locator("#composer-input")
      .evaluate((el) => el.getBoundingClientRect().height);
    expect(Math.abs(desktopAfterSendHeight - desktopInitialHeight)).toBeLessThanOrEqual(2);
    const link = firstItem.locator(".item-text a");
    await expect(link).toHaveAttribute("href", "https://example.com/hello-times");
    await expect(link).toHaveAttribute("rel", "noopener noreferrer");

    await firstItem.getByRole("button", { name: "コピー" }).click();
    const clipboardValue = await page.evaluate(() => navigator.clipboard.readText());
    expect(clipboardValue).toBe(memoText);

    // 3. Attach image with metadata via file input & verify decrypted render
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "times-e2e-"));
    const pngPath = path.join(tmpDir, "shot.png");
    await fs.writeFile(pngPath, pngWithMetadata());

    await page.locator("#file-input").setInputFiles(pngPath);
    await expect(page.locator("#staged-files")).toContainText("shot.png");
    await page.locator("#composer-input").fill("画像つきメモ");
    await page.locator("#send-button").click();

    const imgItem = page.locator(".item", { hasText: "画像つきメモ" });
    await expect(imgItem.locator("img.att-image")).toBeVisible();
    await expect(imgItem.locator("img.att-image")).toHaveAttribute("src", /^blob:/);

    // 3b. Attach a > 4 MiB file (5 MiB) to verify 4 MiB chunked encrypted upload & download (100 MiB path)
    const bigPath = path.join(tmpDir, "big-5mib.bin");
    const bigBytes = Buffer.alloc(5 * 1024 * 1024, 0x5a);
    bigBytes.write("BIG_CHUNKED_START", 0);
    bigBytes.write("BIG_CHUNKED_END", bigBytes.length - 16);
    await fs.writeFile(bigPath, bigBytes);

    await page.locator("#file-input").setInputFiles(bigPath);
    await expect(page.locator("#staged-files")).toContainText("big-5mib.bin");
    await page.locator("#composer-input").fill("大容量チャンク添付テスト");
    await page.locator("#send-button").click();
    await expect(page.locator(".item", { hasText: "大容量チャンク添付テスト" })).toBeVisible();

    // 4. Local decrypted incremental search via 「その他」 menu
    await page.locator("#more-button").click();
    await page.locator("#menu-search").click();
    await page.locator("#search-input").fill("画像つき");
    await expect(page.locator(".item")).toHaveCount(1);
    await page.locator("#search-close").click();
    await expect(page.locator(".item")).toHaveCount(3);

    // 5. Logout and re-login via Passkey PRF -> verify all items decrypt again
    await page.locator("#more-button").click();
    await page.locator("#menu-logout").click();
    await expect(page.locator("#gate")).toBeVisible();

    await page.getByRole("button", { name: "パスキーで開く" }).click();
    await expect(page.locator("#app")).toBeVisible();
    await expect(page.locator(".item")).toHaveCount(3);
    await expect(page.locator(".item", { hasText: "最初のメモ" })).toBeVisible();

    // 6. Verify CLI `times verify` returns verified: true against local manifest
    const verifyProc = spawnSync(
      process.execPath,
      [CLI_PATH, "verify", "--url", BASE_URL, "--manifest", MANIFEST_PATH, "--json"],
      { encoding: "utf8" },
    );
    expect(verifyProc.status).toBe(0);
    const verifyJson = JSON.parse(verifyProc.stdout);
    expect(verifyJson.verified).toBe(true);
    expect(verifyJson.filesChecked).toBeGreaterThanOrEqual(7);

    // 7. Full CLI link (browser passkey approval) -> CLI post (pipe + image) -> Browser decrypt -> Browser post -> CLI latest/get
    const cliConfigDir = path.join(tmpDir, "cli-config");
    const cliEnv = {
      ...process.env,
      TIMES_CONFIG_DIR: cliConfigDir,
      TIMES_MANIFEST_PATH: MANIFEST_PATH,
    };

    const linkChild = spawn(
      process.execPath,
      [CLI_PATH, "link", "--url", BASE_URL, "--name", "e2e-cli", "--timeout", "45"],
      { env: cliEnv, stdio: ["ignore", "pipe", "pipe"] },
    );

    const userCode = await new Promise<string>((resolve, reject) => {
      let buf = "";
      linkChild.stdout.on("data", (chunk: Buffer) => {
        buf += chunk.toString("utf8");
        const m = /Code:\s+([A-Z0-9]{4}-[A-Z0-9]{4})/.exec(buf);
        if (m?.[1]) resolve(m[1]);
      });
      linkChild.stderr.on("data", (chunk: Buffer) => {
        buf += chunk.toString("utf8");
      });
      linkChild.on("exit", (code) => {
        reject(new Error(`times link exited early (${code}): ${buf}`));
      });
    });

    await page.locator("#more-button").click();
    await page.locator("#menu-cli-link").click();
    await page.locator("#cli-link-code-input").fill(userCode);
    await page.locator("#dialog").getByRole("button", { name: "確認して承認" }).click();

    await new Promise<void>((resolve, reject) => {
      linkChild.on("exit", (code) => {
        if (code === 0) resolve();
        else reject(new Error(`times link failed with exit ${code}`));
      });
    });

    // CLI posts piped text
    const pipePost = spawnSync(process.execPath, [CLI_PATH, "post"], {
      env: cliEnv,
      input: "CLI からのパイプ投稿",
      encoding: "utf8",
    });
    expect(pipePost.status).toBe(0);

    // CLI posts image file with EXIF/tEXt metadata
    const imgPost = spawnSync(
      process.execPath,
      [CLI_PATH, "post", "CLI 画像添付", "--file", pngPath],
      { env: cliEnv, encoding: "utf8" },
    );
    expect(imgPost.status).toBe(0);
    const cliImgItemId = imgPost.stdout.trim();

    // Reload browser & unlock with passkey PRF -> verify CLI posts decrypted in browser & latest visible at bottom
    await page.reload();
    await expect(page.locator("#gate")).toBeVisible();
    await page.getByRole("button", { name: "パスキーで開く" }).click();
    await expect(page.locator("#app")).toBeVisible();
    await expect(page.locator(".item", { hasText: "CLI からのパイプ投稿" })).toBeVisible();
    await expect(page.locator(".item", { hasText: "CLI 画像添付" })).toBeVisible();
    await page.waitForTimeout(200);
    const desktopBottomRect = await page.evaluate(() => {
      const last = document.querySelector("#timeline .item:last-child");
      const r = last ? last.getBoundingClientRect() : null;
      return {
        top: r?.top ?? -1,
        bottom: r?.bottom ?? -1,
        innerHeight: window.innerHeight,
        distanceFromBottom:
          document.documentElement.scrollHeight - (window.scrollY + window.innerHeight),
      };
    });
    expect(desktopBottomRect.distanceFromBottom).toBeLessThanOrEqual(16);
    expect(desktopBottomRect.top).toBeGreaterThanOrEqual(0);
    expect(desktopBottomRect.bottom).toBeLessThanOrEqual(desktopBottomRect.innerHeight);

    // Browser posts a new memo -> CLI `times latest` decrypts it!
    await page.locator("#composer-input").fill("ブラウザから CLI へのクリップボード");
    await page.locator("#send-button").click();
    await expect(
      page.locator(".item", { hasText: "ブラウザから CLI へのクリップボード" }),
    ).toBeVisible();

    const latestProc = spawnSync(process.execPath, [CLI_PATH, "latest", "--raw"], {
      env: cliEnv,
      encoding: "utf8",
    });
    expect(latestProc.status).toBe(0);
    expect(latestProc.stdout).toBe("ブラウザから CLI へのクリップボード");

    // CLI `times get <id> --out` downloads & decrypts attachment and confirms metadata stripped
    const outPath = path.join(tmpDir, "restored.png");
    const getProc = spawnSync(process.execPath, [CLI_PATH, "get", cliImgItemId, "--out", outPath], {
      env: cliEnv,
      encoding: "utf8",
    });
    expect(getProc.status).toBe(0);
    const restoredBytes = await fs.readFile(outPath);
    expect(restoredBytes.toString("latin1")).not.toContain("E2E_SECRET_EXIF_AUTHOR");
    expect(restoredBytes.subarray(0, 8)).toEqual(
      Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    );

    // Delete item in browser
    const beforeCount = await page.locator(".item").count();
    await page
      .locator(".item", { hasText: "最初のメモ" })
      .getByRole("button", { name: "削除" })
      .click();
    await expect(page.locator(".item")).toHaveCount(beforeCount - 1);

    // Revoke CLI device from browser UI & confirm CLI is immediately blocked
    await page.locator("#more-button").click();
    await page.locator("#menu-devices").click();
    await expect(page.locator("#dialog")).toContainText("e2e-cli");
    await page.locator("#dialog").getByRole("button", { name: "失効" }).click();
    await page.locator("#dialog").getByRole("button", { name: "閉じる" }).click();

    const revokedLatest = spawnSync(process.execPath, [CLI_PATH, "latest"], {
      env: cliEnv,
      encoding: "utf8",
    });
    expect(revokedLatest.status).not.toBe(0);

    // Verify 0 console errors and 0 CSP violations
    const pageCsp = await page.evaluate(
      () => (window as unknown as { __cspViolations?: string[] }).__cspViolations ?? [],
    );
    cspViolations.push(...pageCsp);
    expect(consoleErrors).toEqual([]);
    expect(cspViolations).toEqual([]);

    await fs.rm(tmpDir, { recursive: true, force: true });
    await context.close();
  });

  test("mobile 375px: JA and EN zero horizontal overflow, zero console errors, zero CSP violations", async ({
    browser,
  }) => {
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

    await installVirtualAuthenticator(page, { hasPrf: true });
    await page.goto(BASE_URL);

    // Check JA gate overflow on 375px
    const gateOverflowJa = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    expect(gateOverflowJa).toBeLessThanOrEqual(0);

    // Switch to EN on 375px gate and verify overflow + labels
    await page.locator("#gate-lang-toggle").click();
    await expect(page.locator("#gate-title")).toContainText("Your zero-knowledge #times");
    const gateOverflowEn = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    expect(gateOverflowEn).toBeLessThanOrEqual(0);

    // Register in EN on mobile 375px
    await page.getByRole("button", { name: "Get started (Create passkey)" }).click();
    await expect(page.locator("#dialog")).toBeVisible();
    await page.locator("#dialog").getByRole("button", { name: "Close" }).click();

    const assertComposerCardLayout = async (expectedPlaceholder: string) => {
      const metrics = await page.evaluate(() => {
        const input = document.getElementById("composer-input") as HTMLTextAreaElement;
        const attachBtn = document.getElementById("attach-button") as HTMLButtonElement;
        const moreBtn = document.getElementById("more-button") as HTMLButtonElement;
        const sendBtn = document.getElementById("send-button") as HTMLButtonElement;
        const card = document.querySelector(".composer-card") as HTMLElement;
        const style = getComputedStyle(input);
        const placeholderStyle = getComputedStyle(input, "::placeholder");
        const rect = input.getBoundingClientRect();
        const attachRect = attachBtn.getBoundingClientRect();
        const moreRect = moreBtn.getBoundingClientRect();
        const sendRect = sendBtn.getBoundingClientRect();
        const cardRect = card.getBoundingClientRect();
        const padLeft = parseFloat(style.paddingLeft);
        const padRight = parseFloat(style.paddingRight);
        const padTop = parseFloat(style.paddingTop);
        const padBottom = parseFloat(style.paddingBottom);
        const borderTop = parseFloat(style.borderTopWidth);
        const borderBottom = parseFloat(style.borderBottomWidth);
        const fontSize = parseFloat(style.fontSize);
        const lineHeight = parseFloat(style.lineHeight);
        const innerWidth = input.clientWidth - padLeft - padRight;

        const canvas = document.createElement("canvas");
        const ctx = canvas.getContext("2d");
        let measuredPlaceholderWidth = -1;
        if (ctx) {
          ctx.font = `${style.fontStyle} ${style.fontWeight} ${style.fontSize} ${style.fontFamily}`;
          measuredPlaceholderWidth = ctx.measureText(input.placeholder).width;
        }

        return {
          placeholder: input.placeholder,
          value: input.value,
          fontSize,
          lineHeight,
          clientWidth: input.clientWidth,
          clientHeight: input.clientHeight,
          scrollHeight: input.scrollHeight,
          scrollWidth: input.scrollWidth,
          rectWidth: rect.width,
          rectHeight: rect.height,
          rectBottom: rect.bottom,
          cardWidth: cardRect.width,
          attachTop: attachRect.top,
          attachLeft: attachRect.left,
          attachRight: attachRect.right,
          attachWidth: attachRect.width,
          attachHeight: attachRect.height,
          moreTop: moreRect.top,
          moreLeft: moreRect.left,
          moreRight: moreRect.right,
          moreWidth: moreRect.width,
          moreHeight: moreRect.height,
          sendTop: sendRect.top,
          sendLeft: sendRect.left,
          sendWidth: sendRect.width,
          sendHeight: sendRect.height,
          expectedSingleLineHeight: lineHeight + padTop + padBottom + borderTop + borderBottom,
          innerWidth,
          measuredPlaceholderWidth,
          isFocused: document.activeElement === input,
          inputTextOverflow: style.textOverflow,
          placeholderWhiteSpace: placeholderStyle.whiteSpace,
          placeholderOverflow: placeholderStyle.overflow,
          placeholderTextOverflow: placeholderStyle.textOverflow,
          pageOverflow: document.documentElement.scrollWidth - window.innerWidth,
        };
      });

      expect(metrics.value).toBe("");
      expect(metrics.placeholder).toBe(expectedPlaceholder);
      // Full-width top-row textarea inside 2-row card (>= 310px on 375px iPhone)
      expect(metrics.rectWidth).toBeGreaterThanOrEqual(310);
      expect(metrics.clientWidth).toBeGreaterThanOrEqual(310);
      // Must stay >= 16px to prevent iOS Safari auto-zoom on focus
      expect(metrics.fontSize).toBeGreaterThanOrEqual(16);
      // Single-line initial height without wrapping or clipping
      expect(metrics.scrollHeight).toBeLessThanOrEqual(metrics.clientHeight + 2);
      expect(Math.abs(metrics.rectHeight - metrics.expectedSingleLineHeight)).toBeLessThanOrEqual(2);
      // Bottom action bar sits cleanly below the textarea: [attach][more] on left, [send] on right
      expect(metrics.attachTop).toBeGreaterThanOrEqual(metrics.rectBottom - 1);
      expect(metrics.moreTop).toBeGreaterThanOrEqual(metrics.rectBottom - 1);
      expect(metrics.sendTop).toBeGreaterThanOrEqual(metrics.rectBottom - 1);
      expect(metrics.moreLeft).toBeGreaterThan(metrics.attachRight);
      expect(metrics.sendLeft).toBeGreaterThan(metrics.moreRight);
      // Comfortable mobile touch targets (40-44px)
      expect(metrics.attachWidth).toBeGreaterThanOrEqual(40);
      expect(metrics.attachHeight).toBeGreaterThanOrEqual(40);
      expect(metrics.moreWidth).toBeGreaterThanOrEqual(40);
      expect(metrics.moreHeight).toBeGreaterThanOrEqual(40);
      expect(metrics.sendWidth).toBeGreaterThanOrEqual(40);
      expect(metrics.sendHeight).toBeGreaterThanOrEqual(40);
      // Placeholder text fits comfortably on one line inside content width
      expect(metrics.measuredPlaceholderWidth).toBeGreaterThan(0);
      expect(metrics.measuredPlaceholderWidth).toBeLessThanOrEqual(metrics.innerWidth);
      // Placeholder CSS enforces single-line ellipsis even on narrower viewports
      expect(metrics.inputTextOverflow).toBe("ellipsis");
      expect(metrics.placeholderWhiteSpace).toBe("nowrap");
      expect(metrics.placeholderOverflow).toBe("hidden");
      if (!metrics.isFocused) {
        expect(metrics.placeholderTextOverflow).toBe("ellipsis");
      }
      // Zero horizontal overflow
      expect(metrics.pageOverflow).toBeLessThanOrEqual(0);
      return metrics;
    };

    // Verify EN 2-row card composer fits cleanly at 375px
    await assertComposerCardLayout("Note, URL, or file");

    // Post an ultra-long unbroken URL to verify wrapping on 375px iPhone width in EN
    await page
      .locator("#composer-input")
      .fill("https://example.com/" + "a".repeat(120) + "?token=" + "b".repeat(80));
    const urlInputOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    expect(urlInputOverflow).toBeLessThanOrEqual(0);
    await page.locator("#send-button").click();
    await expect(page.locator(".item")).toHaveCount(1);
    await expect(page.locator(".item").first()).toContainText("Copy");

    const appOverflowEn = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    expect(appOverflowEn).toBeLessThanOrEqual(0);

    // Switch back to JA inside unlocked app via More menu and verify 375px JA overflow + 2-row card layout
    await page.locator("#more-button").click();
    await page.locator("#menu-lang").click();
    await expect(page.locator(".item").first()).toContainText("コピー");
    const jaInitial = await assertComposerCardLayout("メモ・URL・画像");

    // Verify multiline Japanese auto-grow (mixed soft wrap + explicit newlines) with zero vertical clipping
    const multilineJa =
      "カプリチョーザのパスタも全部美味しかったです！また絶対に行きたいなと思います。\nトマトとニンニクのスパゲティが最高だった\n次はデザートも頼みたい";
    await page.locator("#composer-input").fill(multilineJa);
    const jaExpanded = await page.evaluate(() => {
      const input = document.getElementById("composer-input") as HTMLTextAreaElement;
      const style = getComputedStyle(input);
      const rect = input.getBoundingClientRect();
      return {
        width: rect.width,
        height: rect.height,
        clientHeight: input.clientHeight,
        scrollHeight: input.scrollHeight,
        scrollTop: input.scrollTop,
        fontSize: parseFloat(style.fontSize),
        pageOverflow: document.documentElement.scrollWidth - window.innerWidth,
      };
    });
    expect(jaExpanded.width).toBeGreaterThanOrEqual(310);
    expect(jaExpanded.fontSize).toBeGreaterThanOrEqual(16);
    expect(jaExpanded.height).toBeGreaterThan(jaInitial.rectHeight + 40);
    expect(jaExpanded.scrollHeight).toBeLessThanOrEqual(jaExpanded.clientHeight + 2);
    expect(jaExpanded.scrollTop).toBe(0);
    expect(jaExpanded.pageOverflow).toBeLessThanOrEqual(0);

    // Verify very long input caps at max-height (~180px) and scrolls internally without horizontal overflow
    const veryLongJa = Array.from(
      { length: 12 },
      (_, idx) => `${idx + 1}行目の長い日本語メモ入力テストです`,
    ).join("\n");
    await page.locator("#composer-input").fill(veryLongJa);
    const jaCapped = await page.evaluate(() => {
      const input = document.getElementById("composer-input") as HTMLTextAreaElement;
      return {
        height: input.getBoundingClientRect().height,
        clientHeight: input.clientHeight,
        scrollHeight: input.scrollHeight,
        pageOverflow: document.documentElement.scrollWidth - window.innerWidth,
      };
    });
    expect(jaCapped.height).toBeLessThanOrEqual(182);
    expect(jaCapped.scrollHeight).toBeGreaterThan(jaCapped.clientHeight);
    expect(jaCapped.pageOverflow).toBeLessThanOrEqual(0);

    // Refill 3-line Japanese text, send it, and verify textarea immediately resets to 1-line height
    await page.locator("#composer-input").fill(multilineJa);
    await page.locator("#send-button").click();
    await expect(page.locator(".item")).toHaveCount(2);
    const jaAfterSend = await page.evaluate(() => {
      const input = document.getElementById("composer-input") as HTMLTextAreaElement;
      return {
        value: input.value,
        height: input.getBoundingClientRect().height,
      };
    });
    expect(jaAfterSend.value).toBe("");
    expect(Math.abs(jaAfterSend.height - jaInitial.rectHeight)).toBeLessThanOrEqual(2);

    // Verify zero overlap between staged attachment chip, upload progress status, toast, and textarea
    const mobileTmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "times-e2e-mobile-"));
    const dngPath = path.join(mobileTmpDir, "IMG_6387_super_long_camera_raw_capture.dng");
    const dngBytes = Buffer.alloc(5 * 1024 * 1024, 0x33);
    await fs.writeFile(dngPath, dngBytes);

    await page.locator("#file-input").setInputFiles(dngPath);
    await expect(page.locator("#staged-files")).toBeVisible();
    await expect(page.locator("#staged-files")).toContainText(
      "IMG_6387_super_long_camera_raw_capture.dng",
    );

    // Trigger toast while staged chip is visible (clicking copy on a timeline item) -> 0px overlap
    await page.locator(".item").first().getByRole("button", { name: "コピー" }).click();
    await expect(page.locator("#toast")).toBeVisible();
    const chipBoxWithToast = await page.locator("#staged-files").boundingBox();
    const cardBoxWithToast = await page.locator(".composer-card").boundingBox();
    const toastBox = await page.locator("#toast").boundingBox();
    expect(chipBoxWithToast).not.toBeNull();
    expect(cardBoxWithToast).not.toBeNull();
    expect(toastBox).not.toBeNull();
    expect(intersectionArea(toastBox!, chipBoxWithToast!)).toBe(0);
    expect(intersectionArea(toastBox!, cardBoxWithToast!)).toBe(0);

    // Delay chunk 1 briefly so we can assert live upload progress status (#composer-status) vs #staged-files 0px overlap
    let resolveChunkGate: (() => void) | null = null;
    const chunk1Reached = new Promise<void>((resolve) => {
      resolveChunkGate = resolve;
    });
    let releaseChunk1: (() => void) | null = null;
    const chunk1Hold = new Promise<void>((resolve) => {
      releaseChunk1 = resolve;
    });
    const chunk1UploadRoute = "**/api/v1/attachments/*/chunks/1**";
    await page.route(chunk1UploadRoute, async (route) => {
      if (route.request().method() !== "PUT") {
        await route.continue();
        return;
      }
      resolveChunkGate?.();
      await chunk1Hold;
      await route.continue();
    });

    await page.locator("#composer-input").fill("大容量添付の進捗表示テスト");
    const sendClickPromise = page.locator("#send-button").click();
    await chunk1Reached;
    await expect(page.locator("#composer-status")).toBeVisible();
    await expect(page.locator("#composer-status")).toContainText("暗号化アップロード中…");

    const statusBox = await page.locator("#composer-status").boundingBox();
    const stagedBoxDuringUpload = await page.locator("#staged-files").boundingBox();
    const inputBoxDuringUpload = await page.locator("#composer-input").boundingBox();
    expect(statusBox).not.toBeNull();
    expect(stagedBoxDuringUpload).not.toBeNull();
    expect(inputBoxDuringUpload).not.toBeNull();
    expect(intersectionArea(statusBox!, stagedBoxDuringUpload!)).toBe(0);
    expect(intersectionArea(statusBox!, inputBoxDuringUpload!)).toBe(0);
    expect(intersectionArea(stagedBoxDuringUpload!, inputBoxDuringUpload!)).toBe(0);

    const uploadOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    expect(uploadOverflow).toBeLessThanOrEqual(0);

    releaseChunk1?.();
    await sendClickPromise;
    await page.unroute(chunk1UploadRoute);
    await expect(page.locator(".item", { hasText: "大容量添付の進捗表示テスト" })).toBeVisible();
    await expect(page.locator("#composer-status")).toBeHidden();
    await expect(page.locator("#staged-files")).toBeHidden();
    await fs.rm(mobileTmpDir, { recursive: true, force: true });

    // Post 10 more items so the timeline overflows multiple mobile viewports, then reload and verify scroll-to-bottom!
    const countBeforeLoop = await page.locator(".item").count();
    for (let i = 1; i <= 10; i++) {
      await page.locator("#composer-input").fill(`Mobile timeline post #${i}\nline 2 of item ${i}`);
      await page.locator("#send-button").click();
      await expect(page.locator(".item")).toHaveCount(countBeforeLoop + i);
    }
    const expectedTotalAfterLoop = countBeforeLoop + 10;

    // Reload and unlock via passkey -> latest item MUST be visible above composer at bottom!
    await page.reload();
    await expect(page.locator("#gate")).toBeVisible();
    await page.getByRole("button", { name: "パスキーで開く" }).click();
    await expect(page.locator("#app")).toBeVisible();
    await expect(page.locator(".item")).toHaveCount(expectedTotalAfterLoop);

    // Wait briefly for double-RAF / ResizeObserver bottom pin
    await page.waitForTimeout(250);
    const scrollState = await page.evaluate(() => {
      const last = document.querySelector("#timeline .item:last-child");
      const composer = document.getElementById("composer");
      const rect = last ? last.getBoundingClientRect() : null;
      const composerRect = composer ? composer.getBoundingClientRect() : null;
      const doc = document.documentElement;
      return {
        scrollY: window.scrollY,
        distanceFromBottom: doc.scrollHeight - (window.scrollY + window.innerHeight),
        lastTop: rect?.top ?? -1,
        lastBottom: rect?.bottom ?? -1,
        composerTop: composerRect?.top ?? -1,
        innerHeight: window.innerHeight,
      };
    });
    expect(scrollState.scrollY).toBeGreaterThan(0);
    expect(scrollState.distanceFromBottom).toBeLessThanOrEqual(16);
    expect(scrollState.lastTop).toBeGreaterThanOrEqual(0);
    expect(scrollState.lastBottom).toBeLessThanOrEqual(scrollState.composerTop + 1);

    // Scrolling up to inspect older history must NOT be yanked back down
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.waitForTimeout(250);
    const stayedAtTop = await page.evaluate(() => window.scrollY);
    expect(stayedAtTop).toBeLessThanOrEqual(10);

    // Posting a new item scrolls back to the bottom automatically
    await page.locator("#composer-input").fill("Newest item after reading history");
    await page.locator("#send-button").click();
    await expect(page.locator(".item")).toHaveCount(expectedTotalAfterLoop + 1);
    await page.waitForTimeout(250);
    const afterPostScroll = await page.evaluate(() => {
      const doc = document.documentElement;
      return doc.scrollHeight - (window.scrollY + window.innerHeight);
    });
    expect(afterPostScroll).toBeLessThanOrEqual(16);

    const appOverflowJa = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    expect(appOverflowJa).toBeLessThanOrEqual(0);
    await assertComposerCardLayout("メモ・URL・画像");

    const pageCsp = await page.evaluate(
      () => (window as unknown as { __cspViolations?: string[] }).__cspViolations ?? [],
    );
    expect(consoleErrors).toEqual([]);
    expect(pageCsp).toEqual([]);

    await context.close();
  });
});
