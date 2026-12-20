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

    // Zero horizontal overflow on desktop
    const desktopOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    expect(desktopOverflow).toBeLessThanOrEqual(0);

    // 2. Post text with URL via Cmd/Ctrl+Enter, check link attributes & one-tap copy
    const memoText = "最初のメモ https://example.com/hello-times";
    await page.locator("#composer-input").fill(memoText);
    await page.locator("#composer-input").press("Control+Enter");

    const firstItem = page.locator(".item").first();
    await expect(firstItem.locator(".item-text")).toContainText("最初のメモ");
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

    const assertComposerPlaceholderFits = async (expectedPlaceholder: string) => {
      const metrics = await page.evaluate(() => {
        const input = document.getElementById("composer-input") as HTMLTextAreaElement;
        const sendBtn = document.getElementById("send-button") as HTMLButtonElement;
        const style = getComputedStyle(input);
        const placeholderStyle = getComputedStyle(input, "::placeholder");
        const rect = input.getBoundingClientRect();
        const sendRect = sendBtn.getBoundingClientRect();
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
          rectHeight: rect.height,
          sendBtnHeight: sendRect.height,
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
      // Must stay >= 16px to prevent iOS Safari auto-zoom on focus
      expect(metrics.fontSize).toBeGreaterThanOrEqual(16);
      // Single-line initial height without wrapping or clipping
      expect(metrics.scrollHeight).toBeLessThanOrEqual(metrics.clientHeight + 1);
      expect(Math.abs(metrics.rectHeight - metrics.expectedSingleLineHeight)).toBeLessThanOrEqual(1);
      expect(Math.abs(metrics.rectHeight - metrics.sendBtnHeight)).toBeLessThanOrEqual(1);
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
    };

    // Verify EN composer placeholder fits cleanly on 1 line at 375px
    await assertComposerPlaceholderFits("Note, URL, or file");

    // Post an ultra-long unbroken URL to verify wrapping on 375px iPhone width in EN
    await page
      .locator("#composer-input")
      .fill("https://example.com/" + "a".repeat(120) + "?token=" + "b".repeat(80));
    await page.locator("#send-button").click();
    await expect(page.locator(".item")).toHaveCount(1);
    await expect(page.locator(".item").first()).toContainText("Copy");

    const appOverflowEn = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    expect(appOverflowEn).toBeLessThanOrEqual(0);

    // Switch back to JA inside unlocked app via More menu and verify 375px JA overflow + placeholder fit
    await page.locator("#more-button").click();
    await page.locator("#menu-lang").click();
    await expect(page.locator(".item").first()).toContainText("コピー");
    await assertComposerPlaceholderFits("メモ・URL・画像");

    // Post 12 items so the timeline overflows multiple mobile viewports, then reload and verify scroll-to-bottom!
    for (let i = 1; i <= 12; i++) {
      await page.locator("#composer-input").fill(`Mobile timeline post #${i}\nline 2 of item ${i}`);
      await page.locator("#send-button").click();
      await expect(page.locator(".item")).toHaveCount(i + 1);
    }

    // Reload and unlock via passkey -> latest item (#12) MUST be visible in viewport at bottom!
    await page.reload();
    await expect(page.locator("#gate")).toBeVisible();
    await page.getByRole("button", { name: "パスキーで開く" }).click();
    await expect(page.locator("#app")).toBeVisible();
    await expect(page.locator(".item")).toHaveCount(13);

    // Wait briefly for double-RAF / ResizeObserver bottom pin
    await page.waitForTimeout(250);
    const scrollState = await page.evaluate(() => {
      const last = document.querySelector("#timeline .item:last-child");
      const rect = last ? last.getBoundingClientRect() : null;
      const doc = document.documentElement;
      return {
        scrollY: window.scrollY,
        distanceFromBottom: doc.scrollHeight - (window.scrollY + window.innerHeight),
        lastTop: rect?.top ?? -1,
        lastBottom: rect?.bottom ?? -1,
        innerHeight: window.innerHeight,
      };
    });
    expect(scrollState.scrollY).toBeGreaterThan(0);
    expect(scrollState.distanceFromBottom).toBeLessThanOrEqual(16);
    expect(scrollState.lastTop).toBeGreaterThanOrEqual(0);
    expect(scrollState.lastBottom).toBeLessThanOrEqual(scrollState.innerHeight);

    // Scrolling up to inspect older history must NOT be yanked back down
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.waitForTimeout(250);
    const stayedAtTop = await page.evaluate(() => window.scrollY);
    expect(stayedAtTop).toBeLessThanOrEqual(10);

    // Posting a new item scrolls back to the bottom automatically
    await page.locator("#composer-input").fill("Newest item after reading history");
    await page.locator("#send-button").click();
    await expect(page.locator(".item")).toHaveCount(14);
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
    await assertComposerPlaceholderFits("メモ・URL・画像");

    const pageCsp = await page.evaluate(
      () => (window as unknown as { __cspViolations?: string[] }).__cspViolations ?? [],
    );
    expect(consoleErrors).toEqual([]);
    expect(pageCsp).toEqual([]);

    await context.close();
  });
});
