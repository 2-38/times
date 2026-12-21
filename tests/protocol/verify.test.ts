import { createHash } from "node:crypto";
import http from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import { verifyDeployment } from "../../bin/times.mjs";

const COMMIT = "a".repeat(40);

function sha256(content: string | Buffer): string {
  return createHash("sha256").update(content).digest("hex");
}

interface FixtureServers {
  originUrl: string;
  githubApiUrl: string;
  originFiles: Map<string, Buffer>;
  ghManifest: {
    schema: number;
    service: string;
    repository: string;
    commit: string;
    builtAt: string;
    files: Record<string, string>;
  };
  close: () => Promise<void>;
}

const cleanups: Array<() => Promise<void>> = [];

afterEach(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop();
    if (fn) await fn();
  }
});

async function startFixture(options?: {
  omitGitHubRelease?: boolean;
  draft?: boolean;
  targetCommitish?: string;
  assetUrlOverride?: string;
}): Promise<FixtureServers> {
  const html = `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script></body></html>`;
  const appJs = `console.log("times");`;
  const swJs = `self.addEventListener("install", () => {});`;
  const css = `body { color: #1c1c1e; }`;
  const webManifest = JSON.stringify({ name: "times" });
  const icon = `<svg xmlns="http://www.w3.org/2000/svg"></svg>`;
  const skill = `# times skill`;

  const originFiles = new Map<string, Buffer>([
    ["/", Buffer.from(html)],
    ["/assets/app.deadbeef.js", Buffer.from(appJs)],
    ["/sw.js", Buffer.from(swJs)],
    ["/styles.css", Buffer.from(css)],
    ["/manifest.webmanifest", Buffer.from(webManifest)],
    ["/icon.svg", Buffer.from(icon)],
    ["/SKILL.md", Buffer.from(skill)],
  ]);

  const filesDigest: Record<string, string> = {};
  for (const [p, buf] of originFiles.entries()) {
    filesDigest[p] = sha256(buf);
  }

  const ghManifest = {
    schema: 1,
    service: "times",
    repository: "kandotrun/times",
    commit: COMMIT,
    builtAt: "2026-12-20T00:00:00Z",
    files: { ...filesDigest },
  };
  originFiles.set("/.well-known/build-manifest.json", Buffer.from(JSON.stringify(ghManifest)));

  const originServer = http.createServer((req, res) => {
    const pathname = new URL(req.url || "/", "http://127.0.0.1").pathname;
    const body = originFiles.get(pathname);
    if (!body) {
      res.writeHead(404);
      res.end("not found");
      return;
    }
    res.writeHead(200, { "content-type": "application/octet-stream" });
    res.end(body);
  });

  await new Promise<void>((resolve) => originServer.listen(0, "127.0.0.1", () => resolve()));
  const originAddr = originServer.address() as { port: number };
  const originUrl = `http://127.0.0.1:${originAddr.port}`;

  const ghServer = http.createServer((req, res) => {
    const pathname = new URL(req.url || "/", "http://127.0.0.1").pathname;
    if (options?.omitGitHubRelease) {
      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ message: "Not Found" }));
      return;
    }
    if (pathname === `/repos/kandotrun/times/releases/tags/build-${COMMIT}`) {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          tag_name: `build-${COMMIT}`,
          draft: options?.draft ?? false,
          target_commitish: options?.targetCommitish ?? COMMIT,
          assets: [
            {
              name: "build-manifest.json",
              url: options?.assetUrlOverride ?? `${githubApiUrl}/assets/build-manifest.json`,
            },
          ],
        }),
      );
      return;
    }
    if (pathname === "/assets/build-manifest.json") {
      res.writeHead(200, { "content-type": "application/octet-stream" });
      res.end(JSON.stringify(ghManifest));
      return;
    }
    res.writeHead(404);
    res.end("not found");
  });

  await new Promise<void>((resolve) => ghServer.listen(0, "127.0.0.1", () => resolve()));
  const ghAddr = ghServer.address() as { port: number };
  const githubApiUrl = `http://127.0.0.1:${ghAddr.port}`;

  const close = async () => {
    await Promise.all([
      new Promise<void>((r) => originServer.close(() => r())),
      new Promise<void>((r) => ghServer.close(() => r())),
    ]);
  };
  cleanups.push(close);

  return { originUrl, githubApiUrl, originFiles, ghManifest, close };
}

describe("Fail-Closed GitHub build-manifest verification", () => {
  it("returns verified: true when all served files match GitHub Trust Anchor byte-for-byte", async () => {
    const fx = await startFixture();
    const res = await verifyDeployment({
      origin: fx.originUrl,
      githubApiBase: fx.githubApiUrl,
    });
    expect(res.verified).toBe(true);
    expect(res.commit).toBe(COMMIT);
    expect(res.filesChecked).toBe(7);
  });

  it("fails closed on a 1-byte tamper in delivered JS", async () => {
    const fx = await startFixture();
    const original = fx.originFiles.get("/assets/app.deadbeef.js")!;
    const tampered = Buffer.from(original);
    tampered[0] = (tampered[0] ?? 0) ^ 0x01;
    fx.originFiles.set("/assets/app.deadbeef.js", tampered);

    await expect(
      verifyDeployment({ origin: fx.originUrl, githubApiBase: fx.githubApiUrl }),
    ).rejects.toThrow(/byte mismatch.*app\.deadbeef\.js/i);
  });

  it("fails closed when an attacker injects an unknown <script> even if they also forge origin manifest", async () => {
    const fx = await startFixture();
    const evilHtml = `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script><script src="https://evil.example/steal.js"></script></body></html>`;
    fx.originFiles.set("/", Buffer.from(evilHtml));
    // Even if origin manifest is rewritten to match the evil HTML, GitHub Trust Anchor still catches it
    const forgedManifest = {
      ...fx.ghManifest,
      files: { ...fx.ghManifest.files, "/": sha256(evilHtml) },
    };
    fx.originFiles.set("/.well-known/build-manifest.json", Buffer.from(JSON.stringify(forgedManifest)));

    await expect(
      verifyDeployment({ origin: fx.originUrl, githubApiBase: fx.githubApiUrl }),
    ).rejects.toThrow(/differs from official trust anchor/i);

    // And even if a manifest itself somehow listed evil HTML, HTML integrity check still blocks unknown <script>
    fx.ghManifest.files["/"] = sha256(evilHtml);
    await expect(
      verifyDeployment({ origin: fx.originUrl, githubApiBase: fx.githubApiUrl }),
    ).rejects.toThrow(/unverified script src/i);
  });

  it("fails closed when commit is missing from GitHub Releases", async () => {
    const fx = await startFixture({ omitGitHubRelease: true });
    await expect(
      verifyDeployment({ origin: fx.originUrl, githubApiBase: fx.githubApiUrl }),
    ).rejects.toThrow(/GitHub trust anchor missing/i);
  });

  it("refuses --allow-unverified-local for remote HTTPS origins", async () => {
    await expect(
      verifyDeployment({
        origin: "https://times.2-38.com",
        allowUnverifiedLocal: true,
      }),
    ).rejects.toThrow(/strictly forbidden for remote origins/i);
  });

  it("fails closed on draft GitHub releases, target_commitish mismatch, and untrusted asset hosts", async () => {
    const draftFx = await startFixture({ draft: true });
    await expect(
      verifyDeployment({ origin: draftFx.originUrl, githubApiBase: draftFx.githubApiUrl }),
    ).rejects.toThrow(/draft/i);

    const mismatchFx = await startFixture({ targetCommitish: "b".repeat(40) });
    await expect(
      verifyDeployment({ origin: mismatchFx.originUrl, githubApiBase: mismatchFx.githubApiUrl }),
    ).rejects.toThrow(/target_commitish/i);

    const badHostFx = await startFixture({
      assetUrlOverride: "https://evil.example/build-manifest.json",
    });
    await expect(
      verifyDeployment({ origin: badHostFx.originUrl, githubApiBase: badHostFx.githubApiUrl }),
    ).rejects.toThrow(/untrusted.*asset host/i);

    await expect(
      verifyDeployment({
        origin: badHostFx.originUrl,
        githubApiBase: "http://api.github.com",
      }),
    ).rejects.toThrow(/https/i);
  });

  it("fails closed on unquoted/entity-encoded/data-prefixed links, unsafe attributes, Unicode offset shifts, SVG integration points, and commented scripts while allowing benign prose", async () => {
    const cases = [
      {
        label: "unquoted stylesheet link",
        html: `<!doctype html><html><head><link rel=stylesheet href=https://evil.example/x.css></head><body><script type="module" src="/assets/app.deadbeef.js"></script></body></html>`,
        expected: /unverified link href/i,
      },
      {
        label: "multi-token alternate stylesheet",
        html: `<!doctype html><html><head><link rel="alternate stylesheet" href="https://evil.example/x.css"></head><body><script type="module" src="/assets/app.deadbeef.js"></script></body></html>`,
        expected: /unverified link href/i,
      },
      {
        label: "data-rel preceding real rel=stylesheet",
        html: `<!doctype html><html><head><link data-rel="icon" rel="stylesheet" href="https://evil.example/x.css"></head><body><script type="module" src="/assets/app.deadbeef.js"></script></body></html>`,
        expected: /unverified link href/i,
      },
      {
        label: "data-href preceding real unverified href",
        html: `<!doctype html><html><head><link rel="stylesheet" data-href="/styles.css" href="https://evil.example/x.css"></head><body><script type="module" src="/assets/app.deadbeef.js"></script></body></html>`,
        expected: /unverified link href/i,
      },
      {
        label: "entity-encoded stylesheet rel",
        html: `<!doctype html><html><head><link rel="style&#115;heet" href="https://evil.example/x.css"></head><body><script type="module" src="/assets/app.deadbeef.js"></script></body></html>`,
        expected: /unverified link href/i,
      },
      {
        label: "unverified modulepreload link",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /><link rel="modulepreload" href="https://evil.example/evil.js" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script></body></html>`,
        expected: /unverified link href/i,
      },
      {
        label: "data-src preceding real unverified script src",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" data-src="/assets/app.deadbeef.js" src="https://evil.example/evil.js"></script></body></html>`,
        expected: /unverified script src/i,
      },
      {
        label: "slash-delimited inline event handler",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><svg/onload=alert(1)><script type="module" src="/assets/app.deadbeef.js"></script></body></html>`,
        expected: /inline event handler/i,
      },
      {
        label: "standalone equals sign before inline event handler",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><img = onerror="alert(1)" src="/styles.css"><script type="module" src="/assets/app.deadbeef.js"></script></body></html>`,
        expected: /malformed attribute|inline event handler/i,
      },
      {
        label: "entity-encoded javascript URI",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><a href="java&#x73;cript&colon;alert(1)">x</a><script type="module" src="/assets/app.deadbeef.js"></script></body></html>`,
        expected: /javascript:/i,
      },
      {
        label: "commented-out only script tag",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><!-- <script type="module" src="/assets/app.deadbeef.js"></script> --></body></html>`,
        expected: /script.*not found/i,
      },
      {
        label: "iframe after Unicode U+0130 character",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script><p>İ</p><iframe src="https://evil.example"></iframe></body></html>`,
        expected: /iframe/i,
      },
      {
        label: "iframe inside SVG title HTML integration point",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script><svg><title><iframe src="https://evil.example"></iframe></title></svg></body></html>`,
        expected: /iframe/i,
      },
      {
        label: "script inside foreign SVG element",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script><svg><script href="https://evil.example/x.js"/></svg></body></html>`,
        expected: /foreign content/i,
      },
      {
        label: "unknown uppercase named entity in script src must not normalize",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets&SOL;app.deadbeef.js"></script></body></html>`,
        expected: /unverified script src/i,
      },
      {
        label: "unterminated comment sequence inside textarea must not hide following script",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script><textarea><!--</textarea><script src="/unverified.js"></script></body></html>`,
        expected: /unverified script src/i,
      },
      {
        label: "unterminated comment sequence inside SVG title textarea must not hide following script",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script><svg><title><textarea><!--</textarea><script src="/unverified.js"></script></title></svg></body></html>`,
        expected: /unverified script src/i,
      },
    ];

    for (const tc of cases) {
      const fx = await startFixture();
      const buf = Buffer.from(tc.html);
      fx.originFiles.set("/", buf);
      fx.ghManifest.files["/"] = sha256(buf);
      fx.originFiles.set("/.well-known/build-manifest.json", Buffer.from(JSON.stringify(fx.ghManifest)));
      await expect(
        verifyDeployment({ origin: fx.originUrl, githubApiBase: fx.githubApiUrl }),
        tc.label,
      ).rejects.toThrow(tc.expected);
    }

    // Benign comments and prose mentioning javascript: / <iframe> / onload= must pass when manifest matches
    const benignFx = await startFixture();
    const benignHtml = Buffer.from(
      `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><!-- Avoid javascript: and <iframe> and onload= --><p>javascript: URL は使わないでください。</p><script type="module" src="/assets/app.deadbeef.js"></script></body></html>`,
    );
    benignFx.originFiles.set("/", benignHtml);
    benignFx.ghManifest.files["/"] = sha256(benignHtml);
    benignFx.originFiles.set(
      "/.well-known/build-manifest.json",
      Buffer.from(JSON.stringify(benignFx.ghManifest)),
    );
    const benignRes = await verifyDeployment({
      origin: benignFx.originUrl,
      githubApiBase: benignFx.githubApiUrl,
    });
    expect(benignRes.verified).toBe(true);
  });
});
