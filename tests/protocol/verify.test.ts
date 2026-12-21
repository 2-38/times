import { createHash } from "node:crypto";
import http from "node:http";
import { afterEach, describe, expect, it, vi } from "vitest";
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
  vi.restoreAllMocks();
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
  assetRedirectTo?: string;
  onFinalAssetRequest?: () => void;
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
      if (options?.assetRedirectTo) {
        res.writeHead(302, { location: options.assetRedirectTo });
        res.end();
        return;
      }
      res.writeHead(200, { "content-type": "application/octet-stream" });
      res.end(JSON.stringify(ghManifest));
      return;
    }
    if (pathname === "/assets/final-manifest.json") {
      options?.onFinalAssetRequest?.();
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

    // Redirecting to an untrusted host or plaintext HTTP downgrade must fail closed BEFORE issuing the hop request
    const untrustedRedirectFx = await startFixture({
      assetRedirectTo: "http://github.com/downgrade/build-manifest.json",
    });
    await expect(
      verifyDeployment({
        origin: untrustedRedirectFx.originUrl,
        githubApiBase: untrustedRedirectFx.githubApiUrl,
      }),
    ).rejects.toThrow(/untrusted redirected GitHub asset host/i);

    // Excess redirect hops must fail closed
    const loopRedirectFx = await startFixture({
      assetRedirectTo: "/assets/build-manifest.json",
    });
    await expect(
      verifyDeployment({
        origin: loopRedirectFx.originUrl,
        githubApiBase: loopRedirectFx.githubApiUrl,
      }),
    ).rejects.toThrow(/too many redirects/i);
  });

  it("blocks trusted -> untrusted -> trusted asset redirects with 0 outbound requests to the untrusted hop", async () => {
    let finalHits = 0;
    const fx = await startFixture({
      assetRedirectTo: "https://untrusted.example/bounce",
      onFinalAssetRequest: () => {
        finalHits += 1;
      },
    });

    const realFetch = globalThis.fetch;
    let initialAssetHits = 0;
    let untrustedHits = 0;
    const observedAssetRedirectModes: Array<RequestRedirect | undefined> = [];

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url =
        typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === `${fx.githubApiUrl}/assets/build-manifest.json`) {
        initialAssetHits += 1;
        observedAssetRedirectModes.push(init?.redirect);
      }
      if (new URL(url).hostname === "untrusted.example") {
        untrustedHits += 1;
        return new Response(null, {
          status: 302,
          headers: { location: `${fx.githubApiUrl}/assets/final-manifest.json` },
        });
      }
      return realFetch(input, init);
    });

    try {
      await expect(
        verifyDeployment({
          origin: fx.originUrl,
          githubApiBase: fx.githubApiUrl,
        }),
      ).rejects.toThrow(/untrusted redirected GitHub asset host/i);

      expect(initialAssetHits).toBe(1);
      expect(observedAssetRedirectModes).toEqual(["manual"]);
      expect(untrustedHits).toBe(0);
      expect(finalHits).toBe(0);
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it("allows legitimate trusted asset redirects under redirect: manual and strips Authorization across trusted origins", async () => {
    let finalHits = 0;
    const sameOriginFx = await startFixture({
      assetRedirectTo: "/assets/final-manifest.json",
      onFinalAssetRequest: () => {
        finalHits += 1;
      },
    });

    const realFetch = globalThis.fetch;
    const sameOriginRedirectModes: Array<RequestRedirect | undefined> = [];
    const sameOriginSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url =
        typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (
        url === `${sameOriginFx.githubApiUrl}/assets/build-manifest.json` ||
        url === `${sameOriginFx.githubApiUrl}/assets/final-manifest.json`
      ) {
        sameOriginRedirectModes.push(init?.redirect);
      }
      return realFetch(input, init);
    });

    try {
      const sameOriginRes = await verifyDeployment({
        origin: sameOriginFx.originUrl,
        githubApiBase: sameOriginFx.githubApiUrl,
      });
      expect(sameOriginRes.verified).toBe(true);
      expect(sameOriginRes.commit).toBe(COMMIT);
      expect(sameOriginRes.filesChecked).toBe(7);
      expect(finalHits).toBe(1);
      expect(sameOriginRedirectModes).toEqual(["manual", "manual"]);
    } finally {
      sameOriginSpy.mockRestore();
    }

    const crossOriginFx = await startFixture();
    const prevGitHubToken = process.env.GITHUB_TOKEN;

    const releaseUrl = `https://api.github.com/repos/kandotrun/times/releases/tags/build-${COMMIT}`;
    const initialAssetUrl = "https://api.github.com/repos/kandotrun/times/releases/assets/123";
    const finalAssetUrl = "https://objects.githubusercontent.com/assets/final-manifest.json";

    let releaseAuth: string | null = null;
    let initialAssetAuth: string | null = null;
    let initialAssetRedirect: RequestRedirect | undefined;
    let redirectedAssetAuth: string | null = null;
    let redirectedAssetRedirect: RequestRedirect | undefined;

    let crossOriginSpy: ReturnType<typeof vi.spyOn> | undefined;
    try {
      process.env.GITHUB_TOKEN = "test-token-for-redirect-strip";
      crossOriginSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
        const url =
          typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        const headers = new Headers(init?.headers);

        if (url === releaseUrl) {
          releaseAuth = headers.get("authorization");
          return new Response(
            JSON.stringify({
              tag_name: `build-${COMMIT}`,
              draft: false,
              target_commitish: COMMIT,
              assets: [{ name: "build-manifest.json", url: initialAssetUrl }],
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        if (url === initialAssetUrl) {
          initialAssetAuth = headers.get("authorization");
          initialAssetRedirect = init?.redirect;
          return new Response(null, {
            status: 302,
            headers: { location: finalAssetUrl },
          });
        }
        if (url === finalAssetUrl) {
          redirectedAssetAuth = headers.get("authorization");
          redirectedAssetRedirect = init?.redirect;
          return new Response(JSON.stringify(crossOriginFx.ghManifest), {
            status: 200,
            headers: { "content-type": "application/octet-stream" },
          });
        }
        return realFetch(input, init);
      });

      const crossOriginRes = await verifyDeployment({
        origin: crossOriginFx.originUrl,
        githubApiBase: "https://api.github.com",
      });
      expect(crossOriginRes.verified).toBe(true);
      expect(crossOriginRes.commit).toBe(COMMIT);
      expect(crossOriginRes.filesChecked).toBe(7);
      expect(releaseAuth).toBe("Bearer test-token-for-redirect-strip");
      expect(initialAssetAuth).toBe("Bearer test-token-for-redirect-strip");
      expect(initialAssetRedirect).toBe("manual");
      expect(redirectedAssetAuth).toBeNull();
      expect(redirectedAssetRedirect).toBe("manual");
    } finally {
      crossOriginSpy?.mockRestore();
      if (prevGitHubToken === undefined) {
        delete process.env.GITHUB_TOKEN;
      } else {
        process.env.GITHUB_TOKEN = prevGitHubToken;
      }
    }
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
      {
        label: "slash followed by whitespace on svg start tag is not self-closing",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script><svg/ ><title><iframe src="https://evil.example"></iframe></title></svg></body></html>`,
        expected: /iframe/i,
      },
      {
        label: "MathML integration tag mi inside SVG must not switch to HTML namespace",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script><svg><mi><title><iframe src="https://evil.example"></iframe></title></mi></svg></body></html>`,
        expected: /iframe/i,
      },
      {
        label: "quoted attribute inside closing tag must fail closed",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script></x a="><!--"><iframe src="https://evil.example"></iframe></body></html>`,
        expected: /malformed end tag/i,
      },
      {
        label: "quoted attribute inside textarea closing tag must fail closed",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script><textarea></textarea a="><!--"><iframe src="https://evil.example"></iframe></body></html>`,
        expected: /malformed closing tag/i,
      },
      {
        label: "noscript raw text in scripting-enabled browser must not let inner textarea hide following iframe",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script><noscript><textarea></noscript><iframe src="https://evil.example"></iframe></textarea></body></html>`,
        expected: /iframe/i,
      },
      {
        label: "unsafe elements inside noscript must also be rejected for scripting-disabled browsers",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script><noscript><iframe src="https://evil.example"></iframe></noscript></body></html>`,
        expected: /iframe/i,
      },
      {
        label: "MathML annotation-xml with duplicate encoding must follow first attribute",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script><math><annotation-xml encoding="image/svg+xml" encoding="text/html"><title><p><iframe src="https://evil.example"></iframe></p></title></annotation-xml></math></body></html>`,
        expected: /iframe/i,
      },
      {
        label: "MathML mglyph inside mi returns to foreign MathML context",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script><math><mi><mglyph><title><iframe src="https://evil.example"></iframe></title></mglyph></mi></math></body></html>`,
        expected: /iframe/i,
      },
      {
        label: "mismatched </svg> inside HTML element under foreignObject must not pop outer svg",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script><svg><foreignObject><div></svg></div></foreignObject><title><iframe src="https://evil.example"></iframe></title></svg></body></html>`,
        expected: /iframe/i,
      },
      {
        label: "ordinary SVG ancestor g closing an open SVG title must restore SVG context",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script><svg><g><title></g><title><script src="https://evil.example/x.js"></script></title></svg></body></html>`,
        expected: /unverified script src/i,
      },
      {
        label: "implied HTML p closure inside SVG foreignObject must not hide following SVG title iframe",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script><svg><foreignObject><p><div></div></foreignObject><title><iframe src="https://evil.example"></iframe></title></svg></body></html>`,
        expected: /iframe/i,
      },
      {
        label: "unsupported foreign integration points fail closed even without obvious inner tags",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script><svg><foreignObject><p>hi</p></foreignObject></svg></body></html>`,
        expected: /unsupported SVG HTML integration point/i,
      },
      {
        label: "MathML foreign content fails closed",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script><math><mi>x</mi></math></body></html>`,
        expected: /unsupported foreign element <math>/i,
      },
      {
        label: "unclosed SVG element fails closed",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script><svg><path d="M0 0" /></body></html>`,
        expected: /unmatched closing tag|unclosed foreign element/i,
      },
      {
        label: "frameset insertion mode ignoring title must fail closed",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><script type="module" src="/assets/app.deadbeef.js"></script><frameset><title><frame src="https://evil.example" onload="alert(1)"></title></frameset></html>`,
        expected: /unsupported <frameset>/i,
      },
      {
        label: "select insertion mode ignoring title must fail closed",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script><select><title><script src="/unverified.js"></script></title></select></body></html>`,
        expected: /unsupported <title> inside <select>/i,
      },
      {
        label: "self-closing slash on select still enters select insertion mode and fails closed",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script><select/><title><script src="/unverified.js"></script></title></select></body></html>`,
        expected: /unsupported <title> inside <select>/i,
      },
      {
        label: "SVG SMIL set/animate javascript URI must fail closed",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script><svg><a id="x"><text>click</text></a><set href="#x" attributeName="href" to="javascript:alert(1)"/></svg></body></html>`,
        expected: /javascript:|unsupported SVG/i,
      },
      {
        label: "SVG animate values list with javascript URI must fail closed",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script><svg><animate attributeName="href" values="#ok;javascript:alert(1)"/></svg></body></html>`,
        expected: /javascript:|unsupported SVG/i,
      },
      {
        label: "meta refresh with leading whitespace before delay and javascript URI must fail closed",
        html: `<!doctype html><html><head><meta http-equiv="refresh" content=" 0;url=javascript:alert(1)"><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script></body></html>`,
        expected: /javascript: URI detected in meta refresh/i,
      },
      {
        label: "uppercase hex entity in javascript URI must be decoded and rejected",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script><a href="java&#X73;cript:alert(1)">x</a></body></html>`,
        expected: /javascript:/i,
      },
      {
        label: "unterminated HTML comment must fail closed",
        html: `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.deadbeef.js"></script><!-- unterminated</body></html>`,
        expected: /unterminated HTML comment/i,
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

    // Benign comments, prose, noscript fallback, textarea, and inline SVG icons must pass when manifest matches
    const benignFx = await startFixture();
    const benignHtml = Buffer.from(
      `<!doctype html><html><head><title>times</title><link rel="stylesheet" href="/styles.css" /></head><body><!-- Avoid javascript: and <iframe> and onload= --><noscript><p>JavaScript required.</p></noscript><svg viewBox="0 0 24 24"><path d="M0 0" /></svg><textarea id="composer-input"></textarea><p>javascript: URL は使わないでください。</p><script type="module" src="/assets/app.deadbeef.js"></script></body></html>`,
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
