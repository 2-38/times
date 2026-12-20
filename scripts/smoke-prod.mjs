#!/usr/bin/env node
/**
 * Production smoke & security header verification script for https://times.2-38.com.
 */

import assert from "node:assert/strict";
import { verifyDeployment } from "../bin/times.mjs";

const origin = (process.argv[2] || "https://times.2-38.com").replace(/\/+$/, "");

async function checkHeaders(pathName, kind) {
  const res = await fetch(`${origin}${pathName}`, { redirect: "error" });
  assert.equal(res.status, 200, `Expected 200 on ${pathName}, got ${res.status}`);
  const h = res.headers;

  assert.equal(h.get("strict-transport-security"), "max-age=63072000; includeSubDomains");
  assert.equal(h.get("cross-origin-opener-policy"), "same-origin");
  assert.equal(h.get("cross-origin-resource-policy"), "same-origin");
  assert.equal(h.get("referrer-policy"), "no-referrer");
  assert.equal(h.get("x-content-type-options"), "nosniff");
  assert.equal(h.get("x-frame-options"), "DENY");
  assert.equal(h.get("access-control-allow-origin"), null);

  const pp = h.get("permissions-policy") || "";
  assert.ok(pp.includes("publickey-credentials-create=(self)"));
  assert.ok(pp.includes("publickey-credentials-get=(self)"));
  assert.ok(pp.includes("camera=()"));
  assert.ok(pp.includes("geolocation=()"));

  const csp = h.get("content-security-policy") || "";
  if (kind === "html") {
    assert.ok(csp.includes("require-trusted-types-for 'script'"));
    assert.ok(csp.includes("trusted-types times-app"));
    assert.ok(csp.includes("frame-ancestors 'none'"));
    assert.ok(!csp.includes("unsafe-inline"));
    assert.ok(!csp.includes("unsafe-eval"));
    assert.equal(h.get("cache-control"), "no-store, no-transform");
  } else if (kind === "api") {
    assert.ok(csp.includes("default-src 'none'"));
    assert.equal(h.get("cache-control"), "no-store, no-transform");
  }
  return res;
}

const htmlRes = await checkHeaders("/", "html");
const htmlBody = await htmlRes.text();
assert.ok(!htmlBody.includes("cloudflareinsights"), "unexpected third-party beacon script in HTML");

// Also verify browser-UA fetch receives no injected beacon script
const browserRes = await fetch(`${origin}/`, {
  redirect: "error",
  headers: {
    "user-agent":
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    accept: "text/html,application/xhtml+xml",
  },
});
const browserHtml = await browserRes.text();
assert.ok(
  !browserHtml.includes("cloudflareinsights"),
  "Cloudflare beacon injected on browser UA request",
);

const healthRes = await checkHeaders("/api/health", "api");
const health = await healthRes.json();
assert.equal(health.ok, true);
assert.equal(health.service, "times");

const manifestRes = await checkHeaders("/manifest.webmanifest", "other");
const webManifest = await manifestRes.json();
assert.equal(webManifest.name, "times");
assert.equal(webManifest.share_target?.action, "/share-target");

const skillRes = await checkHeaders("/SKILL.md", "other");
const skillText = await skillRes.text();
assert.ok(skillText.includes("times-mcp"), "SKILL.md missing times-mcp guide");
assert.ok(skillText.includes("passgrant"), "SKILL.md missing passgrant guide");
assert.equal(skillRes.headers.get("cache-control"), "no-store, no-transform");

const wellKnownMcpRes = await checkHeaders("/.well-known/mcp.json", "api");
const wellKnownMcp = await wellKnownMcpRes.json();
assert.equal(wellKnownMcp.name, "times-mcp");
assert.equal(wellKnownMcp.endpoint, `${origin}/mcp`);

const mcpInitRes = await fetch(`${origin}/mcp`, {
  method: "POST",
  redirect: "error",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
});
assert.equal(mcpInitRes.status, 200);
assert.equal(mcpInitRes.headers.get("cache-control"), "no-store, no-transform");
assert.ok((mcpInitRes.headers.get("content-security-policy") || "").includes("default-src 'none'"));
const mcpInit = await mcpInitRes.json();
assert.equal(mcpInit.result?.serverInfo?.name, "times-mcp");

const mcpSkillRes = await fetch(`${origin}/mcp`, {
  method: "POST",
  redirect: "error",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "skills/get", params: { name: "times" } }),
});
assert.equal(mcpSkillRes.status, 200);
const mcpSkill = await mcpSkillRes.json();
assert.equal(mcpSkill.result?.skill?.content, skillText);

const verifyResult = await verifyDeployment({ origin });
assert.equal(verifyResult.verified, true);

console.log(
  JSON.stringify(
    {
      ok: true,
      origin,
      health,
      verified: verifyResult.verified,
      commit: verifyResult.commit,
      filesChecked: verifyResult.filesChecked,
      trustAnchor: verifyResult.trustAnchor,
    },
    null,
    2,
  ),
);
