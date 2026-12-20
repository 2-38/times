/// <reference types="@cloudflare/workers-types" />

/**
 * Worker entrypoint for times.2-38.com.
 *
 * - Enforces canonical host allowlist (blocks *.workers.dev).
 * - Applies strict HTTP security headers (Trusted Types CSP, HSTS, COOP, CORP,
 *   Referrer-Policy, X-Content-Type-Options, X-Frame-Options, Permissions-Policy,
 *   no-store on HTML & API).
 * - Rejects CORS / cross-origin browser writes.
 * - Never falls through /api/* to the SPA shell.
 */

import { Hono } from "hono";

import type { AppBindings } from "./context.ts";
import type { Env } from "./types.ts";
import { ApiError } from "./errors.ts";
import { applySecurityHeaders, isConfigHealthy } from "./security.ts";
import { authRoutes, sessionRoutes } from "./routes/auth.ts";
import { passkeyRoutes } from "./routes/passkeys.ts";
import { deviceRoutes } from "./routes/devices.ts";
import { itemRoutes } from "./routes/items.ts";
import { accountRoutes } from "./routes/account.ts";
import { agentRoutes } from "./routes/agent.ts";
import { passgrantRoutes } from "./routes/passgrant.ts";
import { handleMcpRequest, handleWellKnownMcp } from "./routes/mcp.ts";
import { runMaintenance } from "./maintenance.ts";

const app = new Hono<AppBindings>();

function classifyResponseKind(pathname: string, contentType: string | null): "api" | "html" | "sw" | "asset" | "other" {
  if (pathname.startsWith("/api/") || pathname === "/mcp" || pathname === "/.well-known/mcp.json") {
    return "api";
  }
  if (pathname === "/sw.js") return "sw";
  if (/^\/assets\/[^/]+\.[A-Za-z0-9_-]{6,}\./.test(pathname)) return "asset";
  if (pathname === "/" || (contentType && contentType.includes("text/html"))) return "html";
  return "other";
}

// 1. Canonical host & security header envelope
app.use("*", async (c, next) => {
  const url = new URL(c.req.url);
  const host = url.hostname;
  const isProdHost = host === c.env.WEBAUTHN_RP_ID;
  const isDevHost =
    (host === "localhost" || host === "127.0.0.1") && c.env.APP_ORIGIN.startsWith("http://");
  const isWorkersDev = host.endsWith(".workers.dev");

  if (isWorkersDev || !(isProdHost || isDevHost)) {
    const res = c.json({ error: { code: "NOT_FOUND", message: "not found" } }, 404);
    applySecurityHeaders(res.headers, "api");
    return res;
  }

  // Reject CORS preflight explicitly (strict same-origin service)
  if (c.req.method === "OPTIONS") {
    const res = new Response(null, { status: 403 });
    applySecurityHeaders(res.headers, "api");
    return res;
  }

  c.set("requestId", crypto.randomUUID());
  await next();

  const kind = classifyResponseKind(url.pathname, c.res.headers.get("content-type"));
  applySecurityHeaders(c.res.headers, kind);
});

// 2. Content-Type guard for API mutating requests
app.use("/api/*", async (c, next) => {
  if (["POST", "PUT", "PATCH"].includes(c.req.method)) {
    const ct = (c.req.header("content-type") ?? "").toLowerCase();
    const ok =
      ct.startsWith("application/json") || ct.startsWith("application/octet-stream");
    if (!ok) {
      return c.json(
        { error: { code: "UNSUPPORTED_MEDIA_TYPE", message: "unexpected content type" } },
        415,
      );
    }
  }
  await next();
});

// 3. Health endpoints (both /api/health and /api/v1/health)
const healthHandler = (c: { env: Env; json: (body: unknown, status?: number) => Response }) => {
  const healthy = isConfigHealthy(c.env);
  return c.json(
    {
      ok: healthy,
      service: "times",
      rpId: c.env.WEBAUTHN_RP_ID,
      registrationMode: c.env.REGISTRATION_MODE,
    },
    healthy ? 200 : 503,
  );
};
app.get("/api/health", (c) => healthHandler(c));
app.get("/api/v1/health", (c) => healthHandler(c));

// 4. API routes
app.route("/api/v1/auth", authRoutes);
app.route("/api/v1", sessionRoutes);
app.route("/api/v1", passkeyRoutes);
app.route("/api/v1", deviceRoutes);
app.route("/api/v1", itemRoutes);
app.route("/api/v1", accountRoutes);
app.route("/api/v1/passgrant", passgrantRoutes);
app.route("/api/agent", agentRoutes);

// 4b. Remote read-only SEP-2640 MCP discovery & JSON-RPC endpoint
app.get("/.well-known/mcp.json", (c) => handleWellKnownMcp(c.env));
app.all("/mcp", (c) => handleMcpRequest(c.req.raw, c.env));

// 5. Fallback for PWA Share Target if SW is not active yet — never read or store body!
app.post("/share-target", (c) => {
  return c.redirect("/", 303);
});

// 6. Never let missing /api/* routes fall through to SPA HTML
app.all("/api/*", (c) =>
  c.json({ error: { code: "NOT_FOUND", message: "not found" } }, 404),
);

// 7. Static assets and SPA shell
app.get("*", async (c) => {
  const response = await c.env.ASSETS.fetch(c.req.raw);
  const headers = new Headers(response.headers);
  const url = new URL(c.req.url);
  const kind = classifyResponseKind(url.pathname, headers.get("content-type"));
  applySecurityHeaders(headers, kind);

  if (response.body === null) {
    return new Response(null, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
});

// 8. Error & 404 handlers (never leak stack traces, keys, or plaintext)
app.onError((error, c) => {
  const status = error instanceof ApiError ? error.status : 500;
  const code = error instanceof ApiError ? error.code : "INTERNAL_ERROR";
  const isDev = c.env.APP_ORIGIN.startsWith("http://");
  const message =
    error instanceof ApiError
      ? error.message
      : isDev
        ? `${(error as Error).name}: ${(error as Error).message}`
        : "internal error";
  const res = c.json({ error: { code, message } }, status as never);
  applySecurityHeaders(res.headers, "api");
  return res;
});

app.notFound((c) => {
  const res = c.json({ error: { code: "NOT_FOUND", message: "not found" } }, 404);
  applySecurityHeaders(res.headers, "api");
  return res;
});

export default {
  fetch(request: Request, env: Env, ctx: ExecutionContext): Response | Promise<Response> {
    return app.fetch(request, env, ctx);
  },
  scheduled(_event: ScheduledController, env: Env, ctx: ExecutionContext): void {
    ctx.waitUntil(runMaintenance(env));
  },
};
