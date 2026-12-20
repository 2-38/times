/**
 * Security headers, fail-closed config validation, and daily HMAC rate limiting.
 */

import type { Env } from "./types.ts";
import { serviceUnavailable } from "./errors.ts";
import { toHex } from "./util.ts";

export const HTML_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' blob:",
  "media-src 'self' blob:",
  "connect-src 'self'",
  "worker-src 'self'",
  "manifest-src 'self'",
  "frame-src 'none'",
  "object-src 'none'",
  "base-uri 'none'",
  "frame-ancestors 'none'",
  "form-action 'none'",
  "require-trusted-types-for 'script'",
  "trusted-types times-app",
].join("; ");

export const API_CSP = [
  "default-src 'none'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
  "form-action 'none'",
].join("; ");

export const PERMISSIONS_POLICY = [
  "publickey-credentials-create=(self)",
  "publickey-credentials-get=(self)",
  "clipboard-write=(self)",
  "camera=()",
  "microphone=()",
  "geolocation=()",
  "usb=()",
  "bluetooth=()",
  "payment=()",
  "display-capture=()",
  "interest-cohort=()",
].join(", ");

export const HSTS_VALUE = "max-age=63072000; includeSubDomains";

export function applySecurityHeaders(
  headers: Headers,
  kind: "api" | "html" | "sw" | "asset" | "other",
): void {
  headers.set("strict-transport-security", HSTS_VALUE);
  headers.set("cross-origin-opener-policy", "same-origin");
  headers.set("cross-origin-resource-policy", "same-origin");
  headers.set("referrer-policy", "no-referrer");
  headers.set("x-content-type-options", "nosniff");
  headers.set("x-frame-options", "DENY");
  headers.set("permissions-policy", PERMISSIONS_POLICY);
  headers.delete("access-control-allow-origin");
  headers.delete("access-control-allow-credentials");

  if (kind === "api") {
    headers.set("content-security-policy", API_CSP);
    headers.set("cache-control", "no-store, no-transform");
  } else if (kind === "html") {
    headers.set("content-security-policy", HTML_CSP);
    headers.set("cache-control", "no-store, no-transform");
  } else if (kind === "sw") {
    headers.set("content-security-policy", HTML_CSP);
    headers.set("cache-control", "no-cache");
    headers.set("service-worker-allowed", "/");
  } else if (kind === "asset") {
    headers.set("content-security-policy", HTML_CSP);
    headers.set("cache-control", "public, max-age=31536000, immutable");
  } else {
    headers.set("content-security-policy", HTML_CSP);
    headers.set("cache-control", "no-store, no-transform");
  }
}

export function positiveIntEnv(value: string | undefined, fallback?: number): number {
  if (typeof value === "string" && /^[1-9]\d*$/.test(value) && Number.isSafeInteger(Number(value))) {
    return Number(value);
  }
  if (fallback !== undefined) return fallback;
  throw serviceUnavailable("server configuration incomplete");
}

/** Fail-closed verification that required secrets and origin config are present. */
export function assertSecretsConfigured(env: Env): string {
  const secret = env.RATE_LIMIT_SECRET;
  if (typeof secret !== "string" || secret.length < 32) {
    throw serviceUnavailable("server secrets not configured");
  }
  if (typeof env.APP_ORIGIN !== "string" || typeof env.WEBAUTHN_RP_ID !== "string") {
    throw serviceUnavailable("server origin not configured");
  }
  return secret;
}

export function isConfigHealthy(env: Env): boolean {
  try {
    assertSecretsConfigured(env);
    positiveIntEnv(env.ACCOUNT_MAX_BYTES);
    positiveIntEnv(env.ACCOUNT_MAX_ITEMS);
    positiveIntEnv(env.GLOBAL_MAX_BYTES);
    return true;
  } catch {
    return false;
  }
}

/**
 * Computes a daily HMAC-SHA256 rate-limit bucket key so raw client IP addresses
 * are never stored in D1 or logs and cannot be correlated across days.
 */
export async function dailyHmacRateBucket(
  request: Request,
  env: Env,
  scope: string,
  now: number,
): Promise<string> {
  const secret = assertSecretsConfigured(env);
  const day = new Date(now).toISOString().slice(0, 10);
  const isDev = env.APP_ORIGIN.startsWith("http://");
  const ip =
    request.headers.get("cf-connecting-ip") ??
    (isDev ? request.headers.get("x-forwarded-for") ?? "127.0.0.1" : "unknown");

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${day}\n${scope}\n${ip}`)),
  );
  return `${scope}:${day}:${toHex(sig).slice(0, 32)}`;
}
