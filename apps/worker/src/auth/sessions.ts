/**
 * Session management and strict CSRF / Origin verification.
 *
 * - Web uses `__Host-times_session` (HTTPS) or `times_session` (local http dev)
 *   with `HttpOnly; Path=/; SameSite=Strict; Secure`.
 * - CLI uses scoped Bearer device tokens (`Authorization: Bearer ...`) without cookies.
 * - Only SHA-256 hashes of session tokens are stored in D1.
 */

import type { Env, SessionRow } from "../types.ts";
import { ApiError, forbidden, unauthorized } from "../errors.ts";
import { bytesToBase64Url, nowMs, sha256, toArrayBuffer } from "../util.ts";
import {
  CLI_TOKEN_TTL_MS,
  SESSION_ABSOLUTE_TTL_MS,
  SESSION_IDLE_TTL_MS,
  STEPUP_TTL_MS,
} from "../../../../packages/protocol/src/limits.ts";

export const SESSION_COOKIE = "__Host-times_session";

export function sessionCookieName(env: Env): string {
  return env.APP_ORIGIN.startsWith("https://") ? SESSION_COOKIE : "times_session";
}

export interface AuthContext {
  session: SessionRow;
  accountId: string;
  clientKind: "web" | "cli";
  deviceId: string | null;
  scope: "pending" | "active" | "recovery";
  via: "cookie" | "bearer";
}

function parseCookies(header: string | null): Map<string, string> {
  const out = new Map<string, string>();
  if (!header) return out;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    out.set(part.slice(0, idx).trim(), part.slice(idx + 1).trim());
  }
  return out;
}

export function isAllowedWebOrigin(origin: string | null, env: Env): boolean {
  if (!origin) return false;
  if (origin === env.APP_ORIGIN) return true;
  if (env.APP_ORIGIN.startsWith("http://")) {
    return (
      origin.startsWith("http://localhost:") ||
      origin.startsWith("http://127.0.0.1:")
    );
  }
  return false;
}

export function assertSameOriginRequest(request: Request, env: Env): void {
  const secFetchSite = request.headers.get("sec-fetch-site");
  if (secFetchSite === "cross-site") {
    throw forbidden("cross-site request rejected", "ORIGIN_REJECTED");
  }
  const origin = request.headers.get("origin");
  if (!isAllowedWebOrigin(origin, env)) {
    throw forbidden("origin is not allowed", "ORIGIN_REJECTED");
  }
  if (request.headers.get("x-times-request") !== "1") {
    throw forbidden("missing request marker", "CSRF_REQUIRED");
  }
}

export function readSessionToken(
  request: Request,
  env: Env,
): { token: string; via: "cookie" | "bearer" } | null {
  const authorization = request.headers.get("authorization");
  if (authorization && /^Bearer\s+/i.test(authorization)) {
    const token = authorization.replace(/^Bearer\s+/i, "").trim();
    if (token.length > 0) return { token, via: "bearer" };
  }
  const cookies = parseCookies(request.headers.get("cookie"));
  const token = cookies.get(sessionCookieName(env)) ?? cookies.get(SESSION_COOKIE);
  if (token && token.length > 0) return { token, via: "cookie" };
  return null;
}

export function assertWriteRequestAllowed(
  request: Request,
  via: "cookie" | "bearer",
  env: Env,
): void {
  const cookieHeader = request.headers.get("cookie") ?? "";
  const hasCookie =
    cookieHeader.includes(`${SESSION_COOKIE}=`) || cookieHeader.includes("times_session=");
  if (hasCookie && via === "bearer") {
    throw new ApiError(400, "MIXED_AUTH", "cookie and bearer cannot be mixed");
  }
  if (via === "cookie") {
    assertSameOriginRequest(request, env);
    return;
  }
  // Bearer tokens are exclusively for non-browser CLI clients.
  const origin = request.headers.get("origin");
  if (origin !== null) {
    throw forbidden("bearer token cannot be used from a browser origin", "BEARER_ORIGIN_REJECTED");
  }
}

export async function resolveSession(
  request: Request,
  env: Env,
): Promise<AuthContext | null> {
  const found = readSessionToken(request, env);
  if (!found) return null;
  const hash = await sha256(new TextEncoder().encode(found.token));
  const row = await env.DB.prepare(
    `SELECT s.token_hash32, s.sid, s.account_id, s.client_kind, s.device_id, s.scope,
            s.auth_epoch, s.created_at, s.absolute_expires_at, s.idle_expires_at,
            s.stepup_at, s.revoked_at,
            a.auth_epoch AS account_epoch, a.status AS account_status,
            d.revoked_at AS device_revoked_at
       FROM sessions s
       JOIN accounts a ON a.id = s.account_id
       LEFT JOIN cli_devices d ON d.id = s.device_id
      WHERE s.token_hash32 = ?1`,
  )
    .bind(toArrayBuffer(hash))
    .first<
      SessionRow & {
        account_epoch: number;
        account_status: string;
        device_revoked_at: number | null;
      }
    >();
  if (!row) return null;
  if (row.revoked_at !== null) return null;
  if (row.client_kind === "cli" && (!row.device_id || row.device_revoked_at !== null)) {
    return null;
  }
  if (found.via === "cookie" && row.client_kind !== "web") return null;
  if (found.via === "bearer" && row.client_kind !== "cli") return null;

  const now = nowMs();
  if (row.absolute_expires_at <= now || row.idle_expires_at <= now) return null;
  if (row.auth_epoch !== row.account_epoch) return null;
  if (row.account_status === "deleting") return null;

  return {
    session: row,
    accountId: row.account_id,
    clientKind: row.client_kind,
    deviceId: row.device_id,
    scope: row.scope,
    via: found.via,
  };
}

export async function issueSession(
  env: Env,
  options: {
    accountId: string;
    clientKind: "web" | "cli";
    deviceId?: string | null;
    scope: "pending" | "active" | "recovery";
    authEpoch: number;
  },
): Promise<{ token: string; sid: string; expiresAt: number }> {
  const token = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32)));
  const hash = await sha256(new TextEncoder().encode(token));
  const now = nowMs();
  const sid = crypto.randomUUID();
  const absTtl = options.clientKind === "cli" ? CLI_TOKEN_TTL_MS : SESSION_ABSOLUTE_TTL_MS;
  const idleTtl = options.clientKind === "cli" ? CLI_TOKEN_TTL_MS : SESSION_IDLE_TTL_MS;

  await env.DB.prepare(
    `INSERT INTO sessions
       (token_hash32, sid, account_id, client_kind, device_id, scope, auth_epoch,
        created_at, absolute_expires_at, idle_expires_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)`,
  )
    .bind(
      toArrayBuffer(hash),
      sid,
      options.accountId,
      options.clientKind,
      options.deviceId ?? null,
      options.scope,
      options.authEpoch,
      now,
      now + absTtl,
      now + idleTtl,
    )
    .run();

  return { token, sid, expiresAt: now + absTtl };
}

export async function touchSession(env: Env, auth: AuthContext): Promise<void> {
  const now = nowMs();
  if (auth.clientKind === "cli" && auth.deviceId) {
    await env.DB.prepare(`UPDATE cli_devices SET last_used_at = ?1 WHERE id = ?2`)
      .bind(now, auth.deviceId)
      .run();
    return;
  }
  if (auth.session.idle_expires_at - now < SESSION_IDLE_TTL_MS - 60_000) {
    await env.DB.prepare(`UPDATE sessions SET idle_expires_at = ?1 WHERE sid = ?2`)
      .bind(now + SESSION_IDLE_TTL_MS, auth.session.sid)
      .run();
  }
}

export function requireStepUp(auth: AuthContext): void {
  if (auth.clientKind !== "web") {
    throw forbidden("browser passkey confirmation required", "STEPUP_REQUIRED");
  }
  const at = auth.session.stepup_at;
  if (at === null || nowMs() - at > STEPUP_TTL_MS) {
    throw forbidden("recent passkey re-authentication required", "STEPUP_REQUIRED");
  }
}

export function requireActiveScope(auth: AuthContext): void {
  if (auth.scope !== "active") {
    throw forbidden("active session required", "SCOPE_REQUIRED");
  }
}

export function sessionCookie(token: string, env: Env): string {
  const secure = env.APP_ORIGIN.startsWith("https://") ? "; Secure" : "";
  return `${sessionCookieName(env)}=${token}; HttpOnly; Path=/; SameSite=Strict${secure}; Max-Age=${Math.floor(SESSION_ABSOLUTE_TTL_MS / 1000)}`;
}

export function clearSessionCookie(env: Env): string {
  const secure = env.APP_ORIGIN.startsWith("https://") ? "; Secure" : "";
  return `${sessionCookieName(env)}=; HttpOnly; Path=/; SameSite=Strict${secure}; Max-Age=0`;
}

export { unauthorized };
