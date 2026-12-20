import type { Context } from "hono";
import type { Env } from "./types.ts";
import type { AuthContext } from "./auth/sessions.ts";
import { resolveSession } from "./auth/sessions.ts";
import { tooManyRequests, unauthorized } from "./errors.ts";
import { dailyHmacRateBucket } from "./security.ts";
import { nowMs } from "./util.ts";

export interface AppBindings {
  Bindings: Env;
  Variables: {
    auth: AuthContext | null;
    requestId: string;
  };
}

export type AppContext = Context<AppBindings>;

export async function getAuth(c: AppContext): Promise<AuthContext | null> {
  const existing = c.get("auth");
  if (existing !== undefined) return existing;
  const resolved = await resolveSession(c.req.raw, c.env);
  c.set("auth", resolved);
  return resolved;
}

export async function requireAuth(c: AppContext): Promise<AuthContext> {
  const auth = await getAuth(c);
  if (!auth) throw unauthorized();
  return auth;
}

export function rateLimitScale(env: Env): number {
  return env.APP_ORIGIN.startsWith("http://") ? 20 : 1;
}

export async function enforceRateLimit(
  c: AppContext,
  options: { scope: string; limit: number; windowMs: number },
): Promise<void> {
  const now = nowMs();
  const bucket = await dailyHmacRateBucket(c.req.raw, c.env, options.scope, now);
  const windowStart = Math.floor(now / options.windowMs) * options.windowMs;
  const expiresAt = windowStart + options.windowMs;
  const updated = await c.env.DB.prepare(
    `INSERT INTO rate_limits (bucket, window_start, count, expires_at)
     VALUES (?1, ?2, 1, ?3)
     ON CONFLICT(bucket, window_start) DO UPDATE SET count = count + 1
     RETURNING count`,
  )
    .bind(bucket, windowStart, expiresAt)
    .first<{ count: number }>();
  if ((updated?.count ?? 0) > options.limit) {
    throw tooManyRequests("too many requests");
  }
}

/** Deletes an R2 object immediately; queues for GC retry if R2 fails. */
export async function deleteR2OrQueue(env: Env, objectKeys: string[]): Promise<void> {
  if (objectKeys.length === 0) return;
  const now = nowMs();
  for (const key of objectKeys) {
    try {
      await env.MEDIA.delete(key);
    } catch {
      await env.DB.prepare(
        `INSERT INTO pending_r2_deletes (object_key, attempts, created_at, last_attempt_at)
         VALUES (?1, 1, ?2, ?2)
         ON CONFLICT(object_key) DO UPDATE SET attempts = attempts + 1, last_attempt_at = ?2`,
      )
        .bind(key, now)
        .run();
    }
  }
}
