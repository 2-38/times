/// <reference types="@cloudflare/workers-types" />

export interface Env {
  DB: D1Database;
  MEDIA: R2Bucket;
  ASSETS: Fetcher;

  APP_ORIGIN: string;
  WEBAUTHN_RP_ID: string;
  WEBAUTHN_RP_NAME: string;
  REGISTRATION_MODE: string;
  ACCOUNT_MAX_BYTES: string;
  ACCOUNT_MAX_ITEMS: string;
  GLOBAL_MAX_BYTES: string;

  /** Required secret (>= 32 chars) for daily HMAC IP rate limiting; fail-closed if unset. */
  RATE_LIMIT_SECRET?: string;
}

export interface SessionRow {
  token_hash32: ArrayBuffer;
  sid: string;
  account_id: string;
  client_kind: "web" | "cli";
  device_id: string | null;
  scope: "pending" | "active" | "recovery";
  auth_epoch: number;
  created_at: number;
  absolute_expires_at: number;
  idle_expires_at: number;
  stepup_at: number | null;
  revoked_at: number | null;
}
