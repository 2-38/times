/**
 * Shared protocol constants, quotas, and timing windows.
 */

export const FORMAT_VERSION = 1;
export const KEY_BYTES = 32;
export const NONCE_BYTES = 12;
export const NONCE_PREFIX_BYTES = 8;
export const TAG_BYTES = 16;

export const MAX_ITEM_TEXT_CHARS = 65_536;
export const MAX_ITEM_BODY_CIPHER_BYTES = 262_144; // 256 KiB

/** Up to 100 MiB per attachment; files > 4 MiB are encrypted and uploaded in 4 MiB chunks. */
export const MAX_ATTACHMENT_PLAIN_BYTES = 100 * 1024 * 1024; // 100 MiB
export const ATTACHMENT_CHUNK_PLAIN_BYTES = 4 * 1024 * 1024; // 4 MiB
export const ATTACHMENT_CHUNK_CIPHER_BYTES = ATTACHMENT_CHUNK_PLAIN_BYTES + TAG_BYTES;
export const MAX_ATTACHMENT_CHUNKS = Math.ceil(
  MAX_ATTACHMENT_PLAIN_BYTES / ATTACHMENT_CHUNK_PLAIN_BYTES,
); // 25 chunks
/** Single-PUT limit (kept <= 4 MiB + tag; larger files use chunked upload). */
export const MAX_SINGLE_ATTACHMENT_CIPHER_BYTES = ATTACHMENT_CHUNK_CIPHER_BYTES;
export const MAX_ATTACHMENTS_PER_ITEM = 8;

export const CHALLENGE_TTL_MS = 5 * 60 * 1000;
export const DEVICE_LINK_TTL_MS = 5 * 60 * 1000;
export const STEPUP_TTL_MS = 5 * 60 * 1000;
export const SESSION_IDLE_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
export const SESSION_ABSOLUTE_TTL_MS = 90 * 24 * 60 * 60 * 1000; // 90 days
export const CLI_TOKEN_TTL_MS = 365 * 24 * 60 * 60 * 1000; // 365 days

export const DEFAULT_LIST_LIMIT = 50;
export const MAX_LIST_LIMIT = 100;
