#!/usr/bin/env node
/**
 * times — Zero-knowledge CLI for times.2-38.com (Node.js 22+/24+, zero runtime dependencies).
 *
 * Security invariants:
 * - Never handles passkeys, passwords, or recovery keys. Pairs via browser-approved
 *   ECDH P-256 + HKDF-SHA256 + AES-256-GCM VMK handoff (`times link`).
 * - Before every network operation, verifies served origin assets byte-for-byte
 *   against the independent GitHub Trust Anchor build manifest (Fail-Closed).
 * - Strips EXIF/GPS/XMP metadata from JPEG, PNG, and WebP images before client-side
 *   AES-256-GCM encryption.
 */

import { createHash } from "node:crypto";
import { realpathSync } from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_ORIGIN = "https://times.2-38.com";
const DEFAULT_GITHUB_API = "https://api.github.com";
const REPOSITORY = "kandotrun/times";
const FORMAT_VERSION = 1;
const KEY_BYTES = 32;
const NONCE_BYTES = 12;
const NONCE_PREFIX_BYTES = 8;
const TAG_BYTES = 16;
const MAX_ATTACHMENT_PLAIN_BYTES = 100 * 1024 * 1024;
const ATTACHMENT_CHUNK_PLAIN_BYTES = 4 * 1024 * 1024;

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

/* ------------------------------------------------------------------ */
/* Encoding & Crypto Primitives (matching packages/protocol)           */
/* ------------------------------------------------------------------ */

const B64_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B64_MAP = new Map(Array.from(B64_ALPHA, (c, i) => [c, i]));

export function toBase64Url(bytes) {
  let out = "";
  for (let i = 0; i < bytes.byteLength; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < bytes.byteLength ? bytes[i + 1] : undefined;
    const b2 = i + 2 < bytes.byteLength ? bytes[i + 2] : undefined;
    out += B64_ALPHA[b0 >> 2];
    out += B64_ALPHA[((b0 & 0x03) << 4) | ((b1 ?? 0) >> 4)];
    if (b1 === undefined) break;
    out += B64_ALPHA[((b1 & 0x0f) << 2) | ((b2 ?? 0) >> 6)];
    if (b2 === undefined) break;
    out += B64_ALPHA[b2 & 0x3f];
  }
  return out;
}

export function fromBase64Url(input) {
  if (typeof input !== "string" || input.length === 0) return new Uint8Array(0);
  if (/[^A-Za-z0-9_-]/.test(input) || input.length % 4 === 1) {
    throw new TypeError("invalid base64url");
  }
  const out = [];
  for (let i = 0; i < input.length; i += 4) {
    const c0 = B64_MAP.get(input[i]);
    const c1 = B64_MAP.get(input[i + 1]);
    const c2 = i + 2 < input.length ? B64_MAP.get(input[i + 2]) : undefined;
    const c3 = i + 3 < input.length ? B64_MAP.get(input[i + 3]) : undefined;
    if (c0 === undefined || c1 === undefined) throw new TypeError("invalid base64url");
    out.push((c0 << 2) | (c1 >> 4));
    if (c2 === undefined) break;
    out.push(((c1 & 0x0f) << 4) | (c2 >> 2));
    if (c3 === undefined) break;
    out.push(((c2 & 0x03) << 6) | c3);
  }
  const bytes = new Uint8Array(out);
  if (toBase64Url(bytes) !== input) {
    throw new TypeError("non-canonical base64url");
  }
  return bytes;
}

function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

async function sha256Bytes(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

function uuidToBytes(uuid) {
  const hex = uuid.replace(/-/g, "");
  if (!/^[0-9a-fA-F]{32}$/.test(hex)) throw new TypeError("invalid UUID");
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function encode(...fields) {
  const parts = [];
  let total = 0;
  for (const field of fields) {
    let bytes;
    if (field instanceof Uint8Array) bytes = field;
    else if (typeof field === "string") bytes = encoder.encode(field);
    else if (typeof field === "number" || typeof field === "bigint") {
      bytes = new Uint8Array(8);
      new DataView(bytes.buffer).setBigUint64(0, BigInt(field), false);
    } else {
      throw new TypeError("unsupported field");
    }
    const len = new Uint8Array(4);
    new DataView(len.buffer).setUint32(0, bytes.byteLength, false);
    parts.push(len, bytes);
    total += 4 + bytes.byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.byteLength;
  }
  return out;
}

function concat(...parts) {
  let total = 0;
  for (const p of parts) total += p.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.byteLength;
  }
  return out;
}

async function hkdfSha256(ikm, salt, info, length = KEY_BYTES) {
  const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info },
    key,
    length * 8,
  );
  return new Uint8Array(bits);
}

async function aesGcmEncrypt(key, nonce, plaintext, aad) {
  const ck = await crypto.subtle.importKey("raw", key, "AES-GCM", false, ["encrypt"]);
  return new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
      ck,
      plaintext,
    ),
  );
}

async function aesGcmDecrypt(key, nonce, ciphertext, aad) {
  if (ciphertext.byteLength < TAG_BYTES) throw new Error("ciphertext shorter than tag");
  const ck = await crypto.subtle.importKey("raw", key, "AES-GCM", false, ["decrypt"]);
  return new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
      ck,
      ciphertext,
    ),
  );
}

function itemAad(ctx, kind, attachmentId) {
  const version = ctx.version ?? FORMAT_VERSION;
  if (kind === "attachment") {
    return encode(
      "times/v1/item",
      ctx.origin,
      uuidToBytes(ctx.accountId),
      uuidToBytes(ctx.itemId),
      kind,
      version,
      uuidToBytes(attachmentId),
    );
  }
  return encode(
    "times/v1/item",
    ctx.origin,
    uuidToBytes(ctx.accountId),
    uuidToBytes(ctx.itemId),
    kind,
    version,
  );
}

async function deriveAttachmentKey(dek, ctx, attachmentId) {
  return hkdfSha256(
    dek,
    uuidToBytes(attachmentId),
    encode(
      "times/v1/attachment-key",
      ctx.origin,
      uuidToBytes(ctx.accountId),
      uuidToBytes(ctx.itemId),
      ctx.version ?? FORMAT_VERSION,
    ),
    KEY_BYTES,
  );
}

function attachmentChunkNonce(noncePrefix, chunkIndex) {
  const out = new Uint8Array(NONCE_BYTES);
  out.set(noncePrefix, 0);
  new DataView(out.buffer).setUint32(8, chunkIndex, false);
  return out;
}

function attachmentChunkAad(ctx, attachmentId, chunkIndex, chunkCount, totalPlainBytes, chunkPlainBytes) {
  return encode(
    "times/v1/item",
    ctx.origin,
    uuidToBytes(ctx.accountId),
    uuidToBytes(ctx.itemId),
    "attachment-chunk",
    ctx.version ?? FORMAT_VERSION,
    uuidToBytes(attachmentId),
    chunkIndex,
    chunkCount,
    totalPlainBytes,
    chunkPlainBytes,
  );
}

/* ------------------------------------------------------------------ */
/* Client-side EXIF/XMP/IPTC Stripper (JPEG, PNG, WebP)                */
/* ------------------------------------------------------------------ */

const PNG_SIG = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const PNG_STRIP = new Set(["eXIf", "tEXt", "zTXt", "iTXt", "tIME"]);
const WEBP_STRIP = new Set(["EXIF", "XMP "]);

function asciiAt(buf, offset, len) {
  let out = "";
  for (let i = 0; i < len; i++) out += String.fromCharCode(buf[offset + i] ?? 0);
  return out;
}

export function stripImageMetadata(bytes) {
  // JPEG
  if (bytes.byteLength >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    const parts = [bytes.subarray(0, 2)];
    let offset = 2;
    let stripped = false;
    while (offset + 1 < bytes.byteLength) {
      while (offset < bytes.byteLength && bytes[offset] === 0xff) offset++;
      if (offset >= bytes.byteLength) break;
      const marker = bytes[offset++];
      if (marker === 0xd9) {
        parts.push(new Uint8Array([0xff, 0xd9]));
        break;
      }
      if ((marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) {
        parts.push(new Uint8Array([0xff, marker]));
        continue;
      }
      if (offset + 1 >= bytes.byteLength) break;
      const segLen = (bytes[offset] << 8) | bytes[offset + 1];
      if (segLen < 2 || offset + segLen > bytes.byteLength) return { bytes, stripped: false };
      if (marker === 0xda) {
        parts.push(new Uint8Array([0xff, 0xda]), bytes.subarray(offset));
        break;
      }
      if ((marker >= 0xe1 && marker <= 0xef) || marker === 0xfe) {
        stripped = true;
      } else {
        parts.push(new Uint8Array([0xff, marker]), bytes.subarray(offset, offset + segLen));
      }
      offset += segLen;
    }
    return { bytes: stripped ? concat(...parts) : bytes, stripped };
  }

  // PNG
  if (
    bytes.byteLength >= 8 &&
    PNG_SIG.every((b, idx) => bytes[idx] === b)
  ) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const parts = [bytes.subarray(0, 8)];
    let offset = 8;
    let stripped = false;
    while (offset + 12 <= bytes.byteLength) {
      const length = view.getUint32(offset, false);
      const type = asciiAt(bytes, offset + 4, 4);
      const chunkTotal = 12 + length;
      if (offset + chunkTotal > bytes.byteLength) return { bytes, stripped: false };
      if (PNG_STRIP.has(type)) stripped = true;
      else parts.push(bytes.subarray(offset, offset + chunkTotal));
      offset += chunkTotal;
      if (type === "IEND") break;
    }
    return { bytes: stripped ? concat(...parts) : bytes, stripped };
  }

  // WebP
  if (
    bytes.byteLength >= 12 &&
    asciiAt(bytes, 0, 4) === "RIFF" &&
    asciiAt(bytes, 8, 4) === "WEBP"
  ) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const chunks = [];
    let offset = 12;
    let stripped = false;
    while (offset + 8 <= bytes.byteLength) {
      const fourcc = asciiAt(bytes, offset, 4);
      const size = view.getUint32(offset + 4, true);
      const padded = size + (size % 2);
      const total = 8 + padded;
      if (offset + total > bytes.byteLength) return { bytes, stripped: false };
      if (WEBP_STRIP.has(fourcc)) {
        stripped = true;
      } else if (fourcc === "VP8X" && size >= 10) {
        const copy = bytes.slice(offset, offset + total);
        if ((copy[8] & 0x0c) !== 0) {
          copy[8] &= ~0x0c;
          stripped = true;
        }
        chunks.push(copy);
      } else {
        chunks.push(bytes.subarray(offset, offset + total));
      }
      offset += total;
    }
    if (!stripped) return { bytes, stripped: false };
    const body = concat(...chunks);
    const header = new Uint8Array(12);
    header.set([0x52, 0x49, 0x46, 0x46], 0);
    new DataView(header.buffer).setUint32(4, 4 + body.byteLength, true);
    header.set([0x57, 0x45, 0x42, 0x50], 8);
    return { bytes: concat(header, body), stripped: true };
  }

  return { bytes, stripped: false };
}

/* ------------------------------------------------------------------ */
/* Fail-Closed Build Manifest & GitHub Trust Anchor Verification       */
/* ------------------------------------------------------------------ */

function isLoopbackOrigin(originUrl) {
  const host = originUrl.hostname;
  return (
    originUrl.protocol === "http:" &&
    (host === "localhost" || host === "127.0.0.1" || host === "[::1]")
  );
}

function validateManifestShape(manifest, label) {
  if (typeof manifest !== "object" || manifest === null || Array.isArray(manifest)) {
    throw new Error(`${label}: manifest must be a JSON object`);
  }
  if (manifest.schema !== 1 || manifest.service !== "times") {
    throw new Error(`${label}: unsupported manifest schema/service`);
  }
  if (manifest.repository !== REPOSITORY) {
    throw new Error(`${label}: repository mismatch (expected ${REPOSITORY}, got ${manifest.repository})`);
  }
  if (typeof manifest.commit !== "string" || !/^[0-9a-f]{40}$/.test(manifest.commit)) {
    throw new Error(`${label}: invalid commit SHA`);
  }
  if (typeof manifest.files !== "object" || manifest.files === null || Array.isArray(manifest.files)) {
    throw new Error(`${label}: files map missing`);
  }
  const entries = Object.entries(manifest.files);
  if (entries.length === 0) {
    throw new Error(`${label}: files map is empty`);
  }
  for (const [p, digest] of entries) {
    if (!p.startsWith("/") || p.includes("..")) {
      throw new Error(`${label}: invalid file path ${p}`);
    }
    if (typeof digest !== "string" || !/^[0-9a-f]{64}$/.test(digest)) {
      throw new Error(`${label}: invalid sha256 digest for ${p}`);
    }
  }
  const required = ["/", "/sw.js", "/styles.css", "/manifest.webmanifest", "/icon.svg", "/SKILL.md"];
  for (const req of required) {
    if (!Object.hasOwn(manifest.files, req)) {
      throw new Error(`${label}: missing required file ${req}`);
    }
  }
  const hasAppBundle = Object.keys(manifest.files).some((p) =>
    /^\/assets\/app\.[A-Za-z0-9_-]+\.js$/.test(p),
  );
  if (!hasAppBundle) {
    throw new Error(`${label}: missing hashed app bundle entry`);
  }
  return manifest;
}

function inspectHtmlIntegrity(htmlBytes, originUrl, allowedPaths) {
  const html = decoder.decode(htmlBytes);

  // Reject dangerous inline constructs
  if (/<iframe\b/i.test(html)) {
    throw new Error("HTML integrity violation: unexpected <iframe> tag");
  }
  if (/\bjavascript:/i.test(html)) {
    throw new Error("HTML integrity violation: javascript: URI detected");
  }
  if (/\son[a-z]+\s*=/i.test(html)) {
    throw new Error("HTML integrity violation: inline event handler detected");
  }

  // Every <script> tag must have a same-origin src listed in the official manifest and an empty body
  const scriptRegex = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let scriptCount = 0;
  let match;
  while ((match = scriptRegex.exec(html)) !== null) {
    scriptCount++;
    const attrs = match[1];
    const body = match[2];
    if (body.trim().length > 0) {
      throw new Error("HTML integrity violation: inline <script> body detected");
    }
    const srcMatch = /\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)')/i.exec(attrs);
    const src = srcMatch?.[1] ?? srcMatch?.[2];
    if (!src) {
      throw new Error("HTML integrity violation: <script> missing src attribute");
    }
    const resolved = new URL(src, originUrl);
    if (resolved.origin !== originUrl.origin || !allowedPaths.has(resolved.pathname)) {
      throw new Error(`HTML integrity violation: unverified script src ${src}`);
    }
  }
  if (scriptCount === 0) {
    throw new Error("HTML integrity violation: expected app <script> tag not found");
  }

  // Every stylesheet <link> must resolve to an allowed same-origin path
  const linkRegex = /<link\b([^>]*)>/gi;
  while ((match = linkRegex.exec(html)) !== null) {
    const attrs = match[1];
    if (/\brel\s*=\s*(?:"stylesheet"|'stylesheet')/i.test(attrs)) {
      const hrefMatch = /\bhref\s*=\s*(?:"([^"]+)"|'([^']+)')/i.exec(attrs);
      const href = hrefMatch?.[1] ?? hrefMatch?.[2];
      if (!href) throw new Error("HTML integrity violation: stylesheet <link> missing href");
      const resolved = new URL(href, originUrl);
      if (resolved.origin !== originUrl.origin || !allowedPaths.has(resolved.pathname)) {
        throw new Error(`HTML integrity violation: unverified stylesheet href ${href}`);
      }
    }
  }
}

async function fetchRawBytes(url, headers = {}) {
  const res = await fetch(url, {
    method: "GET",
    redirect: "error",
    cache: "no-store",
    headers,
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} fetching ${url}`);
  }
  return new Uint8Array(await res.arrayBuffer());
}

async function fetchOfficialManifestFromGitHub(commit, githubApiBase) {
  const base = githubApiBase.replace(/\/+$/, "");
  const tag = `build-${commit}`;
  const releaseUrl = `${base}/repos/${REPOSITORY}/releases/tags/${encodeURIComponent(tag)}`;
  const ghHeaders = {
    accept: "application/vnd.github+json",
    "user-agent": "times-cli/0.1.0",
  };
  if (process.env.GITHUB_TOKEN) {
    ghHeaders.authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  }

  const releaseRes = await fetch(releaseUrl, {
    method: "GET",
    cache: "no-store",
    headers: ghHeaders,
    signal: AbortSignal.timeout(15_000),
  });
  if (!releaseRes.ok) {
    throw new Error(
      `GitHub trust anchor missing: release ${tag} not found at ${releaseUrl} (HTTP ${releaseRes.status})`,
    );
  }
  const release = await releaseRes.json();
  if (release.tag_name !== tag) {
    throw new Error(`GitHub release tag mismatch: expected ${tag}, got ${release.tag_name}`);
  }

  const assets = Array.isArray(release.assets) ? release.assets : [];
  const manifestAsset = assets.find((a) => a && a.name === "build-manifest.json");
  if (!manifestAsset) {
    throw new Error(`GitHub release ${tag} does not contain build-manifest.json`);
  }

  // Prefer GitHub API asset endpoint (works consistently across github.com and mock servers)
  const assetUrl = manifestAsset.url || manifestAsset.browser_download_url;
  if (typeof assetUrl !== "string" || !assetUrl) {
    throw new Error("GitHub manifest asset missing download URL");
  }
  const assetRes = await fetch(assetUrl, {
    method: "GET",
    redirect: "follow",
    cache: "no-store",
    headers: {
      accept: "application/octet-stream",
      "user-agent": "times-cli/0.1.0",
      ...(process.env.GITHUB_TOKEN ? { authorization: `Bearer ${process.env.GITHUB_TOKEN}` } : {}),
    },
    signal: AbortSignal.timeout(15_000),
  });
  if (!assetRes.ok) {
    throw new Error(`Failed to download GitHub manifest asset (HTTP ${assetRes.status})`);
  }
  const raw = await assetRes.text();
  return {
    manifest: validateManifestShape(JSON.parse(raw), "github-manifest"),
    trustAnchor: releaseUrl,
  };
}

/**
 * Verifies that every static file served by `origin` matches the independent
 * official build manifest (from GitHub Releases or an explicitly provided
 * local trust-anchor manifest file) byte-for-byte. Fail-Closed on any error.
 */
export async function verifyDeployment(options) {
  const originStr = (options.origin || DEFAULT_ORIGIN).replace(/\/+$/, "");
  let originUrl;
  try {
    originUrl = new URL(originStr);
  } catch {
    throw new Error(`invalid origin URL: ${originStr}`);
  }
  const loopback = isLoopbackOrigin(originUrl);
  if (!loopback && originUrl.protocol !== "https:") {
    throw new Error("remote origins must use https://");
  }

  if (options.allowUnverifiedLocal) {
    if (!loopback) {
      throw new Error(
        "FAIL-CLOSED: --allow-unverified-local is strictly forbidden for remote origins",
      );
    }
    return {
      verified: false,
      skippedLocal: true,
      origin: originUrl.origin,
      repository: REPOSITORY,
      commit: null,
      trustAnchor: "skipped-local",
      filesChecked: 0,
      files: {},
    };
  }

  // 1. Fetch origin's claimed build manifest (untrusted; only tells us claimed commit)
  const claimedBytes = await fetchRawBytes(`${originUrl.origin}/.well-known/build-manifest.json`);
  const claimed = validateManifestShape(JSON.parse(decoder.decode(claimedBytes)), "origin-manifest");

  // 2. Fetch independent Trust Anchor manifest (local file override OR GitHub API)
  let official;
  let trustAnchor;
  if (options.manifestPath) {
    const localRaw = await fs.readFile(options.manifestPath, "utf8");
    official = validateManifestShape(JSON.parse(localRaw), "local-trust-anchor");
    trustAnchor = `file://${path.resolve(options.manifestPath)}`;
  } else {
    const ghBase = options.githubApiBase || process.env.TIMES_GITHUB_API || DEFAULT_GITHUB_API;
    const ghResult = await fetchOfficialManifestFromGitHub(claimed.commit, ghBase);
    official = ghResult.manifest;
    trustAnchor = ghResult.trustAnchor;
  }

  if (official.commit !== claimed.commit) {
    throw new Error(
      `FAIL-CLOSED: commit mismatch between origin (${claimed.commit}) and trust anchor (${official.commit})`,
    );
  }

  // 3. Verify origin manifest file list matches official manifest exactly
  const officialKeys = Object.keys(official.files).sort();
  const claimedKeys = Object.keys(claimed.files).sort();
  if (
    officialKeys.length !== claimedKeys.length ||
    officialKeys.some((k, i) => k !== claimedKeys[i] || official.files[k] !== claimed.files[k])
  ) {
    throw new Error("FAIL-CLOSED: origin build-manifest.json differs from official trust anchor");
  }

  // 4. Fetch EVERY served file from origin and check exact SHA-256 byte match
  const allowedPaths = new Set(officialKeys);
  const verifiedFiles = {};
  for (const filePath of officialKeys) {
    const expectedHash = official.files[filePath];
    const bytes = await fetchRawBytes(`${originUrl.origin}${filePath}`);
    const actualHash = sha256Hex(bytes);
    if (actualHash !== expectedHash) {
      throw new Error(
        `FAIL-CLOSED: byte mismatch on ${filePath} (expected ${expectedHash}, got ${actualHash})`,
      );
    }
    if (filePath === "/") {
      inspectHtmlIntegrity(bytes, originUrl, allowedPaths);
    }
    verifiedFiles[filePath] = actualHash;
  }

  return {
    verified: true,
    origin: originUrl.origin,
    repository: official.repository,
    commit: official.commit,
    builtAt: official.builtAt ?? null,
    trustAnchor,
    filesChecked: officialKeys.length,
    files: verifiedFiles,
  };
}

/* ------------------------------------------------------------------ */
/* Credentials Storage (0700 dir / 0600 file)                          */
/* ------------------------------------------------------------------ */

function configDir() {
  return process.env.TIMES_CONFIG_DIR || path.join(os.homedir(), ".config", "times");
}

function credentialsPath() {
  return path.join(configDir(), "credentials.json");
}

async function saveCredentials(creds) {
  const dir = configDir();
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  const filePath = credentialsPath();
  await fs.writeFile(filePath, JSON.stringify(creds, null, 2) + "\n", { mode: 0o600 });
  await fs.chmod(filePath, 0o600).catch(() => {});
}

async function loadCredentials() {
  try {
    const raw = await fs.readFile(credentialsPath(), "utf8");
    const parsed = JSON.parse(raw);
    if (!parsed.origin || !parsed.accountId || !parsed.deviceId || !parsed.token || !parsed.vmk) {
      throw new Error("corrupt credentials file");
    }
    return parsed;
  } catch (error) {
    if (error && error.code === "ENOENT") {
      throw new Error("Not linked yet. Run `times link` first.");
    }
    throw error;
  }
}

/* ------------------------------------------------------------------ */
/* HTTP Helpers for API Calls                                          */
/* ------------------------------------------------------------------ */

async function apiJson(origin, method, apiPath, body, token) {
  const headers = { "user-agent": "times-cli/0.1.0" };
  if (token) headers.authorization = `Bearer ${token}`;
  let serialized;
  if (body !== undefined) {
    headers["content-type"] = "application/json";
    serialized = JSON.stringify(body);
  }
  const res = await fetch(`${origin}${apiPath}`, {
    method,
    redirect: "error",
    cache: "no-store",
    headers,
    body: serialized,
    signal: AbortSignal.timeout(20_000),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data?.error?.message || `HTTP ${res.status} on ${method} ${apiPath}`);
  }
  return data;
}

function guessMime(filename) {
  const ext = path.extname(filename).toLowerCase();
  const map = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".gif": "image/gif",
    ".pdf": "application/pdf",
    ".txt": "text/plain",
    ".md": "text/markdown",
    ".json": "application/json",
    ".zip": "application/zip",
  };
  return map[ext] || "application/octet-stream";
}

async function readStdinIfPiped() {
  if (process.stdin.isTTY) return "";
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(typeof chunk === "string" ? encoder.encode(chunk) : chunk);
  }
  return decoder.decode(concat(...chunks));
}

/* ------------------------------------------------------------------ */
/* Item Encrypt / Decrypt Helpers                                      */
/* ------------------------------------------------------------------ */

async function decryptItemDto(creds, dto) {
  const vmk = fromBase64Url(creds.vmk);
  const ctx = {
    origin: creds.origin,
    accountId: creds.accountId,
    itemId: dto.id,
    version: dto.formatVersion,
  };
  const dek = await aesGcmDecrypt(
    vmk,
    fromBase64Url(dto.dekNonce),
    fromBase64Url(dto.wrappedDek),
    itemAad(ctx, "dek"),
  );
  const plain = await aesGcmDecrypt(
    dek,
    fromBase64Url(dto.bodyNonce),
    fromBase64Url(dto.bodyCiphertext),
    itemAad(ctx, "body"),
  );
  const payload = JSON.parse(decoder.decode(plain));
  return {
    id: dto.id,
    createdAt: dto.createdAt,
    formatVersion: dto.formatVersion,
    text: payload.text || "",
    attachments: Array.isArray(payload.attachments) ? payload.attachments : [],
    dek,
  };
}

/* ------------------------------------------------------------------ */
/* CLI Commands                                                        */
/* ------------------------------------------------------------------ */

function parseFlags(argv) {
  const flags = { files: [] };
  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--url") flags.url = argv[++i];
    else if (arg === "--name") flags.name = argv[++i];
    else if (arg === "--file" || arg === "-f") flags.files.push(argv[++i]);
    else if (arg === "--limit" || arg === "-n") flags.limit = Number(argv[++i]);
    else if (arg === "--out" || arg === "-o") flags.out = argv[++i];
    else if (arg === "--index") flags.index = Number(argv[++i]);
    else if (arg === "--timeout") flags.timeout = Number(argv[++i]);
    else if (arg === "--manifest") flags.manifest = argv[++i];
    else if (arg === "--github-api") flags.githubApi = argv[++i];
    else if (arg === "--json") flags.json = true;
    else if (arg === "--raw") flags.raw = true;
    else if (arg === "--allow-unverified-local") flags.allowUnverifiedLocal = true;
    else if (arg === "--help" || arg === "-h") flags.help = true;
    else positional.push(arg);
  }
  if (process.env.TIMES_ALLOW_UNVERIFIED_LOCAL === "1") {
    flags.allowUnverifiedLocal = true;
  }
  if (!flags.manifest && process.env.TIMES_MANIFEST_PATH) {
    flags.manifest = process.env.TIMES_MANIFEST_PATH;
  }
  return { flags, positional };
}

function verifyOpts(origin, flags) {
  return {
    origin,
    manifestPath: flags.manifest,
    githubApiBase: flags.githubApi,
    allowUnverifiedLocal: Boolean(flags.allowUnverifiedLocal),
  };
}

async function cmdVerify(flags) {
  let origin = flags.url;
  if (!origin) {
    try {
      const creds = await loadCredentials();
      origin = creds.origin;
    } catch {
      origin = DEFAULT_ORIGIN;
    }
  }
  const result = await verifyDeployment(verifyOpts(origin, flags));
  if (flags.json) {
    process.stdout.write(JSON.stringify(result, null, 2) + "\n");
  } else {
    process.stdout.write(
      `verified: ${result.verified} (${result.origin}, commit ${result.commit}, ${result.filesChecked} files matched ${result.trustAnchor})\n`,
    );
  }
}

async function cmdLink(flags) {
  const origin = (flags.url || DEFAULT_ORIGIN).replace(/\/+$/, "");

  // Fail-Closed verification BEFORE creating a link request or printing approval URL
  await verifyDeployment(verifyOpts(origin, flags));

  const pair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    false,
    ["deriveBits"],
  );
  const pubExport = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const publicKeyJwk = { kty: "EC", crv: "P-256", x: pubExport.x, y: pubExport.y };

  const pollSecret = crypto.getRandomValues(new Uint8Array(KEY_BYTES));
  const pollSecretHash = await sha256Bytes(pollSecret);
  const deviceName = (flags.name || os.hostname() || "CLI").slice(0, 64);

  const started = await apiJson(origin, "POST", "/api/v1/devices/link/start", {
    deviceName,
    publicKeyJwk,
    pollSecretHash: toBase64Url(pollSecretHash),
  });

  process.stdout.write(`Open this URL in an unlocked browser to approve this CLI:\n`);
  process.stdout.write(`  ${started.approveUrl}\n`);
  process.stdout.write(`Code: ${started.userCode}  Fingerprint: ${started.fingerprint}\n`);

  const timeoutMs = (flags.timeout || 300) * 1000;
  const deadline = Date.now() + timeoutMs;

  while (Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 1000));
    const poll = await apiJson(origin, "POST", "/api/v1/devices/link/poll", {
      linkId: started.linkId,
      pollSecret: toBase64Url(pollSecret),
    });
    if (poll.status !== "approved") continue;

    // ECDH P-256 + HKDF-SHA256 + AES-256-GCM unwrap VMK
    const ephPubKey = await crypto.subtle.importKey(
      "jwk",
      poll.ephemeralPublicKeyJwk,
      { name: "ECDH", namedCurve: "P-256" },
      false,
      [],
    );
    const sharedBits = await crypto.subtle.deriveBits(
      { name: "ECDH", public: ephPubKey },
      pair.privateKey,
      256,
    );
    const linkKey = await hkdfSha256(
      new Uint8Array(sharedBits),
      fromBase64Url(poll.salt),
      encode(
        "times/v1/cli-link-key",
        origin,
        uuidToBytes(poll.accountId),
        uuidToBytes(poll.deviceId),
        uuidToBytes(started.linkId),
      ),
      KEY_BYTES,
    );
    const aad = encode(
      "times/v1/cli-link-vmk",
      origin,
      uuidToBytes(poll.accountId),
      uuidToBytes(poll.deviceId),
      uuidToBytes(started.linkId),
      "cli-link",
      poll.keyVersion,
      FORMAT_VERSION,
    );
    const vmk = await aesGcmDecrypt(
      linkKey,
      fromBase64Url(poll.nonce),
      fromBase64Url(poll.wrappedVmk),
      aad,
    );

    await saveCredentials({
      origin,
      accountId: poll.accountId,
      deviceId: poll.deviceId,
      token: poll.token,
      keyVersion: poll.keyVersion,
      vmk: toBase64Url(vmk),
    });
    vmk.fill(0);

    process.stdout.write(`Linked device ${deviceName} (${poll.deviceId})\n`);
    return;
  }

  throw new Error("Timed out waiting for browser approval.");
}

async function cmdPost(positional, flags) {
  const creds = await loadCredentials();
  await verifyDeployment(verifyOpts(creds.origin, flags));

  let text = positional.join(" ");
  if (!text && flags.files.length === 0) {
    text = (await readStdinIfPiped()).replace(/\r?\n$/, "");
  } else if (!text && !process.stdin.isTTY) {
    text = (await readStdinIfPiped()).replace(/\r?\n$/, "");
  }

  if (!text && flags.files.length === 0) {
    throw new Error("Provide text, piped stdin, or --file <path>.");
  }

  const vmk = fromBase64Url(creds.vmk);
  const itemId = crypto.randomUUID();
  const dek = crypto.getRandomValues(new Uint8Array(KEY_BYTES));
  const ctx = {
    origin: creds.origin,
    accountId: creds.accountId,
    itemId,
    version: FORMAT_VERSION,
  };

  const attachmentsMeta = [];
  for (const filePath of flags.files) {
    const rawBytes = new Uint8Array(await fs.readFile(filePath));
    const sanitized = stripImageMetadata(rawBytes);
    const plainBytes = sanitized.bytes;
    if (plainBytes.byteLength === 0) throw new Error(`File is empty: ${filePath}`);
    if (plainBytes.byteLength > MAX_ATTACHMENT_PLAIN_BYTES) {
      throw new Error(`File exceeds 100 MiB limit: ${filePath}`);
    }
    const attachmentId = crypto.randomUUID();
    const attKey = await deriveAttachmentKey(dek, ctx, attachmentId);
    const baseName = path.basename(filePath);

    if (plainBytes.byteLength <= ATTACHMENT_CHUNK_PLAIN_BYTES) {
      const attNonce = crypto.getRandomValues(new Uint8Array(NONCE_BYTES));
      const ciphertext = await aesGcmEncrypt(
        attKey,
        attNonce,
        plainBytes,
        itemAad(ctx, "attachment", attachmentId),
      );
      const uploadRes = await fetch(
        `${creds.origin}/api/v1/attachments/${encodeURIComponent(attachmentId)}?itemId=${encodeURIComponent(itemId)}`,
        {
          method: "PUT",
          redirect: "error",
          headers: {
            authorization: `Bearer ${creds.token}`,
            "content-type": "application/octet-stream",
            "user-agent": "times-cli/0.1.0",
          },
          body: ciphertext,
          signal: AbortSignal.timeout(60_000),
        },
      );
      if (!uploadRes.ok) {
        throw new Error(`Attachment upload failed (HTTP ${uploadRes.status})`);
      }
      attachmentsMeta.push({
        attachmentId,
        name: baseName,
        mime: guessMime(baseName),
        plainBytes: plainBytes.byteLength,
        nonce: toBase64Url(attNonce),
      });
    } else {
      const chunkCount = Math.ceil(plainBytes.byteLength / ATTACHMENT_CHUNK_PLAIN_BYTES);
      const noncePrefix = crypto.getRandomValues(new Uint8Array(NONCE_PREFIX_BYTES));
      for (let i = 0; i < chunkCount; i++) {
        const start = i * ATTACHMENT_CHUNK_PLAIN_BYTES;
        const end = Math.min(plainBytes.byteLength, start + ATTACHMENT_CHUNK_PLAIN_BYTES);
        const chunkPlain = plainBytes.subarray(start, end);
        const chunkCipher = await aesGcmEncrypt(
          attKey,
          attachmentChunkNonce(noncePrefix, i),
          chunkPlain,
          attachmentChunkAad(ctx, attachmentId, i, chunkCount, plainBytes.byteLength, chunkPlain.byteLength),
        );
        const uploadRes = await fetch(
          `${creds.origin}/api/v1/attachments/${encodeURIComponent(attachmentId)}/chunks/${i}?itemId=${encodeURIComponent(itemId)}&chunkCount=${chunkCount}`,
          {
            method: "PUT",
            redirect: "error",
            headers: {
              authorization: `Bearer ${creds.token}`,
              "content-type": "application/octet-stream",
              "user-agent": "times-cli/0.1.0",
            },
            body: chunkCipher,
            signal: AbortSignal.timeout(60_000),
          },
        );
        if (!uploadRes.ok) {
          throw new Error(`Attachment chunk ${i} upload failed (HTTP ${uploadRes.status})`);
        }
      }
      attachmentsMeta.push({
        attachmentId,
        name: baseName,
        mime: guessMime(baseName),
        plainBytes: plainBytes.byteLength,
        nonce: toBase64Url(noncePrefix),
        chunkBytes: ATTACHMENT_CHUNK_PLAIN_BYTES,
        chunkCount,
      });
    }
  }

  const payload = { v: 1, text, attachments: attachmentsMeta };
  const dekNonce = crypto.getRandomValues(new Uint8Array(NONCE_BYTES));
  const wrappedDek = await aesGcmEncrypt(vmk, dekNonce, dek, itemAad(ctx, "dek"));
  const bodyNonce = crypto.getRandomValues(new Uint8Array(NONCE_BYTES));
  const bodyCiphertext = await aesGcmEncrypt(
    dek,
    bodyNonce,
    encoder.encode(JSON.stringify(payload)),
    itemAad(ctx, "body"),
  );

  const created = await apiJson(
    creds.origin,
    "POST",
    "/api/v1/items",
    {
      id: itemId,
      formatVersion: FORMAT_VERSION,
      keyVersion: creds.keyVersion || 1,
      dekNonce: toBase64Url(dekNonce),
      wrappedDek: toBase64Url(wrappedDek),
      bodyNonce: toBase64Url(bodyNonce),
      bodyCiphertext: toBase64Url(bodyCiphertext),
      attachmentIds: attachmentsMeta.map((a) => a.attachmentId),
    },
    creds.token,
  );

  vmk.fill(0);
  dek.fill(0);
  process.stdout.write(`${created.item.id}\n`);
}

async function cmdLatest(flags) {
  const creds = await loadCredentials();
  await verifyDeployment(verifyOpts(creds.origin, flags));

  const res = await apiJson(creds.origin, "GET", "/api/v1/items?limit=1", undefined, creds.token);
  const first = res.items?.[0];
  if (!first) {
    throw new Error("No items found.");
  }
  const item = await decryptItemDto(creds, first);
  if (item.text.length > 0) {
    const needsNewline = process.stdout.isTTY && !flags.raw && !item.text.endsWith("\n");
    process.stdout.write(needsNewline ? `${item.text}\n` : item.text);
  } else if (item.attachments.length > 0) {
    process.stdout.write(`${item.id} (${item.attachments.map((a) => a.name).join(", ")})\n`);
  }
}

async function cmdList(flags) {
  const creds = await loadCredentials();
  await verifyDeployment(verifyOpts(creds.origin, flags));

  const limit = Number.isInteger(flags.limit) ? flags.limit : 20;
  const res = await apiJson(
    creds.origin,
    "GET",
    `/api/v1/items?limit=${encodeURIComponent(String(limit))}`,
    undefined,
    creds.token,
  );
  const decrypted = [];
  for (const dto of res.items || []) {
    const item = await decryptItemDto(creds, dto);
    decrypted.push({
      id: item.id,
      createdAt: item.createdAt,
      text: item.text,
      attachments: item.attachments.map((a) => ({
        attachmentId: a.attachmentId,
        name: a.name,
        mime: a.mime,
        plainBytes: a.plainBytes,
      })),
    });
  }

  if (flags.json) {
    process.stdout.write(JSON.stringify(decrypted, null, 2) + "\n");
    return;
  }

  for (const item of decrypted) {
    const ts = new Date(item.createdAt).toISOString().slice(0, 16).replace("T", " ");
    const preview = item.text.replace(/\s+/g, " ").slice(0, 72);
    const attSuffix = item.attachments.length > 0 ? ` [${item.attachments.length} file(s)]` : "";
    process.stdout.write(`${item.id}  ${ts}  ${preview}${attSuffix}\n`);
  }
}

async function cmdGet(positional, flags) {
  const id = positional[0];
  if (!id) throw new Error("Usage: times get <id> [--out <file>]");

  const creds = await loadCredentials();
  await verifyDeployment(verifyOpts(creds.origin, flags));

  const res = await apiJson(
    creds.origin,
    "GET",
    `/api/v1/items/${encodeURIComponent(id)}`,
    undefined,
    creds.token,
  );
  const item = await decryptItemDto(creds, res.item);

  if (flags.out) {
    const idx = Number.isInteger(flags.index) ? flags.index : 0;
    const att = item.attachments[idx];
    if (!att) throw new Error(`No attachment at index ${idx}`);
    const ctx = {
      origin: creds.origin,
      accountId: creds.accountId,
      itemId: item.id,
      version: item.formatVersion,
    };
    const attKey = await deriveAttachmentKey(item.dek, ctx, att.attachmentId);
    let plain;
    if (att.chunkCount && att.chunkCount > 0) {
      const noncePrefix = fromBase64Url(att.nonce);
      const chunks = [];
      for (let i = 0; i < att.chunkCount; i++) {
        const attRes = await fetch(
          `${creds.origin}/api/v1/attachments/${encodeURIComponent(att.attachmentId)}/chunks/${i}`,
          {
            method: "GET",
            redirect: "error",
            headers: {
              authorization: `Bearer ${creds.token}`,
              "user-agent": "times-cli/0.1.0",
            },
            signal: AbortSignal.timeout(60_000),
          },
        );
        if (!attRes.ok) throw new Error(`Attachment chunk ${i} download failed (HTTP ${attRes.status})`);
        const chunkCipher = new Uint8Array(await attRes.arrayBuffer());
        const chunkPlainBytes = chunkCipher.byteLength - TAG_BYTES;
        chunks.push(
          await aesGcmDecrypt(
            attKey,
            attachmentChunkNonce(noncePrefix, i),
            chunkCipher,
            attachmentChunkAad(ctx, att.attachmentId, i, att.chunkCount, att.plainBytes, chunkPlainBytes),
          ),
        );
      }
      plain = concat(...chunks);
    } else {
      const attRes = await fetch(
        `${creds.origin}/api/v1/attachments/${encodeURIComponent(att.attachmentId)}`,
        {
          method: "GET",
          redirect: "error",
          headers: {
            authorization: `Bearer ${creds.token}`,
            "user-agent": "times-cli/0.1.0",
          },
          signal: AbortSignal.timeout(60_000),
        },
      );
      if (!attRes.ok) throw new Error(`Attachment download failed (HTTP ${attRes.status})`);
      const cipher = new Uint8Array(await attRes.arrayBuffer());
      plain = await aesGcmDecrypt(
        attKey,
        fromBase64Url(att.nonce),
        cipher,
        itemAad(ctx, "attachment", att.attachmentId),
      );
    }
    await fs.writeFile(flags.out, plain);
    process.stdout.write(`Wrote ${plain.byteLength} bytes to ${flags.out}\n`);
    return;
  }

  if (item.text.length > 0) {
    process.stdout.write(item.text.endsWith("\n") ? item.text : `${item.text}\n`);
  }
  for (const att of item.attachments) {
    process.stdout.write(`[attachment] ${att.name} (${att.plainBytes} bytes, ${att.mime})\n`);
  }
}

async function cmdDelete(positional, flags) {
  const id = positional[0];
  if (!id) throw new Error("Usage: times delete <id>");

  const creds = await loadCredentials();
  await verifyDeployment(verifyOpts(creds.origin, flags));

  await apiJson(creds.origin, "DELETE", `/api/v1/items/${encodeURIComponent(id)}`, undefined, creds.token);
  process.stdout.write(`Deleted ${id}\n`);
}

async function cmdUnlink(flags) {
  const creds = await loadCredentials();
  await verifyDeployment(verifyOpts(creds.origin, flags));
  await apiJson(
    creds.origin,
    "DELETE",
    `/api/v1/devices/${encodeURIComponent(creds.deviceId)}`,
    undefined,
    creds.token,
  ).catch(() => {});
  await fs.rm(credentialsPath(), { force: true });
  process.stdout.write("Unlinked local CLI credentials.\n");
}

function printHelp() {
  process.stdout.write(`times — zero-knowledge #times & cross-device clipboard CLI

Usage:
  times verify [--url <origin>] [--json] [--manifest <file>] [--github-api <url>]
  times link [--url <origin>] [--name <label>] [--timeout <sec>]
  times post [text...] [--file <path> ...]
  pbpaste | times post
  times latest [--raw]
  times list [--limit 20] [--json]
  times get <id> [--out <file>]
  times delete <id>
  times unlink

Security:
  Every command automatically verifies live served files against the independent
  GitHub build manifest (kandotrun/times) before uploading, decrypting, or showing
  an approval link (Fail-Closed).
`);
}

export async function runCli(argv) {
  const [cmd, ...rest] = argv;
  const { flags, positional } = parseFlags(rest);
  if (!cmd || cmd === "help" || flags.help) {
    printHelp();
    return;
  }
  if (cmd === "verify") return cmdVerify(flags);
  if (cmd === "link") return cmdLink(flags);
  if (cmd === "post") return cmdPost(positional, flags);
  if (cmd === "latest") return cmdLatest(flags);
  if (cmd === "list") return cmdList(flags);
  if (cmd === "get") return cmdGet(positional, flags);
  if (cmd === "delete") return cmdDelete(positional, flags);
  if (cmd === "unlink") return cmdUnlink(flags);
  throw new Error(`Unknown command: ${cmd}. Run \`times --help\`.`);
}

const isMain = (() => {
  try {
    return (
      process.argv[1] &&
      realpathSync(fileURLToPath(import.meta.url)) === realpathSync(process.argv[1])
    );
  } catch {
    return false;
  }
})();

if (isMain) {
  runCli(process.argv.slice(2)).catch((error) => {
    process.stderr.write(`error: ${error.message}\n`);
    process.exit(1);
  });
}
