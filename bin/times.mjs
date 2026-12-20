#!/usr/bin/env node
/**
 * times — Zero-knowledge CLI for times.2-38.com (Node.js 22+/24+, zero runtime dependencies).
 *
 * Supports:
 * - Passgrant v0.1 delegation (`times pair`), offline attenuation (`times attenuate`),
 *   DPoP sender-constrained API, and asynchronous Step-Up passkey approval (`times delete`).
 * - Legacy CLI device linking (`times link`) for full backward compatibility.
 * - Local decrypted search (`times search` — search terms never touch the server).
 * - Fail-Closed GitHub build-manifest verification before every network operation.
 * - Client-side EXIF/GPS/XMP stripping on JPEG, PNG, and WebP images.
 */

import { realpathSync } from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  ATTACHMENT_CHUNK_PLAIN_BYTES,
  DEFAULT_ORIGIN,
  FORMAT_VERSION,
  KEY_BYTES,
  MAX_ATTACHMENT_PLAIN_BYTES,
  NONCE_BYTES,
  NONCE_PREFIX_BYTES,
  TAG_BYTES,
  aesGcmDecrypt,
  aesGcmEncrypt,
  attachmentChunkAad,
  attachmentChunkNonce,
  attenuateAgentMandate,
  completeAgentPairing,
  concat,
  configDir,
  decryptItemDto,
  defaultAgentCredentialsPath,
  deleteAgentItem,
  deriveAttachmentKey,
  encode,
  fromBase64Url,
  getAgentAttachment,
  getAgentStatus,
  guessMime,
  hkdfSha256,
  itemAad,
  legacyCredentialsPath,
  listAgentItems,
  loadAgentCredentials,
  postAgentItem,
  searchAgentItems,
  sha256Bytes,
  startAgentPairing,
  stripImageMetadata,
  toBase64Url,
  uuidToBytes,
  verifyDeployment,
} from "./lib/core.mjs";

export { fromBase64Url, stripImageMetadata, toBase64Url, verifyDeployment };

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

/* ------------------------------------------------------------------ */
/* Legacy Credentials Storage & Helpers                                */
/* ------------------------------------------------------------------ */

async function saveLegacyCredentials(creds) {
  const dir = configDir();
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  const filePath = legacyCredentialsPath();
  await fs.writeFile(filePath, JSON.stringify(creds, null, 2) + "\n", { mode: 0o600 });
  await fs.chmod(filePath, 0o600).catch(() => {});
}

async function loadLegacyCredentials() {
  try {
    const raw = await fs.readFile(legacyCredentialsPath(), "utf8");
    const parsed = JSON.parse(raw);
    if (!parsed.origin || !parsed.accountId || !parsed.deviceId || !parsed.token || !parsed.vmk) {
      throw new Error("corrupt credentials file");
    }
    return parsed;
  } catch (error) {
    if (error && error.code === "ENOENT") {
      return null;
    }
    throw error;
  }
}

async function resolveAuthMode(flags) {
  if (flags.credentials) {
    return { mode: "passgrant", credentialsPath: flags.credentials };
  }
  try {
    await fs.access(defaultAgentCredentialsPath());
    return { mode: "passgrant", credentialsPath: defaultAgentCredentialsPath() };
  } catch {
    // Fall back to legacy CLI bearer credentials if present
  }
  const legacy = await loadLegacyCredentials();
  if (legacy) {
    return { mode: "legacy", creds: legacy };
  }
  throw new Error("Not paired yet. Run `times pair` (Passgrant) or `times link` first.");
}

async function apiJson(origin, method, apiPath, body, token) {
  const headers = { "user-agent": "times-cli/0.2.0" };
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

async function readStdinIfPiped() {
  if (process.stdin.isTTY) return "";
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(typeof chunk === "string" ? encoder.encode(chunk) : chunk);
  }
  return decoder.decode(concat(...chunks));
}

/* ------------------------------------------------------------------ */
/* CLI Flag Parsing                                                    */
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
    else if (arg === "--credentials") flags.credentials = argv[++i];
    else if (arg === "--scopes") flags.scopes = argv[++i];
    else if (arg === "--step-up-scopes") flags.stepUpScopes = argv[++i];
    else if (arg === "--max-depth") flags.maxDepth = Number(argv[++i]);
    else if (arg === "--ttl") flags.ttl = Number(argv[++i]);
    else if (arg === "--json") flags.json = true;
    else if (arg === "--raw") flags.raw = true;
    else if (arg === "--no-wait") flags.noWait = true;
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

function parseCsvList(str, fallback) {
  if (str === undefined) return fallback;
  if (str.trim() === "") return [];
  return str
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

/* ------------------------------------------------------------------ */
/* Commands                                                            */
/* ------------------------------------------------------------------ */

async function cmdVerify(flags) {
  let origin = flags.url;
  if (!origin) {
    try {
      const creds = await loadAgentCredentials(flags.credentials);
      origin = creds.origin;
    } catch {
      const legacy = await loadLegacyCredentials();
      origin = legacy?.origin || DEFAULT_ORIGIN;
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

async function cmdPair(flags) {
  const origin = (flags.url || DEFAULT_ORIGIN).replace(/\/+$/, "");
  const scopes = parseCsvList(flags.scopes, ["times:read", "times:post"]);
  const stepUpScopes = parseCsvList(flags.stepUpScopes, ["times:delete"]);
  const maxDepth = Number.isInteger(flags.maxDepth) ? flags.maxDepth : 1;
  const ttlSeconds = Number.isInteger(flags.ttl) ? flags.ttl : 30 * 24 * 60 * 60;

  const started = await startAgentPairing({
    origin,
    agentName: flags.name || os.hostname() || "times-cli",
    scopes,
    stepUpScopes,
    maxDepth,
    ttlSeconds,
    verifyOptions: verifyOpts(origin, flags),
  });

  if (flags.json && flags.noWait) {
    process.stdout.write(JSON.stringify(started, null, 2) + "\n");
    return;
  }

  process.stdout.write(`Open this URL in an unlocked browser to approve Passgrant delegation:\n`);
  process.stdout.write(`  ${started.approvalUrl}\n`);
  process.stdout.write(
    `Verification Code: ${started.verificationCode}  Delegation ID: ${started.delegationId}\n`,
  );
  process.stdout.write(
    `Scopes: ${started.scopes.join(", ") || "(none)"} | Step-Up: ${started.stepUpScopes.join(", ") || "(none)"}\n`,
  );

  if (flags.noWait) return;

  const timeoutSec = Number.isInteger(flags.timeout) ? flags.timeout : 300;
  const deadline = Date.now() + timeoutSec * 1000;
  while (Date.now() < deadline) {
    const completed = await completeAgentPairing({
      delegationId: started.delegationId,
      waitSeconds: 2,
      credentialsPath: flags.credentials,
      verifyOptions: verifyOpts(origin, flags),
    });
    if (completed.status === "approved") {
      if (flags.json) {
        process.stdout.write(JSON.stringify(completed, null, 2) + "\n");
      } else {
        process.stdout.write(
          `Paired Passgrant agent ${completed.agentName} (mandate ${completed.mandateId}, saved ${completed.credentialsPath})\n`,
        );
      }
      return;
    }
    if (completed.status === "rejected") {
      throw new Error("Delegation request was rejected by the user.");
    }
  }
  throw new Error("Timed out waiting for Passgrant browser approval.");
}

async function cmdStatus(flags) {
  const status = await getAgentStatus({
    credentialsPath: flags.credentials,
    verifyOptions: verifyOpts(flags.url || DEFAULT_ORIGIN, flags),
  });
  if (flags.json) {
    process.stdout.write(JSON.stringify(status, null, 2) + "\n");
    return;
  }
  if (!status.paired) {
    process.stdout.write(`Not paired: ${status.message}\n`);
    return;
  }
  process.stdout.write(`Origin:    ${status.origin}\n`);
  process.stdout.write(`Agent:     ${status.agentName} (depth ${status.depth})\n`);
  process.stdout.write(`Active:    ${status.active}${status.serverError ? ` (${status.serverError})` : ""}\n`);
  process.stdout.write(`Mandate:   ${status.leafMandateId} (root ${status.rootMandateId})\n`);
  process.stdout.write(`Scopes:    ${status.scopes.join(", ") || "(none)"}\n`);
  process.stdout.write(`Step-Up:   ${status.stepUpScopes.join(", ") || "(none)"}\n`);
  process.stdout.write(`Expires:   ${new Date(status.expiresAt * 1000).toISOString()}\n`);
  process.stdout.write(
    `Verified:  ${status.verification.verified} (${status.verification.filesChecked} files)\n`,
  );
}

async function cmdAttenuate(flags) {
  const scopes = parseCsvList(flags.scopes, ["times:read"]);
  const stepUpScopes = parseCsvList(flags.stepUpScopes, []);
  const ttlSeconds = Number.isInteger(flags.ttl) ? flags.ttl : 3600;

  const result = await attenuateAgentMandate({
    scopes,
    stepUpScopes,
    ttlSeconds,
    maxDepth: Number.isInteger(flags.maxDepth) ? flags.maxDepth : undefined,
    agentName: flags.name,
    outputCredentialsPath: flags.out,
    credentialsPath: flags.credentials,
  });

  if (flags.json) {
    process.stdout.write(JSON.stringify(result, null, 2) + "\n");
    return;
  }
  process.stdout.write(
    `Issued offline Sub-Mandate ${result.mandateId} (depth ${result.depth}, scopes: ${result.scopes.join(",") || "none"}, expires ${new Date(result.expiresAt * 1000).toISOString()})\n`,
  );
  if (result.savedPath) {
    process.stdout.write(`Saved attenuated credentials (0600) to ${result.savedPath}\n`);
  }
}

async function cmdSearch(positional, flags) {
  const query = positional.join(" ").trim();
  if (!query) throw new Error("Usage: times search <query> [--limit 20] [--json]");

  const auth = await resolveAuthMode(flags);
  if (auth.mode === "passgrant") {
    const res = await searchAgentItems({
      query,
      limit: Number.isInteger(flags.limit) ? flags.limit : 20,
      credentialsPath: auth.credentialsPath,
      verifyOptions: verifyOpts(DEFAULT_ORIGIN, flags),
    });
    if (flags.json) {
      process.stdout.write(JSON.stringify(res, null, 2) + "\n");
      return;
    }
    for (const item of res.items) {
      const ts = item.createdAtIso.slice(0, 16).replace("T", " ");
      const preview = item.text.replace(/\s+/g, " ").slice(0, 72);
      const attSuffix = item.attachments.length > 0 ? ` [${item.attachments.length} file(s)]` : "";
      process.stdout.write(`${item.id}  ${ts}  ${preview}${attSuffix}\n`);
    }
    return;
  }

  // Legacy CLI local search
  const creds = auth.creds;
  await verifyDeployment(verifyOpts(creds.origin, flags));
  const res = await apiJson(creds.origin, "GET", "/api/v1/items?limit=100", undefined, creds.token);
  const needle = query.toLowerCase();
  const matches = [];
  for (const dto of res.items || []) {
    const item = await decryptItemDto(creds, dto);
    item.dek.fill(0);
    if (
      item.text.toLowerCase().includes(needle) ||
      item.attachments.some((a) => a.name.toLowerCase().includes(needle))
    ) {
      matches.push({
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
  }
  if (flags.json) {
    process.stdout.write(JSON.stringify({ query, items: matches, untrustedContent: true }, null, 2) + "\n");
    return;
  }
  for (const item of matches) {
    const ts = new Date(item.createdAt).toISOString().slice(0, 16).replace("T", " ");
    const preview = item.text.replace(/\s+/g, " ").slice(0, 72);
    process.stdout.write(`${item.id}  ${ts}  ${preview}\n`);
  }
}

async function cmdLink(flags) {
  const origin = (flags.url || DEFAULT_ORIGIN).replace(/\/+$/, "");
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

    await saveLegacyCredentials({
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
  let text = positional.join(" ");
  if (!text && flags.files.length === 0) {
    text = (await readStdinIfPiped()).replace(/\r?\n$/, "");
  } else if (!text && !process.stdin.isTTY) {
    text = (await readStdinIfPiped()).replace(/\r?\n$/, "");
  }
  if (!text && flags.files.length === 0) {
    throw new Error("Provide text, piped stdin, or --file <path>.");
  }

  const auth = await resolveAuthMode(flags);
  if (auth.mode === "passgrant") {
    const created = await postAgentItem({
      text,
      filePaths: flags.files,
      credentialsPath: auth.credentialsPath,
      verifyOptions: verifyOpts(DEFAULT_ORIGIN, flags),
    });
    process.stdout.write(`${created.itemId}\n`);
    return;
  }

  const creds = auth.creds;
  await verifyDeployment(verifyOpts(creds.origin, flags));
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
            "user-agent": "times-cli/0.2.0",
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
          attachmentChunkAad(
            ctx,
            attachmentId,
            i,
            chunkCount,
            plainBytes.byteLength,
            chunkPlain.byteLength,
          ),
        );
        const uploadRes = await fetch(
          `${creds.origin}/api/v1/attachments/${encodeURIComponent(attachmentId)}/chunks/${i}?itemId=${encodeURIComponent(itemId)}&chunkCount=${chunkCount}`,
          {
            method: "PUT",
            redirect: "error",
            headers: {
              authorization: `Bearer ${creds.token}`,
              "content-type": "application/octet-stream",
              "user-agent": "times-cli/0.2.0",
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
  const auth = await resolveAuthMode(flags);
  let item;
  if (auth.mode === "passgrant") {
    const res = await listAgentItems({
      limit: 1,
      credentialsPath: auth.credentialsPath,
      verifyOptions: verifyOpts(DEFAULT_ORIGIN, flags),
    });
    item = res.items[0];
    if (!item) throw new Error("No items found.");
  } else {
    const creds = auth.creds;
    await verifyDeployment(verifyOpts(creds.origin, flags));
    const res = await apiJson(creds.origin, "GET", "/api/v1/items?limit=1", undefined, creds.token);
    const first = res.items?.[0];
    if (!first) throw new Error("No items found.");
    item = await decryptItemDto(creds, first);
    item.dek.fill(0);
  }

  if (item.text.length > 0) {
    const needsNewline = process.stdout.isTTY && !flags.raw && !item.text.endsWith("\n");
    process.stdout.write(needsNewline ? `${item.text}\n` : item.text);
  } else if (item.attachments.length > 0) {
    process.stdout.write(`${item.id} (${item.attachments.map((a) => a.name).join(", ")})\n`);
  }
}

async function cmdList(flags) {
  const limit = Number.isInteger(flags.limit) ? flags.limit : 20;
  const auth = await resolveAuthMode(flags);
  let decrypted;

  if (auth.mode === "passgrant") {
    const res = await listAgentItems({
      limit,
      credentialsPath: auth.credentialsPath,
      verifyOptions: verifyOpts(DEFAULT_ORIGIN, flags),
    });
    decrypted = res.items;
  } else {
    const creds = auth.creds;
    await verifyDeployment(verifyOpts(creds.origin, flags));
    const res = await apiJson(
      creds.origin,
      "GET",
      `/api/v1/items?limit=${encodeURIComponent(String(limit))}`,
      undefined,
      creds.token,
    );
    decrypted = [];
    for (const dto of res.items || []) {
      const item = await decryptItemDto(creds, dto);
      item.dek.fill(0);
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
  if (!id) throw new Error("Usage: times get <id> [--out <file|dir>]");

  const auth = await resolveAuthMode(flags);
  if (auth.mode === "passgrant") {
    if (flags.out) {
      const saved = await getAgentAttachment({
        itemId: id,
        attachmentIndex: Number.isInteger(flags.index) ? flags.index : 0,
        outputDir: flags.out,
        credentialsPath: auth.credentialsPath,
        verifyOptions: verifyOpts(DEFAULT_ORIGIN, flags),
      });
      if (flags.json) {
        process.stdout.write(JSON.stringify(saved, null, 2) + "\n");
      } else {
        process.stdout.write(`Wrote ${saved.size} bytes to ${saved.savedPath}\n`);
      }
      return;
    }
    const res = await listAgentItems({
      limit: 100,
      credentialsPath: auth.credentialsPath,
      verifyOptions: verifyOpts(DEFAULT_ORIGIN, flags),
    });
    const item = res.items.find((x) => x.id === id);
    if (!item) throw new Error("Item not found");
    if (item.text.length > 0) {
      process.stdout.write(item.text.endsWith("\n") ? item.text : `${item.text}\n`);
    }
    for (const att of item.attachments) {
      process.stdout.write(`[attachment] ${att.name} (${att.plainBytes} bytes, ${att.mime})\n`);
    }
    return;
  }

  const creds = auth.creds;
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
              "user-agent": "times-cli/0.2.0",
            },
            signal: AbortSignal.timeout(60_000),
          },
        );
        if (!attRes.ok) {
          throw new Error(`Attachment chunk ${i} download failed (HTTP ${attRes.status})`);
        }
        const chunkCipher = new Uint8Array(await attRes.arrayBuffer());
        const chunkPlainBytes = chunkCipher.byteLength - TAG_BYTES;
        chunks.push(
          await aesGcmDecrypt(
            attKey,
            attachmentChunkNonce(noncePrefix, i),
            chunkCipher,
            attachmentChunkAad(
              ctx,
              att.attachmentId,
              i,
              att.chunkCount,
              att.plainBytes,
              chunkPlainBytes,
            ),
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
            "user-agent": "times-cli/0.2.0",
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

  const auth = await resolveAuthMode(flags);
  if (auth.mode === "passgrant") {
    const first = await deleteAgentItem({
      itemId: id,
      credentialsPath: auth.credentialsPath,
      verifyOptions: verifyOpts(DEFAULT_ORIGIN, flags),
    });
    if (first.deleted) {
      if (flags.json) process.stdout.write(JSON.stringify(first, null, 2) + "\n");
      else process.stdout.write(`Deleted ${id}\n`);
      return;
    }
    if (first.status !== "approval_required") {
      throw new Error(`Delete did not complete (${first.status})`);
    }
    if (flags.noWait) {
      process.stdout.write(JSON.stringify(first, null, 2) + "\n");
      return;
    }

    process.stdout.write(`Step-Up passkey approval required to delete ${id}:\n`);
    process.stdout.write(`  ${first.approvalUrl}\n`);
    process.stdout.write(`Verification Code: ${first.verificationCode}\n`);

    const timeoutSec = Number.isInteger(flags.timeout) ? flags.timeout : 300;
    const deadline = Date.now() + timeoutSec * 1000;
    while (Date.now() < deadline) {
      const resumed = await deleteAgentItem({
        approvalId: first.approvalId,
        waitSeconds: 2,
        credentialsPath: auth.credentialsPath,
        verifyOptions: verifyOpts(DEFAULT_ORIGIN, flags),
      });
      if (resumed.deleted) {
        if (flags.json) process.stdout.write(JSON.stringify(resumed, null, 2) + "\n");
        else process.stdout.write(`Deleted ${id} (approved ${first.approvalId})\n`);
        return;
      }
      if (resumed.status === "rejected" || resumed.status === "expired") {
        throw new Error(`Step-Up approval ${resumed.status}`);
      }
    }
    throw new Error("Timed out waiting for Step-Up passkey approval.");
  }

  const creds = auth.creds;
  await verifyDeployment(verifyOpts(creds.origin, flags));
  await apiJson(
    creds.origin,
    "DELETE",
    `/api/v1/items/${encodeURIComponent(id)}`,
    undefined,
    creds.token,
  );
  process.stdout.write(`Deleted ${id}\n`);
}

async function cmdUnlink(flags) {
  const legacy = await loadLegacyCredentials();
  if (legacy) {
    await verifyDeployment(verifyOpts(legacy.origin, flags));
    await apiJson(
      legacy.origin,
      "DELETE",
      `/api/v1/devices/${encodeURIComponent(legacy.deviceId)}`,
      undefined,
      legacy.token,
    ).catch(() => {});
    await fs.rm(legacyCredentialsPath(), { force: true });
  }
  await fs.rm(flags.credentials || defaultAgentCredentialsPath(), { force: true }).catch(() => {});
  process.stdout.write("Removed local CLI / agent credentials.\n");
}

function printHelp() {
  process.stdout.write(`times — zero-knowledge #times & cross-device clipboard CLI (Passgrant v0.1)

Usage:
  times verify [--url <origin>] [--json] [--manifest <file>] [--github-api <url>]
  times pair [--url <origin>] [--name <label>] [--scopes times:read,times:post]
             [--step-up-scopes times:delete] [--max-depth 1] [--ttl 2592000]
  times status [--json] [--credentials <file>]
  times attenuate [--scopes times:read] [--ttl 3600] [--out <file>]
  times post [text...] [--file <path> ...]
  pbpaste | times post
  times latest [--raw]
  times list [--limit 20] [--json]
  times search <query> [--limit 20] [--json]
  times get <id> [--out <file|dir>]
  times delete <id> [--timeout <sec>] [--no-wait]
  times link [--url <origin>] [--name <label>] [--timeout <sec>]  (legacy CLI link)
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
  if (!cmd || cmd === "help" || cmd === "--help" || cmd === "-h" || flags.help) {
    printHelp();
    return;
  }
  if (cmd === "verify") return cmdVerify(flags);
  if (cmd === "pair") return cmdPair(flags);
  if (cmd === "status") return cmdStatus(flags);
  if (cmd === "attenuate") return cmdAttenuate(flags);
  if (cmd === "search") return cmdSearch(positional, flags);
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
