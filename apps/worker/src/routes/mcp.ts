/**
 * Read-only remote SEP-2640 MCP endpoint (`POST /mcp`) and discovery (`GET /.well-known/mcp.json`)
 * for times.2-38.com.
 *
 * Strictly zero-knowledge: never accepts or processes plaintext notes, search terms,
 * decryption keys, or Vault Master Keys. All encryption/decryption runs locally in
 * `bin/times-mcp.mjs` or `bin/times.mjs`.
 */

import {
  ATTACHMENT_CHUNK_PLAIN_BYTES,
  FORMAT_VERSION,
  MAX_ATTACHMENTS_PER_ITEM,
  MAX_ATTACHMENT_PLAIN_BYTES,
  MAX_ITEM_TEXT_CHARS,
} from "../../../../packages/protocol/src/limits.ts";
import { TIMES_AGENT_SCOPES } from "../../../../packages/protocol/src/passgrant/types.ts";
import { SKILL_MD, SKILL_URI, SKILL_VERSION } from "../generated/skill-content.ts";
import { ApiError } from "../errors.ts";
import { isConfigHealthy } from "../security.ts";
import type { Env } from "../types.ts";
import { readJson } from "../util.ts";

const MCP_PROTOCOL_VERSION = "2025-03-26";
const SERVER_INFO = { name: "times-mcp", version: SKILL_VERSION };
const SKILL_DESCRIPTION =
  "Zero-knowledge personal #times and cross-device clipboard at https://times.2-38.com with Passkey PRF E2EE, Passgrant v0.1 delegation (DPoP + offline attenuation + O(1) Kill Switch + Step-Up 428), and Fail-Closed GitHub build verification.";

const REMOTE_TOOLS = [
  {
    name: "get_service_info",
    description:
      "Return public service availability, encryption limits, Passgrant v0.1 capabilities, and local MCP/CLI setup URLs. Strictly read-only; never accepts plaintext or keys.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "get_protocol_spec",
    description:
      "Return the concise times zero-knowledge E2EE specification, Passgrant v0.1 delegation/DPoP/Step-Up 428 protocol, and Fail-Closed GitHub manifest verification rules.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  },
] as const;

export function handleWellKnownMcp(env: Env): Response {
  const origin = env.APP_ORIGIN.replace(/\/+$/, "");
  const endpoint = `${origin}/mcp`;
  return Response.json({
    name: "times-mcp",
    version: SKILL_VERSION,
    description:
      "Zero-knowledge #times discovery, read-only status/spec MCP, and SEP-2640 skill distribution for times.2-38.com. Plaintext encryption, decryption, and search run locally via times-mcp stdio or times CLI.",
    transport: "streamable-http",
    endpoint,
    skillUrl: `${origin}/SKILL.md`,
    buildManifestUrl: `${origin}/.well-known/build-manifest.json`,
    mcpServers: {
      times: { url: endpoint },
    },
    localMcp: {
      command: "npx",
      args: ["-y", "-p", "github:kandotrun/times", "times-mcp"],
    },
    passgrant: {
      version: "0.1",
      scopes: TIMES_AGENT_SCOPES,
      defaultScopes: ["times:read", "times:post"],
      defaultStepUpScopes: ["times:delete"],
      delegationStartUrl: `${origin}/api/agent/delegations/start`,
      delegationPollUrl: `${origin}/api/agent/delegations/poll`,
    },
    tools: REMOTE_TOOLS.map((t) => t.name),
    skills: [
      {
        name: "times",
        version: SKILL_VERSION,
        uri: SKILL_URI,
        url: `${origin}/SKILL.md`,
        description: SKILL_DESCRIPTION,
      },
    ],
  });
}

function rpcOk(id: unknown, result: unknown): Response {
  return Response.json({ jsonrpc: "2.0", id: id ?? null, result });
}

function rpcError(id: unknown, code: number, message: string, status = 200): Response {
  return Response.json({ jsonrpc: "2.0", id: id ?? null, error: { code, message } }, { status });
}

export async function handleMcpRequest(request: Request, env: Env): Promise<Response> {
  if (request.method !== "POST") {
    return Response.json(
      {
        jsonrpc: "2.0",
        id: null,
        error: {
          code: -32000,
          message: "Method not allowed: this read-only MCP endpoint accepts POST only.",
        },
      },
      { status: 405, headers: { Allow: "POST" } },
    );
  }

  const ct = (request.headers.get("content-type") ?? "").toLowerCase();
  if (!ct.startsWith("application/json")) {
    return rpcError(null, -32700, "Unsupported Content-Type: expected application/json.", 415);
  }

  let body: Record<string, unknown>;
  try {
    body = await readJson<Record<string, unknown>>(request, 32_768);
  } catch (err) {
    if (err instanceof ApiError && err.status === 413) {
      return rpcError(null, -32600, "Request body too large.", 413);
    }
    return rpcError(null, -32700, "Parse error.", 400);
  }

  if (body.jsonrpc !== "2.0" || typeof body.method !== "string") {
    return rpcError(body.id ?? null, -32600, "Invalid JSON-RPC 2.0 request.", 400);
  }

  const id = body.id;
  const method = body.method;
  const params =
    body.params && typeof body.params === "object" && !Array.isArray(body.params)
      ? (body.params as Record<string, unknown>)
      : {};
  const origin = env.APP_ORIGIN.replace(/\/+$/, "");

  if (method === "notifications/initialized") {
    return new Response(null, { status: 202 });
  }
  if (method === "ping") {
    return rpcOk(id, {});
  }
  if (method === "initialize") {
    return rpcOk(id, {
      protocolVersion: MCP_PROTOCOL_VERSION,
      serverInfo: SERVER_INFO,
      capabilities: {
        tools: { listChanged: false },
        resources: { listChanged: false, subscribe: false },
        experimental: {
          skills: { listChanged: false },
        },
      },
      instructions:
        "This remote MCP endpoint is strictly read-only and zero-knowledge. NEVER send plaintext posts, search terms, VMK, DEK, or recovery keys here. Load skill://times/SKILL.md (or skills/get name=times) and use the local stdio times-mcp or zero-dependency times CLI for local encryption, decryption, search, and Passgrant v0.1 delegation.",
    });
  }
  if (method === "tools/list") {
    return rpcOk(id, { tools: REMOTE_TOOLS });
  }
  if (method === "resources/list") {
    return rpcOk(id, {
      resources: [
        {
          uri: SKILL_URI,
          name: "times",
          description: SKILL_DESCRIPTION,
          mimeType: "text/markdown",
        },
      ],
    });
  }
  if (method === "resources/read") {
    if (params.uri !== SKILL_URI) {
      return rpcError(id, -32602, "Unknown resource URI.");
    }
    return rpcOk(id, {
      contents: [
        {
          uri: SKILL_URI,
          mimeType: "text/markdown",
          text: SKILL_MD,
        },
      ],
    });
  }
  if (method === "skills/list") {
    return rpcOk(id, {
      skills: [
        {
          name: "times",
          version: SKILL_VERSION,
          description: SKILL_DESCRIPTION,
          uri: SKILL_URI,
          url: `${origin}/SKILL.md`,
        },
      ],
    });
  }
  if (method === "skills/get") {
    if (params.name !== "times" && params.uri !== SKILL_URI) {
      return rpcError(id, -32602, "Unknown skill.");
    }
    return rpcOk(id, {
      skill: {
        name: "times",
        version: SKILL_VERSION,
        description: SKILL_DESCRIPTION,
        uri: SKILL_URI,
        url: `${origin}/SKILL.md`,
        content: SKILL_MD,
      },
    });
  }

  if (method === "tools/call") {
    const toolName = params.name;

    if (toolName === "get_service_info") {
      return rpcOk(id, {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              service: "times",
              origin,
              rpId: env.WEBAUTHN_RP_ID,
              version: SKILL_VERSION,
              healthy: isConfigHealthy(env),
              formatVersion: FORMAT_VERSION,
              limits: {
                maxItemTextChars: MAX_ITEM_TEXT_CHARS,
                maxAttachmentPlainBytes: MAX_ATTACHMENT_PLAIN_BYTES,
                attachmentChunkPlainBytes: ATTACHMENT_CHUNK_PLAIN_BYTES,
                maxAttachmentsPerItem: MAX_ATTACHMENTS_PER_ITEM,
              },
              features: [
                "passkey-prf-e2ee",
                "chunked-attachments-100mib",
                "client-side-exif-strip",
                "fail-closed-github-manifest",
                "passgrant-v0.1-delegation",
                "passgrant-offline-attenuation",
                "passgrant-o1-kill-switch",
                "passgrant-dpop-sender-constrained",
                "passgrant-step-up-428",
                "passgrant-prf-vault-ecdh",
                "sep-2640-skills",
              ],
              passgrant: {
                version: "0.1",
                scopes: TIMES_AGENT_SCOPES,
                defaultScopes: ["times:read", "times:post"],
                defaultStepUpScopes: ["times:delete"],
                agentApiBase: `${origin}/api/agent`,
              },
              skillUrl: `${origin}/SKILL.md`,
              discoveryUrl: `${origin}/.well-known/mcp.json`,
              buildManifestUrl: `${origin}/.well-known/build-manifest.json`,
              localMcp: {
                command: "npx",
                args: ["-y", "-p", "github:kandotrun/times", "times-mcp"],
              },
              zeroKnowledgeNotice:
                "Remote MCP is strictly read-only. Run encryption, decryption, and search locally via times-mcp stdio or times CLI.",
            }),
          },
        ],
      });
    }

    if (toolName === "get_protocol_spec") {
      return rpcOk(id, {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              service: "times",
              formatVersion: FORMAT_VERSION,
              zeroKnowledgeRule:
                "Plaintext posts, search terms, filenames, MIME types, WebAuthn PRF outputs, VMK, DEK, and raw IP addresses never leave the client unencrypted.",
              vaultCrypto: {
                vmk: "256-bit random Vault Master Key wrapped per passkey (WebAuthn PRF -> HKDF-SHA256 -> AES-256-GCM) and optional TMS1 recovery key.",
                item: "Fresh random 256-bit DEK per item wrapped under VMK; item JSON and attachments encrypted under AES-256-GCM with AAD binding (origin, accountId, itemId, kind, version).",
                attachments: "Single-blob <= 4 MiB or 4 MiB chunks up to 100 MiB; JPEG/PNG/WebP EXIF/XMP stripped client-side before encryption.",
              },
              passgrant: {
                version: "0.1",
                canonicalization: "RFC 8785 JCS",
                thumbprint: "RFC 7638 SHA-256 JWK Thumbprint (Ed25519 / P-256)",
                delegation:
                  "Agent generates local Ed25519 + ephemeral ECDH P-256 keypairs. Human signs Root Mandate digest with Passkey (UV=1) in browser and wraps VMK via @passgrant/prf-vault (ECDH P-256 + HKDF-SHA256 + AES-256-GCM).",
                attenuation:
                  "Parent agents may offline-issue monotonically narrower Sub-Mandates; server verifies every link and enforces O(1) Root Kill Switch.",
                dpop: "Every /api/agent/* request requires X-Passgrant-Mandate + fresh DPoP proof (htm, htu, iat, jti, bodyHash) with D1 jti replay defense.",
                stepUp:
                  "Step-Up scopes (e.g. times:delete) return HTTP 428 Precondition Required with actionDigest & verificationCode. Human approves via Passkey (challenge=actionDigest, UV=1); agent resumes once with Approval-Proof + Idempotency-Key.",
              },
              provenance:
                "Local CLI and times-mcp verify live served assets byte-for-byte against GitHub Releases (kandotrun/times build-<sha>) before every remote operation (Fail-Closed).",
            }),
          },
        ],
      });
    }

    return rpcError(id, -32601, `Unknown tool: ${String(toolName)}`);
  }

  return rpcError(id, -32601, `Method not found: ${method}`);
}
