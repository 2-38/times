/**
 * Same-origin API client for times.2-38.com.
 */

import type { EcPublicKeyJwk } from "../../../../packages/protocol/src/crypto.ts";
import type {
  ActionSummary,
  EcdhWrappedEnvelope,
  PublicJwk,
  RootMandatePayload,
  WebAuthnAssertionPayload,
} from "../../../../packages/protocol/src/passgrant/types.ts";
import type { CreationOptionsJson, RequestOptionsJson } from "./webauthn.ts";

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.code = code;
  }
}

async function requestJson<T>(
  method: "GET" | "POST" | "PUT" | "DELETE",
  path: string,
  body?: unknown,
): Promise<T> {
  const headers: Record<string, string> = {
    "x-times-request": "1",
  };
  let serialized: string | undefined;
  if (body !== undefined) {
    headers["content-type"] = "application/json";
    serialized = JSON.stringify(body);
  }
  const res = await fetch(path, {
    method,
    credentials: "same-origin",
    cache: "no-store",
    headers,
    body: serialized,
  });
  const data = (await res.json().catch(() => ({}))) as {
    error?: { code?: string; message?: string };
  };
  if (!res.ok) {
    throw new ApiClientError(
      res.status,
      data.error?.code ?? "HTTP_ERROR",
      data.error?.message ?? `HTTP ${res.status}`,
    );
  }
  return data as T;
}

export type SessionInfo =
  | { authenticated: false }
  | {
      authenticated: true;
      accountId: string;
      displayLabel: string | null;
      accountStatus: string;
      keyVersion: number;
      scope: "pending" | "active" | "recovery";
      clientKind: "web" | "cli";
      stepupAt: number | null;
      expiresAt: number;
    };

export interface PasskeyEnvelope {
  formatVersion: number;
  keyVersion: number;
  wrapSalt: string;
  nonce: string;
  wrappedVmk: string;
}

export interface EncryptedItemDto {
  id: string;
  formatVersion: number;
  keyVersion: number;
  dekNonce: string;
  wrappedDek: string;
  bodyNonce: string;
  bodyCiphertext: string;
  cipherBytes: number;
  createdAt: number;
}

export interface UsageInfo {
  usedBytes: number;
  itemCount: number;
  maxBytes: number;
  maxItems: number;
}

export interface PasskeyInfo {
  credentialId: string;
  label: string;
  deviceType: string;
  backedUp: boolean;
  hasPrfEnvelope: boolean;
  createdAt: number;
  lastUsedAt: number | null;
}

export interface CliDeviceInfo {
  id: string;
  name: string;
  fingerprint: string;
  createdAt: number;
  lastUsedAt: number | null;
}

export interface PassgrantDelegationInfo {
  delegationId: string;
  agentName: string;
  agentPublicKey: PublicJwk;
  agentJkt: string;
  ecdhPublicKeyRaw: string;
  scopes: string[];
  stepUpScopes: string[];
  maxDepth: number;
  ttlSeconds: number;
  verificationCode: string;
  expiresAt: number;
}

export interface PassgrantMandateInfo {
  mandateId: string;
  agentName: string;
  agentJkt: string;
  scopes: string[];
  stepUpScopes: string[];
  maxDepth: number;
  issuedAt: number;
  expiresAt: number;
  expired: boolean;
  createdAt: number;
  lastUsedAt: number | null;
}

export interface PassgrantPendingApprovalSummary {
  approvalId: string;
  rootMandateId: string;
  agentName: string;
  verificationCode: string;
  actionDigest: string;
  scope: string;
  summary: ActionSummary;
  createdAt: number;
  expiresAt: number;
}

export interface PassgrantApprovalDetail extends PassgrantPendingApprovalSummary {
  mandateId: string;
  agentJkt: string;
  method: string;
  path: string;
  status: string;
  webauthnOptions: RequestOptionsJson;
}

export const api = {
  getSession: () => requestJson<SessionInfo>("GET", "/api/v1/session"),
  logout: () => requestJson<{ ok: boolean }>("DELETE", "/api/v1/session"),

  registerOptions: () =>
    requestJson<{ accountId: string; displayLabel: string; options: CreationOptionsJson }>(
      "POST",
      "/api/v1/auth/register/options",
      {},
    ),

  registerVerify: (response: Record<string, unknown>, label?: string) =>
    requestJson<{
      accountId: string;
      credentialId: string;
      keyVersion: number;
      scope: string;
    }>("POST", "/api/v1/auth/register/verify", { response, label }),

  bootstrap: (payload: {
    credentialId: string;
    passkeyEnvelope: { wrapSalt: string; nonce: string; wrappedVmk: string } | null;
    recoveryEnvelope: { authHash: string; nonce: string; wrappedVmk: string };
  }) =>
    requestJson<{ ok: boolean; accountId: string; keyVersion: number }>(
      "POST",
      "/api/v1/auth/bootstrap",
      payload,
    ),

  loginOptions: () =>
    requestJson<{ options: RequestOptionsJson }>("POST", "/api/v1/auth/login/options", {}),

  loginVerify: (response: Record<string, unknown>) =>
    requestJson<{
      accountId: string;
      displayLabel: string;
      credentialId: string;
      keyVersion: number;
      envelope: PasskeyEnvelope | null;
    }>("POST", "/api/v1/auth/login/verify", { response }),

  recoveryLogin: (accountId: string, authToken: string) =>
    requestJson<{
      accountId: string;
      displayLabel: string;
      keyVersion: number;
      recoveryVersion: number;
      recoveryEnvelope: {
        recoveryVersion: number;
        keyVersion: number;
        nonce: string;
        wrappedVmk: string;
      };
    }>("POST", "/api/v1/auth/recovery/login", { accountId, authToken }),

  stepupOptions: () =>
    requestJson<{ options: RequestOptionsJson }>("POST", "/api/v1/auth/stepup/options", {}),

  stepupVerify: (response: Record<string, unknown>) =>
    requestJson<{ ok: boolean; stepupAt: number; credentialId: string }>(
      "POST",
      "/api/v1/auth/stepup/verify",
      { response },
    ),

  getEnvelope: (credentialId: string) =>
    requestJson<PasskeyEnvelope>(
      "GET",
      `/api/v1/keys/envelope?credentialId=${encodeURIComponent(credentialId)}`,
    ),

  listPasskeys: () => requestJson<{ passkeys: PasskeyInfo[] }>("GET", "/api/v1/passkeys"),

  addPasskeyOptions: () =>
    requestJson<{ options: CreationOptionsJson }>("POST", "/api/v1/passkeys/add/options", {}),

  addPasskeyVerify: (payload: {
    response: Record<string, unknown>;
    label: string;
    passkeyEnvelope: { wrapSalt: string; nonce: string; wrappedVmk: string } | null;
  }) =>
    requestJson<{ ok: boolean; credentialId: string; label: string }>(
      "POST",
      "/api/v1/passkeys/add/verify",
      payload,
    ),

  deletePasskey: (credentialId: string) =>
    requestJson<{ ok: boolean }>("DELETE", `/api/v1/passkeys/${encodeURIComponent(credentialId)}`),

  getRecoveryMeta: () =>
    requestJson<{ recoveryVersion: number; keyVersion: number; createdAt: number | null }>(
      "GET",
      "/api/v1/recovery/meta",
    ),

  rotateRecovery: (payload: { authHash: string; nonce: string; wrappedVmk: string }) =>
    requestJson<{ ok: boolean; recoveryVersion: number; keyVersion: number }>(
      "PUT",
      "/api/v1/recovery",
      payload,
    ),

  listDevices: () => requestJson<{ devices: CliDeviceInfo[] }>("GET", "/api/v1/devices"),

  deleteDevice: (deviceId: string) =>
    requestJson<{ ok: boolean }>("DELETE", `/api/v1/devices/${encodeURIComponent(deviceId)}`),

  inspectCliLink: (userCode: string) =>
    requestJson<{
      linkId: string;
      deviceId: string;
      deviceName: string;
      publicKeyJwk: EcPublicKeyJwk;
      fingerprint: string;
      expiresAt: number;
    }>("POST", "/api/v1/devices/link/inspect", { userCode }),

  approveCliLink: (payload: {
    userCode: string;
    ephemeralPublicKeyJwk: EcPublicKeyJwk;
    salt: string;
    nonce: string;
    wrappedVmk: string;
    keyVersion: number;
  }) =>
    requestJson<{ ok: boolean; deviceId: string; deviceName: string }>(
      "POST",
      "/api/v1/devices/link/approve",
      payload,
    ),

  listItems: (options?: { limit?: number; before?: number }) => {
    const params = new URLSearchParams();
    if (options?.limit) params.set("limit", String(options.limit));
    if (options?.before) params.set("before", String(options.before));
    const q = params.toString();
    return requestJson<{ items: EncryptedItemDto[]; usage: UsageInfo | null }>(
      "GET",
      `/api/v1/items${q ? `?${q}` : ""}`,
    );
  },

  createItem: (payload: {
    id: string;
    formatVersion: number;
    keyVersion: number;
    dekNonce: string;
    wrappedDek: string;
    bodyNonce: string;
    bodyCiphertext: string;
    attachmentIds: string[];
  }) => requestJson<{ ok: boolean; item: EncryptedItemDto }>("POST", "/api/v1/items", payload),

  deleteItem: (id: string) =>
    requestJson<{ ok: boolean; deletedId: string }>(
      "DELETE",
      `/api/v1/items/${encodeURIComponent(id)}`,
    ),

  async uploadAttachment(
    attachmentId: string,
    itemId: string,
    ciphertext: Uint8Array,
  ): Promise<void> {
    const res = await fetch(
      `/api/v1/attachments/${encodeURIComponent(attachmentId)}?itemId=${encodeURIComponent(itemId)}`,
      {
        method: "PUT",
        credentials: "same-origin",
        cache: "no-store",
        headers: {
          "content-type": "application/octet-stream",
          "x-times-request": "1",
        },
        body: ciphertext as BodyInit,
      },
    );
    if (!res.ok) {
      const data = (await res.json().catch(() => ({}))) as {
        error?: { code?: string; message?: string };
      };
      throw new ApiClientError(
        res.status,
        data.error?.code ?? "UPLOAD_FAILED",
        data.error?.message ?? `HTTP ${res.status}`,
      );
    }
  },

  async uploadAttachmentChunk(
    attachmentId: string,
    itemId: string,
    chunkIndex: number,
    chunkCount: number,
    ciphertext: Uint8Array,
  ): Promise<void> {
    const res = await fetch(
      `/api/v1/attachments/${encodeURIComponent(attachmentId)}/chunks/${chunkIndex}?itemId=${encodeURIComponent(itemId)}&chunkCount=${chunkCount}`,
      {
        method: "PUT",
        credentials: "same-origin",
        cache: "no-store",
        headers: {
          "content-type": "application/octet-stream",
          "x-times-request": "1",
        },
        body: ciphertext as BodyInit,
      },
    );
    if (!res.ok) {
      const data = (await res.json().catch(() => ({}))) as {
        error?: { code?: string; message?: string };
      };
      throw new ApiClientError(
        res.status,
        data.error?.code ?? "UPLOAD_FAILED",
        data.error?.message ?? `HTTP ${res.status}`,
      );
    }
  },

  async downloadAttachment(attachmentId: string): Promise<Uint8Array> {
    const res = await fetch(`/api/v1/attachments/${encodeURIComponent(attachmentId)}`, {
      method: "GET",
      credentials: "same-origin",
      cache: "no-store",
      headers: { "x-times-request": "1" },
    });
    if (!res.ok) {
      throw new ApiClientError(res.status, "DOWNLOAD_FAILED", `HTTP ${res.status}`);
    }
    return new Uint8Array(await res.arrayBuffer());
  },

  async downloadAttachmentChunk(attachmentId: string, chunkIndex: number): Promise<Uint8Array> {
    const res = await fetch(
      `/api/v1/attachments/${encodeURIComponent(attachmentId)}/chunks/${chunkIndex}`,
      {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store",
        headers: { "x-times-request": "1" },
      },
    );
    if (!res.ok) {
      throw new ApiClientError(res.status, "DOWNLOAD_FAILED", `HTTP ${res.status}`);
    }
    return new Uint8Array(await res.arrayBuffer());
  },

  deleteAccount: () => requestJson<{ ok: boolean }>("DELETE", "/api/v1/account"),

  // Passgrant v0.1 operator endpoints
  getPassgrantDelegation: (id: string) =>
    requestJson<PassgrantDelegationInfo>(
      "GET",
      `/api/v1/passgrant/delegations/${encodeURIComponent(id)}`,
    ),

  inspectPassgrantDelegation: (code: string) =>
    requestJson<PassgrantDelegationInfo>("POST", "/api/v1/passgrant/delegations/inspect", {
      code,
    }),

  preparePassgrantDelegation: (
    id: string,
    overrides?: {
      scopes?: string[];
      stepUpScopes?: string[];
      maxDepth?: number;
      ttlSeconds?: number;
    },
  ) =>
    requestJson<{
      payload: RootMandatePayload;
      challenge: string;
      wrapContext: string;
      ecdhPublicKeyRaw: string;
      webauthnOptions: RequestOptionsJson;
    }>("POST", `/api/v1/passgrant/delegations/${encodeURIComponent(id)}/prepare`, overrides ?? {}),

  approvePassgrantDelegation: (
    id: string,
    body: {
      payload: RootMandatePayload;
      assertion: WebAuthnAssertionPayload;
      wrappedVmkEnvelope: EcdhWrappedEnvelope;
      keyVersion: number;
    },
  ) =>
    requestJson<{ ok: boolean; mandateId: string; agentName: string; expiresAt: number }>(
      "POST",
      `/api/v1/passgrant/delegations/${encodeURIComponent(id)}/approve`,
      body,
    ),

  rejectPassgrantDelegation: (id: string) =>
    requestJson<{ ok: boolean }>(
      "POST",
      `/api/v1/passgrant/delegations/${encodeURIComponent(id)}/reject`,
      {},
    ),

  listPassgrantMandates: () =>
    requestJson<{
      mandates: PassgrantMandateInfo[];
      pendingApprovals: PassgrantPendingApprovalSummary[];
    }>("GET", "/api/v1/passgrant/mandates"),

  revokePassgrantMandate: (mandateId: string) =>
    requestJson<{ ok: boolean; mandateId: string; revokedAt: number }>(
      "POST",
      `/api/v1/passgrant/mandates/${encodeURIComponent(mandateId)}/revoke`,
      {},
    ),

  getPassgrantApproval: (approvalId: string) =>
    requestJson<PassgrantApprovalDetail>(
      "GET",
      `/api/v1/passgrant/approvals/${encodeURIComponent(approvalId)}`,
    ),

  decidePassgrantApproval: (
    approvalId: string,
    body: {
      decision: "approve" | "reject";
      assertion?: WebAuthnAssertionPayload;
      revokeMandate?: boolean;
    },
  ) =>
    requestJson<{ ok: boolean; approvalId: string; status: string; rootMandateId: string }>(
      "POST",
      `/api/v1/passgrant/approvals/${encodeURIComponent(approvalId)}/decide`,
      body,
    ),
};
