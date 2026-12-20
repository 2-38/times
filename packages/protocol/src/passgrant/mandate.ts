import { fromBase64Url, toBase64Url } from "../base64url.ts";
import { utf8, utf8Decode } from "../encode.ts";
import { canonicalizeJson } from "./jcs.ts";
import {
  computeJwkThumbprint,
  computeMandateDigest,
  mandateSigningInput,
  normalizePublicJwk,
  randomId,
  signWithAgentKey,
  verifyWithPublicJwk,
} from "./crypto.ts";
import {
  type AgentKeyPair,
  type MandateChain,
  type MandateConstraints,
  type MandateEnvelope,
  type PassgrantCredentialLookup,
  PassgrantError,
  type PassgrantRevocationLookup,
  type PublicJwk,
  type RootMandateEnvelope,
  type RootMandatePayload,
  type SubMandateEnvelope,
  type SubMandatePayload,
  type WebAuthnAssertionPayload,
} from "./types.ts";
import { verifyPassgrantWebAuthnAssertion } from "./webauthn.ts";

export interface VerifiedMandateChain {
  root: RootMandateEnvelope;
  leaf: MandateEnvelope;
  chain: MandateChain;
  depth: number;
  subject: string;
  rpId: string;
  rootMandateId: string;
  leafMandateId: string;
  leafAgentJkt: string;
  leafAgentPublicKey: PublicJwk;
  scopes: string[];
  stepUpScopes: string[];
  constraints: MandateConstraints;
  expiresAt: number;
}

export function createRootMandatePayload(params: {
  mandateId?: string;
  subject: string;
  rpId: string;
  agentJkt: string;
  scopes: string[];
  stepUpScopes?: string[];
  constraints?: MandateConstraints;
  maxDepth?: number;
  issuedAt?: number;
  expiresAt: number;
}): RootMandatePayload {
  const mandateId = params.mandateId ?? randomId("mnd");
  const issuedAt = params.issuedAt ?? Math.floor(Date.now() / 1000);
  const maxDepth = params.maxDepth ?? 1;
  if (!Number.isInteger(maxDepth) || maxDepth < 0 || maxDepth > 16) {
    throw new PassgrantError(
      "invalid_max_depth",
      "maxDepth must be an integer between 0 and 16",
      400,
    );
  }
  if (
    !Number.isInteger(issuedAt) ||
    !Number.isInteger(params.expiresAt) ||
    params.expiresAt <= issuedAt
  ) {
    throw new PassgrantError(
      "invalid_expiry",
      "expiresAt must be an integer greater than issuedAt",
      400,
    );
  }
  return {
    v: 1,
    mandateId,
    rootMandateId: mandateId,
    depth: 0,
    subject: params.subject,
    rpId: params.rpId,
    agentJkt: params.agentJkt,
    scopes: uniqueSorted(params.scopes),
    stepUpScopes: uniqueSorted(params.stepUpScopes ?? []),
    constraints: params.constraints ?? {},
    maxDepth,
    issuedAt,
    expiresAt: params.expiresAt,
  };
}

export function buildRootMandateEnvelope(params: {
  payload: RootMandatePayload;
  agentPublicKey: PublicJwk;
  assertion: WebAuthnAssertionPayload;
}): RootMandateEnvelope {
  return {
    payload: params.payload,
    agentPublicKey: params.agentPublicKey,
    proof: {
      type: "webauthn",
      assertion: params.assertion,
    },
  };
}

export async function issueSubMandate(params: {
  parent: MandateEnvelope;
  parentKeyPair: AgentKeyPair;
  childAgentPublicKey: PublicJwk;
  mandateId?: string;
  scopes: string[];
  stepUpScopes?: string[];
  constraints?: MandateConstraints;
  maxDepth?: number;
  issuedAt?: number;
  expiresAt: number;
}): Promise<SubMandateEnvelope> {
  const childPub = normalizePublicJwk(params.childAgentPublicKey);
  const childJkt = await computeJwkThumbprint(childPub);
  const parentPayload = params.parent.payload;
  const depth = parentPayload.depth + 1;
  const issuedAt = params.issuedAt ?? Math.floor(Date.now() / 1000);
  const maxDepth = params.maxDepth ?? parentPayload.maxDepth;

  const payload: SubMandatePayload = {
    v: 1,
    mandateId: params.mandateId ?? randomId("sub"),
    rootMandateId: parentPayload.rootMandateId,
    parentMandateId: parentPayload.mandateId,
    depth,
    subject: parentPayload.subject,
    rpId: parentPayload.rpId,
    agentJkt: childJkt,
    scopes: uniqueSorted(params.scopes),
    stepUpScopes: uniqueSorted(params.stepUpScopes ?? []),
    constraints: params.constraints ?? { ...parentPayload.constraints },
    maxDepth,
    issuedAt,
    expiresAt: params.expiresAt,
  };

  assertMonotonicAttenuation(parentPayload, payload, parentPayload.maxDepth);

  const signingBytes = mandateSigningInput(payload);
  const signature = await signWithAgentKey(
    params.parentKeyPair.privateKey,
    params.parentKeyPair.algorithm,
    signingBytes,
  );

  return {
    payload,
    agentPublicKey: childPub,
    proof: {
      type: "agent",
      alg: params.parentKeyPair.algorithm,
      signature: toBase64Url(signature),
    },
  };
}

export function assertMonotonicAttenuation(
  parent: RootMandatePayload | SubMandatePayload,
  child: SubMandatePayload,
  rootMaxDepth: number,
): void {
  if (child.v !== 1) {
    throw new PassgrantError("invalid_version", "Mandate version must be 1", 403);
  }
  if (child.rootMandateId !== parent.rootMandateId) {
    throw new PassgrantError("root_mandate_mismatch", "Sub-Mandate rootMandateId mismatch", 403);
  }
  if (child.parentMandateId !== parent.mandateId) {
    throw new PassgrantError(
      "parent_mandate_mismatch",
      "Sub-Mandate parentMandateId mismatch",
      403,
    );
  }
  if (child.subject !== parent.subject) {
    throw new PassgrantError("subject_mismatch", "Sub-Mandate subject mismatch", 403);
  }
  if (child.rpId !== parent.rpId) {
    throw new PassgrantError("rpid_mismatch", "Sub-Mandate rpId mismatch", 403);
  }
  if (!Number.isInteger(child.depth) || child.depth !== parent.depth + 1) {
    throw new PassgrantError(
      "invalid_depth",
      "Sub-Mandate depth must equal parent.depth + 1",
      403,
    );
  }
  if (child.depth > rootMaxDepth || child.depth > parent.maxDepth) {
    throw new PassgrantError("max_depth_exceeded", "Sub-Mandate exceeds allowed maxDepth", 403);
  }
  if (!Number.isInteger(child.maxDepth) || child.maxDepth > parent.maxDepth || child.maxDepth < 0) {
    throw new PassgrantError(
      "max_depth_escalation",
      "Sub-Mandate cannot increase maxDepth",
      403,
    );
  }
  if (child.issuedAt < parent.issuedAt) {
    throw new PassgrantError(
      "issued_at_before_parent",
      "Sub-Mandate issuedAt precedes parent",
      403,
    );
  }
  if (child.expiresAt <= child.issuedAt) {
    throw new PassgrantError("invalid_expiry", "Sub-Mandate expiresAt must be > issuedAt", 403);
  }
  if (child.expiresAt > parent.expiresAt) {
    throw new PassgrantError(
      "expiry_escalation",
      "Sub-Mandate cannot extend parent expiresAt",
      403,
    );
  }

  const parentScopes = new Set(parent.scopes);
  for (const s of child.scopes) {
    if (!parentScopes.has(s)) {
      throw new PassgrantError(
        "scope_escalation",
        `Scope '${s}' is not granted by parent mandate`,
        403,
      );
    }
  }

  const parentStepUpScopes = new Set(parent.stepUpScopes);
  for (const s of child.stepUpScopes) {
    if (!parentStepUpScopes.has(s)) {
      throw new PassgrantError(
        "step_up_scope_escalation",
        `Step-up scope '${s}' is not granted by parent mandate`,
        403,
      );
    }
  }

  assertConstraintsAttenuated(parent.constraints ?? {}, child.constraints ?? {});
}

export function assertConstraintsAttenuated(
  parent: MandateConstraints,
  child: MandateConstraints,
): void {
  if (parent.maxAmount !== undefined) {
    if (
      typeof child.maxAmount !== "number" ||
      !Number.isFinite(child.maxAmount) ||
      child.maxAmount > parent.maxAmount ||
      child.maxAmount < 0
    ) {
      throw new PassgrantError(
        "constraint_escalation",
        "Sub-Mandate maxAmount exceeds parent limit",
        403,
      );
    }
  }
  if (parent.currency !== undefined) {
    if (child.currency !== parent.currency) {
      throw new PassgrantError(
        "constraint_escalation",
        "Sub-Mandate currency cannot differ from parent",
        403,
      );
    }
  }
  if (parent.maxRequests !== undefined) {
    if (
      typeof child.maxRequests !== "number" ||
      !Number.isInteger(child.maxRequests) ||
      child.maxRequests > parent.maxRequests ||
      child.maxRequests < 0
    ) {
      throw new PassgrantError(
        "constraint_escalation",
        "Sub-Mandate maxRequests exceeds parent limit",
        403,
      );
    }
  }
  if (parent.allowedHosts !== undefined) {
    if (!Array.isArray(child.allowedHosts)) {
      throw new PassgrantError(
        "constraint_escalation",
        "Sub-Mandate must preserve allowedHosts",
        403,
      );
    }
    const allowed = new Set(parent.allowedHosts);
    for (const h of child.allowedHosts) {
      if (!allowed.has(h)) {
        throw new PassgrantError(
          "constraint_escalation",
          `Host '${h}' not in parent allowedHosts`,
          403,
        );
      }
    }
  }
  if (parent.allowedMethods !== undefined) {
    if (!Array.isArray(child.allowedMethods)) {
      throw new PassgrantError(
        "constraint_escalation",
        "Sub-Mandate must preserve allowedMethods",
        403,
      );
    }
    const allowed = new Set(parent.allowedMethods.map((m) => m.toUpperCase()));
    for (const m of child.allowedMethods) {
      if (!allowed.has(m.toUpperCase())) {
        throw new PassgrantError(
          "constraint_escalation",
          `Method '${m}' not in parent allowedMethods`,
          403,
        );
      }
    }
  }
  if (parent.allowedPaths !== undefined) {
    if (!Array.isArray(child.allowedPaths)) {
      throw new PassgrantError(
        "constraint_escalation",
        "Sub-Mandate must preserve allowedPaths",
        403,
      );
    }
    for (const childPath of child.allowedPaths) {
      const covered = parent.allowedPaths.some(
        (p) =>
          childPath === p ||
          (p.endsWith("/") && childPath.startsWith(p)) ||
          childPath.startsWith(`${p}/`),
      );
      if (!covered) {
        throw new PassgrantError(
          "constraint_escalation",
          `Path '${childPath}' not covered by parent allowedPaths`,
          403,
        );
      }
    }
  }

  const knownKeys = new Set([
    "maxAmount",
    "currency",
    "maxRequests",
    "allowedHosts",
    "allowedMethods",
    "allowedPaths",
  ]);
  for (const key of Object.keys(parent)) {
    if (knownKeys.has(key) || parent[key] === undefined) continue;
    if (!(key in child) || canonicalizeJson(child[key]) !== canonicalizeJson(parent[key])) {
      throw new PassgrantError(
        "constraint_escalation",
        `Sub-Mandate cannot relax or remove custom constraint '${key}'`,
        403,
      );
    }
  }
}

export async function verifyMandateChain(params: {
  chain: MandateChain;
  expectedRpId: string;
  expectedOrigins: string[];
  credentialStore: PassgrantCredentialLookup;
  revocationStore: PassgrantRevocationLookup;
  now?: number;
  updateSignCount?: boolean;
}): Promise<VerifiedMandateChain> {
  const now = params.now ?? Math.floor(Date.now() / 1000);
  if (!Array.isArray(params.chain) || params.chain.length === 0) {
    throw new PassgrantError(
      "empty_mandate_chain",
      "Mandate chain must contain at least a Root Mandate",
      401,
    );
  }
  if (params.chain.length > 17) {
    throw new PassgrantError("max_depth_exceeded", "Mandate chain too deep", 403);
  }

  const root = params.chain[0];
  if (!root || !root.payload || root.payload.v !== 1 || root.payload.depth !== 0) {
    throw new PassgrantError(
      "invalid_root_mandate",
      "First element must be a v1 Root Mandate (depth=0)",
      403,
    );
  }
  if (root.payload.mandateId !== root.payload.rootMandateId) {
    throw new PassgrantError(
      "invalid_root_mandate",
      "Root Mandate rootMandateId must equal mandateId",
      403,
    );
  }
  if (root.payload.rpId !== params.expectedRpId) {
    throw new PassgrantError("rpid_mismatch", "Root Mandate rpId mismatch", 403);
  }
  if (root.payload.expiresAt <= now) {
    throw new PassgrantError(
      "mandate_expired",
      "Root Mandate has expired (no auto-renewal)",
      401,
    );
  }
  if (root.payload.issuedAt > now + 60) {
    throw new PassgrantError(
      "mandate_not_yet_valid",
      "Root Mandate issuedAt is in the future",
      401,
    );
  }

  // O(1) Root Kill Switch check before heavy verification
  if (await params.revocationStore.isRevoked(root.payload.rootMandateId)) {
    throw new PassgrantError("mandate_revoked", "Root Mandate has been revoked", 401);
  }

  const rootPub = normalizePublicJwk(root.agentPublicKey);
  const rootAgentJkt = await computeJwkThumbprint(rootPub);
  if (rootAgentJkt !== root.payload.agentJkt) {
    throw new PassgrantError(
      "agent_jkt_mismatch",
      "Root Mandate agentPublicKey does not match agentJkt",
      403,
    );
  }

  if (!root.proof || root.proof.type !== "webauthn" || !root.proof.assertion) {
    throw new PassgrantError("invalid_root_proof", "Root Mandate must carry a WebAuthn proof", 403);
  }
  const credential = await params.credentialStore.getCredential(root.proof.assertion.credentialId);
  if (!credential) {
    throw new PassgrantError("unknown_credential", "Passkey credential not found", 401);
  }
  if (credential.subject !== root.payload.subject || credential.rpId !== params.expectedRpId) {
    throw new PassgrantError(
      "credential_subject_mismatch",
      "Credential does not belong to mandate subject/rpId",
      403,
    );
  }

  const expectedChallenge = await computeMandateDigest(root.payload);
  const verificationCredential = params.updateSignCount
    ? credential
    : { ...credential, signCount: 0 };

  const verifiedAssertion = await verifyPassgrantWebAuthnAssertion({
    assertion: root.proof.assertion,
    credential: verificationCredential,
    expectedChallenge,
    expectedRpId: params.expectedRpId,
    expectedOrigins: params.expectedOrigins,
  });

  if (params.updateSignCount && params.credentialStore.updateCredentialSignCount) {
    await params.credentialStore.updateCredentialSignCount(
      credential.credentialId,
      verifiedAssertion.signCount,
      now,
    );
  }

  let parent: MandateEnvelope = { ...root, agentPublicKey: rootPub };
  for (let i = 1; i < params.chain.length; i++) {
    const child = params.chain[i] as SubMandateEnvelope;
    if (!child || !child.payload || !child.proof || child.proof.type !== "agent") {
      throw new PassgrantError("invalid_sub_mandate", `Invalid Sub-Mandate at index ${i}`, 403);
    }

    if (await params.revocationStore.isRevoked(child.payload.mandateId)) {
      throw new PassgrantError(
        "mandate_revoked",
        `Sub-Mandate '${child.payload.mandateId}' has been revoked`,
        401,
      );
    }

    if (child.payload.expiresAt <= now) {
      throw new PassgrantError(
        "mandate_expired",
        `Sub-Mandate '${child.payload.mandateId}' has expired`,
        401,
      );
    }
    if (child.payload.issuedAt > now + 60) {
      throw new PassgrantError(
        "mandate_not_yet_valid",
        `Sub-Mandate '${child.payload.mandateId}' not yet valid`,
        401,
      );
    }

    assertMonotonicAttenuation(parent.payload, child.payload, root.payload.maxDepth);

    const childPub = normalizePublicJwk(child.agentPublicKey);
    const childJkt = await computeJwkThumbprint(childPub);
    if (childJkt !== child.payload.agentJkt) {
      throw new PassgrantError(
        "agent_jkt_mismatch",
        "Sub-Mandate agentPublicKey does not match agentJkt",
        403,
      );
    }

    const signingBytes = mandateSigningInput(child.payload);
    let sigBytes: Uint8Array;
    try {
      sigBytes = fromBase64Url(child.proof.signature);
    } catch {
      throw new PassgrantError("invalid_sub_mandate_signature", "Malformed Sub-Mandate signature", 403);
    }
    const ok = await verifyWithPublicJwk(parent.agentPublicKey, sigBytes, signingBytes);
    if (!ok) {
      throw new PassgrantError(
        "invalid_sub_mandate_signature",
        `Sub-Mandate signature invalid at depth ${i}`,
        403,
      );
    }

    parent = { ...child, agentPublicKey: childPub };
  }

  const leaf = parent;
  return {
    root,
    leaf,
    chain: params.chain,
    depth: leaf.payload.depth,
    subject: root.payload.subject,
    rpId: root.payload.rpId,
    rootMandateId: root.payload.rootMandateId,
    leafMandateId: leaf.payload.mandateId,
    leafAgentJkt: leaf.payload.agentJkt,
    leafAgentPublicKey: leaf.agentPublicKey,
    scopes: leaf.payload.scopes,
    stepUpScopes: leaf.payload.stepUpScopes,
    constraints: leaf.payload.constraints ?? {},
    expiresAt: leaf.payload.expiresAt,
  };
}

export function encodeMandateChainHeader(chain: MandateChain): string {
  return toBase64Url(utf8(JSON.stringify(chain)));
}

export function decodeMandateChainHeader(headerValue: string): MandateChain {
  try {
    const json = utf8Decode(fromBase64Url(headerValue.trim()));
    const parsed = JSON.parse(json) as unknown;
    if (!Array.isArray(parsed) || parsed.length === 0) {
      throw new Error("Chain must be a non-empty array");
    }
    return parsed as MandateChain;
  } catch {
    throw new PassgrantError(
      "invalid_mandate_header",
      "Malformed X-Passgrant-Mandate header",
      401,
    );
  }
}

export function enforceMandateRequestConstraints(
  constraints: MandateConstraints,
  request: { host: string; method: string; path: string },
): void {
  if (constraints.allowedHosts && constraints.allowedHosts.length > 0) {
    if (!constraints.allowedHosts.includes(request.host)) {
      throw new PassgrantError(
        "constraint_violation",
        `Host '${request.host}' is not allowed by mandate`,
        403,
      );
    }
  }
  if (constraints.allowedMethods && constraints.allowedMethods.length > 0) {
    const upper = request.method.toUpperCase();
    if (!constraints.allowedMethods.some((m) => m.toUpperCase() === upper)) {
      throw new PassgrantError(
        "constraint_violation",
        `Method '${upper}' is not allowed by mandate`,
        403,
      );
    }
  }
  if (constraints.allowedPaths && constraints.allowedPaths.length > 0) {
    const ok = constraints.allowedPaths.some(
      (p) =>
        request.path === p ||
        (p.endsWith("/") && request.path.startsWith(p)) ||
        request.path.startsWith(`${p}/`),
    );
    if (!ok) {
      throw new PassgrantError(
        "constraint_violation",
        `Path '${request.path}' is not allowed by mandate`,
        403,
      );
    }
  }
}

function uniqueSorted(values: string[]): string[] {
  return Array.from(new Set(values)).sort();
}
