/**
 * Passgrant v0.1 normative types for times.2-38.com.
 */

export type AgentKeyAlgorithm = "Ed25519" | "ES256";
export type CoseAlgorithm = -7 | -8 | -35; // -7 = ES256 (P-256), -8 = EdDSA (Ed25519), -35 = ES384 (P-384)

export const TIMES_AGENT_SCOPES = ["times:read", "times:post", "times:delete"] as const;
export type TimesAgentScope = (typeof TIMES_AGENT_SCOPES)[number];

export interface PublicJwk {
  kty: "OKP" | "EC";
  crv: "Ed25519" | "P-256" | "P-384";
  x: string;
  y?: string;
  alg?: string;
}

export interface AgentKeyPair {
  algorithm: AgentKeyAlgorithm;
  publicKey: CryptoKey;
  privateKey: CryptoKey;
  publicJwk: PublicJwk;
  jkt: string;
}

export interface MandateConstraints {
  maxAmount?: number;
  currency?: string;
  allowedHosts?: string[];
  allowedPaths?: string[];
  allowedMethods?: string[];
  maxRequests?: number;
  [key: string]: unknown;
}

export interface RootMandatePayload {
  v: 1;
  mandateId: string;
  rootMandateId: string;
  depth: 0;
  subject: string;
  rpId: string;
  agentJkt: string;
  scopes: string[];
  stepUpScopes: string[];
  constraints: MandateConstraints;
  maxDepth: number;
  issuedAt: number;
  expiresAt: number;
}

export interface SubMandatePayload {
  v: 1;
  mandateId: string;
  rootMandateId: string;
  parentMandateId: string;
  depth: number;
  subject: string;
  rpId: string;
  agentJkt: string;
  scopes: string[];
  stepUpScopes: string[];
  constraints: MandateConstraints;
  maxDepth: number;
  issuedAt: number;
  expiresAt: number;
}

export type MandatePayload = RootMandatePayload | SubMandatePayload;

export interface WebAuthnAssertionPayload {
  credentialId: string;
  clientDataJSON: string; // base64url
  authenticatorData: string; // base64url
  signature: string; // base64url (DER for ES256, raw 64B for EdDSA)
  userHandle?: string;
}

export interface RootMandateProof {
  type: "webauthn";
  assertion: WebAuthnAssertionPayload;
}

export interface SubMandateProof {
  type: "agent";
  alg: AgentKeyAlgorithm;
  signature: string; // base64url
}

export interface RootMandateEnvelope {
  payload: RootMandatePayload;
  agentPublicKey: PublicJwk;
  proof: RootMandateProof;
}

export interface SubMandateEnvelope {
  payload: SubMandatePayload;
  agentPublicKey: PublicJwk;
  proof: SubMandateProof;
}

export type MandateEnvelope = RootMandateEnvelope | SubMandateEnvelope;
export type MandateChain = [RootMandateEnvelope, ...SubMandateEnvelope[]];

export interface DpopPayload {
  htm: string;
  htu: string;
  iat: number;
  jti: string;
  bodyHash: string;
}

export interface ActionSummaryField {
  label: string;
  value: string;
}

export interface ActionSummary {
  title: string;
  description?: string;
  agentName?: string;
  resource?: string;
  amount?: string;
  risk?: "low" | "medium" | "high";
  fields?: ActionSummaryField[];
  [key: string]: unknown;
}

export interface ActionDigestInput {
  rpId: string;
  method: string;
  path: string;
  bodyHash: string;
  summary: ActionSummary;
  agentJkt: string;
  rootMandateId: string;
  idempotencyKey: string;
}

export type ApprovalStatus = "pending" | "approved" | "rejected" | "expired";

export interface ApprovalRequiredPayload {
  error: "approval_required";
  approvalId: string;
  approvalUrl: string;
  verificationCode: string;
  actionDigest: string;
  summary: ActionSummary;
  expiresAt: number;
  pollUrl: string;
  retryAfterMs: number;
  idempotencyKey: string;
}

export interface StoredPassgrantCredential {
  credentialId: string;
  subject: string;
  rpId: string;
  alg: CoseAlgorithm;
  publicKeyJwk: PublicJwk;
  signCount: number;
}

export interface PassgrantCredentialLookup {
  getCredential(credentialId: string): Promise<StoredPassgrantCredential | null>;
  updateCredentialSignCount?(
    credentialId: string,
    signCount: number,
    lastUsedAtSec: number,
  ): Promise<void>;
}

export interface PassgrantRevocationLookup {
  isRevoked(mandateId: string): Promise<boolean>;
}

export interface PassgrantJtiStore {
  /** Atomically records a jti until expiresAt (Unix sec); returns false if already seen. */
  consumeJti(jtiKey: string, expiresAtSec: number, nowSec: number): Promise<boolean>;
}

export interface EcdhWrappedEnvelope {
  v: 1;
  alg: "ECDH-P256+HKDF-SHA256+AES-256-GCM";
  ephemeralPublicKey: string; // base64url 65-byte uncompressed P-256 point
  salt: string; // base64url (32 bytes)
  iv: string; // base64url (12 bytes)
  aad: string;
  ciphertext: string; // base64url
}

export class PassgrantError extends Error {
  readonly code: string;
  readonly status: number;

  constructor(code: string, message: string, status = 403) {
    super(message);
    this.name = "PassgrantError";
    this.code = code;
    this.status = status;
  }
}
