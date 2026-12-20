-- Append-only Passgrant v0.1 delegation, O(1) revocation, DPoP replay defense,
-- and asynchronous WYSIWYS Step-Up approval tables for times.2-38.com.
-- Strictly zero plaintext: no post text, filenames, search queries, VMK, or raw IPs.

CREATE TABLE IF NOT EXISTS passgrant_delegation_requests (
  id                              TEXT PRIMARY KEY,
  poll_secret_hash32              BLOB NOT NULL,
  agent_name                      TEXT NOT NULL,
  agent_public_key_jwk            TEXT NOT NULL,
  agent_jkt                       TEXT NOT NULL,
  ecdh_public_key_raw             TEXT NOT NULL,
  requested_scopes_json           TEXT NOT NULL,
  requested_step_up_scopes_json   TEXT NOT NULL,
  requested_max_depth             INTEGER NOT NULL DEFAULT 1,
  requested_ttl_seconds           INTEGER NOT NULL,
  request_digest                  TEXT NOT NULL,
  verification_code               TEXT NOT NULL,
  status                          TEXT NOT NULL CHECK (status IN ('pending','approved','rejected','consumed')) DEFAULT 'pending',
  account_id                      TEXT REFERENCES accounts(id) ON DELETE CASCADE,
  root_mandate_id                 TEXT,
  mandate_envelope_json           TEXT,
  key_version                     INTEGER,
  wrapped_vmk_envelope_json       TEXT,
  created_at                      INTEGER NOT NULL,
  expires_at                      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pg_delegations_expiry
  ON passgrant_delegation_requests (expires_at);
CREATE INDEX IF NOT EXISTS idx_pg_delegations_vcode
  ON passgrant_delegation_requests (verification_code, status);

CREATE TABLE IF NOT EXISTS passgrant_mandates (
  mandate_id          TEXT PRIMARY KEY,
  root_mandate_id     TEXT NOT NULL,
  account_id          TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  agent_name          TEXT NOT NULL,
  agent_jkt           TEXT NOT NULL,
  scopes_json         TEXT NOT NULL,
  step_up_scopes_json TEXT NOT NULL,
  constraints_json    TEXT NOT NULL DEFAULT '{}',
  max_depth           INTEGER NOT NULL DEFAULT 1,
  issued_at           INTEGER NOT NULL,
  expires_at          INTEGER NOT NULL,
  envelope_json       TEXT NOT NULL,
  created_at          INTEGER NOT NULL,
  last_used_at        INTEGER,
  revoked_at          INTEGER
);
CREATE INDEX IF NOT EXISTS idx_pg_mandates_account
  ON passgrant_mandates (account_id, revoked_at);
CREATE INDEX IF NOT EXISTS idx_pg_mandates_root
  ON passgrant_mandates (root_mandate_id);

-- O(1) Root Kill Switch: revoking root_mandate_id invalidates root and all offline Sub-Mandates.
CREATE TABLE IF NOT EXISTS passgrant_revocations (
  mandate_id TEXT PRIMARY KEY,
  account_id TEXT REFERENCES accounts(id) ON DELETE CASCADE,
  revoked_at INTEGER NOT NULL,
  reason     TEXT
);

CREATE TABLE IF NOT EXISTS passgrant_approvals (
  approval_id           TEXT PRIMARY KEY,
  root_mandate_id       TEXT NOT NULL,
  mandate_id            TEXT NOT NULL,
  account_id            TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  rp_id                 TEXT NOT NULL,
  agent_jkt             TEXT NOT NULL,
  agent_name            TEXT,
  idempotency_key       TEXT NOT NULL,
  action_digest         TEXT NOT NULL,
  verification_code     TEXT NOT NULL,
  method                TEXT NOT NULL,
  path                  TEXT NOT NULL,
  body_hash             TEXT NOT NULL,
  scope                 TEXT NOT NULL,
  summary_json          TEXT NOT NULL,
  status                TEXT NOT NULL CHECK (status IN ('pending','approved','rejected','expired')) DEFAULT 'pending',
  created_at            INTEGER NOT NULL,
  expires_at            INTEGER NOT NULL,
  decided_at            INTEGER,
  decided_credential_id TEXT,
  approval_proof        TEXT
);
CREATE INDEX IF NOT EXISTS idx_pg_approvals_account_status
  ON passgrant_approvals (account_id, status);
CREATE INDEX IF NOT EXISTS idx_pg_approvals_status_exp
  ON passgrant_approvals (status, expires_at);
CREATE INDEX IF NOT EXISTS idx_pg_approvals_root
  ON passgrant_approvals (root_mandate_id);

-- Atomic one-time Approval-Proof consumption (only SHA-256 hash stored here).
CREATE TABLE IF NOT EXISTS passgrant_approval_proofs (
  proof_hash      TEXT PRIMARY KEY,
  approval_id     TEXT NOT NULL,
  action_digest   TEXT NOT NULL,
  agent_jkt       TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  expires_at      INTEGER NOT NULL,
  consumed_at     INTEGER
);
CREATE INDEX IF NOT EXISTS idx_pg_proofs_exp
  ON passgrant_approval_proofs (expires_at);

-- DPoP jti replay defense (pruned by maintenance cron when expires_at < now).
CREATE TABLE IF NOT EXISTS passgrant_jti_replay (
  jti_key    TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pg_jti_exp
  ON passgrant_jti_replay (expires_at);
