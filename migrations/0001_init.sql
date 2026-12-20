-- times.2-38.com D1 schema (zero-knowledge: no plaintext, no filenames, no raw IPs).
-- Times are UTC Unix milliseconds. IDs are UUIDs. Binary fields are BLOBs.

CREATE TABLE accounts (
  id            TEXT PRIMARY KEY,
  user_handle   BLOB NOT NULL UNIQUE,
  display_label TEXT NOT NULL,
  status        TEXT NOT NULL CHECK (status IN ('pending','active','deleting')) DEFAULT 'pending',
  auth_epoch    INTEGER NOT NULL DEFAULT 0,
  key_version   INTEGER NOT NULL DEFAULT 1,
  created_at    INTEGER NOT NULL,
  activated_at  INTEGER
);

CREATE TABLE credentials (
  credential_id   TEXT PRIMARY KEY,
  account_id      TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  public_key      BLOB NOT NULL,
  counter         INTEGER NOT NULL DEFAULT 0,
  transports      TEXT NOT NULL DEFAULT '[]',
  backup_eligible INTEGER NOT NULL DEFAULT 0,
  backup_state    INTEGER NOT NULL DEFAULT 0,
  device_type     TEXT NOT NULL DEFAULT 'singleDevice',
  label           TEXT NOT NULL DEFAULT '',
  status          TEXT NOT NULL CHECK (status IN ('pending','active','revoked')) DEFAULT 'pending',
  created_at      INTEGER NOT NULL,
  last_used_at    INTEGER,
  UNIQUE (credential_id, account_id)
);
CREATE INDEX idx_credentials_account ON credentials(account_id, status);

CREATE TABLE key_envelopes (
  credential_id  TEXT NOT NULL,
  account_id     TEXT NOT NULL,
  format_version INTEGER NOT NULL,
  key_version    INTEGER NOT NULL,
  wrap_salt32    BLOB NOT NULL,
  nonce          BLOB NOT NULL,
  wrapped_key    BLOB NOT NULL,
  created_at     INTEGER NOT NULL,
  PRIMARY KEY (credential_id, key_version),
  FOREIGN KEY (credential_id, account_id) REFERENCES credentials(credential_id, account_id) ON DELETE CASCADE
);

CREATE TABLE recovery (
  account_id       TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  recovery_version INTEGER NOT NULL,
  key_version      INTEGER NOT NULL,
  auth_hash32      BLOB NOT NULL,
  nonce            BLOB NOT NULL,
  wrapped_key      BLOB NOT NULL,
  created_at       INTEGER NOT NULL
);

CREATE TABLE challenges (
  id               TEXT PRIMARY KEY,
  challenge_hash32 BLOB NOT NULL,
  purpose          TEXT NOT NULL CHECK (purpose IN
    ('register','login','stepup','credential-add','credential-activate')),
  account_id       TEXT,
  credential_id    TEXT,
  binding_hash32   BLOB NOT NULL,
  context          TEXT NOT NULL DEFAULT '{}',
  created_at       INTEGER NOT NULL,
  expires_at       INTEGER NOT NULL,
  consumed_at      INTEGER
);
CREATE INDEX idx_challenges_expiry ON challenges(expires_at);
CREATE INDEX idx_challenges_hash ON challenges(challenge_hash32, purpose);

CREATE TABLE cli_devices (
  id                     TEXT PRIMARY KEY,
  account_id             TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  name                   TEXT NOT NULL,
  public_key_fingerprint TEXT NOT NULL,
  created_at             INTEGER NOT NULL,
  last_used_at           INTEGER,
  revoked_at             INTEGER
);
CREATE INDEX idx_cli_devices_account ON cli_devices(account_id, revoked_at);

CREATE TABLE sessions (
  token_hash32        BLOB PRIMARY KEY,
  sid                 TEXT NOT NULL UNIQUE,
  account_id          TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  client_kind         TEXT NOT NULL CHECK (client_kind IN ('web','cli')),
  device_id           TEXT REFERENCES cli_devices(id) ON DELETE CASCADE,
  scope               TEXT NOT NULL CHECK (scope IN ('pending','active','recovery')),
  auth_epoch          INTEGER NOT NULL,
  created_at          INTEGER NOT NULL,
  absolute_expires_at INTEGER NOT NULL,
  idle_expires_at     INTEGER NOT NULL,
  stepup_at           INTEGER,
  revoked_at          INTEGER
);
CREATE INDEX idx_sessions_account ON sessions(account_id, revoked_at);
CREATE INDEX idx_sessions_device ON sessions(device_id);

CREATE TABLE device_link_requests (
  id                       TEXT PRIMARY KEY,
  user_code_hash32         BLOB NOT NULL UNIQUE,
  poll_secret_hash32       BLOB NOT NULL,
  device_name              TEXT NOT NULL,
  cli_public_key_jwk       TEXT NOT NULL,
  fingerprint              TEXT NOT NULL,
  status                   TEXT NOT NULL CHECK (status IN ('pending','approved','consumed')) DEFAULT 'pending',
  account_id               TEXT REFERENCES accounts(id) ON DELETE CASCADE,
  device_id                TEXT REFERENCES cli_devices(id) ON DELETE CASCADE,
  key_version              INTEGER,
  ephemeral_public_key_jwk TEXT,
  salt                     BLOB,
  nonce                    BLOB,
  wrapped_vmk              BLOB,
  created_at               INTEGER NOT NULL,
  expires_at               INTEGER NOT NULL
);
CREATE INDEX idx_device_links_expiry ON device_link_requests(expires_at);

CREATE TABLE items (
  id              TEXT PRIMARY KEY,
  account_id      TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  format_version  INTEGER NOT NULL,
  key_version     INTEGER NOT NULL,
  dek_nonce       BLOB NOT NULL,
  wrapped_dek     BLOB NOT NULL,
  body_nonce      BLOB NOT NULL,
  body_ciphertext BLOB NOT NULL,
  cipher_bytes    INTEGER NOT NULL,
  created_at      INTEGER NOT NULL
);
CREATE INDEX idx_items_account_created ON items(account_id, created_at DESC, id DESC);

CREATE TABLE attachments (
  id           TEXT PRIMARY KEY,
  item_id      TEXT NOT NULL,
  account_id   TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  object_key   TEXT NOT NULL UNIQUE,
  cipher_bytes INTEGER NOT NULL,
  state        TEXT NOT NULL CHECK (state IN ('uploaded','committed')) DEFAULT 'uploaded',
  created_at   INTEGER NOT NULL
);
CREATE INDEX idx_attachments_item ON attachments(account_id, item_id);
CREATE INDEX idx_attachments_orphan ON attachments(state, created_at);

CREATE TABLE storage_usage (
  account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  used_bytes INTEGER NOT NULL DEFAULT 0,
  item_count INTEGER NOT NULL DEFAULT 0,
  max_bytes  INTEGER NOT NULL,
  max_items  INTEGER NOT NULL
);

CREATE TABLE global_usage (
  id         INTEGER PRIMARY KEY CHECK (id = 1),
  used_bytes INTEGER NOT NULL DEFAULT 0
);
INSERT INTO global_usage (id, used_bytes) VALUES (1, 0);

CREATE TABLE pending_r2_deletes (
  object_key      TEXT PRIMARY KEY,
  attempts        INTEGER NOT NULL DEFAULT 0,
  created_at      INTEGER NOT NULL,
  last_attempt_at INTEGER
);

CREATE TABLE rate_limits (
  bucket       TEXT NOT NULL,
  window_start INTEGER NOT NULL,
  count        INTEGER NOT NULL,
  expires_at   INTEGER NOT NULL,
  PRIMARY KEY (bucket, window_start)
);
CREATE INDEX idx_rate_limits_expiry ON rate_limits(expires_at);
