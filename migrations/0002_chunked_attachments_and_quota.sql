-- Support 100 MiB chunked encrypted attachments (4 MiB chunks) and raise per-account quota to 5 GiB.
-- Existing single-blob attachments (chunk_count = 1) remain 100% compatible.

ALTER TABLE attachments ADD COLUMN chunk_count INTEGER NOT NULL DEFAULT 1;

CREATE TABLE attachment_chunks (
  attachment_id TEXT NOT NULL REFERENCES attachments(id) ON DELETE CASCADE,
  chunk_index   INTEGER NOT NULL,
  account_id    TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  object_key    TEXT NOT NULL UNIQUE,
  cipher_bytes  INTEGER NOT NULL,
  created_at    INTEGER NOT NULL,
  PRIMARY KEY (attachment_id, chunk_index)
);
CREATE INDEX idx_attachment_chunks_account ON attachment_chunks(account_id);

UPDATE storage_usage
   SET max_bytes = 5368709120
 WHERE max_bytes < 5368709120;
