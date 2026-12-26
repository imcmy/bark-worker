-- An existing bearer without a signer is automatically refreshed on first use.
ALTER TABLE authorization ADD COLUMN signer TEXT;
CREATE INDEX IF NOT EXISTS sessions_last_seen ON sessions(last_seen);
CREATE INDEX IF NOT EXISTS sessions_created_at ON sessions(created_at);
