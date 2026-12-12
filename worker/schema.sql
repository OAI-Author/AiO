CREATE TABLE IF NOT EXISTS torrent_hashes (
  url TEXT PRIMARY KEY,
  info_hash TEXT NOT NULL,
  last_verified INTEGER DEFAULT (unixepoch()),
  last_update INTEGER DEFAULT (unixepoch()),
  check_count INTEGER DEFAULT 0,
  created_at INTEGER DEFAULT (unixepoch())
);

-- Index for efficient lookup of URLs due for verification
CREATE INDEX IF NOT EXISTS idx_next_check ON torrent_hashes(
  last_update, check_count
);
