CREATE TABLE IF NOT EXISTS plugin_assets (
  name TEXT PRIMARY KEY,
  body TEXT NOT NULL,
  meta TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS meta (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
  key TEXT PRIMARY KEY,
  bal INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  paid_at TEXT,
  used_at TEXT,
  blocked INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_api_keys_paid ON api_keys(paid_at);

CREATE TABLE IF NOT EXISTS api_charges (
  code TEXT PRIMARY KEY,
  key TEXT NOT NULL,
  at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_api_charges_at ON api_charges(at);
