package db

const schema = `
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS clients (
  id TEXT PRIMARY KEY,
  cookie TEXT UNIQUE NOT NULL,
  ip TEXT,
  user_agent TEXT,
  seed BLOB NOT NULL,
  hmac_token TEXT UNIQUE NOT NULL,
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS decoy_assignments (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  decoy_type TEXT NOT NULL,
  decoy_id TEXT NOT NULL,
  path TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE(client_id, decoy_type),
  FOREIGN KEY(client_id) REFERENCES clients(id)
);

CREATE TABLE IF NOT EXISTS groups (
  id TEXT PRIMARY KEY,
  token TEXT UNIQUE NOT NULL,
  stage TEXT NOT NULL DEFAULT 'observe',
  mode TEXT NOT NULL DEFAULT 'pass-through',
  trip_reason TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS trips (
  id TEXT PRIMARY KEY,
  client_id TEXT,
  group_id TEXT,
  decoy_type TEXT,
  ip TEXT,
  path TEXT,
  hostname TEXT,
  method TEXT,
  url TEXT,
  http_log TEXT,
  body_truncated INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  FOREIGN KEY(client_id) REFERENCES clients(id),
  FOREIGN KEY(group_id) REFERENCES groups(id)
);

CREATE TABLE IF NOT EXISTS stages (
  id TEXT PRIMARY KEY,
  group_id TEXT NOT NULL,
  stage TEXT NOT NULL,
  reason TEXT,
  created_at INTEGER NOT NULL,
  FOREIGN KEY(group_id) REFERENCES groups(id)
);

CREATE TABLE IF NOT EXISTS canaries (
  value TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  decoy_type TEXT NOT NULL,
  name TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  FOREIGN KEY(client_id) REFERENCES clients(id)
);

CREATE INDEX IF NOT EXISTS idx_clients_cookie ON clients(cookie);
CREATE INDEX IF NOT EXISTS idx_clients_token ON clients(hmac_token);
CREATE INDEX IF NOT EXISTS idx_clients_ip_ua ON clients(ip, user_agent);
CREATE INDEX IF NOT EXISTS idx_decoy_client ON decoy_assignments(client_id);
CREATE INDEX IF NOT EXISTS idx_decoy_path ON decoy_assignments(client_id, path);
CREATE INDEX IF NOT EXISTS idx_trips_client ON trips(client_id);
CREATE INDEX IF NOT EXISTS idx_trips_group ON trips(group_id);
CREATE INDEX IF NOT EXISTS idx_stages_group ON stages(group_id);
CREATE INDEX IF NOT EXISTS idx_canaries_client ON canaries(client_id);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sites (
  hostname TEXT PRIMARY KEY,
  origin TEXT NOT NULL,
  preserve_host INTEGER NOT NULL DEFAULT 1,
  inject_comments INTEGER NOT NULL DEFAULT 1,
  sinklet_ids TEXT NOT NULL DEFAULT '[]',
  origin_route_denylist TEXT NOT NULL DEFAULT '[]',
  decoys TEXT NOT NULL DEFAULT '[]',
  policy TEXT NOT NULL DEFAULT 'observe',
  default_mode TEXT NOT NULL DEFAULT 'pass-through',
  after_trip TEXT NOT NULL DEFAULT 'labyrinth',
  trip_threshold INTEGER NOT NULL DEFAULT 2,
  isolate_origin TEXT NOT NULL DEFAULT '',
  attack_mode_acknowledged INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS path_rewrites (
  hostname TEXT NOT NULL,
  pack_id TEXT NOT NULL,
  from_prefix TEXT NOT NULL,
  to_prefix TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (hostname, pack_id, from_prefix)
);

CREATE TABLE IF NOT EXISTS suppressed_plants (
  client_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  decoy_type TEXT NOT NULL,
  name TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  PRIMARY KEY (client_id, kind, decoy_type, name)
);
`
