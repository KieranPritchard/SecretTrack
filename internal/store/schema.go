package store

// schemaVersion is the latest database schema version.
const schemaVersion = 1

// schemaV1 creates the initial database schema.
const schemaV1 = `
CREATE TABLE meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE secrets (
	id               INTEGER PRIMARY KEY,
	fingerprint      TEXT NOT NULL UNIQUE,
	rule_id          TEXT NOT NULL,
	hint             TEXT NOT NULL DEFAULT '',
	status           TEXT NOT NULL DEFAULT 'unknown',
	first_exposed_at TEXT,
	last_checked_at  TEXT
);

CREATE TABLE findings (
	id           INTEGER PRIMARY KEY,
	secret_id    INTEGER NOT NULL REFERENCES secrets(id),
	repo         TEXT NOT NULL DEFAULT '',
	file         TEXT NOT NULL DEFAULT '',
	line         INTEGER NOT NULL DEFAULT 0,
	commit_sha   TEXT NOT NULL DEFAULT '',
	author       TEXT NOT NULL DEFAULT '',
	committed_at TEXT,
	UNIQUE (secret_id, repo, commit_sha, file, line)
);

CREATE TABLE events (
	id        INTEGER PRIMARY KEY,
	secret_id INTEGER NOT NULL REFERENCES secrets(id),
	kind      TEXT NOT NULL,
	detail    TEXT NOT NULL DEFAULT '',
	at        TEXT NOT NULL
);

CREATE INDEX idx_findings_secret ON findings(secret_id);
CREATE INDEX idx_events_secret   ON events(secret_id, at);
`
