-- Store clients are intentionally separate from managed-device enrollment and
-- policy. A bearer here can only read the store catalog and immutable assets.
CREATE TABLE store_devices (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    token_hash TEXT,
    state TEXT NOT NULL DEFAULT 'pending' CHECK(state IN ('pending', 'registered', 'revoked')),
    registered_at TEXT,
    revoked_at TEXT,
    last_contact_at TEXT
);

CREATE TABLE store_grants (
    id INTEGER PRIMARY KEY,
    device_id INTEGER NOT NULL REFERENCES store_devices(id) ON DELETE CASCADE,
    grant_hash TEXT NOT NULL UNIQUE,
    short_code_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    redeemed_at TEXT,
    revoked_at TEXT,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX store_grants_active ON store_grants(device_id, expires_at);

-- Failed manual-code attempts are bounded by source and globally. Source is
-- derived only from a direct peer or a configured trusted proxy chain.
CREATE TABLE store_registration_attempts (
    source TEXT PRIMARY KEY,
    attempts INTEGER NOT NULL,
    window_started_at TEXT NOT NULL
);

-- Parent-selected catalog rows. There is deliberately no default assignment.
CREATE TABLE store_device_apps (
    device_id INTEGER NOT NULL REFERENCES store_devices(id) ON DELETE CASCADE,
    tracked_app_id INTEGER NOT NULL REFERENCES tracked_apps(id) ON DELETE RESTRICT,
    PRIMARY KEY(device_id, tracked_app_id)
);

CREATE TABLE store_settings (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    bootstrap_release_id TEXT REFERENCES tracked_app_releases(release_id),
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
INSERT INTO store_settings(id) VALUES (1);
