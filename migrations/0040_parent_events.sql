-- Device event identity is scoped to the authenticated device, never an id supplied
-- by the device. Child timestamps remain advisory; received_at is server-derived.
CREATE TABLE parent_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    event_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('device', 'server')),
    observed_at TEXT,
    received_at TEXT NOT NULL DEFAULT (datetime('now')),
    policy_revision INTEGER,
    payload_json TEXT NOT NULL,
    read_at TEXT,
    actionable_state TEXT NOT NULL DEFAULT 'none',
    UNIQUE(device_id, event_id)
);
CREATE INDEX parent_events_inbox ON parent_events(received_at DESC, id DESC);
CREATE INDEX parent_events_device_event ON parent_events(device_id, event_id);

-- A subscription is per signed-in admin browser. Endpoint/key material is secret:
-- it is intentionally not selected by the inbox and must never be logged.
CREATE TABLE parent_push_subscriptions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    admin_id INTEGER NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
    endpoint TEXT NOT NULL UNIQUE,
    p256dh TEXT NOT NULL,
    auth TEXT NOT NULL,
    preference_sensitive INTEGER NOT NULL DEFAULT 0,
    revoked_at TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    last_provider_status TEXT
);

-- Exactly one logical job per event/subscription. Provider acceptance is tracked
-- separately from parent read state; a worker must claim rows briefly and perform
-- network I/O after the claim transaction commits.
CREATE TABLE parent_push_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_row_id INTEGER NOT NULL REFERENCES parent_events(id) ON DELETE CASCADE,
    subscription_id INTEGER NOT NULL REFERENCES parent_push_subscriptions(id) ON DELETE CASCADE,
    state TEXT NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending', 'leased', 'accepted', 'retry', 'expired', 'retired', 'failed')),
    attempts INTEGER NOT NULL DEFAULT 0,
    available_at TEXT NOT NULL DEFAULT (datetime('now')),
    lease_until TEXT,
    provider_accepted_at TEXT,
    provider_status TEXT,
    expires_at TEXT NOT NULL,
    UNIQUE(event_row_id, subscription_id)
);
CREATE INDEX parent_push_outbox_claim
    ON parent_push_outbox(state, available_at, lease_until);

-- A restore marker is deliberately persistent. The restore path sets recovery
-- mode before replacing SQLite; startup retires inherited unsent jobs rather
-- than exposing an action that may have been resolved after the snapshot.
CREATE TABLE parent_push_worker_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    recovery_mode INTEGER NOT NULL DEFAULT 0,
    recovery_note TEXT,
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
INSERT INTO parent_push_worker_state (id) VALUES (1);

-- `family_catalog` was historically default-on. It is inventory/publishing
-- metadata, not a child's permission to self-install. Preserve old rows for
-- parent review but default all new self-selection capability to off.
ALTER TABLE tracked_apps
    ADD COLUMN self_selection_enabled INTEGER NOT NULL DEFAULT 0;
DROP VIEW child_catalog_releases;
CREATE VIEW child_catalog_releases AS
SELECT t.id, t.package_name, t.name AS title FROM tracked_apps t
JOIN tracked_app_releases r ON r.release_id = t.latest_release_id
                           AND r.tracked_app_id = t.id AND r.package_name = t.package_name
WHERE t.enabled AND t.self_selection_enabled AND NOT t.is_launcher
  AND t.package_name NOT IN ('', 'com.kidslauncher.mdm')
  AND t.latest_release_tag IS NOT NULL AND t.latest_release_file_path IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM tracked_apps other WHERE other.package_name = t.package_name
                  AND other.id != t.id AND (other.self_selection_enabled OR other.is_launcher));
