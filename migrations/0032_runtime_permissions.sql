-- Runtime-permission policy is deliberately separate from device_policy: it has
-- different inheritance rules and an explicit "default" means "stop managing".
CREATE TABLE device_permission_settings (
    device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    default_state TEXT NOT NULL DEFAULT 'default'
        CHECK (default_state IN ('default', 'granted', 'denied')),
    camera_disabled INTEGER NOT NULL DEFAULT 0,
    microphone_disabled INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE device_permission_defaults (
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    permission TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('default', 'granted', 'denied')),
    PRIMARY KEY (device_id, permission)
);

-- Catalog-wide defaults for an app; a device-specific row below wins.
CREATE TABLE app_permission_overrides (
    tracked_app_id INTEGER NOT NULL REFERENCES tracked_apps(id) ON DELETE CASCADE,
    permission TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('default', 'granted', 'denied')),
    PRIMARY KEY (tracked_app_id, permission)
);

CREATE TABLE device_app_permission_overrides (
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    tracked_app_id INTEGER NOT NULL REFERENCES tracked_apps(id) ON DELETE CASCADE,
    permission TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('default', 'granted', 'denied')),
    PRIMARY KEY (device_id, tracked_app_id, permission)
);

-- Latest device-observed result snapshot. It is only replaced when a current
-- launcher sends permission_results; old launchers leave it intact.
CREATE TABLE device_permission_results (
    device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    results_json TEXT NOT NULL,
    reported_at TEXT NOT NULL DEFAULT (datetime('now'))
);
