-- Immutable, verified release manifests. `tracked_apps` remains the catalog and
-- assignment authority; this table is the byte-level delivery authority.
CREATE TABLE tracked_app_releases (
    release_id TEXT PRIMARY KEY,
    tracked_app_id INTEGER NOT NULL REFERENCES tracked_apps(id) ON DELETE RESTRICT,
    package_name TEXT NOT NULL,
    version_code INTEGER NOT NULL,
    version_name TEXT,
    signer_sha256 TEXT NOT NULL,
    min_sdk INTEGER,
    native_abis_json TEXT NOT NULL,
    files_json TEXT NOT NULL,
    source_type TEXT NOT NULL,
    source_tag TEXT NOT NULL,
    source_asset_id INTEGER,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX tracked_app_releases_app_created
    ON tracked_app_releases(tracked_app_id, created_at DESC);

-- The selected release changes atomically with catalog publication.  Old
-- manifests/files are intentionally retained; cleanup must only remove records
-- no longer selected or referenced by an installation attempt.
ALTER TABLE tracked_apps ADD COLUMN latest_release_id TEXT
    REFERENCES tracked_app_releases(release_id);
ALTER TABLE tracked_apps ADD COLUMN pending_release_id TEXT
    REFERENCES tracked_app_releases(release_id);
