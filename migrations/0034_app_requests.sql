-- Apps visible in the family catalog can be installed by any enrolled device.
-- A per-device approval created from a kid's Play search is deliberately not a
-- catalog entry, so it cannot appear on another child's Discover screen.
ALTER TABLE tracked_apps ADD COLUMN family_catalog INTEGER NOT NULL DEFAULT 1;

-- Browse, Play matches, and the final install decision use the same eligible
-- release. A package with two family tracks has no unambiguous APK to offer.
CREATE INDEX tracked_apps_by_package ON tracked_apps(package_name);
CREATE VIEW child_catalog_releases AS
SELECT t.id, t.package_name, t.name AS title FROM tracked_apps t
WHERE t.enabled AND t.family_catalog AND NOT t.is_launcher
  AND t.package_name NOT IN ('', 'com.kidslauncher.mdm')
  AND t.latest_release_tag IS NOT NULL AND t.latest_release_file_path IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM tracked_apps other WHERE other.package_name = t.package_name
                  AND other.id != t.id AND (other.family_catalog OR other.is_launcher));

-- A device may ask its parent for an app found on Google Play.  The title and
-- developer are copied only from the server's trusted Play lookup, never from
-- the device request body.
CREATE TABLE app_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    package_name TEXT NOT NULL,
    title TEXT NOT NULL,
    developer TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'approved', 'denied')),
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(device_id, package_name)
);
