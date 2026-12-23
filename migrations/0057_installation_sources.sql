-- Delivery is independent of where the server obtains reviewed APK bytes.
ALTER TABLE tracked_apps ADD COLUMN installation_source TEXT NOT NULL DEFAULT 'mdm_server'
    CHECK(installation_source IN ('mdm_server','google_play'));
ALTER TABLE tracked_apps ADD COLUMN installation_source_explicit INTEGER NOT NULL DEFAULT 0;
CREATE TABLE device_installation_sources (
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    tracked_app_id INTEGER NOT NULL REFERENCES tracked_apps(id) ON DELETE CASCADE,
    installation_source TEXT NOT NULL CHECK(installation_source IN ('mdm_server','google_play')),
    PRIMARY KEY(device_id,tracked_app_id)
);
ALTER TABLE app_requests ADD COLUMN installation_source TEXT NOT NULL DEFAULT 'mdm_server'
    CHECK(installation_source IN ('mdm_server','google_play'));
ALTER TABLE app_requests ADD COLUMN installation_state TEXT NOT NULL DEFAULT 'not_requested';

DROP VIEW child_catalog_releases;
CREATE VIEW child_catalog_releases AS
SELECT t.id,t.package_name,t.name AS title FROM tracked_apps t
WHERE t.enabled AND t.family_catalog AND t.self_selection_enabled AND NOT t.is_launcher
  AND t.package_name NOT IN ('','com.kidslauncher.mdm')
  AND (t.installation_source='google_play' OR (t.latest_release_id IS NOT NULL
       AND t.latest_release_tag IS NOT NULL AND t.latest_release_file_path IS NOT NULL))
  AND NOT EXISTS(SELECT 1 FROM tracked_apps other WHERE other.package_name=t.package_name
      AND other.id!=t.id AND (other.family_catalog OR other.is_launcher));
