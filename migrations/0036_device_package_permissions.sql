-- Installed and preinstalled packages do not need a matching catalog APK.
CREATE TABLE device_package_permissions (
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    package_name TEXT NOT NULL,
    permission TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('default', 'granted', 'denied')),
    PRIMARY KEY (device_id, package_name, permission)
);

-- Keep legacy catalog-ID rules, including tracks whose package is identified
-- only after they are published. New device/package rules take precedence.
CREATE VIEW device_permission_rules AS
SELECT r.device_id, t.package_name, r.permission, r.state, t.id AS track_order, 0 AS priority
FROM device_app_permission_overrides r JOIN tracked_apps t ON r.tracked_app_id = t.id
WHERE t.package_name <> ''
UNION ALL
SELECT device_id, package_name, permission, state, 0, 1 FROM device_package_permissions;
