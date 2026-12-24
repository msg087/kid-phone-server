-- Parent observations, never inferred from an install or used to change delivery.
ALTER TABLE tracked_apps ADD COLUMN mdm_result TEXT NOT NULL DEFAULT 'Untested'
    CHECK(mdm_result IN ('Untested','Works','Failed'));
ALTER TABLE tracked_apps ADD COLUMN play_result TEXT NOT NULL DEFAULT 'Untested'
    CHECK(play_result IN ('Untested','Works','Failed'));
ALTER TABLE tracked_apps ADD COLUMN compatibility_note TEXT NOT NULL DEFAULT '';

-- Strict-mode exceptions are independent of the older advanced policy.
CREATE TABLE permission_set_exceptions (
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    package_name TEXT NOT NULL,
    permission TEXT NOT NULL CHECK(permission != '*'),
    state TEXT NOT NULL CHECK(state IN ('granted','denied')),
    PRIMARY KEY(device_id,package_name,permission)
);

-- The original foreign keys limited every device to four starter slots.
-- Keep those defaults, and expose additional slots only on their owning device.
DROP VIEW resolved_permission_sets;
CREATE TABLE device_profiles (
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    slot INTEGER NOT NULL CHECK(slot BETWEEN 1 AND 64),
    name TEXT NOT NULL,
    allowed TEXT NOT NULL CHECK(json_type(allowed)='array'),
    PRIMARY KEY(device_id,slot)
);
INSERT INTO device_profiles SELECT device_id,slot,name,allowed FROM device_permission_sets;
DROP TABLE device_permission_sets;
ALTER TABLE device_profiles RENAME TO device_permission_sets;
CREATE VIEW resolved_permission_sets AS
    SELECT d.id device_id,s.slot,coalesce(o.name,s.name) name,coalesce(o.allowed,s.allowed) allowed
    FROM devices d CROSS JOIN permission_set_starters s
    LEFT JOIN device_permission_sets o ON o.device_id=d.id AND o.slot=s.slot
    UNION ALL
    SELECT device_id,slot,name,allowed FROM device_permission_sets WHERE slot>4;
CREATE TABLE profile_assignments (
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    package_name TEXT NOT NULL,
    slot INTEGER NOT NULL CHECK(slot BETWEEN 1 AND 64),
    PRIMARY KEY(device_id,package_name)
);
INSERT INTO profile_assignments SELECT device_id,package_name,slot FROM permission_set_assignments;
DROP TABLE permission_set_assignments;
ALTER TABLE profile_assignments RENAME TO permission_set_assignments;
CREATE TRIGGER check_profile_insert BEFORE INSERT ON permission_set_assignments
WHEN NOT EXISTS(SELECT 1 FROM resolved_permission_sets WHERE device_id=NEW.device_id AND slot=NEW.slot)
BEGIN SELECT RAISE(ABORT,'Unknown permission profile'); END;
CREATE TRIGGER check_profile_update BEFORE UPDATE OF device_id,slot ON permission_set_assignments
WHEN NOT EXISTS(SELECT 1 FROM resolved_permission_sets WHERE device_id=NEW.device_id AND slot=NEW.slot)
BEGIN SELECT RAISE(ABORT,'Unknown permission profile'); END;
