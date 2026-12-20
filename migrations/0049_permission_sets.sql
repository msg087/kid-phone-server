ALTER TABLE device_policy ADD COLUMN permission_sets_enabled INTEGER NOT NULL DEFAULT 0;
CREATE TABLE permission_set_starters (
    slot INTEGER PRIMARY KEY CHECK(slot BETWEEN 1 AND 4), name TEXT NOT NULL, allowed TEXT NOT NULL
);
INSERT INTO permission_set_starters VALUES
 (1,'Camera','["android.permission.CAMERA"]'),
 (2,'Voice & video','["android.permission.CAMERA","android.permission.RECORD_AUDIO"]'),
 (3,'Maps','["android.permission.ACCESS_COARSE_LOCATION","android.permission.ACCESS_FINE_LOCATION"]'),
 (4,'Notifications','["android.permission.POST_NOTIFICATIONS"]');
CREATE TABLE device_permission_sets (
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    slot INTEGER NOT NULL REFERENCES permission_set_starters(slot),
    name TEXT NOT NULL, allowed TEXT NOT NULL CHECK(json_type(allowed)='array'),
    PRIMARY KEY(device_id,slot)
);
CREATE VIEW resolved_permission_sets AS
 SELECT d.id device_id, s.slot, coalesce(o.name,s.name) name, coalesce(o.allowed,s.allowed) allowed
 FROM devices d CROSS JOIN permission_set_starters s
 LEFT JOIN device_permission_sets o ON o.device_id=d.id AND o.slot=s.slot;
CREATE TABLE permission_set_assignments (
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    package_name TEXT NOT NULL, slot INTEGER NOT NULL REFERENCES permission_set_starters(slot),
    PRIMARY KEY(device_id,package_name)
);
