CREATE TABLE app_network_defaults (
 package_name TEXT PRIMARY KEY, minutes INTEGER NOT NULL CHECK(minutes BETWEEN -1 AND 1440)
);
ALTER TABLE device_policy ADD COLUMN network_default_minutes INTEGER NOT NULL DEFAULT -1 CHECK(network_default_minutes BETWEEN -1 AND 1440);
-- Existing rows remain device overrides, including explicit unrestricted overrides.
CREATE TABLE device_network_rules_new (
 device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 package_name TEXT NOT NULL, minutes INTEGER NOT NULL CHECK(minutes BETWEEN -1 AND 1440),
 PRIMARY KEY(device_id,package_name)
);
INSERT INTO device_network_rules_new SELECT device_id,package_name,minutes FROM device_network_rules;
DROP TABLE device_network_rules;
ALTER TABLE device_network_rules_new RENAME TO device_network_rules;
