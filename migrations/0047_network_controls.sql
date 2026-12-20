CREATE TABLE device_network_rules (
 device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 package_name TEXT NOT NULL, minutes INTEGER NOT NULL CHECK(minutes BETWEEN 0 AND 1440),
 PRIMARY KEY(device_id,package_name)
);
CREATE TABLE device_network_reports (
 device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 report TEXT NOT NULL, received_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
