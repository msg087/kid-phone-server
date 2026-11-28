-- An unchecked app that has never been selected can be self-installed;
-- an explicit parental removal should survive later catalog searches.
CREATE TABLE device_catalog_blocks (
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    package_name TEXT NOT NULL,
    PRIMARY KEY(device_id, package_name)
);
INSERT INTO device_catalog_blocks(device_id, package_name)
SELECT device_id, package_name FROM device_pending_uninstalls;

CREATE VIEW device_self_install_blocks AS
SELECT device_id, package_name FROM device_catalog_blocks
UNION ALL SELECT device_id, package_name FROM device_pending_uninstalls;
