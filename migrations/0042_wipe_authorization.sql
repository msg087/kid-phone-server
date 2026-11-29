ALTER TABLE device_capabilities ADD COLUMN online_wipe_v1 INTEGER NOT NULL DEFAULT 0;
-- Pre-existing commands never acquire a retroactive authorization.
ALTER TABLE device_commands ADD COLUMN wipe_admin_id INTEGER REFERENCES admin_users(id);
