ALTER TABLE device_policy ADD COLUMN speaker_max INTEGER NOT NULL DEFAULT 100 CHECK(speaker_max BETWEEN 0 AND 100);
ALTER TABLE device_policy ADD COLUMN wired_max INTEGER NOT NULL DEFAULT 100 CHECK(wired_max BETWEEN 0 AND 100);
ALTER TABLE device_policy ADD COLUMN bluetooth_max INTEGER NOT NULL DEFAULT 100 CHECK(bluetooth_max BETWEEN 0 AND 100);
ALTER TABLE device_status ADD COLUMN media_volume INTEGER;
ALTER TABLE device_status ADD COLUMN media_output TEXT;
ALTER TABLE device_status ADD COLUMN volume_enforcement TEXT;
