-- A shared listing can be discoverable before anyone needs an APK.
-- Existing family catalog tracks keep their current download behaviour.
ALTER TABLE tracked_apps ADD COLUMN defer_acquisition INTEGER NOT NULL DEFAULT 0;
