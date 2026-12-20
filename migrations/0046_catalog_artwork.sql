ALTER TABLE tracked_apps ADD COLUMN play_icon_url TEXT;
ALTER TABLE tracked_apps ADD COLUMN play_developer TEXT;
ALTER TABLE tracked_apps ADD COLUMN family_added_at TEXT;
CREATE TRIGGER family_catalog_added AFTER UPDATE OF family_catalog ON tracked_apps
WHEN NEW.family_catalog AND NOT OLD.family_catalog
BEGIN
    UPDATE tracked_apps SET family_added_at=datetime('now') WHERE id=NEW.id;
END;
ALTER TABLE app_requests ADD COLUMN play_icon_url TEXT;
