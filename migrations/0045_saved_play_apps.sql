-- Family bookmarks. No relation to device policy, tracked releases or install grants.
CREATE TABLE saved_play_apps (
    package_name TEXT PRIMARY KEY NOT NULL,
    title TEXT NOT NULL,
    saved_at TEXT NOT NULL DEFAULT (datetime('now'))
);
