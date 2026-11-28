-- Parent-named snapshots, copied into the existing per-device policy on demand.
CREATE TABLE permission_profiles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL COLLATE NOCASE UNIQUE CHECK (length(name) BETWEEN 1 AND 60),
    default_state TEXT NOT NULL CHECK (default_state IN ('default', 'granted', 'denied')),
    rules TEXT NOT NULL CHECK (json_type(rules) = 'object')
);
