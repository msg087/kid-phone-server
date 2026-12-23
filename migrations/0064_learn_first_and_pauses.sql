ALTER TABLE app_groups ADD COLUMN learn_first_minutes INTEGER CHECK(learn_first_minutes BETWEEN 1 AND 1440);
ALTER TABLE app_groups ADD COLUMN learn_first_daily INTEGER NOT NULL DEFAULT 0;
ALTER TABLE app_groups ADD COLUMN learn_first_action TEXT CHECK(learn_first_action IN ('start','skip'));
ALTER TABLE app_groups ADD COLUMN learn_first_at_ms INTEGER;
ALTER TABLE app_groups ADD COLUMN learn_first_remaining INTEGER;
CREATE UNIQUE INDEX one_learning_group_per_device ON app_groups(device_id) WHERE learn_first_minutes IS NOT NULL;

-- Pausing changes neither membership nor approval. A temporary resume expires
-- in the cached policy, without depending on a server-side timer.
CREATE TABLE device_app_pauses (
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    package_name TEXT NOT NULL,
    resume_until_ms INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(device_id,package_name)
);
