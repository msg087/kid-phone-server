-- References stay within one device. Group edits validate the full proposed
-- membership before commit, including moves out of a learning group.
ALTER TABLE app_groups ADD COLUMN learning_group_id INTEGER;
ALTER TABLE app_groups ADD COLUMN learning_goal_minutes INTEGER;
