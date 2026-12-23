ALTER TABLE app_groups ADD COLUMN time_passes_json TEXT NOT NULL DEFAULT '{}';

-- Moving an app out and back must never resurrect a pass. Changing the
-- prerequisite also cancels exceptions made for the previous goal.
CREATE TRIGGER prune_time_passes AFTER UPDATE OF packages_json,learning_group_id,learning_goal_minutes ON app_groups
WHEN NEW.time_passes_json <> '{}'
BEGIN
    UPDATE app_groups SET time_passes_json = (
        SELECT json_group_object(p.key,json(p.value)) FROM json_each(NEW.time_passes_json) p
        WHERE (p.key='*' OR p.key IN (SELECT value FROM json_each(NEW.packages_json)))
          AND (json_extract(p.value,'$.mode')!='goal' OR
               (NEW.learning_group_id IS OLD.learning_group_id AND NEW.learning_goal_minutes IS OLD.learning_goal_minutes))
    ) WHERE id=NEW.id;
END;
