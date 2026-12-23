-- Keep retry diagnostics separate from parent notification identities.
CREATE TABLE parent_control_reports (
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    event_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    observed_at TEXT,
    policy_revision INTEGER,
    payload_json TEXT NOT NULL,
    received_at TEXT NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY(device_id,event_id)
);
ALTER TABLE parent_events ADD COLUMN control_key TEXT;
ALTER TABLE parent_events ADD COLUMN first_occurred_at TEXT;
ALTER TABLE parent_events ADD COLUMN latest_occurred_at TEXT;
ALTER TABLE parent_events ADD COLUMN recurrence_count INTEGER NOT NULL DEFAULT 1;
CREATE INDEX parent_events_control_active ON parent_events(device_id,control_key,actionable_state);

-- Preserve every old receipt in diagnostics, but do not retain retry spam as
-- distinct notification identities. Superseded outbox jobs cascade away.
INSERT INTO parent_control_reports(device_id,event_id,event_type,observed_at,policy_revision,payload_json,received_at)
SELECT device_id,event_id,event_type,observed_at,policy_revision,payload_json,received_at
FROM parent_events WHERE event_type='policy_apply_failed';
DELETE FROM parent_events WHERE event_type='policy_apply_failed' AND
    (json_extract(payload_json,'$.reason') LIKE 'unchanged:%'
    OR json_extract(payload_json,'$.reason') LIKE 'not_applicable:%'
    OR json_extract(payload_json,'$.reason') LIKE 'pending:%');
UPDATE parent_events SET control_key=COALESCE(json_extract(payload_json,'$.control'),'unknown') || ':' ||
    COALESCE(json_extract(payload_json,'$.package_name'),''),
    actionable_state='active',first_occurred_at=received_at,latest_occurred_at=received_at
WHERE event_type='policy_apply_failed';
UPDATE parent_events AS e SET
    recurrence_count=(SELECT count(*) FROM parent_control_reports r WHERE r.device_id=e.device_id
        AND COALESCE(json_extract(r.payload_json,'$.control'),'unknown') || ':' ||
            COALESCE(json_extract(r.payload_json,'$.package_name'),'') = e.control_key),
    latest_occurred_at=(SELECT max(received_at) FROM parent_events r
        WHERE r.device_id=e.device_id AND r.control_key=e.control_key)
WHERE e.event_type='policy_apply_failed';
DELETE FROM parent_events WHERE control_key IS NOT NULL AND id NOT IN
    (SELECT min(id) FROM parent_events WHERE control_key IS NOT NULL GROUP BY device_id,control_key);
