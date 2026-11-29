-- Give pre-existing enrollments separate command identities.
UPDATE devices SET enrollment_generation = lower(hex(randomblob(16))) WHERE enrollment_generation = '';

ALTER TABLE device_policy ADD COLUMN policy_state TEXT NOT NULL DEFAULT 'setup_required';
ALTER TABLE device_policy ADD COLUMN app_access_mode TEXT NOT NULL DEFAULT 'allowlist';
ALTER TABLE device_policy ADD COLUMN policy_revision INTEGER NOT NULL DEFAULT 1;
ALTER TABLE device_policy ADD COLUMN policy_epoch TEXT NOT NULL DEFAULT '';
ALTER TABLE device_policy ADD COLUMN historical_provenance_uncertain INTEGER NOT NULL DEFAULT 1;
UPDATE device_policy SET policy_epoch = lower(hex(randomblob(16))) WHERE policy_epoch = '';
CREATE TRIGGER initialize_device_policy_epoch AFTER INSERT ON device_policy
WHEN NEW.policy_epoch = ''
BEGIN
    UPDATE device_policy SET policy_epoch = lower(hex(randomblob(16))) WHERE device_id = NEW.device_id;
END;

CREATE TABLE device_capabilities (
    device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    launcher_policy_v2 INTEGER NOT NULL DEFAULT 0,
    durable_commands_v1 INTEGER NOT NULL DEFAULT 0,
    sdk_int INTEGER,
    abi_json TEXT,
    build_fingerprint TEXT,
    capabilities_json TEXT,
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

ALTER TABLE device_commands ADD COLUMN command_uuid TEXT;
ALTER TABLE device_commands ADD COLUMN enrollment_generation TEXT;
ALTER TABLE device_commands ADD COLUMN expires_at TEXT;
ALTER TABLE device_commands ADD COLUMN accepted_at TEXT;
ALTER TABLE device_commands ADD COLUMN executed_at TEXT;
ALTER TABLE device_commands ADD COLUMN state TEXT NOT NULL DEFAULT 'pending';
ALTER TABLE device_commands ADD COLUMN outcome_detail TEXT;
UPDATE device_commands
SET command_uuid = lower(hex(randomblob(16))),
    enrollment_generation = (SELECT enrollment_generation FROM devices WHERE devices.id = device_commands.device_id),
    state = CASE WHEN acknowledged_at IS NOT NULL THEN 'executed' WHEN delivered_at IS NOT NULL THEN 'delivered' ELSE 'pending' END
WHERE command_uuid IS NULL;
CREATE UNIQUE INDEX idx_device_commands_uuid_generation ON device_commands(command_uuid, enrollment_generation);
CREATE INDEX idx_device_commands_delivery ON device_commands(device_id, enrollment_generation, state, expires_at, requested_at);
-- Existing non-null valid lists are explicit parent selections; do not rewrite them.
UPDATE device_policy SET policy_state = 'active'
WHERE allowlist_json IS NOT NULL AND json_valid(allowlist_json) = 1 AND json_type(allowlist_json) = 'array';
CREATE TABLE device_compliance (
    device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    last_applied_policy_revision INTEGER,
    control_failures_json TEXT,
    reported_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Parent selections survive re-enrollment; capability and application evidence
-- belong to the previous launcher and must be reported by the new one.
CREATE TRIGGER replace_enrollment_authority AFTER UPDATE OF enrollment_generation ON devices
WHEN NEW.enrollment_generation <> OLD.enrollment_generation
BEGIN
    UPDATE device_policy SET policy_epoch = lower(hex(randomblob(16))) WHERE device_id = NEW.id;
    DELETE FROM device_capabilities WHERE device_id = NEW.id;
    DELETE FROM device_compliance WHERE device_id = NEW.id;
END;
