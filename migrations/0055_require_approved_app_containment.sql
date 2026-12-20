-- 0053 is already deployed: preserve its checksum and repair containment forward.
-- Approval controls visibility; it is not proof that foreground lock task exists.
UPDATE device_policy
SET kiosk_desired = 1, policy_revision = policy_revision + 1,
    updated_at = CURRENT_TIMESTAMP
WHERE policy_state = 'active' AND app_access_mode = 'allowlist' AND kiosk_desired = 0;
