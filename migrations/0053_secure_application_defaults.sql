-- Preserve explicit parent approvals and selected catalog apps; installed inventory
-- is NOT evidence of approval. No enrollment/token or network policy changes.
UPDATE device_policy
SET app_access_mode = 'allowlist',
    allowlist_json = (
        SELECT json_group_array(pkg) FROM (
            SELECT value AS pkg
            FROM json_each(CASE
                WHEN json_valid(device_policy.allowlist_json)
                     AND json_type(device_policy.allowlist_json) = 'array'
                THEN device_policy.allowlist_json ELSE '[]' END)
            WHERE type = 'text' AND value NOT IN ('com.android.settings', 'com.android.vending')
            UNION
            SELECT t.package_name
            FROM device_tracked_apps d JOIN tracked_apps t ON t.id = d.tracked_app_id
            WHERE d.device_id = device_policy.device_id AND t.package_name <> ''
              AND t.package_name NOT IN ('com.android.settings', 'com.android.vending')
        )
    ),
    policy_revision = policy_revision + 1,
    updated_at = CURRENT_TIMESTAMP
WHERE policy_state = 'active' AND (
    app_access_mode = 'unrestricted' OR allowlist_json IS NULL
    OR json_valid(allowlist_json) = 0
    OR EXISTS(SELECT 1 FROM json_each(CASE WHEN json_valid(allowlist_json) THEN allowlist_json ELSE '[]' END)
              WHERE value IN ('com.android.settings', 'com.android.vending'))
);
