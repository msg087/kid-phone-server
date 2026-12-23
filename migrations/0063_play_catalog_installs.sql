-- A parent listing is an offer, not an assignment. Only MDM delivery needs
-- published files. Check the effective source again on the child's tap.
DROP VIEW device_catalog_installs;
CREATE VIEW device_catalog_installs AS
SELECT p.device_id, t.id, t.package_name,
       COALESCE(o.installation_source,t.installation_source) AS delivery
FROM device_policy p CROSS JOIN tracked_apps t
LEFT JOIN device_installation_sources o ON o.device_id=p.device_id AND o.tracked_app_id=t.id
WHERE t.enabled AND t.family_catalog AND t.self_selection_enabled AND NOT t.is_launcher
  AND t.package_name NOT IN ('','com.kidslauncher.mdm','com.android.vending','com.android.settings',
                             'com.google.android.gms','com.google.android.gsf','com.google.android.apps.work.clouddpc')
  AND NOT EXISTS (SELECT 1 FROM tracked_apps other WHERE other.package_name=t.package_name
                  AND other.id!=t.id AND (other.family_catalog OR other.is_launcher))
  AND NOT EXISTS (SELECT 1 FROM device_self_install_blocks b WHERE b.device_id=p.device_id AND b.package_name=t.package_name)
  AND NOT EXISTS (SELECT 1 FROM app_requests a WHERE a.device_id=p.device_id AND a.package_name=t.package_name AND a.status='denied')
  AND CASE COALESCE(o.installation_source,t.installation_source)
    WHEN 'google_play' THEN t.source_type='play' AND p.google_play_compatibility AND p.policy_state='active'
      AND EXISTS (SELECT 1 FROM devices d WHERE d.id=p.device_id AND d.enrolled_at IS NOT NULL)
    WHEN 'mdm_server' THEN t.latest_release_tag IS NOT NULL AND t.latest_release_file_path IS NOT NULL
      AND EXISTS (SELECT 1 FROM tracked_app_releases r WHERE r.release_id=t.latest_release_id
                  AND r.tracked_app_id=t.id AND r.package_name=t.package_name)
  END;

-- Parent inbox includes the remaining Google confirmation, never a second approval.
CREATE VIEW actionable_app_requests AS
SELECT r.id,r.device_id FROM app_requests r
WHERE r.status='pending' OR (r.status='approved' AND r.installation_state='awaiting_google_play'
  AND r.installation_source='google_play'
  AND EXISTS (SELECT 1 FROM device_tracked_apps a JOIN tracked_apps t ON t.id=a.tracked_app_id
              JOIN device_policy p ON p.device_id=a.device_id
              LEFT JOIN device_installation_sources o ON o.device_id=a.device_id AND o.tracked_app_id=t.id
              WHERE a.device_id=r.device_id AND t.package_name=r.package_name AND t.enabled
                AND p.policy_state='active' AND p.google_play_compatibility
                AND COALESCE(o.installation_source,t.installation_source)='google_play')
  AND NOT EXISTS (SELECT 1 FROM device_self_install_blocks b WHERE b.device_id=r.device_id AND b.package_name=r.package_name));
