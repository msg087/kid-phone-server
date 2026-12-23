-- The same eligibility check protects browsing and a later Install tap.
CREATE VIEW device_catalog_installs AS
SELECT d.id AS device_id, t.id AS id, t.package_name AS package_name
FROM devices d CROSS JOIN child_catalog_releases c
JOIN tracked_apps t ON t.id=c.id
JOIN tracked_app_releases r ON r.release_id=t.latest_release_id AND r.tracked_app_id=t.id AND r.package_name=t.package_name
LEFT JOIN device_installation_sources o ON o.device_id=d.id AND o.tracked_app_id=t.id
WHERE COALESCE(o.installation_source,t.installation_source)='mdm_server'
  AND t.latest_release_tag IS NOT NULL AND t.latest_release_file_path IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM device_self_install_blocks b WHERE b.device_id=d.id AND b.package_name=t.package_name)
  AND NOT EXISTS (SELECT 1 FROM app_requests a WHERE a.device_id=d.id AND a.package_name=t.package_name AND a.status='denied');
