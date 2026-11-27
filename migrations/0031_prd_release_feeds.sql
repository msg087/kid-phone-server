-- Start polling the fork releases. Never replace an existing launcher assignment.
INSERT INTO tracked_apps(name, package_name, source_type, github_repo, asset_pattern, is_launcher)
SELECT 'Kids MDM Launcher (prd)', 'com.kidslauncher.mdm', 'github',
       'msg087/kids-launcher-mdm', 'app-prd.apk',
       NOT EXISTS (SELECT 1 FROM tracked_apps WHERE is_launcher)
WHERE NOT EXISTS (SELECT 1 FROM tracked_apps WHERE source_type = 'github'
                  AND lower(github_repo) = 'msg087/kids-launcher-mdm');

INSERT INTO tracked_apps(name, package_name, source_type, github_repo, asset_pattern)
SELECT 'Kids MDM Browser (prd)', 'com.kidsmdm.browser', 'github',
       'msg087/kids-mdm-browser', 'app-prd.apk'
WHERE NOT EXISTS (SELECT 1 FROM tracked_apps WHERE source_type = 'github'
                  AND lower(github_repo) = 'msg087/kids-mdm-browser');
