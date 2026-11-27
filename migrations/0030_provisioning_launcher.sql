-- Empty pin means that no APK is published to unauthenticated setup wizards.
ALTER TABLE provisioning_settings ADD COLUMN launcher_cert_sha256 TEXT NOT NULL DEFAULT '';
ALTER TABLE provisioning_settings ADD COLUMN launcher_apk_url TEXT NOT NULL DEFAULT '';
