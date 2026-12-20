-- Keep the legacy column for schema/rollback compatibility, but never redistribute
-- an obsolete reusable credential in provisioning payloads.
UPDATE provisioning_settings SET tailscale_auth_key='';
