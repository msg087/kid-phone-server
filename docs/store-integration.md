# Standalone store integration notes

## Configuration

`CANONICAL_ORIGIN` remains optional for managed-only Compose deployments. Before
enabling Store App Links, set it to the externally visible HTTPS origin with no
path; otherwise Store setup links must not be issued.

Set `STORE_ANDROID_PACKAGE` and `STORE_ANDROID_SIGNER_SHA256` to publish the
Android App Links association. Leave them blank only when the standalone-store
flow is deliberately unavailable: `/.well-known/assetlinks.json` returns 503.

The bootstrap is not an arbitrary path. `store_settings.bootstrap_release_id`
is a foreign key to `tracked_app_releases`; delivery loads that immutable
manifest and re-fingerprints the selected file immediately before streaming it.
A missing, altered, or unreadable file returns 503 and is never substituted by
a newer release.

## Browser and registration flow

The QR remains `https://host/store/register#grant=…`. The fragment does not
reach the initial HTTP request. `/store/setup#grant=…` is an anonymous,
no-store browser landing that:

1. checks grant validity without redeeming it;
2. downloads the configured bootstrap only after a same-origin POST;
3. exposes an explicit `/store/register#grant=…` App Link for the installed
   app; and
4. gives the eight-character parent-screen code as the manual fallback.

The landing has no parent-admin scripts or service-worker registration. Its
only local script is covered by `script-src 'self'`; it sends the grant only in
the JSON request body with `no-referrer` and never logs it.

## Verification performed

The router integration test uses an isolated SQLite database and copies the
local debug-signed Store APK into an isolated `/tmp/opencode` file root. Run:

```bash
PATH=/code/android/sdk/build-tools/35.0.0:$PATH \
cargo test --offline store_router_preserves_grants_assignments_and_immutable_assets
```

It uses the real login/TOTP session, CSRF-origin middleware, store-bearer
middleware, migrations, immutable-release loader, and `apksigner`. No
production credential, network provider, device, deployment, or Git mutation
is used.

The store catalog fixture matches the Android `StoreJson` DTO exactly:
`device_name`, app release identity/signing metadata, and origin-relative
immutable file `path`, `size`, and `sha256`.

The assembled-router test covers admin issuance; anonymous no-store landing;
setup/bootstrap twice without redemption; correct and deliberately mismatched
bootstrap identity; registration/replay; wrong API-family access; empty
catalog; assignment and authenticated download; immutable old-release access
after a later release is selected; assignment removal; and device revocation.
Handler tests additionally cover bounded manual-code attempts and parallel
SQLite redemption (exactly one winner). Existing release delivery
re-fingerprints file bytes before `send_apk`, which uses a streaming reader.

## Rollback

No schema migration was changed. To roll back the UI/configuration behavior,
restore the previous server binary/templates. Do not delete release manifests or cached
artifacts: old immutable releases remain required for already-issued catalog
references.

## Remaining qualification gaps

This pass does not run an Android emulator/device installation, browser/App
Links verification, TCP/Traefik deployment, concurrent router-level request
race, or simulated transport interruption. Run those qualification checks with
the test signing key before rollout.
