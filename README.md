# Kids Device MDM

A self-hosted parental-control admin server for Android phones running in [Device Owner mode](https://developer.android.com/work/dpc/build-dpc). Built to pair with [`kids-launcher-mdm`](https://github.com/siesta5787/kids-launcher-mdm), a custom Android launcher that doubles as the on-device management agent - this repo is the parent-facing web app that controls it.

Designed to run on very light hardware (a Raspberry Pi Zero 2 W is the reference target) and to actually be usable by a non-technical parent: every setting is a real web form, there's no database console involved.

## Features

- **Device enrollment** via a short, one-shot, human-typeable code - no QR scanning or manually typing server URLs/tokens on the phone.
- **App allowlist**, built from the phone's own self-reported installed-app list (real checkboxes, not hand-typed Android package names).
- **Android permissions** for Device Owner launchers: choose the device's policy for new runtime requests, device-wide rules for individual permissions, catalog app rules, and per-device app exceptions. A more specific rule wins. **Inherit** uses the broader rule; **Default** releases that permission's policy lock and does not undo a grant the user already had. The device reports what Android actually applied. Independent camera and microphone restrictions continue during screen-time overrides. Ordinary permissions such as `INTERNET`, advertising IDs and special access are not runtime grants.
- **Kiosk (lock-task) mode** with per-device control over which system chrome stays available while pinned - status bar, notifications, home button, recents, power menu, lock screen.
- **Bedtime / screen-time schedule**, separate weekday and weekend windows.
- **WiFi / Bluetooth restriction levels** (open / restricted / disabled).
- **Offline override PIN** - a parent-set failsafe that works with zero network connectivity, for when a policy or update ever leaves a phone unreachable.
- **Launcher app updates**, pushed and installed silently via Device Owner APIs - upload a new build here, phones pick it up on their next sync.
- Mandatory 2FA admin login, account lockout / IP-ban security log, and scheduled backups, all built in.
- Runs on a [Box](https://github.com/siesta5787/pi2zeroserver): the Box installs it, serves it over Tailscale HTTPS, and keeps it, its system and Tailscale updated - shown and controlled from the app's **Software updates** page.
- Installable as a PWA; bottom-tab mobile-first UI with light/dark theming that follows your device.
- **Store-only enrollment** for an unmanaged app store: a 15-minute, one-time setup grant
  registers a separate revocable bearer credential. It cannot use managed-device or admin APIs.

## Unmanaged store setup

See [Private store at home](docs/store-home-setup.md) for the parent setup steps, private repository access, and backup guidance.

Parents create a named **Store device** at `/store/devices`. The generated Android App Link is
`https://host/store/register#grant=…`; the fragment keeps the grant out of server/proxy request
logs. The browser-only landing is `/store/setup#grant=…` and does not redeem it. The installed
app exchanges the fragment with `POST /api/store/register` as `{"grant":"…"}` (or a manual
`{"code":"…"}`) and receives `{device_id, device_name, device_token}` once. Store bearers can
only call `GET /api/store/catalog` and the origin-relative immutable file paths it returns.

Set `STORE_ANDROID_PACKAGE` and `STORE_ANDROID_SIGNER_SHA256` in deployment to publish the exact
Android App Links association at `/.well-known/assetlinks.json`. Configure the fixed, verified
store bootstrap release by setting `store_settings.bootstrap_release_id` to a row in
`tracked_app_releases`; the setup page fetches `/store/bootstrap` by secure POST with the
fragment grant, so an anonymous bootstrap download is never a reusable public URL.
The server has an isolated router integration test for this flow (real session
and bearer middleware, SQLite migrations, and the local signed Store fixture):
`PATH=/code/android/sdk/build-tools/35.0.0:$PATH cargo test --offline
store_router_preserves_grants_assignments_and_immutable_assets`. See
[store integration notes](docs/store-integration.md) for its exact coverage
and remaining device/proxy qualification work.

## Tech stack

Rust + [Axum](https://github.com/tokio-rs/axum) + SQLite (via `sqlx`, WAL mode) + [Askama](https://github.com/askama-rs/askama) for compile-time-checked server-rendered HTML - no JS framework, no frontend build step. Sessions via `tower-sessions`, admin passwords hashed with `argon2`.

## Deploying

See [DEPLOY.md](DEPLOY.md) for the full walkthrough. Recommended: flash a [Box](https://github.com/siesta5787/pi2zeroserver) and give it this app's link, `github.com/siesta5787/kid-phone-server`. Its releases are signed for Boxes with the key whose fingerprint is **`344a e11a 0a68 15f2 5b14`** - check that's what the Box shows before you confirm.

Without a Box, on a 64-bit Raspberry Pi (or any aarch64 Linux box):

```bash
curl -sSL https://raw.githubusercontent.com/siesta5787/kid-phone-server/master/deploy/install.sh | sudo bash
```

This installs a systemd service listening on `127.0.0.1:3100` only - put it behind [Tailscale](https://tailscale.com/) (or your own reverse proxy/VPN) to reach it remotely. It prints a one-time admin password on first install; you'll be forced to change it and set up two-factor login before anything else works.

## Development

```bash
cp .env.example .env   # fill in an admin username/password
cargo run
```

See [CLAUDE.md](CLAUDE.md) for architecture notes and the device-facing API contract.

## License

[GNU General Public License v3.0](LICENSE) or later.

`vendor/gpapi/` is a lightly modified copy of EFF's [gpapi](https://github.com/EFForg/rs-google-play) Google Play client, MIT-licensed - see `vendor/gpapi/LICENSE` and `vendor/gpapi/Cargo.toml` for what changed.
