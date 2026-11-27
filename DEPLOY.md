# Deploying

## x86-64 VPS: Dokploy Compose

Use `compose.yaml` from this repository as a **Docker Compose** project, with one
`server` replica. Use stop-before-start redeployments: two servers must never open
the same SQLite volume during restore or migration. Dokploy builds the image from
source and controls updates; no Box socket, host scripts, Docker socket, Tailscale
account or separate database service is required.

1. Set `ADMIN_PASSWORD` to a unique bootstrap secret in Dokploy's environment.
   `ADMIN_USERNAME` defaults to `admin`. Sign in over HTTPS, change the password
   and complete TOTP setup. Bootstrap settings do not replace an existing account.
2. In Dokploy **Domains**, select service `server`, container port `3100`, your
   hostname, HTTPS and your existing certificate resolver. Let Dokploy attach its
   Traefik network and configure routing. Do not add `ports:`, install another
   proxy, or enable `INSECURE_COOKIES`. For private parent access, restrict the
   public route to the required device API and use a separate restricted parent
   route. The server still authenticates each protected request.
3. Set `TRUSTED_PROXY_IPS` to the exact stable peer IP(s) of your trusted proxies
   on the application network, comma-separated. Leave it empty until verified;
   forwarded headers are then ignored and IP-based login limits group connections
   from the same proxy. Do not trust an entire shared network. Ensure Traefik
   discards untrusted incoming forwarding headers (do not enable
   `forwardedHeaders.insecure`). Review the addresses if the network is recreated.
4. The device's server URL is the public **HTTPS** origin. For factory enrollment
   also allow `GET /provisioning/launcher.apk` through Traefik without proxy login.
   A reverse proxy must support streaming device
   command responses. TLS is terminated by Traefik, not by the server.

`SERVER_DATA_VOLUME` defaults to the stable Docker volume `kid-phone-server-data`.
Keep the same name and VPS across redeployments. The non-root UID 10001 owns
`/app/data` on a new volume. It holds SQLite and its WAL, backup ZIPs, schedules,
cached APKs and other runtime files. For a complete disaster-recovery copy, stop
the service and back up the whole volume off-host. Keep the previous image and a
pre-upgrade volume copy before migrations; reverting an image does not revert a
database migration. Never use `docker compose down -v` on persistent data.

The Backups page creates a **database** snapshot, not an archive of that volume.
Restore requires filename confirmation and restarts the service. Before opening
SQLite, the server checks the staged backup, applies migrations, checkpoints the
old database and retains a `data/backups/prerestore-*` copy. Cached APKs and other
non-database files stay in place. Host drive formatting and Box self-updates are
not available inside the container. Use Dokploy to redeploy new images.

### Factory provisioning and launcher updates

After deploying migration 0030, existing enrolled devices keep their tokens and
assignments. Regenerate setup codes: new QRs no longer default to upstream's APK.

1. For automatic fork updates see [prd releases](PRD-RELEASES.md); use the seeded
   GitHub launcher row. Alternatively, under **Apps**, add a **Manual** app, upload the universal launcher
   with a unique release label, review any warnings and publish it. Check **This
   is the launcher app** and leave the row enabled. Exactly one row should have
   that flag. Marking an app offers it to every enrolled device, so verify the
   package name and signing certificate first.
2. Under **Settings → Provisioning**, keep the public HTTPS server URL, set
   **Launcher signing certificate SHA-256** from `apksigner verify --print-certs`
   and leave **External launcher APK URL** empty. Tailscale is optional.
3. From outside the admin session check that `/provisioning/launcher.apk` serves
   the expected bytes (`sha256sum`) and certificate. The public path has no app
   selector and serves no pending or split release. A blank pin, a signer or
   package mismatch, disabling the row, or multiple launcher flags disables it.
   Only the APK is public; it contains no enrollment code. Use the per-device QR
   from the authenticated Devices page. Unsupported setup wizards still need
   ADB Device Owner provisioning followed by launcher enrollment.
4. For updates, keep the same key, package ID and catalog row; increment Android
   `versionCode` and use a new release label. The device checks the authenticated
   catalog, installs the launcher last and Android checks signature continuity.
   An upstream- or development-signed install cannot update in place to this key.
   The launcher flag is catalog assignment/deletion protection, not Device Owner
   provisioning by itself. Only distribute applications you have rights to ship.

### Local checks, without Dokploy

Native development (`cargo run --locked`, see README) is unchanged. To test the
production image on a local Docker engine, use a **separate volume** and project:

```sh
export SERVER_DATA_VOLUME=kid-phone-local-check ADMIN_PASSWORD="$(openssl rand -hex 24)"
docker compose -p kid-local up --build -d
docker compose -p kid-local logs server
```

No host port is published. Probe from the Compose network, for example
`docker run --rm --network kid-local_default curlimages/curl -fsS http://server:3100/login`.
For a browser login route a local HTTPS reverse proxy to `server:3100`; keep
secure cookies enabled. Create a backup, change a device record, then run
`docker compose -p kid-local up -d --force-recreate`. Verify the change and the
backup survived, restore the backup in the UI, and verify the earlier record
and a cached APK. Stop the local project with `docker compose -p kid-local down`.

**Local baseline (amd64, 2026-11-27):** The locked build and 30 Rust tests
passed. With a local Traefik HTTPS endpoint, admin password change and TOTP,
device API enrollment, policy fetch and command streaming worked without
Tailscale. With a stream open, SIGTERM exited with status 0 in 10.7 seconds.
Container recreation retained the admin session, device records, backup ZIP and
a test file under `data/tracked_apps/`. UI restore reverted the database and
kept the cache; an invalid SQLite payload left the current database usable.
A separate test restored a migration-28 database into the migration-29 image
and verified that the pre-restore safety copy included a committed WAL-only
change after an unclean exit. These were local server/API tests, not a live
Dokploy deployment or Android device tests.

## Recommended: on a Box

A [Box](https://github.com/siesta5787/pi2zeroserver) is a ready-made system image for a Raspberry Pi Zero 2 W that runs one app, puts it on your Tailscale network over HTTPS, and keeps the app, its own system and Tailscale updated (signed updates that roll back by themselves if something goes wrong). No SSH needed at any point.

1. Flash the Box image onto an SD card and follow its setup (a Wi-Fi hotspot called `Box-Setup-…` walks you through it).
2. In the Box's **App** section, paste `github.com/siesta5787/kid-phone-server`. Check that the publisher key fingerprint it shows is **`344a e11a 0a68 15f2 5b14`**, then install.
3. The Box shows the app's first sign-in (username `admin` and a generated password). Open the app at `https://<box-name>.<tailnet>.ts.net/` from a device on your tailnet, sign in, and set your own password and two-factor login.

From then on, **Settings → Software updates** in the app shows the app, the Box's system and Tailscale, and installs their updates. Backups stay on the Box's card (download them now and then to keep a copy elsewhere).

## On a plain Raspberry Pi OS / DietPi install

These steps get Kids Device MDM running on a Raspberry Pi Zero 2 W without a Box. Only 64-bit (aarch64) is supported. The app can't update itself or the OS this way: re-run the installer to update it, and keep the OS updated with the usual tools.

### 1. Install

SSH into the Pi, then run:

```
curl -sSL https://raw.githubusercontent.com/siesta5787/kid-phone-server/master/deploy/install.sh | sudo bash
```

This downloads the latest release binary, sets it up as a background service that starts on boot, and prints an admin username/password at the end — **save that password**, you'll need it to log in the first time (and you'll be asked to change it immediately after).

The app only listens on the Pi itself (`127.0.0.1:3100`) by default — that's intentional for security.

### 2. Make it reachable

For plain tailnet access, visit `http://<pi-tailscale-ip>:3100` from any device on your tailnet - no further setup needed.

For an HTTPS URL (required if you want the admin site to be installable as a PWA - plain HTTP doesn't qualify), use `tailscale serve`, **not** `tailscale funnel` (funnel makes it public on the internet, which you don't want for a parental-control panel):

```
sudo tailscale serve --bg --https=443 http://127.0.0.1:3100
```

This gives you `https://<hostname>.<tailnet>.ts.net`, reachable only from your own tailnet. If this Pi already serves something else on port 443 (e.g. `board-game-tracker`), use a different port instead, e.g. `--https=8443`.

### Updating

Re-run the installer from step 1. It downloads the latest release and restarts the app, without touching your `.env` or database.

### Useful commands on the Pi

- Check it's running: `systemctl status kid-phone-server`
- View logs: `journalctl -u kid-phone-server -f`
- Restart it: `sudo systemctl restart kid-phone-server`

### Backups

Built in - see the **Backups** page under Settings in the admin UI. Create a backup on demand, set a schedule for automatic ones, and (on a plain Pi install) optionally mirror them live to an external drive plugged into the Pi. The database itself lives at `/opt/kid-phone-server/data/kidphone.db` if you ever need it directly.

## Optional: Molly (Signal) push notifications via MollySocket

If a kid's phone uses [Molly](https://molly.im/) (a de-Googled Signal fork) and you want it to receive push notifications without Google/FCM, Molly needs a [MollySocket](https://github.com/mollyim/mollysocket) server to relay them over [UnifiedPush](https://unifiedpush.org/). This is a separate, independently-maintained project (AGPLv3) - not something this repo forks or embeds, just an optional sibling service you can run on the same Pi. See the chat that led to this for the reasoning: it's not published as a library, and merging its Signal-protocol code into this server's own binary would mean permanently hand-maintaining someone else's security-sensitive networking code.

**Prerequisite**: enable "Push notifications for other apps" in the kid's launcher app itself (Settings, on the phone) first - MollySocket needs a UnifiedPush distributor already running on that phone to hand a push endpoint to, and the launcher can be that distributor without installing a second app.

1. Install it the same way as the main server:

    ```
    curl -sSL https://raw.githubusercontent.com/siesta5787/kid-phone-server/master/deploy/install_mollysocket.sh | sudo bash
    ```

   This sets up its own systemd service (`mollysocket`), listening on `127.0.0.1:8020` only, same "local by default" posture as the main server.

2. Give it an HTTPS URL, same pattern as step 2 above but on a different port (kid-phone-server's admin site is already on 443):

    ```
    sudo tailscale serve --bg --https=8443 http://127.0.0.1:8020
    ```

3. On the kid's phone, open Molly → Settings → Notifications → change delivery method to **UnifiedPush** → "MollySocket server" → enter `https://<hostname>.<tailnet>.ts.net:8443` → scan the QR code it shows.

**Updating**: re-run the same install command - it re-downloads the latest binary and restarts the service without touching your config or the accounts already registered.

Its own database lives at `/opt/mollysocket/data/db.sqlite` if you ever need it directly - separate from kid-phone-server's own database, and not covered by this app's built-in Backups page.
