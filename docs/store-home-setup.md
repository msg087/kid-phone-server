# Private store at home

The store is a regular Android app. Installing it and registering a device are two separate steps. Neither step changes the device's launcher.

## Before inviting a device

- Use the same HTTPS hostname for the server's `CANONICAL_ORIGIN`, the Android release build, and Android App Links. Set `STORE_ANDROID_PACKAGE` to the release application ID and `STORE_ANDROID_SIGNER_SHA256` to the release certificate fingerprint, not the SHA-256 of the APK. Check `/.well-known/assetlinks.json` from the home network.
- Keep the existing home IP allowlist on the entire site, including setup, bootstrap, App Links, and API routes. Set `TRUSTED_PROXY_IPS` to the immediate trusted proxy addresses only. Don't expose the backend port directly.
- Keep Traefik access logs free of request/response headers and bodies; disable body/debug capture in intermediaries. Android sends the grant to the server in a POST body. A QR fragment is not sent on the initial browser GET. Verify using disposable registrations: logs should show route, status, and timing, without the code, grant, cookie, or bearer. Never paste a real QR or registration URL into a support ticket.
- Back up the stable store signing key and its passphrase separately. With a **disposable key**, rehearse restoring the keystore to a private temporary location, signing a higher-version test APK, and comparing `apksigner verify --print-certs` output before/after. An APK hash changes with a new build; the signer fingerprint must stay the same.
- Back up the **SQLite database and immutable release files together**. In a separate test instance, restore a consistent backup and confirm a still-assigned release downloads with the original length and SHA-256. A database-only restore can't reconstruct private APK bytes.

## Add an app

In **Apps**, add the GitHub repository and select an asset pattern matching exactly one universal APK. For private repositories, follow [private GitHub release setup](github-private-releases.md). Check for a release, review its package, version, and signer, then publish it to the catalog. Assign the app on each intended **Store device**. Adding it to the catalog alone gives no device access.

## Register a phone, tablet, or Shield

1. On the parent dashboard, open **Store devices**, give the device a name, and create the setup link.
2. On a phone/tablet, scan the QR with the ordinary camera. Use the browser to download and install the store; if prompted, allow this browser to install it. **Return to the setup page** and open the registration link. If Android stays in the browser, open the store yourself and enter the code from the parent screen.
3. On a Shield, sideload the same signed universal APK using your usual method. Open the store from Projectivy and enter the code with the remote. If you enabled debugging to sideload, turn it off afterward.
4. Refresh the catalog. Select an assigned app; allow this store to install apps if Android asks, then confirm the installation. Browser install permission can be turned off separately after bootstrap.

If the link expires, or the registration response was lost, revoke the old record and issue a fresh invitation. Revocation stops subsequent catalog and download access; it doesn't uninstall anything already on the device. A device's last-contact timestamp is not a live online indicator.
