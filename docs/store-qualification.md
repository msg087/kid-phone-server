# Store qualification — NO-GO

**Reviewed:** 2026-11-29  
**Owner runbook:** [Private store at home](store-home-setup.md)  
**Bases:** `kid-phone-server` `bbfb1ca2a4a0262cc0779cb498c859a0dfecd360` (`master`, with the current uncommitted store work); `private-app-store` `main` has no commit yet (all project files untracked).

## Blocking before release

- [ ] **Hardware flow is NOT RUN.** Qualify phone/tablet QR/bootstrap/install/register and Shield remote-only code entry on actual hardware. In particular record GrapheneOS unknown-source and confirmation behavior; emulator results do not substitute.
- [ ] **Deployment/identity is NOT RUN.** On the real home origin, check HTTPS, home-IP restriction and expected off-network failure; exact `CANONICAL_ORIGIN`, `STORE_ANDROID_PACKAGE`, certificate fingerprint, and `/.well-known/assetlinks.json`. Do not expose the backend port.
- [ ] **Production CI assets are NOT RUN.** An owner must configure and verify the protected `production` environment, `RELEASE_KEYSTORE`, `RELEASE_KEYSTORE_PASSWORD`, `PRIVATE_STORE_HOST`, and `PRIVATE_STORE_APP_ID`; no production tag or release was created for this review.
- [ ] **Stable upgrade lineage needs an owner control.** The Android project is at `versionCode 1`; its protected workflow validates a positive code and tag/version-name match, but does not compare it with the prior published APK. Before the second production release, enforce/document monotonically increasing `versionCode` and retain the same release signer/package. Test an installed signed predecessor → higher signed version → rollback refusal.
- [ ] **Proxy log safety is NOT RUN.** Inspect Traefik and any upstream logs using a disposable grant: no grant/code, bearer, cookie, request/response body, or authorization header may be retained.

## Observed evidence

- **PASS — scoped store authority and one-shot semantics:** `cargo test --locked handlers::store::tests` passed (4 tests): replay rejection, revoked/expired failure, bounded manual-code attempts, and concurrent redemption with exactly one winner. This did not run assembled-router tests.
- **PASS — server/cache recovery rehearsal:** `cargo test --locked handlers::backups::tests::restores_a_backup_and_keeps_a_safety_copy` passed with disposable SQLite data. It rejects unsafe/missing backup names, restores the prior DB, retains a pre-restore copy, and removes stale WAL state. Release-file-plus-DB restoration remains **NOT RUN**; rehearse it in an isolated server with a benign signed APK and verify its original size/SHA-256.
- **PASS — disposable signing-key backup/restore:** generated a temporary PKCS12 key, signed a debug APK, copied/restored that keystore, signed again, and `apksigner verify --print-certs` reported the same certificate SHA-256 fingerprint. No production key or credential was accessed. Production-key restore is **NOT RUN**; owner must repeat offline in a private temporary location and compare the known production fingerprint.
- **PASS — Android unit/build gate:** with JDK 17 and Android SDK 36, `:app:testDebugUnitTest :app:assembleDebug` succeeded. Unit coverage includes HTTPS/origin rejection, no downgrade decision, asset-path/hash rejection, revoked/expired response behavior, and interrupted-download cleanup.
- **PASS by code inspection — identity and credential handling:** the app accepts only the build-time HTTPS host, sends bearer credentials only to that origin, disables redirects, encrypts credentials with Android Keystore AES-GCM, and excludes backups. Server store tokens are isolated to `/api/store/*`; catalog and asset queries are per-device assigned and revoked state rejects access.
- **PASS by code inspection — bootstrap integrity:** bootstrap selection requires configured package/signer and immutable one-file release; it re-fingerprints before streaming. Catalog asset delivery rechecks immutable file bytes.

## Required owner acceptance matrix (NOT RUN)

| Scenario | Required observation |
| --- | --- |
| Phone/tablet first install | QR → browser setup → signed APK download → Android-confirmed install → return/open App Link → registered catalog. Repeat with store already installed. |
| Canceled/lost browser download | Cancel bootstrap and retry while grant remains active. Lose browser tab and complete with the displayed eight-character manual code; no USB. |
| Expiry/lost registration response | Expired link is refused. If registration succeeded but its response was lost, revoke that pending/registered store device and issue a fresh invitation; do not retry the spent grant. |
| App install/update | Confirm store unknown-source permission separately from browser permission; test cancel, retry, interrupted benign signed update, same-signer higher-version update, and launch installed app. No silent install. |
| Shield/TV | Projectivy launch, remote-only code entry, D-pad focus/scroll/back, installer permission/cancel/update, self-update recovery, and installed-TV-app launch. Disable debugging afterward; do not replace the launcher. |
| Network/security | Unassigned/revoked bearer cannot catalog/download; wrong signer/hash fails; private GitHub token remains server-only; redirects strip authorization; App Link is verified. |

## Handoff notes

The setup runbook above covers adding a private repository and registering another device. For private GitHub assets, use the separate least-privilege, root-owned server secret procedure in [Private GitHub Releases](github-private-releases.md). Back up SQLite **and immutable release files together**; a DB-only restore cannot serve cached APKs.

**No changes were made to router code, Git history, credentials, devices/emulators, or deployment.**
