# Kids MDM Parent for Android

An installed Android 11+ companion for parents. It opens the same authenticated dashboard,
device details and Store as the web app. This app has its own
session and does not enroll the parent's phone as a managed device.

Build a local debug APK with JDK 17 and Android SDK 36:

```sh
./gradlew :app:assembleDebug
```

APK: `app/build/outputs/apk/debug/app-debug.apk`. The debug package ID is
`com.kidsmdm.parent.debug`; the release ID is `com.kidsmdm.parent`.
The default site is `https://kids-mdm.gannettsolutions.io`. For another deployment, build
with `-PparentHost=mdm.example.org`; the server's canonical HTTPS origin must match it.

Deploy the matching server revision for the browse-first Store. Android and iOS users can continue to install
the PWA directly from the site. Web Push, browser file uploads and downloads should use
the browser/PWA in this version; there is no native background notification service yet.

From an Android Google Play app listing, choose **Share → Kids MDM Parent: Save app**.
Sign in if prompted, then tap **Save to family list**. Open **Store → Saved apps** in
the Android parent app or web console to select apps and apply them to a device.
Saving alone does not download an APK, change device policy, or install anything.

For production, `.github/workflows/parent-android.yml` runs on a protected `prd-v<versionName>`
tag on a commit from `master` in `msg087/kid-phone-server`. Configure the protected `production`
environment with `RELEASE_KEYSTORE` (base64 PKCS12) and `RELEASE_KEYSTORE_PASSWORD` for the
existing `family-release` alias. Increase both APK version fields for subsequent releases.
The workflow verifies the package, version and pinned signer, and publishes `app-prd.apk`
without replacing the server's Latest release. Server `v*` tags do not release the parent APK.
