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
the PWA directly from the site. The parent APK requests Android notification permission after
sign-in. A visible foreground service listens directly to `/api/parent/inbox-socket`
over WSS. Dokploy's HTTPS proxy must forward WebSocket upgrades. No provider keys
or Google services are required. Tap an alert to open its inbox item. Each phone
resumes from its own last delivered ID. The PWA keeps its existing independent
subscriptions; revoke a browser subscription if you want native alerts only.

Allow notifications and open the updated app once. Android may suspend networking
in Doze even with a foreground service. Under Parent alerts, use Battery settings
to allow unrestricted battery use if timely locked-screen delivery is important.
Force-stop prevents restart until the next manual launch. A reboot can restart the
listener after unlock where background launch is allowed; expired sessions require
sign-in. Disconnected phones catch up once Android permits a connection.

From a Google Play listing, choose **Share → Kids MDM Parent: Download app**.
The phone returns to the sender once the server accepts the download. If the parent session
has expired, complete sign-in and the share resumes automatically. The server downloads and
verifies the APKs in the background. Open **Store → Saved apps** to check download status or
apply apps to a device; sharing itself does not assign an app or install it on the phone.

For production, `.github/workflows/parent-android.yml` runs on a protected `prd-v<versionName>`
tag on a commit from `master` in `msg087/kid-phone-server`. Configure the protected `production`
environment with `RELEASE_KEYSTORE` (base64 PKCS12) and `RELEASE_KEYSTORE_PASSWORD` for the
existing `family-release` alias. Increase both APK version fields for subsequent releases.
The workflow verifies the package, version and pinned signer, and publishes `app-prd.apk`
without replacing the server's Latest release. Server `v*` tags do not release the parent APK.
