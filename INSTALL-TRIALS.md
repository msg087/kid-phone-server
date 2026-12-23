# Install trials

Use the updated server and launcher. The links open a parent review page and
do not change anything until you submit. For Android Share, update the parent
app too. Pick apps that are not already installed on the test tablet.

## 1. Child installs without asking — Khan Academy

1. Parent: [Review Khan Academy](https://kids-mdm.gannettsolutions.io/apps/saved?package=org.khanacademy.android)
   → **List in kids’ store** → **Add to kids’ store**. The server needs its
   Google Play download account. Review the first APK and **Approve and publish**.
2. Child: open **App store**, search for Khan Academy, tap **Install**.
3. Expect **Installing**, then **Open**, without an Inbox approval or Play UI.
   Check the device's Apps page after sync. This is MDM delivery.

## 2. Parent sends a Play install — Sketchbook

1. On a device with Google Play compatibility enabled, use the same Google
   account as on the tablet. Parent: [Review Sketchbook](https://kids-mdm.gannettsolutions.io/apps/saved?package=com.adsk.sketchbook)
   → **Approve for one device**, choose the tablet → **Approve & open Google Play**.
2. On Google's listing choose the same tablet and confirm **Install**. If the
   phone only offers itself, open [the listing](https://play.google.com/store/apps/details?id=com.adsk.sketchbook)
   in a signed-in desktop browser instead.
3. Expect the tablet to remain in kiosk. Check **Apps → Requests** after
   inventory sync. This uses Google Play, not an automated server submission.

## 3. Parent initiates MDM delivery — Stellarium Mobile

1. Parent: **Store** → select Stellarium Mobile using its checkbox. Choose
   the managed tablet as the destination and apply. Review and publish the
   first release in the parent library.
2. Expect the launcher to install on sync with no child action. The device
   assignment alone does not publish the app in the kids’ catalog.
