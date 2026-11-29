// Service worker — templated so `{{ app_version }}` is baked into the
// script's own bytes on every request, which is what makes the browser's
// update-detection actually fire (it byte-diffs a refetched /sw.js against
// the installed one).
//
// Deliberately minimal: this exists only to satisfy PWA installability
// criteria (a registered service worker with an install/activate/fetch
// lifecycle). It does NOT cache pages or assets for offline use - this app
// handles admin session cookies and device bearer tokens, and offline
// browsing of the admin console isn't a stated need, so there's no upside
// to the added complexity/risk of an offline cache here.
const VERSION = "{{ app_version }}";

self.addEventListener("install", () => {
    self.skipWaiting();
});

self.addEventListener("activate", (event) => {
    event.waitUntil(self.clients.claim());
});

// There is deliberately no fetch handler: no authenticated page, event data,
// or offline detail view is cached by this worker.
self.addEventListener("push", (event) => {
    let reference = "";
    try {
        const data = event.data ? event.data.json() : {};
        if (typeof data.event_ref === "string" && /^[0-9]+$/.test(data.event_ref)) {
            reference = data.event_ref;
        }
    } catch (_) {
        // An unparseable provider payload must not turn into a sensitive alert.
    }
    const options = {
        body: "Open Kids Device MDM to view an update.",
        tag: reference ? "kids-mdm-event-" + reference : "kids-mdm-update",
        data: { event_ref: reference },
        renotify: false
    };
    event.waitUntil(self.registration.showNotification("Kids Device MDM", options));
});

self.addEventListener("notificationclick", (event) => {
    event.notification.close();
    const reference = event.notification.data && event.notification.data.event_ref;
    const target = new URL(reference ? "/inbox/" + reference : "/inbox", self.location.origin);
    event.waitUntil((async () => {
        const clients = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
        for (const client of clients) {
            if (client.url === target.href && "focus" in client) {
                return client.focus();
            }
        }
        return self.clients.openWindow(target.href);
    })());
});
