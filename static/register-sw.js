if ("serviceWorker" in navigator) {
    window.addEventListener("load", () => {
        navigator.serviceWorker.register("/sw.js");
    });
}

// This intentionally does not prompt on page load. A settings-page button must
// call enableAlerts() from its own click handler after supplying the configured
// VAPID public key. iOS/iPadOS needs an installed Home Screen web app.
window.kidsMdmAlerts = {
    supported() {
        return window.isSecureContext
            && "PushManager" in window
            && "Notification" in window
            && "serviceWorker" in navigator;
    },
    async enableAlerts(applicationServerKey) {
        if (!this.supported() || Notification.permission === "denied") {
            throw new Error("Alerts are unavailable or blocked by this browser.");
        }
        const permission = await Notification.requestPermission();
        if (permission !== "granted") {
            throw new Error("Alert permission was not granted.");
        }
        const registration = await navigator.serviceWorker.ready;
        return registration.pushManager.subscribe({
            userVisibleOnly: true,
            applicationServerKey
        });
    }
};
