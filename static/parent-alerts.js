(function () {
    const root = document.getElementById("parent-alerts");
    if (!root) return;
    const csrf = root.dataset.csrf;
    const status = document.getElementById("alert-status");
    const headers = { "Content-Type": "application/json", "X-CSRF-Token": csrf };
    const publicKey = root.dataset.vapidPublicKey;

    function base64UrlBytes(value) {
        const padded = value.replace(/-/g, "+").replace(/_/g, "/")
            + "=".repeat((4 - value.length % 4) % 4);
        const raw = atob(padded);
        return Uint8Array.from(raw, character => character.charCodeAt(0));
    }

    async function post(path, body) {
        const response = await fetch(path, {
            method: "POST", credentials: "same-origin", headers,
            body: JSON.stringify(body)
        });
        if (!response.ok) throw new Error("The server rejected this alert change.");
        return response.status === 204 ? null : response.json();
    }

    const enable = document.getElementById("enable-alerts");
    if (enable) enable.addEventListener("click", async function () {
        try {
            enable.disabled = true;
            const subscription = await window.kidsMdmAlerts.enableAlerts(base64UrlBytes(publicKey));
            await post("/api/parent/push-subscriptions", subscription.toJSON());
            status.textContent = "Alerts enabled for this browser.";
            window.location.reload();
        } catch (error) {
            status.textContent = error.message;
            enable.disabled = false;
        }
    });
    document.querySelectorAll(".revoke-alert").forEach(button => button.addEventListener("click", async function () {
        try {
            await post("/api/parent/push-subscriptions/revoke", {
                subscription_id: Number(button.dataset.subscriptionId)
            });
            window.location.reload();
        } catch (error) {
            if (status) status.textContent = error.message;
        }
    }));
}());
