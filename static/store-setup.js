// This is intentionally the only script on the anonymous store setup page.
// It reads the fragment locally: fragments are not sent in the page request,
// the setup API request body is never logged, and no third-party resources run.
(() => {
    const grant = new URL(location.href).hash.match(/(?:^#|[&#])grant=([^&]+)/)?.[1];
    const details = document.getElementById("details");
    const appLink = document.getElementById("store-link");
    const openStore = document.getElementById("open-store");

    async function setup(path) {
        if (!grant) throw new Error("This setup link is missing its grant.");
        const response = await fetch(path, {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            referrerPolicy: "no-referrer",
            body: JSON.stringify({grant}),
        });
        if (!response.ok) throw new Error("This setup link is expired or was already used.");
        return response;
    }

    if (!grant) {
        details.textContent = "This setup link is missing its grant.";
        return;
    }

    // A real HTTPS App Link, rather than a browser fetch, lets Android deliver
    // the fragment to MainActivity after the bootstrap APK is installed.
    appLink.href = `${location.origin}/store/register#grant=${encodeURIComponent(grant)}`;
    openStore.hidden = false;

    setup("/api/store/setup").then(async response => {
        const info = await response.json();
        document.getElementById("title").textContent = `Set up ${info.device_name}`;
        details.textContent = `Expires ${info.expires_at}. Install the app, then use the setup button.`;
    }).catch(error => {
        details.textContent = error.message;
        openStore.hidden = true;
    });

    document.getElementById("download")?.addEventListener("click", async () => {
        try {
            const response = await setup("/store/bootstrap");
            const url = URL.createObjectURL(await response.blob());
            const link = Object.assign(document.createElement("a"), {href: url, download: "kids-store.apk"});
            link.click();
            setTimeout(() => URL.revokeObjectURL(url), 1_000);
        } catch (error) {
            details.textContent = error.message;
        }
    });
})();
