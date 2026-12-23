// Keep selections across collection changes in this open browse page only.
// Normal HTML forms still work without JavaScript; submitting is the only write.
(() => {
    const form = document.querySelector('form[action="/apps/play/selection"]');
    if (!form || !form.querySelector("#selected-apps")) return;
    const list = form.querySelector(".catalog-results");
    const tray = form.querySelector("#selected-apps");
    const search = document.querySelector('form[method="get"]');
    const status = document.querySelector("#browse-status");
    const apply = form.querySelector('button[type="submit"]');
    const selected = new Map();
    let generation = 0;

    function render() {
        tray.replaceChildren();
        const visible = new Set();
        for (const box of list.querySelectorAll("input[type=checkbox]")) {
            visible.add(box.name);
            box.checked = selected.has(box.name);
            box.disabled = !box.checked && selected.size >= 30;
        }
        for (const [name, label] of selected) {
            if (!visible.has(name)) {
                const input = document.createElement("input");
                Object.assign(input, { type: "hidden", name, value: label });
                tray.append(input);
            }
            const remove = document.createElement("button");
            remove.type = "button";
            remove.className = "button-small button-secondary";
            remove.textContent = `${label} ×`;
            remove.setAttribute("aria-label", `Remove ${label} from selection`);
            remove.addEventListener("click", () => { selected.delete(name); render(); });
            tray.append(remove);
        }
        apply.disabled = selected.size === 0;
        tray.closest(".catalog-apply").hidden = selected.size === 0;
        apply.textContent = selected.size ? `Apply selected apps (${selected.size})` : "Select apps to continue";
    }
    list.addEventListener("change", event => {
        const box = event.target;
        if (!box.matches("input[type=checkbox]")) return;
        if (box.checked) selected.set(box.name, box.value);
        else selected.delete(box.name);
        render();
    });

    async function browse(url) {
        const current = ++generation;
        status.textContent = "Loading apps…";
        try {
            const listingsUrl = new URL(url);
            listingsUrl.searchParams.set("live", "true");
            const response = await fetch(listingsUrl, { credentials: "same-origin", redirect: "error" });
            if (!response.ok) throw new Error();
            const page = new DOMParser().parseFromString(await response.text(), "text/html");
            if (current !== generation) return;
            const results = page.querySelector(".catalog-results");
            if (!results) {
                status.textContent = page.querySelector(".error")?.textContent ||
                    "No results in this collection. Your selection is unchanged.";
                return;
            }
            list.replaceChildren(...results.children);
            form.querySelector("h2").textContent = page.querySelector('form[action="/apps/play/selection"] h2').textContent;
            search.elements.q.value = url.searchParams.get("q") || "";
            document.querySelectorAll(".catalog-topics a").forEach(link => {
                if (link.href === url.href) link.setAttribute("aria-current", "page");
                else link.removeAttribute("aria-current");
            });
            document.querySelector(".storefront > .error")?.remove();
            status.textContent = page.querySelector(".storefront > .error")?.textContent || "";
            render();
        } catch {
            if (current === generation) status.textContent = "Could not load apps. Your selection is unchanged.";
        }
    }
    document.querySelector(".storefront").addEventListener("click", event => {
        const link = event.target.closest(".catalog-topics a, .catalog-interests a");
        if (!link || link.pathname !== "/apps/play/new" ||
            event.ctrlKey || event.metaKey || event.shiftKey) return;
        event.preventDefault();
        browse(new URL(link.href));
    });
    // Exact Play links/package names still use their existing preview and review page.
    search.addEventListener("submit", event => {
        const q = search.elements.q.value.trim();
        if (q.includes("play.google.com") || /^[a-z]\w*(\.[a-z]\w*)+$/i.test(q)) return;
        event.preventDefault();
        const url = new URL(search.action);
        url.searchParams.set("q", q);
        browse(url);
    });
    render();
    if (form.dataset.loadLive === "true") browse(new URL(location.href));
})();
