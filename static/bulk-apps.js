(() => {
    const bar = document.querySelector(".bulk-apps");
    const device = document.querySelector("[data-app-apply-url]");
    const list = device || document.querySelector("[data-catalog-grid]");
    if (!bar || !list) return;
    const toggle = bar.querySelector("[data-bulk-toggle]");
    const all = bar.querySelector("[data-bulk-all]");
    const apply = bar.querySelector("[data-bulk-apply]");
    const action = bar.querySelector("select");
    const message = bar.querySelector("[role=status]");
    const options = device ? {
        pause: "Pause · keep installed", resume: "Resume", remove: "Uninstall only",
        block: "Uninstall & block", allow: "Approve"
    } : { hide: "Hide from kids’ store", list: "Add to kids’ store" };
    for (const [key, text] of Object.entries(options)) action.add(new Option(text, key));
    const rows = [...list.querySelectorAll(device ? "[data-app-row]" : "[data-catalog-card]")];
    const chosen = new Set();
    let active = false, reviewing = false;
    bar.hidden = false;
    const name = row => row.querySelector("[data-app-name],.library-title strong").textContent;
    function eligible(row) {
        if (!device) return !!row.dataset.bulkId && (action.value === "hide" ?
            row.dataset.listed === "true" : row.dataset.enabled === "true" && row.dataset.listed !== "true");
        if (row.dataset.removing === "true" || !row.elements.package_name.value) return false;
        switch (action.value) {
            case "pause": return !!row.querySelector("[data-pause-controls]:not([hidden])");
            case "resume": return !!row.querySelector("[data-pause-label]:not([hidden])");
            case "remove": return !!row.querySelector("[data-app-uninstall]:not([hidden])");
            case "block": return !!row.querySelector("[data-app-remove]:not([hidden])");
            case "allow": return !row.elements.selected.checked;
        }
    }
    function update() {
        reviewing = false;
        apply.disabled = !chosen.size || chosen.size > 512;
        apply.textContent = `Review (${chosen.size})`;
        message.textContent = chosen.size > 512 ? "Choose up to 512 apps." :
            chosen.size ? `${chosen.size} selected across filters` : "Choose an action, then tap apps with checkboxes.";
        for (const row of rows) {
            const box = row.querySelector(".bulk-pick");
            if (box) box.checked = chosen.has(row);
        }
    }
    function reset() {
        chosen.clear();
        for (const row of rows) {
            row.querySelector(".bulk-pick")?.remove();
            if (!active) continue;
            if (device) {
                const details = row.querySelector(".app-options");
                if (details) details.open = false;
            }
            if (!eligible(row)) continue;
            const box = document.createElement("input");
            box.type = "checkbox";
            box.className = "bulk-pick";
            box.setAttribute("aria-label", `Select ${name(row)}`);
            box.addEventListener("change", () => {
                if (box.checked) chosen.add(row); else chosen.delete(row);
                update();
            });
            row.prepend(box);
        }
        update();
    }
    toggle.onclick = () => {
        if (!active && device && (device.inert || device.querySelector("[data-app-preview]:not(:empty)"))) {
            message.textContent = "Apply or discard your pending changes first.";
            return;
        }
        active = !active;
        list.classList.toggle("bulk-mode",active);
        action.hidden = all.hidden = apply.hidden = !active;
        toggle.textContent = active ? "Cancel" : "Manage apps";
        reset();
        if (!active) message.textContent = "";
    };
    action.onchange = () => {
        const previous = [...chosen];
        reset();
        for (const row of previous) if (eligible(row)) chosen.add(row);
        update();
        if (chosen.size < previous.length) message.textContent =
            `${chosen.size} selected. ${previous.length - chosen.size} unavailable for this action.`;
    };
    list.addEventListener("click", event => {
        if (!active) return;
        const row = event.target.closest("[data-app-row],[data-catalog-card]");
        if (!row || event.target.matches(".bulk-pick")) return;
        event.preventDefault();
        event.stopPropagation();
        row.querySelector(".bulk-pick")?.click();
    }, true);
    all.onclick = () => {
        const visible = rows.filter(row => row.getClientRects().length && row.querySelector(".bulk-pick"));
        const clear = visible.every(row => chosen.has(row));
        for (const row of visible) clear ? chosen.delete(row) : chosen.add(row);
        update();
    };
    apply.onclick = async () => {
        const picked = [...chosen];
        if (!picked.length || picked.some(row => !eligible(row))) {
            reset();
            message.textContent = "App status changed. Select apps again.";
            return;
        }
        const mode = action.value;
        if (!reviewing) {
            reviewing = true;
            message.textContent = `${options[mode]}: ${picked.map(name).join(", ")}. ` +
                (mode === "remove" || mode === "block" ? "Uninstalling can erase app data. Preinstalled apps are blocked only." :
                mode === "list" ? "Preapproves for all eligible tablets." :
                mode === "hide" ? "Existing installations stay on devices." : "");
            apply.textContent = `Confirm (${picked.length})`;
            return;
        }
        let url = "/apps/bulk-visibility";
        let body;
        if (!device) body = { action: mode, ids: picked.map(row => Number(row.dataset.bulkId)) };
        else if (mode === "pause" || mode === "resume") {
            url = device.dataset.appApplyUrl.replace(/\/apply$/, "/bulk-pause");
            body = {action: mode, packages: picked.map(row => row.elements.package_name.value)};
        } else {
            url = device.dataset.appApplyUrl;
            body = picked.map(row => ({
                package_name:row.elements.package_name.value,
                tracked_app_id:Number(row.elements.tracked_app_id?.value) || null,
                checked:mode === "allow", uninstall_only:mode === "remove"
            }));
        }
        bar.inert = list.inert = true;
        message.textContent = "Saving…";
        try {
            const response = await fetch(url,{method:"POST",redirect:"error",
                headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
            if (response.status !== 204) throw new Error();
            if (device) history.replaceState(null,"","#apps");
            location.reload();
        } catch {
            bar.inert = list.inert = false;
            update();
            message.textContent = "Could not confirm changes. Refresh to check the current app list.";
        }
    };
})();
