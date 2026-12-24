// Stage only explicitly changed rows. Missing or filtered rows are never removals.
(function manageApps() {
    const list = document.querySelector("[data-app-apply-url]");
    if (!list) return;
    const changes = new Map();
    const apply = document.querySelector("[data-app-apply]");
    const discard = document.querySelector("[data-app-discard]");
    const message = document.querySelector("[data-app-message]");
    let saving = false;

    function renderPauses() {
        list.querySelectorAll("[data-resume-until]").forEach(label => {
            const end = Number(label.dataset.resumeUntil);
            label.textContent = end > Date.now() ?
                `Pause lifted until ${new Date(end).toLocaleTimeString([], {hour: "numeric", minute: "2-digit"})}` : "Paused";
        });
    }
    renderPauses();
    setInterval(renderPauses, 15000);
    list.addEventListener("click", async event => {
        const button = event.target.closest("[data-pause-action]");
        if (!button || saving) return;
        const row = button.form;
        const controls = button.closest("[data-pause-controls]");
        const result = controls.querySelector("[data-pause-result]");
        if (changes.has(row)) {
            result.textContent = "Apply or discard this app’s changes first.";
            return;
        }
        saving = list.inert = true;
        updateControls();
        result.textContent = "Saving…";
        try {
            const response = await fetch(controls.dataset.pauseControls, {
                method: "POST", redirect: "error",
                body: new URLSearchParams({package: row.elements.package_name.value, action: button.dataset.pauseAction})
            });
            if (!response.ok) throw new Error();
            const until = await response.json();
            const label = row.querySelector("[data-pause-label]");
            label.hidden = until === null;
            if (until === null) delete label.dataset.resumeUntil;
            else label.dataset.resumeUntil = String(until);
            controls.querySelectorAll("[data-pause-action]").forEach(b => {
                b.hidden = until === null && b.dataset.pauseAction !== "pause";
            });
            renderPauses();
            result.textContent = "Saved. Takes effect on device sync.";
            list.dispatchEvent(new Event("apps-updated"));
        } catch {
            result.textContent = "Could not confirm the change. Refresh and check this app.";
        } finally {
            saving = list.inert = false;
            updateControls();
        }
    });

    function stage(row, checked, explicitBlock = false, uninstallOnly = false) {
        if (explicitBlock || uninstallOnly || checked !== row.elements.selected.defaultChecked) changes.set(row, {checked, uninstallOnly});
        else changes.delete(row);
        const preview = row.querySelector("[data-app-preview]");
        preview.textContent = !changes.has(row) ? "" : uninstallOnly ? "Will uninstall without blocking" : checked ? "Will allow" :
            row.dataset.preinstalled === "true" ? "Will block (preinstalled)" :
            row.dataset.onPhone === "true" ? "Will uninstall and block" : "Will block";
        updateControls();
    }

    function updateControls() {
        apply.disabled = discard.disabled = saving || !changes.size;
        apply.textContent = changes.size ? `Apply ${changes.size} change${changes.size === 1 ? "" : "s"}` : "Apply changes";
        const removals = Array.from(changes).filter(([row, {checked}]) =>
            !checked && row.dataset.onPhone === "true" && row.dataset.preinstalled !== "true"
        ).map(([row, {uninstallOnly}]) => row.querySelector("[data-app-name]").textContent +
            (uninstallOnly ? " (keep access)" : " (block)"));
        message.textContent = removals.length ? `Will uninstall: ${removals.join(", ")}` :
            changes.size ? "Not applied yet" : "";
    }

    list.addEventListener("change", e => {
        if (e.target.name === "selected") stage(e.target.form, e.target.checked);
    });
    list.addEventListener("click", e => {
        if (e.target.matches("[data-app-uninstall]")) {
            const row = e.target.form;
            row.elements.selected.checked = row.elements.selected.defaultChecked;
            stage(row, false, false, true);
        } else if (e.target.matches("[data-app-remove]")) {
            e.target.form.elements.selected.checked = false;
            stage(e.target.form, false, true);
        }
    });
    list.addEventListener("submit", e => e.preventDefault());
    discard.addEventListener("click", () => {
        for (const row of changes.keys()) {
            row.elements.selected.checked = row.elements.selected.defaultChecked;
            row.querySelector("[data-app-preview]").textContent = "";
        }
        changes.clear();
        updateControls();
        list.dispatchEvent(new Event("apps-updated"));
    });
    window.addEventListener("beforeunload", e => {
        if (changes.size) { e.preventDefault(); e.returnValue = ""; }
    });
    apply.addEventListener("click", async () => {
        if (saving || !changes.size) return;
        saving = true;
        list.inert = true;
        updateControls();
        message.textContent = "Applying…";
        try {
            const body = Array.from(changes, ([row, {checked, uninstallOnly}]) => ({
                package_name: row.elements.package_name.value,
                tracked_app_id: row.elements.tracked_app_id ? Number(row.elements.tracked_app_id.value) : null,
                checked, uninstall_only: uninstallOnly
            }));
            const response = await fetch(list.dataset.appApplyUrl, {
                method: "POST", headers: {"Content-Type": "application/json"},
                body: JSON.stringify(body), redirect: "error"
            });
            if (response.status !== 204) throw new Error("Not saved");
            for (const [row, {checked, uninstallOnly}] of changes) {
                const uninstall = row.querySelector("[data-app-uninstall]");
                if (uninstall) uninstall.hidden = !checked;
                const pause = row.querySelector("[data-pause-controls]");
                if (pause) pause.hidden = !checked;
                row.dataset.removing = String(!checked && row.dataset.onPhone === "true" && row.dataset.preinstalled !== "true");
                if (uninstallOnly) {
                    row.elements.selected.disabled = true;
                    row.querySelector("[data-app-preview]").textContent = "";
                    const status = row.querySelector(".app-status");
                    status.dataset.awaiting = status.dataset.installing = status.dataset.failed = "false";
                    status.textContent = "Uninstall requested · waiting for device report";
                    continue;
                }
                row.elements.selected.disabled = false;
                row.elements.selected.defaultChecked = checked;
                row.elements.selected.checked = checked;
                row.dataset.blocked = String(!checked);
                row.querySelector(".app-access-label").textContent = checked ? "Approved" : "Not approved";
                row.querySelector("[data-block-label]").hidden = checked;
                const remove = row.querySelector("[data-app-remove]");
                if (remove) remove.hidden = !checked;
                row.querySelector("[data-app-preview]").textContent = "";
                const status = row.querySelector(".app-status");
                const play = !!row.querySelector("[data-play-delivery]");
                status.dataset.awaiting = String(checked && !play && row.dataset.onPhone !== "true" && !!row.elements.tracked_app_id);
                if (!checked) {
                    status.dataset.installing = "false";
                    status.dataset.failed = "false";
                    row.querySelector("[data-failure-detail]")?.remove();
                    status.textContent = row.dataset.preinstalled === "true" ? "Blocked · preinstalled app" :
                        row.dataset.onPhone === "true" ? "Uninstall requested · waiting for phone" :
                        "Blocked · not reported installed";
                } else if (play && row.dataset.onPhone !== "true") {
                    status.textContent = "Approved · confirm installation on Google Play";
                } else if (status.dataset.awaiting === "true") {
                    status.textContent = "Install requested · waiting for phone";
                } else {
                    status.textContent = "Approved · waiting for device report";
                }
            }
            changes.clear();
            list.dispatchEvent(new Event("apps-updated"));
        } catch {
            // A lost response may follow a successful commit. Retrying the same batch is safe.
            message.textContent = "Could not confirm the save. Your selections are kept; try Apply again.";
        } finally {
            saving = false;
            list.inert = false;
            apply.disabled = discard.disabled = !changes.size;
            if (!changes.size) {
                updateControls();
                message.textContent = "Saved. The phone will apply the changes when it syncs.";
            }
        }
    });
})();

(function managePermissions() {
    const bar = document.querySelector("[data-permission-toolbar]");
    if (!bar) return;
    const changed = new Set();
    const save = bar.querySelector("[data-save]");
    const discard = bar.querySelector("[data-discard]");
    const status = bar.querySelector("[role=status]");
    const container = bar.parentElement;
    function update() {
        save.disabled = discard.disabled = !changed.size;
        status.textContent = changed.size ? `${changed.size} unsaved` : "";
    }
    container.addEventListener("change", ({target}) => {
        if (!target.matches("[data-app-permission]")) return;
        if (target.selectedOptions[0].defaultSelected) changed.delete(target);
        else changed.add(target);
        update();
    });
    window.addEventListener("beforeunload", e => {
        if (changed.size) { e.preventDefault(); e.returnValue = ""; }
    });
    discard.onclick = () => {
        for (const select of changed) select.form.reset();
        changed.clear();
        update();
    };
    save.onclick = async () => {
        container.inert = true;
        try {
            const changes = Array.from(changed, select => Object.fromEntries(new FormData(select.form)));
            const reply = await fetch(bar.dataset.permissionToolbar, {
                method: "POST", redirect: "error", headers: {"Content-Type":"application/json"},
                body: JSON.stringify(changes)
            });
            if (reply.status !== 204) throw new Error();
            for (const select of changed) {
                const option = select.selectedOptions[0];
                for (const item of select.options) item.defaultSelected = item === option;
                select.form.querySelector(".permission-effective").textContent =
                    `Saved: ${option.textContent}. Waiting for the next phone report.`;
            }
            changed.clear();
            update();
            status.textContent = "Permission changes saved.";
        } catch {
            status.textContent = "Could not confirm the save. Your selections are kept.";
        } finally {
            container.inert = false;
        }
    };
})();
