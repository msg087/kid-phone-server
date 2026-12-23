/* Progressive enhancements for the parent console. Forms remain independent and
   fully submitted by the server-rendered markup when JavaScript is unavailable. */
(function () {
    "use strict";

    function applyTheme(theme) {
        document.documentElement.dataset.theme = theme;
        var color = theme === "dark" || (theme === "system" && matchMedia("(prefers-color-scheme: dark)").matches) ? "#161522" : "#f7f7fc";
        var meta = document.querySelector('meta[name="theme-color"]');
        if (meta) meta.content = color;
        try { localStorage.setItem("kids-mdm-theme", theme); } catch (_) {}
    }

    function setupTheme() {
        var menu = document.querySelector(".theme-menu");
        if (menu) {
            document.addEventListener("click", event => {
                if (!menu.contains(event.target)) menu.open = false;
            });
            document.addEventListener("keydown", event => {
                if (event.key === "Escape" && menu.open) {
                    menu.open = false;
                    menu.querySelector("summary").focus();
                }
            });
        }
        var saved;
        try { saved = localStorage.getItem("kids-mdm-theme"); } catch (_) {}
        applyTheme(saved === "light" || saved === "dark" ? saved : "system");
        document.querySelectorAll("[data-theme-choice]").forEach(function (button) {
            button.addEventListener("click", function () {
                applyTheme(button.dataset.themeChoice);
                var menu = button.closest("details");
                if (menu) menu.open = false;
            });
        });
        matchMedia("(prefers-color-scheme: dark)").addEventListener("change", function () {
            if (document.documentElement.dataset.theme === "system") applyTheme("system");
        });
    }

    function observeHeader() {
        var header = document.querySelector(".app-header");
        if (!header) return;
        function measure() {
            document.documentElement.style.setProperty("--app-header-height", header.getBoundingClientRect().height + "px");
        }
        measure();
        if (typeof ResizeObserver !== "undefined") new ResizeObserver(measure).observe(header);
    }

    function setupDeviceSections() {
        var page = document.querySelector(".device-detail");
        if (!page) return;
        var controls = page.querySelector(".device-section-nav");
        if (!controls) return;
        var names = ["overview", "applications", "controls", "activity", "advanced"];
        var panels = {};
        var panelGroup = document.createDocumentFragment();
        names.forEach(function (name) {
            var panel = document.createElement("section");
            panel.className = "device-panel";
            panel.dataset.devicePanel = name;
            panel.id = "device-section-" + name;
            panel.setAttribute("aria-labelledby", "device-tab-" + name);
            panels[name] = panel;
            panelGroup.appendChild(panel);
        });
        controls.after(panelGroup);
        Array.prototype.slice.call(page.children).forEach(function (node) {
            var group = node.dataset && node.dataset.deviceSection;
            if (group && panels[group]) {
                if (node.querySelector("#apps")) panels[group].prepend(node);
                else panels[group].appendChild(node);
            }
        });
        function sectionForHash() {
            var id;
            try { id = decodeURIComponent(location.hash.slice(1)); } catch (_) { return null; }
            if (!id) return null;
            var target = document.getElementById(id);
            var panel = target && target.closest("[data-device-panel]");
            return panel && panel.dataset.devicePanel;
        }
        function select(name, fromHash) {
            if (!panels[name]) name = "overview";
            names.forEach(function (item) {
                var active = item === name;
                panels[item].hidden = !active;
                controls.querySelector('[data-device-tab="' + item + '"]').setAttribute("aria-pressed", String(active));
            });
            var current = controls.querySelector('[aria-pressed="true"]');
            if (controls.scrollWidth > controls.clientWidth) {
                controls.scrollLeft = current.offsetLeft - controls.offsetLeft -
                    (controls.clientWidth - current.offsetWidth) / 2;
            }
            if (fromHash && location.hash) {
                var target = document.getElementById(decodeURIComponent(location.hash.slice(1)));
                if (target) setTimeout(function () { target.scrollIntoView({ block: "start" }); }, 0);
            }
        }
        controls.querySelectorAll("[data-device-tab]").forEach(function (tab) {
            tab.addEventListener("click", function () {
                var name = tab.dataset.deviceTab;
                if (panels[name].hidden) history.pushState(null, "", "#" + panels[name].id);
                select(name, false);
                window.scrollTo(0, 0);
            });
        });
        window.addEventListener("hashchange", function () {
            var section = sectionForHash();
            select(section || "overview", Boolean(section && !location.hash.startsWith("#device-section-")));
        });
        var deepSection = sectionForHash();
        select(deepSection || "overview", Boolean(deepSection && !location.hash.startsWith("#device-section-")));
    }

    function setupSettingsSearch() {
        const field = document.querySelector(".settings-search");
        if (!field) return;
        field.hidden = false;
        const input = field.querySelector("input");
        const groups = document.querySelectorAll(".settings-groups section");
        function filter() {
            const query = input.value.trim().toLowerCase();
            for (const group of groups) {
                const heading = group.querySelector("h2").textContent;
                for (const link of group.querySelectorAll("a")) {
                    link.hidden = !(heading + " " + link.textContent).toLowerCase().includes(query);
                }
                group.hidden = !group.querySelector("a:not([hidden])");
            }
            document.querySelector(".parent-settings [role=status]").hidden =
                !!document.querySelector(".settings-groups section:not([hidden])");
        }
        input.addEventListener("input", filter);
        window.addEventListener("pageshow", filter);
        filter();
    }

    function setupAppFilters() {
        var list = document.querySelector("[data-app-apply-url]");
        var filter = document.querySelector("[data-device-app-filter]");
        if (!list || !filter) return;
        function matches(row, value) {
            var selected = row.elements.selected.checked;
            var status = row.querySelector(".app-status");
            if (value === "installed") return row.dataset.onPhone === "true";
            if (value === "available") return row.dataset.onPhone !== "true" && row.dataset.blocked !== "true";
            if (value === "blocked") return row.dataset.blocked === "true" || !selected;
            if (value === "installing") return status && (status.dataset.installing === "true" || status.dataset.awaiting === "true");
            return true;
        }
        function apply() {
            list.querySelectorAll("[data-app-row]").forEach(function (row) {
                row.dataset.productFilterHidden = String(!matches(row, filter.value));
            });
        }
        filter.addEventListener("change", apply);
        list.addEventListener("change", function () { if (filter.value !== "all") apply(); });
        apply();
    }

    document.addEventListener("DOMContentLoaded", function () {
        setupTheme();
        observeHeader();
        setupDeviceSections();
        setupAppFilters();
        setupSettingsSearch();
    });
}());
