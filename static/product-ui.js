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
            if (group && panels[group]) panels[group].appendChild(node);
        });
        function sectionForHash() {
            var id = decodeURIComponent(location.hash.slice(1));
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
            try { sessionStorage.setItem("kids-mdm-device-section", name); } catch (_) {}
            if (fromHash && location.hash) {
                var target = document.getElementById(decodeURIComponent(location.hash.slice(1)));
                if (target) setTimeout(function () { target.scrollIntoView({ block: "start" }); }, 0);
            }
        }
        controls.querySelectorAll("[data-device-tab]").forEach(function (tab) {
            tab.addEventListener("click", function () { select(tab.dataset.deviceTab, false); });
        });
        window.addEventListener("hashchange", function () {
            var section = sectionForHash();
            if (section) select(section, true);
        });
        var saved;
        try { saved = sessionStorage.getItem("kids-mdm-device-section"); } catch (_) {}
        var deepSection = sectionForHash();
        select(deepSection || saved || "overview", Boolean(deepSection));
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

    document.addEventListener("DOMContentLoaded", function () { setupTheme(); observeHeader(); setupDeviceSections(); setupAppFilters(); });
}());
