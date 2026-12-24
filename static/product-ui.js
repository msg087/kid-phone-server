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
                if (target) {
                    if (target.matches("details")) target.open = true;
                    setTimeout(function () { target.scrollIntoView({ block: "start" }); }, 0);
                }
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
        const rules = document.querySelector('[data-rule-search]');
        if (rules) {
            rules.hidden = false;
            const rows = document.querySelectorAll('[data-rule]');
            const feedback = document.createElement('p');
            feedback.className = 'subtitle';
            feedback.setAttribute('role', 'status');
            rules.after(feedback);
            function filterRules() {
                const term = rules.value.toLowerCase().trim();
                let shown = 0;
                rows.forEach(row => {
                    row.hidden = !row.dataset.rule.toLowerCase().includes(term);
                    if (!row.hidden) shown++;
                });
                feedback.hidden = shown > 0;
                feedback.textContent = rows.length ? 'No matching apps.' : 'Waiting for an app inventory.';
            }
            function reveal() {
                const target = document.getElementById(location.hash.slice(1));
                if (!target?.matches('[data-rule]')) return;
                rules.value = '';
                filterRules();
                target.open = true;
                target.scrollIntoView({block:'start'});
            }
            rules.addEventListener('input', filterRules);
            window.addEventListener('hashchange', reveal);
            filterRules();
            reveal();
        }
        var list = document.querySelector("[data-app-apply-url]");
        var filter = document.querySelector("[data-device-app-filter]");
        if (!list || !filter) return;
        function matches(row, value) {
            var selected = row.elements.selected.checked;
            var status = row.querySelector(".app-status");
            if (value === "installed") return row.dataset.onPhone === "true";
            if (value === "paused") return !!row.querySelector("[data-pause-label]:not([hidden])");
            if (value === "available") return row.dataset.onPhone !== "true" && row.dataset.blocked !== "true" && row.dataset.removing !== "true";
            if (value === "blocked") return row.dataset.blocked === "true" ||
                (row.dataset.onPhone === "true" && row.dataset.removing !== "true" && !selected);
            if (value === "installing") return status && (status.dataset.installing === "true" || status.dataset.awaiting === "true");
            return true;
        }
        const search = document.querySelector('[data-app-search]');
        const empty = document.querySelector('[data-app-empty]');
        const rows = Array.from(list.querySelectorAll('.device-app-cards > *'), row => {
            const editable = row.matches('[data-app-row]');
            const text = editable ? row.querySelector('[data-app-name]').textContent + ' ' +
                row.elements.package_name.value : row.textContent;
            return {row, editable, text: text.toLowerCase()};
        });
        function apply() {
            const term = search.value.toLowerCase().trim();
            let shown = 0;
            for (const {row, editable, text} of rows) {
                row.hidden = !text.includes(term) || (editable ? !matches(row, filter.value) : filter.value !== 'all');
                if (!row.hidden) shown++;
            }
            empty.hidden = shown !== 0;
            for (const section of list.querySelectorAll('.app-section')) {
                const n = section.querySelectorAll('.device-app-cards > :not([hidden])').length;
                section.hidden = n === 0;
                section.querySelector('[data-section-count]').textContent = n;
                if (n && (term || filter.value !== 'all')) section.open = true;
            }
        }
        filter.addEventListener("change", apply);
        search.addEventListener('input', apply);
        list.addEventListener('apps-updated', apply);
        window.addEventListener('pageshow', apply);
        apply();
    }

    document.addEventListener("DOMContentLoaded", function () {
        document.querySelectorAll('.quick-picks').forEach(picks => {
            picks.hidden = false;
            const field = picks.closest('form').elements.namedItem(
                picks.querySelector('[data-minutes]') ? 'duration_minutes' : 'name'
            );
            const buttons = picks.querySelectorAll('button');
            function highlight() {
                buttons.forEach(button => button.setAttribute('aria-pressed',
                    String(field.value === (button.dataset.minutes || button.dataset.preset))));
            }
            buttons.forEach(button => button.addEventListener('click', () => {
                field.value = button.dataset.minutes || button.dataset.preset;
                highlight();
            }));
            field.addEventListener('input', highlight);
            highlight();
        });
        const passes = document.querySelectorAll('[data-pass-until]');
        if (passes.length) {
            function showExpiry() {
                passes.forEach(label => {
                    const end = new Date(Number(label.dataset.passUntil));
                    label.closest('form').hidden = end.getTime() <= Date.now();
                    label.textContent = 'ends ' + end.toLocaleString([], {
                        ...(end.toDateString() === new Date().toDateString() ? {} : {weekday:'short'}),
                        hour:'numeric', minute:'2-digit'
                    });
                });
            }
            showExpiry();
            setInterval(showExpiry, 15000);
        }
        if (document.querySelector('.group-editor')) {
            function revealGroup() {
                const group = document.getElementById(location.hash.slice(1));
                if (!group?.matches('[data-group]')) return;
                group.open = true;
                group.scrollIntoView({block: 'start'});
            }
            window.addEventListener('hashchange', revealGroup);
            revealGroup();
            document.querySelectorAll('[data-group]').forEach(group => {
                const search = group.querySelector('[data-member-search]');
                if (search) {
                    search.hidden = false;
                    const boxes = group.querySelectorAll('[name=packages]');
                    search.addEventListener('input', () => {
                        const term = search.value.trim().toLowerCase();
                        boxes.forEach(box => {
                            const row = box.closest('label');
                            row.hidden = !(row.textContent + ' ' + box.value).toLowerCase().includes(term);
                        });
                    });
                    search.addEventListener('keydown', e => { if (e.key === 'Enter') e.preventDefault(); });
                    group.addEventListener('change', () => {
                        group.querySelector('[data-member-count]').textContent = group.querySelectorAll('[name=packages]:checked').length;
                    });
                }
                const clear = group.querySelector('[data-clear-hours]');
                clear.hidden = false;
                clear.addEventListener('click', () => {
                    group.querySelectorAll('input[type=time]').forEach(input => { input.value = ''; });
                });
                const source = group.querySelector('[name=learning_group_id]');
                if (source) {
                    const minutes = group.querySelector('[name=learning_goal_minutes]');
                    function update() {
                        minutes.disabled = minutes.closest('label').hidden = source.value === '0';
                        minutes.required = !minutes.disabled;
                    }
                    source.addEventListener('change', update);
                    update();
                }
            });
        }
        document.querySelectorAll('.network-settings select[name=mode]').forEach(mode => {
            const minutes = mode.form.elements.minutes;
            function updateWindow() {
                minutes.closest('label').hidden = mode.value !== 'timed';
                minutes.required = mode.value === 'timed';
                if (!minutes.required && !minutes.validity.valid) minutes.value = minutes.defaultValue;
            }
            mode.addEventListener('change', updateWindow);
            updateWindow();
        });
        const picker = document.getElementById('schedule-device');
        if (picker) {
            picker.addEventListener('change', () => {
                location.href = picker.value ? `/schedules?device=${encodeURIComponent(picker.value)}` : '/schedules';
            });
            document.querySelectorAll('[data-clear-window]').forEach(button => {
                const times = button.closest('fieldset').querySelectorAll('input');
                function update() { button.hidden = !Array.from(times).some(input => input.value); }
                button.addEventListener('click', () => {
                    times.forEach(input => { input.value = ''; });
                    times[0].focus();
                    update();
                });
                times.forEach(input => input.addEventListener('input', update));
                update();
            });
        }
        setupTheme();
        observeHeader();
        setupDeviceSections();
        setupAppFilters();
        setupSettingsSearch();
    });
}());
