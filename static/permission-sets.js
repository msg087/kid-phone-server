const assignments = document.getElementById("assign-sets");
if (assignments) {
    const search = document.getElementById("set-search");
    const rows = Array.from(assignments.querySelectorAll("[data-app-row]"));
    function update() {
        const query = search.value.trim().toLowerCase();
        for (const row of rows) {
            row.hidden = !(row.title + " " + row.textContent).toLowerCase().includes(query);
        }
        const selected = assignments.querySelectorAll("[data-app-row] input:checked").length;
        document.getElementById("set-count").textContent =
            `${rows.filter(row => !row.hidden).length} apps shown · ${selected} selected`;
        assignments.querySelector("button").disabled = selected === 0;
    }
    search.addEventListener("input", update);
    assignments.addEventListener("change", update);
    update();
}
document.querySelectorAll("[data-permission-search]").forEach(search => {
    search.addEventListener("input", () => {
        const term = search.value.trim().toLowerCase();
        for (const row of search.closest("fieldset").querySelectorAll("label")) {
            row.hidden = !(row.textContent + " " + row.querySelector("input").name).toLowerCase().includes(term);
        }
    });
});
const editor = document.querySelector("[data-permission-editor]");
if (editor) {
    const rules = editor.querySelectorAll("[data-grants]");
    function showDefaults() {
        const profile = editor.elements.namedItem("slot").value;
        for (const rule of rules) {
            const granted = rule.dataset.grants.split(" ").includes(profile);
            rule.options[0].textContent = `Profile: ${granted ? "allow" : "deny"}`;
            rule.closest("label").classList.toggle("overridden", rule.value !== "inherit");
        }
    }
    editor.addEventListener("change", showDefaults);
    editor.querySelector("[data-reset-rules]")?.addEventListener("click", () => {
        for (const rule of rules) rule.value = "inherit";
        showDefaults();
    });
    showDefaults();
}
