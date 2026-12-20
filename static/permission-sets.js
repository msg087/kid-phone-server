const assignments = document.getElementById("assign-sets");
if (assignments) {
    const search = document.getElementById("set-search");
    const rows = Array.from(assignments.querySelectorAll("[data-app-row]"));
    function update() {
        const query = search.value.trim().toLowerCase();
        for (const row of rows) {
            row.hidden = !(row.title + " " + row.textContent).toLowerCase().includes(query);
        }
        const selected = assignments.querySelectorAll("input:checked").length;
        document.getElementById("set-count").textContent =
            `${rows.filter(row => !row.hidden).length} apps shown · ${selected} selected`;
        assignments.querySelector("button").disabled = selected === 0;
    }
    search.addEventListener("input", update);
    assignments.addEventListener("change", update);
    update();
}
