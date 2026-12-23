// Client-side catalog filtering only. Navigation and all state-changing actions remain server forms.
(() => {
    const grid = document.querySelector('[data-catalog-grid]');
    if (!grid) return;
    const search = document.querySelector('[data-catalog-search]');
    const filter = document.querySelector('[data-catalog-filter]');
    const empty = document.querySelector('[data-catalog-empty]');
    const cards = [...grid.querySelectorAll('[data-catalog-card]')];
    const count = document.querySelector('[data-catalog-count]');
    const index = new Map(cards.map(card => [card, (card.dataset.search + ' ' + card.textContent).toLocaleLowerCase()]));
    function apply() {
        const needle = search.value.trim().toLocaleLowerCase();
        const state = filter.value;
        let shown = 0;
        for (const card of cards) {
            const visible = (state === 'all' || card.dataset.state === state) &&
                index.get(card).includes(needle);
            card.hidden = !visible;
            if (visible) shown++;
        }
        empty.hidden = shown !== 0;
        count.textContent = `${shown} of ${cards.length} apps`;
    }
    document.querySelector('[data-show-review]')?.addEventListener('click', () => {
        filter.value = 'Needs review';
        search.value = '';
        apply();
    });
    window.addEventListener('pageshow', apply);
    search.addEventListener('input', apply);
    filter.addEventListener('change', apply);
})();
