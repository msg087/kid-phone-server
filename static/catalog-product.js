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
            const visible = (state === 'all' || card.dataset.state === state ||
                state === 'MDM ' + card.dataset.mdm.toLowerCase() ||
                state === 'Play ' + card.dataset.play.toLowerCase()) &&
                index.get(card).includes(needle);
            card.hidden = !visible;
            if (visible) shown++;
        }
        for (const section of grid.querySelectorAll('.app-section')) {
            const n = section.querySelectorAll('[data-catalog-card]:not([hidden])').length;
            section.hidden = n === 0;
            section.querySelector('[data-section-count]').textContent = n;
            if (n && (needle || state !== 'all')) section.open = true;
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
