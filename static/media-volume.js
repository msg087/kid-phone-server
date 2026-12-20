document.querySelectorAll('#volume input[type=range]').forEach(slider => {
    slider.addEventListener('input', () => {
        slider.closest('label').querySelector('output').value = slider.value;
    });
});
