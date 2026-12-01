// Dashboard effects, matching the landing page: the dot-matrix field behind each page header (field.js) and the
// pointer spotlight on section cells. No scroll listeners; still for people who prefer reduced motion.
(function () {
  const head = document.querySelector('main > .page-head');
  if (head && window.HeisenbergField) {
    const canvas = document.createElement('canvas');
    canvas.className = 'head-field';
    canvas.setAttribute('aria-hidden', 'true');
    head.prepend(canvas);
    // Dense along the right edge, empty on the left where the title sits.
    window.HeisenbergField.mount(canvas, {
      blobs: [[1.04, 0.05, 0.10, 0.55], [0.78, 1.15, 0.06, 0.2]],
      clear: [0.0, 0.5, 0.9, 1.0, 0.25, 0.75],
      alpha: 0.34, floor: 0.06,
    });
  }
  document.querySelectorAll('main > .grid > *, main > .split > .panel, main > .split > form.panel, main > .split > .stack > .panel')
    .forEach((cell) => {
      cell.classList.add('spot');
      cell.addEventListener('pointermove', (e) => {
        const box = cell.getBoundingClientRect();
        cell.style.setProperty('--mx', (e.clientX - box.left) + 'px');
        cell.style.setProperty('--my', (e.clientY - box.top) + 'px');
      });
    });
})();
