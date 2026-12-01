// Heisenberg landing page effects. Plain JS, no dependencies.
//  1. Dot-matrix field behind the hero (field.js, shared with every dashboard page header).
//  2. Spotlight that follows the pointer inside each feature cell (CSS variables, no layout work).
//  3. Reveal on scroll with IntersectionObserver (no scroll listeners).
// Everything is still for people who prefer reduced motion, and the field pauses when it is off screen.
(function () {
  const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  // ---------- 1. dot-matrix field (shared with the dashboard headers: field.js) ----------
  if (window.HeisenbergField) window.HeisenbergField.mount(document.getElementById('field'));

  // ---------- 2. spotlight in feature cells ----------
  document.querySelectorAll('.cell').forEach((cell) => {
    cell.addEventListener('pointermove', (e) => {
      const box = cell.getBoundingClientRect();
      cell.style.setProperty('--mx', (e.clientX - box.left) + 'px');
      cell.style.setProperty('--my', (e.clientY - box.top) + 'px');
    });
  });

  // ---------- 3. reveal on scroll ----------
  const items = document.querySelectorAll('.reveal');
  if (reduce || !('IntersectionObserver' in window)) {
    items.forEach((el) => el.classList.add('in'));
  } else {
    const io = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        if (!entry.isIntersecting) return;
        const el = entry.target;
        const siblings = Array.from(el.parentElement.children).filter((n) => n.classList.contains('reveal'));
        el.style.transitionDelay = Math.min(siblings.indexOf(el), 6) * 60 + 'ms';   // gentle stagger within a group
        el.classList.add('in');
        io.unobserve(el);
      });
    }, { threshold: 0.15, rootMargin: '0px 0px -40px 0px' });
    items.forEach((el) => io.observe(el));
  }
})();
