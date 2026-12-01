// Dot-matrix field shared by the landing hero and every dashboard page header.
// Characters on a grid, dense where the "blobs" are, empty where `clear` keeps room for text, drifting slowly.
// The word REDACTED is woven into the denser rows. It pauses off screen and when the tab is hidden, and draws a
// single still frame for people who prefer reduced motion.
window.HeisenbergField = (function () {
  const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const RAMP = ' .:-=+*#';
  const smooth = (a, b, x) => { const t = Math.min(1, Math.max(0, (x - a) / (b - a))); return t * t * (3 - 2 * t); };

  function mount(canvas, options) {
    if (!canvas || !canvas.getContext) return;
    const o = Object.assign({
      cellW: 9, cellH: 14, font: 11, word: 'REDACTED ', alpha: 0.42, floor: 0.08,
      blobs: [[1.02, -0.05, 0.09, 0.22], [-0.02, 1.0, 0.07, 0.16]],   // [x, y, spreadX, spreadY] in 0..1 units
      clear: [0.5, 0.47, 1.25, 1.6, 0.18, 0.55],                        // [x, y, scaleX, scaleY, from, to] or null
      fps: 22,
    }, options || {});
    const ctx = canvas.getContext('2d');
    let cols = 0, rows = 0, dpr = 1, running = false, visible = true, last = 0, frame = 0;

    function value(u, v, t) {
      let blob = 0;
      for (const [x, y, sx, sy] of o.blobs) blob += Math.exp(-(((u - x) ** 2) / sx + ((v - y) ** 2) / sy));
      const c = o.clear;
      const clear = c ? smooth(c[4], c[5], Math.hypot((u - c[0]) * c[2], (v - c[1]) * c[3])) : 1;
      const wave = 0.55 + 0.45 * Math.sin(u * 13 + t * 0.55 + Math.sin(v * 7 - t * 0.35) * 1.6) * Math.cos(v * 9 + t * 0.25);
      return Math.min(1, blob * 1.15) * clear * wave;
    }

    function draw(t) {
      const w = canvas.width / dpr, h = canvas.height / dpr;
      ctx.clearRect(0, 0, w, h);
      for (let r = 0; r < rows; r++) {
        const v = r / rows;
        for (let col = 0; col < cols; col++) {
          const val = value(col / cols, v, t);
          if (val < 0.06) continue;
          const ch = (val > 0.5 && r % 3 === 0) ? o.word[(col + r * 2) % o.word.length]
            : RAMP[Math.min(RAMP.length - 1, Math.floor(val * RAMP.length))];
          if (ch === ' ') continue;
          ctx.fillStyle = 'rgba(244, 244, 245, ' + (o.floor + val * o.alpha).toFixed(3) + ')';
          ctx.fillText(ch, col * o.cellW, r * o.cellH);
        }
      }
    }

    function resize() {
      const box = canvas.getBoundingClientRect();
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.max(1, Math.round(box.width * dpr));
      canvas.height = Math.max(1, Math.round(box.height * dpr));
      cols = Math.ceil(box.width / o.cellW);
      rows = Math.ceil(box.height / o.cellH);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.font = o.font + 'px "Geist Mono", "Cascadia Mono", ui-monospace, Consolas, monospace';
      ctx.textBaseline = 'top';
      draw(last / 1000);
    }

    function loop(now) {
      if (!running) return;
      frame = requestAnimationFrame(loop);
      if (now - last < 1000 / o.fps) return;
      last = now;
      draw(now / 1000);
    }

    function setRunning(on) {
      if (reduce) return;
      if (on && !running) { running = true; frame = requestAnimationFrame(loop); }
      if (!on && running) { running = false; cancelAnimationFrame(frame); }
    }

    new ResizeObserver(resize).observe(canvas);
    new IntersectionObserver((entries) => { visible = entries[0].isIntersecting; setRunning(visible && !document.hidden); })
      .observe(canvas);
    document.addEventListener('visibilitychange', () => setRunning(visible && !document.hidden));
    resize();
    if (reduce) draw(0); else setRunning(true);
  }

  return { mount };
})();
