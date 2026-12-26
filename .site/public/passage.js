// The passage between the portfolio and TrojanAtlas: opening one from the other plays a short movement.
// The browser's own page transitions do the work. Without them, or with less motion asked for, the page simply opens.
(() => {
  const root = document.documentElement;
  const TIME = 1200; // milliseconds
  const mix = (a, b, x) => Math.min(1, Math.max(0, (x - a) / (b - a)));
  const smooth = (x) => x * x * (3 - 2 * x);
  // How far the zoom has gone at time t. passage.css is written from the same curve.
  const travel = (t) => (t < 0.4 ? 0.5 * (t / 0.4) ** 1.7 : 1 - 0.5 * ((1 - t) / 0.6) ** 2.55);
  // The far page fades in inside the icon, once the icon has grown around it. At the ends of the zoom the icon stays clean.
  const appears = (p) => smooth(mix(0.12, 0.32, p));
  const ZOOM = 0.82; // the share of the time that the zoom takes; the rest is the cipher text clearing
  const signs = '0123456789abcdef{}<>/$#_=+*;:';
  const chance = (n) => { const x = Math.sin(n * 127.1 + 11.7) * 43758.5453; return x - Math.floor(x); };

  // Where a link's little screen is, or the middle of the window when it is out of sight.
  const spot = (link) => {
    const r = (link?.querySelector('.door-icon') ?? link)?.getBoundingClientRect();
    const seen = r && r.width && r.top > -4 && r.bottom < innerHeight + 4 && r.left >= 0 && r.right <= innerWidth + 1;
    return seen ? { x: r.left + r.width / 2, y: r.top + r.height / 2, w: Math.min(r.width, 24) } : { x: innerWidth / 2, y: innerHeight / 2, w: 20 };
  };

  const colors = () => {
    const probe = document.createElement('span');
    probe.className = 'passage-colors';
    root.append(probe);
    const s = getComputedStyle(probe);
    const found = { accent: s.color, bg: s.backgroundColor, edge: s.borderTopColor, dim: s.outlineColor };
    probe.remove();
    return found;
  };

  // Signs drawn once, side by side in square boxes, ready to stamp. Setting text anew in every frame would make the movement stutter.
  const strip = (glyphs, px, color) => {
    const sheet = document.createElement('canvas');
    const box = Math.round(px / 0.62);
    sheet.width = box * glyphs.length;
    sheet.height = box;
    const s = sheet.getContext('2d');
    s.font = `600 ${px}px "JetBrains Mono Variable", ui-monospace, monospace`;
    s.textAlign = 'center';
    s.textBaseline = 'middle';
    s.fillStyle = color;
    [...glyphs].forEach((g, i) => s.fillText(g, (i + 0.5) * box, box / 2));
    return (c, i, x, y, size) => c.drawImage(sheet, i * box, 0, box, box, x - size / 2, y - size / 2, size, size);
  };

  // The drawing over the two pages. Each part gets the time from 0 to 1.
  // Screens inside screens, joined by circuit lines, all around the point the zoom goes to.
  const screens = (c, W, H, tint, { dir, k, fx, fy }) => {
    const depth = [0.1, 0.23, 0.36, 0.49, 0.62, 0.75, 0.88, 1];
    const marks = Array.from({ length: 34 }, (_, i) => i / 34 + chance(i) * 0.02);
    const onEdge = (q) => { // a point on the window's edge, q goes once around
      const at = (((q % 1) + 1) % 1) * 2 * (W + H);
      if (at < W) return [at, 0];
      if (at < W + H) return [W, at - W];
      if (at < 2 * W + H) return [2 * W + H - at, H];
      return [0, 2 * (W + H) - at];
    };
    // The circuit lines, worked out once: where each starts, where it bends, and whether it is lit.
    const lines = depth.slice(1).map((_, i) => marks.flatMap((q, m) => (chance(i * 50 + m) < 0.3 ? [] : [{
      from: onEdge(q), to: onEdge(q + (chance(i * 90 + m * 3) - 0.5) * 0.05), hot: chance(i * 7 + m) > 0.72, n: i * 11 + m,
    }])));
    const stamp = strip(signs, 40, tint.accent);
    return (t) => {
      const p = travel(dir === 'in' ? t : 1 - t);
      const shown = smooth(mix(0.05, 0.28, p)) * (1 - smooth(mix(0.9, 1, p)));
      if (!shown) return;
      const size = depth.map((d) => k ** (p - d));
      const px = (x, s) => fx + (x - fx) * s;
      const py = (y, s) => fy + (y - fy) * s;
      c.lineJoin = 'round';
      for (let i = 0; i < depth.length; i++) {
        const s = size[i];
        if (W * s < 5 || s > 3.2) continue;
        const near = (s > 1 ? 1 - mix(1, 3.2, s) : 1) * mix(50, 190, W * s); // the smallest screens would cover the icon
        if (!near) continue;
        c.globalAlpha = shown * near * 0.95;
        c.strokeStyle = tint.accent;
        c.lineWidth = Math.max(1, Math.min(5, 5 * s));
        c.beginPath();
        c.roundRect(px(0, s), py(0, s), W * s, H * s, Math.min(26 * s, 40));
        c.stroke();
        if (i === depth.length - 1) continue;
        // Circuit lines from this screen to the next one, each with one bend and a joint. All of a kind go in one stroke.
        const next = size[i + 1];
        const half = Math.sqrt(s * next);
        const bend = half * 0.93;
        c.lineWidth = Math.max(0.6, Math.min(2.6, 3 * half));
        for (const hot of [false, true]) {
          c.globalAlpha = shown * near * (hot ? 0.9 : 0.55);
          c.strokeStyle = hot ? tint.accent : tint.edge;
          c.beginPath();
          for (const l of lines[i]) {
            if (l.hot !== hot) continue;
            const [ax, ay] = l.from; const [bx, by] = l.to;
            c.moveTo(px(ax, s), py(ay, s));
            c.lineTo(px(ax, half), py(ay, half));
            c.lineTo(px(bx, bend), py(by, bend));
            c.lineTo(px(bx, next), py(by, next));
          }
          c.stroke();
        }
        const beat = Math.floor(t * 14);
        c.fillStyle = tint.accent;
        c.beginPath();
        for (const l of lines[i]) {
          if (!l.hot) continue;
          const x = px(l.from[0], half); const y = py(l.from[1], half);
          // The joints are cipher signs, or dots where a sign would be too small.
          if (half > 0.12) stamp(c, Math.floor(chance(l.n + beat) * signs.length), x, y, Math.min(30, 44 * half) / 0.62);
          else { const r = Math.max(0.8, Math.min(5, 6 * half)); c.moveTo(x + r, y); c.arc(x, y, r, 0, 7); }
        }
        c.fill();
      }
    };
  };
  // The page you go to is cipher text on the way. Its name comes out of the text, and the page clears toward it as it lands.
  const passage = (c, W, H, tint, move) => {
    const { dir, k, fx, fy, fine } = move;
    const tunnel = screens(c, W, H, tint, move);
    const cell = W < 700 ? 20 : 26;
    const name = dir === 'in' ? 'TrojanAtlas' : 'Noureddin Lutfi';
    const wide = Math.min(cell * 2.3, (W * 0.84) / name.length);
    const quiet = strip(signs, 60, tint.dim);
    const lit = strip(signs, 60, tint.accent);
    const letter = strip(name, wide * 1.42 * fine, tint.accent);
    const unknown = strip(signs, wide * 1.42 * fine, tint.dim);
    const across = Math.ceil(W / cell);
    const down = Math.ceil(H / cell);
    const far = Math.hypot(W, H) / 2;
    // When each cell clears: from the edges toward the name.
    const until = new Float32Array(across * down);
    for (let n = 0; n < until.length; n++) {
      const away = Math.hypot(((n % across) + 0.5) * cell - W / 2, (Math.floor(n / across) + 0.5) * cell - H / 2) / far;
      until[n] = 0.6 + (1 - away) * 0.24 + chance(n) * 0.07;
    }
    // Tiles of cipher text that take turns, so a whole page of it is one fill and not thousands of letters.
    // The last one is lit, for the cells about to clear. One is made per frame, before any is needed.
    const tw = 23; const th = 17; const P = Math.max(fine, dir === 'in' ? 1 : 1.5); const unit = Math.round(cell * P);
    const soft = strip(signs, unit * 0.62, tint.dim);
    const bold = strip(signs, unit * 0.62, tint.accent);
    const tiles = [];
    const tile = (turn) => {
      if (tiles[turn]) return tiles[turn];
      const sheet = document.createElement('canvas');
      sheet.width = tw * unit;
      sheet.height = th * unit;
      const s = sheet.getContext('2d');
      for (let n = 0; n < tw * th; n++) {
        const hot = turn === 4 || chance(n + 5) > 0.9;
        s.globalAlpha = turn === 4 ? 1 : hot ? 0.45 : 0.38;
        (hot ? bold : soft)(s, Math.floor(chance(n * 3 + turn * 41) * signs.length), ((n % tw) + 0.5) * unit, (Math.floor(n / tw) + 0.5) * unit, unit);
      }
      tiles[turn] = c.createPattern(sheet, 'repeat');
      return tiles[turn];
    };
    // A page, drawn at some size around the point of the zoom, covered in cipher text that has not cleared yet.
    const cover = (t, size, seen) => {
      const beat = Math.floor(t * 20);
      const left = fx * (1 - size); const top = fy * (1 - size);
      const x0 = Math.max(0, Math.floor(-left / size / cell)); const x1 = Math.min(across, Math.ceil((W - left) / size / cell));
      const y0 = Math.max(0, Math.floor(-top / size / cell)); const y1 = Math.min(down, Math.ceil((H - top) / size / cell));
      c.save();
      c.translate(left, top);
      c.scale((size * cell) / unit, (size * cell) / unit);
      // Runs of cells with the same look become one shape.
      const shape = (test, more = 0) => {
        c.beginPath();
        for (let j = y0; j < y1; j++) for (let i = x0; i < x1; i++) {
          if (!test(until[j * across + i])) continue;
          const start = i;
          while (i + 1 < x1 && test(until[j * across + i + 1])) i++;
          c.rect(start * unit, j * unit, (i - start + 1) * unit + more, unit + more);
        }
      };
      const whole = t < 0.6;
      c.globalAlpha = seen;
      c.fillStyle = tint.bg;
      if (whole) c.fillRect(0, 0, (W * unit) / cell, (H * unit) / cell);
      else { shape((u) => u >= t, 1); c.fill(); }
      if (size > 2.4) { // so close that only some are in sight
        for (let j = y0; j < y1; j++) for (let i = x0; i < x1; i++) {
          const n = j * across + i;
          const hot = chance(n + 5) > 0.9;
          c.globalAlpha = seen * (hot ? 0.45 : 0.38);
          (hot ? lit : quiet)(c, Math.floor(chance(n * 3 + beat) * signs.length), (i + 0.5) * unit, (j + 0.5) * unit, unit);
        }
      } else {
        c.fillStyle = tile(beat % 4);
        if (t < 0.54) c.fillRect(0, 0, (W * unit) / cell, (H * unit) / cell);
        else {
          shape((u) => u >= t + 0.06);
          c.fill();
          c.fillStyle = tile(4); // just before a cell clears it lights up
          for (let b = 0; b < 3; b++) {
            c.globalAlpha = seen * (0.55 + b * 0.2);
            const low = t + 0.06 - (b + 1) * 0.02;
            shape((u) => u >= low && u < low + 0.02);
            c.fill();
          }
        }
      }
      c.restore();
    };
    // The name in the middle, letter by letter.
    const spell = (t, seen) => {
      const there = seen * (1 - smooth(mix(0.88, 0.98, t)));
      if (!there) return;
      const beat = Math.floor(t * 20);
      const long = wide * (name.length + 0.8);
      c.globalAlpha = there;
      c.fillStyle = tint.bg;
      c.beginPath();
      c.roundRect((W - long) / 2, H / 2 - wide * 1.1, long, wide * 2.2, wide * 0.25);
      c.fill();
      const size = (wide * 1.42) / 0.62;
      for (let i = 0; i < name.length; i++) {
        if (name[i] === ' ') continue;
        const x = W / 2 + (i - (name.length - 1) / 2) * wide;
        if (t > 0.42 + (i / name.length) * 0.22) letter(c, i, x, H / 2, size);
        else unknown(c, Math.floor(chance(i * 31 + beat) * signs.length), x, H / 2, size);
      }
    };
    return (t) => {
      if (t >= 1) return;
      if (tiles.length < 5) tile(tiles.length);
      const zoom = Math.min(1, t / ZOOM);
      const p = travel(dir === 'in' ? zoom : 1 - zoom);
      const small = k ** (p - 1);
      const inside = appears(p);
      if (dir === 'in') {
        if (inside) {
          cover(t, small, inside);
          c.save();
          c.translate(fx * (1 - small), fy * (1 - small));
          c.scale(small, small);
          spell(t, inside);
          c.restore();
        }
        tunnel(zoom);
        return;
      }
      // On the way out the portfolio comes in around the screen that TrojanAtlas shrinks into.
      const around = 1 - mix(0.34, 0.62, p);
      const hole = [fx * (1 - small), fy * (1 - small), W * small, H * small];
      if (around) {
        c.save();
        c.beginPath();
        c.rect(0, 0, W, H);
        c.rect(...hole);
        c.clip('evenodd');
        cover(t, k ** p, around);
        c.restore();
        if (inside < 1) {
          c.save();
          c.beginPath();
          c.rect(...hole);
          c.clip();
          cover(t, k ** p, around * (1 - inside));
          c.restore();
        }
      }
      tunnel(zoom);
      spell(t, smooth(mix(0.28, 0.4, t)));
    };
  };
  // The page being left: take its fixed header out of the way, so it moves with the page.
  const leave = (dir) => { root.dataset.passage = dir; };
  const clear = () => {
    delete root.dataset.passage;
    for (const v of ['--k', '--fx', '--fy', '--passage']) root.style.removeProperty(v);
    document.querySelectorAll('.passage').forEach((e) => e.remove());
  };
  // The page being opened: place the zoom, then draw until the movement ends. `at` is the screen it starts from or lands in.
  const arrive = (move, dir, at) => {
    leave(dir);
    const W = innerWidth;
    const H = innerHeight;
    const k = Math.max(20, Math.max(W, H) / (at.w * 0.62));
    const fx = (k * at.x - W / 2) / (k - 1);
    const fy = (k * at.y - H / 2) / (k - 1);
    root.style.setProperty('--k', String(k));
    root.style.setProperty('--fx', `${fx}px`);
    root.style.setProperty('--fy', `${fy}px`);
    root.style.setProperty('--passage', `${TIME}ms`);
    const sheet = document.createElement('canvas');
    sheet.className = 'passage';
    sheet.setAttribute('aria-hidden', 'true');
    const fine = Math.min(devicePixelRatio || 1, 1.5, Math.max(1, Math.sqrt(3.4e6 / (W * H)))); // a very large screen gets no more dots than it can draw in time
    sheet.width = Math.round(W * fine);
    sheet.height = Math.round(H * fine);
    root.append(sheet);
    const c = sheet.getContext('2d');
    c.scale(fine, fine);
    const paint = passage(c, W, H, colors(), { dir, k, fx, fy, fine, ...at });
    let running = true;
    // Nobody has to wait for it: any press, key or scroll ends it.
    const stop = () => move.skipTransition();
    const signals = ['pointerdown', 'keydown', 'wheel', 'touchstart'];
    move.ready.then(() => {
      signals.forEach((s) => addEventListener(s, stop, { passive: true }));
      // The drawing and the two pages run on one clock, the browser's own for this movement.
      const clock = document.getAnimations?.().find((a) => a.effect?.pseudoElement === '::view-transition-new(passage)');
      const start = performance.now();
      const frame = (now) => {
        if (!running) return;
        const t = Math.min(1, Math.max(0, (clock?.currentTime ?? now - start) / TIME));
        c.clearRect(0, 0, W, H);
        paint(t);
        c.globalAlpha = 1;
        if (t < 1) requestAnimationFrame(frame);
      };
      frame(start);
    }).catch(() => {});
    const end = () => { running = false; signals.forEach((s) => removeEventListener(s, stop)); clear(); };
    move.finished.then(end, end);
  };

  // Two sites, one address: tell the two apart by the first folder.
  const isAtlas = (url) => /^\/TrojanAtlas(?:\/|$)/.test(new URL(url, location.href).pathname);
  const doors = () => [...document.querySelectorAll('[data-door]')];
  const read = (name) => { try { return JSON.parse(sessionStorage.getItem(name)); } catch { return null; } };
  const keep = (name, value) => { try { sessionStorage.setItem(name, JSON.stringify(value)); } catch { /* storage is blocked: the page opens without a passage */ } };
  const forget = (name) => { try { sessionStorage.removeItem(name); } catch { /* nothing was kept */ } };

  let pressed = null;
  addEventListener('click', (e) => { pressed = e.target.closest?.('[data-door]') ?? null; }, true);

  // Fetch the other site's page as soon as someone reaches for the door, so the movement starts at once.
  const ready = new Set();
  const reach = (e) => {
    const door = e.target.closest?.('a[data-door]');
    if (!door || ready.has(door.href)) return;
    ready.add(door.href);
    const early = document.createElement('link');
    early.rel = 'prefetch';
    early.href = door.href;
    document.head.append(early);
  };
  for (const s of ['pointerover', 'focusin', 'touchstart']) addEventListener(s, reach, { passive: true });

  addEventListener('pageswap', (e) => {
    const to = e.activation?.entry?.url ?? pressed?.href;
    if (!e.viewTransition || !to || isAtlas(to) === isAtlas(location.href)) return;
    const dir = isAtlas(to) ? 'in' : 'out';
    const link = pressed ?? doors()[0];
    keep('passage', { dir, at: spot(link), linked: Boolean(pressed), when: Date.now() });
    // Remember the place, so the way out leads back to it.
    if (dir === 'in') keep('passage-from', { path: location.pathname, y: scrollY, door: Math.max(0, doors().indexOf(link)) });
    leave(dir);
  });

  const trip = read('passage');
  const fresh = trip && Date.now() - trip.when < 9000 && (trip.dir === 'in') === isAtlas(location.href);
  if (fresh) {
    root.dataset.arriving = trip.dir;
    // Draw nothing until the whole page is there: the zoom needs to know where things are.
    const whole = document.createElement('link');
    whole.rel = 'expect';
    whole.href = '#end';
    whole.setAttribute('blocking', 'render');
    document.head.append(whole);
  }

  addEventListener('pagereveal', (e) => {
    clear();
    pressed = null;
    const now = read('passage');
    forget('passage');
    if (!e.viewTransition || !now || Date.now() - now.when > 9000 || (now.dir === 'in') !== isAtlas(location.href)) { delete root.dataset.arriving; return; }
    let at = now.at;
    if (now.dir === 'out') {
      const from = read('passage-from');
      const same = from?.path === location.pathname;
      if (same && now.linked) scrollTo({ top: from.y, behavior: 'instant' });
      const all = doors();
      at = spot((same && all[from.door]) || all[0]);
    }
    arrive(e.viewTransition, now.dir, at);
    e.viewTransition.finished.finally(() => { delete root.dataset.arriving; });
  });
  addEventListener('pageshow', (e) => { if (e.persisted && !root.dataset.arriving) clear(); });
})();
