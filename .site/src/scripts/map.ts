// The map on the front page: every note is a star, every line a link between two notes.
// It moves only while it is on screen. Pointing at a star names it, pressing it opens the note.
interface Star { x: number; y: number; a: number; d: number; t: string; p: string; hub?: 1; px: number; py: number; near: number[] }
interface Sky { areas: string[]; notes: Star[]; links: number[] }

export function starMap(base: string, address: (path: string) => string, calm: boolean) {
  const frameBox = document.querySelector<HTMLElement>('[data-map]');
  if (!frameBox || frameBox.dataset.ready) return;
  frameBox.dataset.ready = 'yes';
  const sheet = frameBox.querySelector('canvas')!;
  const name = frameBox.querySelector<HTMLElement>('.map-name')!;
  const idle = name.textContent;
  const c = sheet.getContext('2d')!;
  let sky: Sky | undefined;
  let W = 0; let H = 0;
  let tint = { lit: '', quiet: '', dim: '', bg: '' };
  let chosen = -1;
  let seen = false; let looping = false; let born = 0;
  let mouse: { x: number; y: number } | null = null;
  let lean = { x: 0, y: 0 };

  const colors = () => {
    const probe = document.createElement('span');
    probe.className = 'passage-colors';
    document.documentElement.append(probe);
    const s = getComputedStyle(probe);
    tint = { lit: s.color, quiet: s.borderTopColor, dim: s.outlineColor, bg: s.backgroundColor };
    probe.remove();
  };
  const fit = () => {
    const fine = Math.min(devicePixelRatio || 1, 2);
    W = frameBox.clientWidth; H = frameBox.clientHeight;
    sheet.width = W * fine; sheet.height = H * fine;
    c.setTransform(fine, 0, 0, fine, 0, 0);
  };
  const draw = (now: number) => {
    if (!sky) return;
    const age = calm ? 1 : Math.min(1, (now - born) / 1800);
    const open = 1 - (1 - age) ** 4;
    const edge = W < 600 ? 22 : 46;
    const goal = mouse && !calm ? { x: (mouse.x / W - 0.5) * -16, y: (mouse.y / H - 0.5) * -10 } : { x: 0, y: 0 };
    lean.x += (goal.x - lean.x) * 0.06; lean.y += (goal.y - lean.y) * 0.06;
    sky.notes.forEach((s, i) => {
      const drift = calm ? 0 : 1;
      const x = edge + s.x * (W - edge * 2) + Math.sin(now / 2600 + i * 1.7) * 2.4 * drift;
      const y = edge + s.y * (H - edge * 2 - 14) + Math.cos(now / 3100 + i * 2.3) * 2.4 * drift;
      const deep = s.hub ? 1.25 : 0.7 + (i % 5) * 0.12;
      s.px = W / 2 + (x - W / 2) * open + lean.x * deep;
      s.py = H / 2 + (y - H / 2) * open + lean.y * deep;
    });
    const star = chosen >= 0 ? sky.notes[chosen] : undefined;
    const kin = star && new Set([chosen, ...star.near]);
    c.clearRect(0, 0, W, H);
    c.lineWidth = 1;
    for (let i = 0; i < sky.links.length; i += 2) {
      const a = sky.notes[sky.links[i]]; const b = sky.notes[sky.links[i + 1]];
      const mine = star && (a === star || b === star);
      if (mine) continue;
      c.globalAlpha = open * (a.a === b.a ? 0.55 : 0.2) * (star ? 0.45 : 1);
      c.strokeStyle = tint.quiet;
      c.beginPath(); c.moveTo(a.px, a.py); c.lineTo(b.px, b.py); c.stroke();
    }
    if (star) for (const i of star.near) {
      c.globalAlpha = 0.9; c.strokeStyle = tint.lit; c.lineWidth = 1.3;
      c.beginPath(); c.moveTo(star.px, star.py); c.lineTo(sky.notes[i].px, sky.notes[i].py); c.stroke();
    }
    sky.notes.forEach((s, i) => {
      const bright = !star || kin!.has(i);
      const blink = calm || s.hub ? 1 : 0.75 + 0.25 * Math.sin(now / 900 + i * 2.1);
      c.globalAlpha = open * (bright ? 1 : 0.35) * blink;
      c.fillStyle = s.hub || (star && bright) ? tint.lit : tint.dim;
      c.beginPath(); c.arc(s.px, s.py, s === star ? 6 : s.hub ? 4.5 : 1.5 + Math.min(1.6, s.d * 0.12), 0, 7); c.fill();
      if (s === star) { c.globalAlpha = 0.35; c.strokeStyle = tint.lit; c.beginPath(); c.arc(s.px, s.py, 12, 0, 7); c.stroke(); }
    });
    // Names of the areas, on a screen with room for them.
    if (W >= 700) {
      c.font = '500 11.5px "JetBrains Mono Variable", ui-monospace, monospace';
      c.textAlign = 'center'; c.lineJoin = 'round';
      for (const s of sky.notes) if (s.hub) {
        const on = !star || star.a === s.a;
        const half = c.measureText(s.t).width / 2;
        const x = Math.max(half + 8, Math.min(W - half - 8, s.px));
        c.globalAlpha = open * (on ? 1 : 0.35);
        c.strokeStyle = tint.bg; c.lineWidth = 4; c.strokeText(s.t, x, s.py - 11);
        c.fillStyle = tint.dim; c.fillText(s.t, x, s.py - 11);
      }
    }
    c.globalAlpha = 1;
  };
  // While the way between the two sites plays, the map holds still: it would redraw the whole moving page.
  let held = 0;
  const loop = (now: number) => {
    const { passage, arriving } = document.documentElement.dataset;
    if (passage || arriving) { held ||= now; requestAnimationFrame(loop); return; }
    if (held) { if (now - born < 1800 + now - held) born += now - Math.max(held, born); held = 0; }
    draw(now);
    if (seen && !calm) requestAnimationFrame(loop); else looping = false;
  };
  const wake = () => { if (!sky) return; if (calm) { draw(0); return; } if (!looping && seen) { looping = true; requestAnimationFrame(loop); } };
  const nearest = (reach: number) => {
    if (!sky || !mouse) return -1;
    let best = -1; let least = reach * reach;
    sky.notes.forEach((s, i) => { const d = (s.px - mouse!.x) ** 2 + (s.py - mouse!.y) ** 2; if (d < least) { least = d; best = i; } });
    return best;
  };
  const choose = (i: number) => {
    if (i === chosen) return;
    chosen = i;
    sheet.classList.toggle('over', i >= 0);
    if (i < 0) name.textContent = idle;
    else {
      const s = sky!.notes[i];
      const b = document.createElement('b');
      b.textContent = s.t;
      name.replaceChildren(b, ` · ${sky!.areas[s.a]} · linked to ${s.near.length} ${s.near.length === 1 ? 'note' : 'notes'}`);
    }
    wake();
  };
  const here = (e: PointerEvent) => { const r = sheet.getBoundingClientRect(); mouse = { x: e.clientX - r.left, y: e.clientY - r.top }; };
  sheet.addEventListener('pointermove', (e) => { if (e.pointerType !== 'mouse') return; here(e); choose(nearest(26)); });
  sheet.addEventListener('pointerleave', (e) => { if (e.pointerType === 'mouse') { mouse = null; choose(-1); } });
  sheet.addEventListener('click', (e) => {
    here(e as PointerEvent);
    const i = nearest(34);
    // A finger names the star first and opens it with a second tap. A mouse has named it already.
    const again = i >= 0 && i === chosen;
    if ((e as PointerEvent).pointerType !== 'mouse') mouse = null;
    if (!again) { choose(i); return; }
    const a = document.createElement('a');
    a.href = address(sky!.notes[i].p);
    a.click();
  });
  const watch = new IntersectionObserver(([x]) => {
    seen = x.isIntersecting;
    if (!seen) return;
    if (!sky && !born) {
      born = -1;
      fetch(`${base}map.json`).then((r) => { if (!r.ok) throw new Error(String(r.status)); return r.json(); }).then((s: Sky) => {
        s.notes.forEach((n) => { n.near = []; });
        for (let i = 0; i < s.links.length; i += 2) { s.notes[s.links[i]].near.push(s.links[i + 1]); s.notes[s.links[i + 1]].near.push(s.links[i]); }
        sky = s; born = performance.now(); wake();
      }).catch(() => { frameBox.closest<HTMLElement>('.map-block')!.hidden = true; });
    }
    wake();
  }, { rootMargin: '0px 0px -12% 0px' });
  colors(); fit();
  watch.observe(frameBox);
  new ResizeObserver(() => { fit(); if (sky) draw(performance.now()); wake(); }).observe(frameBox);
  new MutationObserver(() => { colors(); wake(); }).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => { colors(); wake(); });
}
