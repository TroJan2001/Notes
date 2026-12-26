// Places every note on a map: notes of one area gather around its overview, and linked notes pull on each other.
// The same notes always give the same map.
import { areas, pages } from './vault.mjs';
const chance = (n) => { const x = Math.sin(n * 91.7 + 3.1) * 43758.5453; return x - Math.floor(x); };
const list = pages.filter((n) => areas.some((a) => a.map.area === n.area));
const at = new Map(list.map((n, i) => [n, i]));
const group = list.map((n) => areas.findIndex((a) => a.map.area === n.area));
const links = [];
const seen = new Set();
for (const n of list) for (const to of n.links) {
  const a = at.get(n); const b = at.get(to);
  const key = a < b ? `${a}-${b}` : `${b}-${a}`;
  if (b === undefined || a === b || seen.has(key)) continue;
  seen.add(key); links.push([a, b]);
}
const degree = list.map(() => 0);
links.forEach(([a, b]) => { degree[a]++; degree[b]++; });

// The areas first, on a loose spiral that fills a wide sheet, biggest in the middle.
const order = areas.map((_, i) => i).sort((a, b) => areas[b].count - areas[a].count);
const home = [];
order.forEach((g, i) => { const turn = i * 2.39996; const far = Math.sqrt((i + 0.35) / areas.length); home[g] = [Math.cos(turn) * far * 1.75, Math.sin(turn) * far * 0.82]; });
const spot = list.map((n, i) => {
  const [x, y] = home[group[i]];
  const own = Math.sqrt(areas[group[i]].count) * 0.022;
  return n === areas[group[i]].map ? [x, y] : [x + (chance(i) - 0.5) * own * 2, y + (chance(i + 999) - 0.5) * own * 2];
});
const pinned = list.map((n, i) => n === areas[group[i]].map);
for (let step = 0; step < 260; step++) {
  const heat = 0.012 * (1 - step / 260) + 0.0008;
  const push = spot.map(() => [0, 0]);
  for (let i = 0; i < spot.length; i++) for (let j = i + 1; j < spot.length; j++) {
    const dx = spot[i][0] - spot[j][0]; const dy = spot[i][1] - spot[j][1]; const d2 = dx * dx + dy * dy + 1e-5;
    if (d2 > 0.05) continue;
    const f = 0.00042 / d2;
    push[i][0] += dx * f; push[i][1] += dy * f; push[j][0] -= dx * f; push[j][1] -= dy * f;
  }
  for (const [a, b] of links) {
    const same = group[a] === group[b];
    const f = same ? 0.05 : 0.004;
    const dx = spot[b][0] - spot[a][0]; const dy = spot[b][1] - spot[a][1];
    push[a][0] += dx * f; push[a][1] += dy * f; push[b][0] -= dx * f; push[b][1] -= dy * f;
  }
  spot.forEach((p, i) => {
    if (pinned[i]) return;
    const [hx, hy] = home[group[i]];
    const x = push[i][0] + (hx - p[0]) * 0.06; const y = push[i][1] + (hy - p[1]) * 0.06;
    const len = Math.hypot(x, y) || 1; const go = Math.min(len, heat);
    p[0] += (x / len) * go; p[1] += (y / len) * go;
  });
}
const wide = [Math.min(...spot.map((p) => p[0])), Math.max(...spot.map((p) => p[0]))];
const high = [Math.min(...spot.map((p) => p[1])), Math.max(...spot.map((p) => p[1]))];
const short = (x) => Math.round(x * 1000) / 1000;
export const map = {
  areas: areas.map((a) => a.name),
  notes: list.map((n, i) => ({ x: short((spot[i][0] - wide[0]) / (wide[1] - wide[0])), y: short((spot[i][1] - high[0]) / (high[1] - high[0])), a: group[i], d: degree[i], t: n.title, p: n.path, ...(pinned[i] && { hub: 1 }) })),
  links: links.flat(),
};
