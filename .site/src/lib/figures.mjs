// Turns a figure file (animated SVG) into markup that sits inside the page.
// Inside the page it uses the site's fonts and follows the theme switch. The animation goes into a style file,
// and style attributes become classes, so the strict CSP still holds.
import { readFileSync } from 'node:fs';
import { basename } from 'node:path';

const cache = new Map();
const className = (style) => style.split(';').filter(Boolean).map((d) => {
  const m = d.match(/^(fill|stroke):(?:var\(--(\w+)\)|(none))$/);
  if (!m) throw new Error(`Unknown style in a figure: ${style}`);
  return `${m[1] === 'fill' ? 'f' : 's'}-${m[2] ?? m[3]}`;
}).join(' ');

export function figure(file) {
  if (cache.has(file)) return cache.get(file);
  const id = `fig-${basename(file, '.svg')}`;
  let svg = readFileSync(file, 'utf8');
  const style = svg.match(/<style>([\s\S]*?)<\/style>/)[1];
  svg = svg.replace(/<style>[\s\S]*?<\/style>\s*/, '');

  // Animation: give classes and keyframes the figure's own name, so several figures can share a page.
  const start = style.indexOf('@media (prefers-reduced-motion:no-preference){');
  let css = '';
  if (start >= 0) {
    css = style.slice(start).trim()
      .replace(/@keyframes (\w+)/g, `@keyframes ${id}-$1`)
      .replace(/animation:(\w+)/g, `animation:${id}-$1`)
      .replace(/(^|[{}])(\.[\w.\s-]+)\{/g, (_, a, sel) => `${a}#${id} ${sel}{`);
  }

  svg = svg.replace(/<(\w+)([^>]*)>/g, (tag, name, attrs) => {
    const s = attrs.match(/ style="([^"]*)"/);
    if (!s) return tag;
    const c = attrs.match(/ class="([^"]*)"/);
    attrs = attrs.replace(s[0], '').replace(c?.[0] ?? '', '');
    const end = attrs.endsWith('/') ? '/' : '';
    return `<${name} class="${[c?.[1], className(s[1])].filter(Boolean).join(' ')}"${end ? attrs.slice(0, -1) : attrs}${end}>`;
  });
  const [, w, h] = svg.match(/viewBox="0 0 (\d+(?:\.\d+)?) (\d+(?:\.\d+)?)"/);
  svg = svg
    .replace(/ width="[\d.]+" height="[\d.]+" role=/, ' role=')
    .replace('id="t"', `id="${id}-t"`).replace('id="d"', `id="${id}-d"`)
    .replace('aria-labelledby="t d"', `aria-labelledby="${id}-t ${id}-d"`)
    .replace('<svg ', `<svg id="${id}" `)
    // A <title> inside the page shows as a tooltip on every hover. Keep the words for screen readers only.
    .replace(/<title id="([^"]+)">([\s\S]*?)<\/title>/, '<desc id="$1">$2</desc>')
    .replace(/\n/g, '');
  const out = { id, file, svg, css, wide: Number(w), high: Number(h) };
  cache.set(file, out);
  return out;
}
