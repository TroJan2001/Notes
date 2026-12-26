// Draws the picture that LinkedIn, Slack, Discord and others show under a shared link.
// Everything comes from the note itself: its title, its area and its first figure. Nothing to edit by hand.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { Resvg } from '@resvg/resvg-js';

export const size = { width: 1200, height: 630 };
const fonts = join(process.cwd(), 'src/fonts');
const font = {
  loadSystemFonts: false, defaultFontFamily: 'Inter',
  fontFiles: ['SpaceGrotesk-SemiBold', 'JetBrainsMono-Medium', 'Inter-Regular', 'Inter-SemiBold'].map((f) => join(fonts, `${f}.ttf`)),
};
// The dark colors of src/styles/site.css.
const color = { bg: '#0b0e11', panel: '#12171d', code: '#0f1419', line: '#232b35', edge: '#3a4553', text: '#e6eaf0', muted: '#b4bdc9', dim: '#9aa4b2', accent: '#ffb454', bad: '#ff7a7a', info: '#5cc8ff', good: '#7ce3a1' };
const xml = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

const text = (s, x, y, px, family, fill, weight = 600) => `<text x="${x}" y="${y}" font-family="${family}" font-size="${px}" font-weight="${weight}" fill="${fill}" xml:space="preserve">${xml(s)}</text>`;
const widths = new Map();
const widthOf = (s, px, family, weight) => {
  const key = `${family}${weight}${s}`;
  if (!widths.has(key)) {
    // Measured between two marks, because an empty end of a line has no box of its own.
    const box = new Resvg(`<svg xmlns="http://www.w3.org/2000/svg" width="4000" height="200">${text(`|${s}|`, 0, 100, 100, family, '#fff', weight)}</svg>`, { font }).getBBox();
    widths.set(key, (box?.width ?? 0) / 100);
  }
  return widths.get(key) * px;
};
const wrap = (s, width, px, family, weight = 600) => {
  const lines = [''];
  for (const word of s.split(' ')) {
    const next = lines.at(-1) ? `${lines.at(-1)} ${word}` : word;
    if (lines.at(-1) && widthOf(next, px, family, weight) > width) lines.push(word); else lines[lines.length - 1] = next;
  }
  return lines;
};
// The biggest size at which the words fit.
const fit = (s, width, sizes, most, family) => {
  for (const px of sizes) {
    const lines = wrap(s, width, px, family);
    if (lines.length <= most && lines.every((l) => widthOf(l, px, family, 600) <= width)) return { px, lines };
  }
  const px = sizes.at(-1);
  return { px, lines: wrap(s, width, px, family).slice(0, most) };
};
const block = ({ px, lines }, x, y, family, fill, weight, gap = 1.12) => lines.map((l, i) => text(l, x, y + i * px * gap, px, family, fill, weight)).join('');

// A figure as a still picture: the last frame, in the dark colors.
function still(file) {
  const svg = readFileSync(file, 'utf8');
  const [, w, h] = svg.match(/viewBox="0 0 ([\d.]+) ([\d.]+)"/).map(Number);
  const inside = svg.replace(/^[\s\S]*?<svg[^>]*>/, '').replace(/<\/svg>\s*$/, '')
    .replace(/<(style|title|desc)\b[\s\S]*?<\/\1>/g, '')
    .replace(/var\(--(\w+)\)/g, (_, name) => { if (!color[name]) throw new Error(`unknown color ${name}`); return color[name]; });
  const style = `<style>.still text{font-family:Inter;fill:${color.text}}.still .m{font-family:"JetBrains Mono"}.still .h{font-family:"Space Grotesk";font-weight:600}</style>`;
  return { w, h, svg: style + inside };
}

export function card({ label, title, about, foot, figure }) {
  let picture = null;
  try { picture = figure ? still(figure) : null; } catch (e) { console.warn(`card: ${title}: ${e.message}. Drawn without the figure.`); }
  const wide = picture ? 430 : 1040;
  const name = fit(title, wide, picture ? [64, 58, 52, 46, 40, 36] : [92, 80, 70, 60, 52], picture ? 4 : 3, 'Space Grotesk');
  const words = picture || !about ? null : { px: 30, lines: wrap(about, 1000, 30, 'Inter', 400) };
  if (words && words.lines.length > 3) { words.lines = words.lines.slice(0, 3); words.lines[2] = `${words.lines[2].replace(/\W+$/, '')}…`; }
  const high = name.lines.length * name.px * 1.12 + (words ? 30 + words.lines.length * 42 : 0);
  const top = Math.max(150, 320 - high / 2);
  const tag = fit(label.toUpperCase(), wide, [22, 20, 18, 16], 2, 'JetBrains Mono');
  let art = '';
  if (picture) {
    const box = { x: 560, y: 60, w: 580, h: 510 };
    const pad = 20;
    const scale = Math.min((box.w - pad * 2) / picture.w, 1.25);
    const full = picture.h * scale <= box.h - pad * 2;
    const y = box.y + (full ? (box.h - picture.h * scale) / 2 : pad);
    const x = box.x + (box.w - picture.w * scale) / 2;
    art = `<defs><clipPath id="card-clip"><rect x="${box.x}" y="${box.y}" width="${box.w}" height="${box.h}" rx="14"/></clipPath>
      <linearGradient id="card-fade" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${color.code}" stop-opacity="0"/><stop offset="1" stop-color="${color.code}"/></linearGradient></defs>
      <rect x="${box.x}" y="${box.y}" width="${box.w}" height="${box.h}" rx="14" fill="${color.code}"/>
      <g clip-path="url(#card-clip)"><g class="still" transform="translate(${x} ${y}) scale(${scale})">${picture.svg}</g>${full ? '' : `<rect x="${box.x}" y="${box.y + box.h - 110}" width="${box.w}" height="110" fill="url(#card-fade)"/>`}</g>
      <rect x="${box.x}" y="${box.y}" width="${box.w}" height="${box.h}" rx="14" fill="none" stroke="${color.edge}"/>`;
  }
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="${size.width}" height="${size.height}" viewBox="0 0 ${size.width} ${size.height}">
    <rect width="100%" height="100%" fill="${color.bg}"/><rect width="8" height="100%" fill="${color.accent}"/>
    ${art}
    ${block(tag, 72, 92, 'JetBrains Mono', color.accent, 500, 1.4)}
    ${block(name, 72, top + name.px * 0.85, 'Space Grotesk', color.text)}
    ${words ? block(words, 72, top + name.lines.length * name.px * 1.12 + 46, 'Inter', color.muted, 400, 1.4) : ''}
    ${text(foot, 72, 560, 22, 'JetBrains Mono', color.dim, 500)}
  </svg>`;
  return new Resvg(svg, { font }).render().asPng();
}
