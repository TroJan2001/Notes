// Runs after every build and stops it if something unsafe or broken slipped in. Same checks as the portfolio.
import { readdirSync, readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';

const dist = new URL('../dist/', import.meta.url).pathname;
const base = `${readFileSync(new URL('../astro.config.mjs', import.meta.url), 'utf8').match(/base: '([^']+)'/)[1]}/`;
const files = readdirSync(dist, { recursive: true }).map(String).filter((f) => f.endsWith('.html'));
const problems = [];
const pages = new Map(files.map((f) => [f, readFileSync(join(dist, f), 'utf8')]));
const ids = new Map([...pages].map(([f, html]) => [f, [...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1])]));
let links = 0;
for (const [file, html] of pages) {
  const say = (m) => problems.push(`${file}: ${m}`);
  if (!html.includes('Content-Security-Policy')) say('no Content-Security-Policy');
  if (/<script(?![^>]*\bsrc=)(?! type="application\/ld\+json">)[^>]*>/i.test(html)) say('inline script');
  for (const [, json] of html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)) { try { JSON.parse(json); } catch { say('unreadable data for search engines'); } }
  if (!/<meta name="description" content="[^"]+"/.test(html)) say('no description');
  const picture = html.match(/<meta property="og:image" content="https:\/\/[^/]+([^"]+)"/)?.[1];
  if (!picture?.startsWith(base) || !existsSync(join(dist, picture.slice(base.length)))) say('no picture for shared links');
  if (/<style[\s>]/i.test(html)) say('inline style block');
  if (/<[a-z][^>]*\sstyle=/i.test(html)) say('style attribute');
  if (/<[a-z][^<>]*\son[a-z]+=/i.test(html)) say('inline event handler');
  if (/<[a-z][^>]*(?:src|srcset)="https?:/i.test(html)) say('loads a file from another site');
  for (const [tag] of html.matchAll(/<a [^>]*target="_blank"[^>]*>/g)) if (!tag.includes('noopener')) say(`link without noopener: ${tag}`);
  const mine = ids.get(file);
  if (new Set(mine).size !== mine.length) say(`id used twice: ${mine.filter((x, i) => mine.indexOf(x) !== i).join(', ')}`);
  for (const [, raw] of html.matchAll(/<a [^>]*?href="([^"]+)"/g)) {
    links++;
    const href = raw.replace(/&#x26;|&amp;/g, '&');
    if (href.startsWith('#')) { if (!mine.includes(href.slice(1))) say(`broken link ${href}`); continue; }
    if (!href.startsWith('/')) { if (!/^https?:\/\//.test(href)) say(`odd link: ${href}`); continue; }
    if (!href.startsWith(base)) { say(`leaves the site's folder: ${href}`); continue; }
    const [path, hash] = href.slice(base.length).split('#');
    const target = path === '' || path.endsWith('/') ? `${path}index.html` : path;
    if (!existsSync(join(dist, target))) say(`broken link ${href}`);
    else if (hash && !ids.get(target)?.includes(hash)) say(`broken link ${href}`);
  }
}
if (problems.length) {
  console.error(`check-dist: ${problems.length} problem(s)\n  ${problems.slice(0, 60).join('\n  ')}`);
  process.exit(1);
}
console.log(`check-dist: ${files.length} pages, ${links} links, no problems`);
