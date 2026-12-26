// Reads the notes and turns them into pages. The notes themselves are never changed.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, dirname, join, resolve, extname } from 'node:path';
import { unified } from 'unified';
import remarkParse from 'remark-parse';
import remarkGfm from 'remark-gfm';
import remarkFrontmatter from 'remark-frontmatter';
import remarkRehype from 'remark-rehype';
import rehypeStringify from 'rehype-stringify';
import { visit, SKIP } from 'unist-util-visit';
import { toString } from 'mdast-util-to-string';
import { parse as yaml } from 'yaml';
import { highlight } from './highlight.mjs';
import { figure } from './figures.mjs';
import { describe } from './describe.mjs';

export const root = resolve(process.env.NOTES_DIR ?? '..');
const base = import.meta.env?.BASE_URL?.replace(/\/?$/, '/') ?? '/TrojanAtlas/';
const skip = new Set(['Readme.md', 'README.md']);
const say = (m) => problems.push(m);
export const problems = [];

export const slug = (s) => s.toLowerCase().normalize('NFKD').replace(/\+/g, ' plus ').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'section';
const plain = (s) => s.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, '');
const parser = unified().use(remarkParse).use(remarkGfm).use(remarkFrontmatter);

// 1. Read every note.
const files = readdirSync(root, { recursive: true }).map(String)
  .filter((f) => f.endsWith('.md') && !f.startsWith('.') && !skip.has(f)).sort((a, b) => a.localeCompare(b, 'en'));
export const notes = files.map((file) => {
  const source = readFileSync(join(root, file), 'utf8');
  const tree = parser.parse(source);
  const front = tree.children[0]?.type === 'yaml' ? yaml(tree.children.shift().value) ?? {} : {};
  const name = basename(file, '.md');
  const folders = dirname(file) === '.' ? [] : dirname(file).split('/');
  const isMap = / MOC$/.test(name);
  const path = name === 'Home' && !folders.length ? '' : [...folders, ...(isMap ? [] : [name])].map(slug).join('/') + '/';

  // The first heading is the title when it is the only one of its size, or repeats the note's name.
  const tops = tree.children.filter((n) => n.type === 'heading' && n.depth === 1);
  let title = String(front.title ?? (isMap ? name.replace(/ MOC$/, '') : name));
  if (tops[0] && tree.children[0] === tops[0]) {
    const text = toString(tops[0]);
    if (tops.length === 1 || [title, name].some((t) => plain(t) === plain(text))) { title = text; tree.children.shift(); }
  }
  return { file, name, folders, area: folders[0] ?? '', isMap, path, url: base + path, title, front, tree, links: new Set(), from: new Set() };
});
const seen = new Map();
for (const n of notes) { if (seen.has(n.path)) throw new Error(`Two notes share an address: ${n.file} and ${seen.get(n.path)}`); seen.set(n.path, n.file); }
const byName = new Map(notes.map((n) => [n.name.toLowerCase(), n]));
export const home = notes.find((n) => n.path === '');

// 2. Headings: sections start at level 2, like the write-ups, and every heading gets an address.
for (const n of notes) {
  const heads = [];
  visit(n.tree, 'heading', (h) => { heads.push(h); });
  const top = Math.min(...heads.map((h) => h.depth), 6);
  const used = new Map();
  n.headings = heads.map((h) => {
    h.depth = Math.min(6, h.depth + 2 - top);
    const text = toString(h).replace(/\[\[(?:[^\]|]*\|)?([^\]]*)\]\]/g, '$1');
    let id = slug(text);
    const k = used.get(id) ?? 0; used.set(id, k + 1); if (k) id += `-${k + 1}`;
    h.data = { hProperties: { id } };
    return { depth: h.depth, text, id };
  });
}
// Read now, while the note still holds only its own words.
for (const n of notes) n.description = describe(n);
const findHeading = (n, wanted) => {
  const last = wanted.split('#').at(-1);
  return n.headings.find((h) => plain(h.text) === plain(last) || h.id === slug(last));
};

// 3. Lists that Obsidian builds with the Dataview plugin.
const tail = (n) => (n.front.type ? n.front.type : '');
function dataview(query) {
  const areas = [...(query.match(/^FROM (.*)$/m)?.[1] ?? '').matchAll(/"([^"]*)"/g)].map((m) => m[1]).filter(Boolean);
  const type = query.match(/type = "([^"]+)"/)?.[1];
  return notes.filter((n) => !n.isMap && n.front.type && (!areas.length || areas.some((a) => n.file.startsWith(a + '/'))) && (!type || n.front.type === type));
}
const listOf = (list) => ({
  type: 'html', value: `<div class="table index">${list.map((n) => `<a class="row" href="${n.url}"><span class="target">${escape(n.title)}</span><span class="kind">${escape(tail(n))}</span></a>`).join('')}</div>`,
});
export const escape = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

// 4. Links, figures, callouts and code.
const local = /^(https?:\/\/)([^/:]*[^a-z.0-9-][^/:]*|[^/:.]*|[\d.]+|(.*\.)?(target|victim|attacker|evil|bank|site|example)\.\w+|.*\.(thm|htb|local|internal|example|test|lab|corp))([:/?#]|$)/i;
export const used = { figures: new Set(), images: new Map() };
for (const n of notes) {
  n.figures = [];
  // Raw HTML in a note is shown as text. Notes are full of payloads, and none of them may run.
  visit(n.tree, 'html', (h) => { h.type = 'text'; });

  visit(n.tree, 'text', (t, i, parent) => {
    if (!t.value.includes('[[') || !parent) return;
    const out = [];
    let at = 0;
    for (const m of t.value.matchAll(/(!?)\[\[([^\]|#\\]*)(#[^\]|\\]*)?(?:\\?\|([^\]]*))?\]\]/g)) {
      const [all, bang, target, hash, alias] = m;
      out.push({ type: 'text', value: t.value.slice(at, m.index) });
      at = m.index + all.length;
      if (bang && /\.(png|jpe?g|gif|webp|svg)$/i.test(target)) { out.push({ type: 'image', url: `vault:${target}`, alt: '' }); continue; }
      const to = target.trim() ? byName.get(target.trim().split('/').at(-1).toLowerCase()) : n;
      const text = alias ?? [target, ...(hash ? hash.slice(1).split('#') : [])].filter(Boolean).join(' > ');
      if (!to) { say(`${n.file}: no note called "${target}"`); out.push({ type: 'text', value: text }); continue; }
      const head = hash ? findHeading(to, hash.slice(1)) : null;
      if (hash && !head) say(`${n.file}: no heading "${hash}" in ${to.file}`);
      if (to !== n) { n.links.add(to); if (!n.isMap && n !== home) to.from.add(n); }
      out.push({ type: 'link', url: (to === n ? '' : to.url) + (head ? `#${head.id}` : ''), children: [{ type: 'text', value: text }], data: { hProperties: { className: ['note-link'] } } });
    }
    if (!at) return;
    out.push({ type: 'text', value: t.value.slice(at) });
    parent.children.splice(i, 1, ...out.filter((x) => x.type !== 'text' || x.value));
    return [SKIP, i + out.length];
  });

  visit(n.tree, 'link', (l, i, parent) => {
    if (l.data) return;
    if (l.url.startsWith('#')) { const h = findHeading(n, l.url.slice(1)); if (h) l.url = `#${h.id}`; else say(`${n.file}: broken ${l.url}`); return; }
    // Addresses from examples and lab machines are not links to real sites.
    if (!/^https?:/.test(l.url) || local.test(l.url) || l.url.length > 400) { parent.children.splice(i, 1, ...l.children); return [SKIP, i]; }
    l.data = { hProperties: { target: '_blank', rel: 'noopener noreferrer' } };
  });

  visit(n.tree, 'image', (img, i, parent) => {
    const url = decodeURIComponent(img.url);
    const file = url.startsWith('vault:') ? join(root, 'Attachments', url.slice(6)) : resolve(root, dirname(n.file), url);
    let html;
    if (extname(file) === '.svg') {
      const f = figure(file);
      if (!n.figures.includes(f)) n.figures.push(f);
      used.figures.add(f.id);
      html = `<figure class="fig" data-fig><div class="fig-box">${f.svg}</div><button type="button" class="replay js-only fig-open" data-enlarge>Enlarge</button></figure>`;
    } else {
      statSync(file);
      const id = `${slug(basename(file, extname(file)))}${extname(file)}`;
      used.images.set(id, file);
      html = `<figure class="figure shot"><img src="${base}images/${id}" alt="${escape(img.alt ?? '')}" loading="lazy" /></figure>`;
    }
    parent.children[i] = { type: 'html', value: html, block: true };
  });
  // A picture alone in a paragraph stands on its own. One with text around it splits the paragraph.
  visit(n.tree, 'paragraph', (p, i, parent) => {
    if (!p.children.some((c) => c.block)) return;
    const out = [];
    for (const c of p.children) {
      if (c.block) out.push(c);
      else if (out.at(-1)?.type === 'paragraph') out.at(-1).children.push(c);
      else if (c.type !== 'break' && !(c.type === 'text' && !c.value.trim())) out.push({ type: 'paragraph', children: [c] });
    }
    parent.children.splice(i, 1, ...out);
    return [SKIP, i + out.length];
  });

  visit(n.tree, 'blockquote', (q, i, parent) => {
    const first = q.children[0]?.children?.[0];
    const m = first?.type === 'text' && first.value.match(/^\[!(\w+)\][+-]?[ \t]*/);
    if (!m) { q.data = { hName: 'blockquote' }; return; }
    first.value = first.value.slice(m[0].length).replace(/^\n/, '');
    if (parent.children[i + 1]?.lang === 'dataview' || /Dataview/.test(toString(q))) { parent.children.splice(i, 1); return [SKIP, i]; }
    q.children.unshift({ type: 'paragraph', children: [{ type: 'text', value: m[1].toUpperCase() }], data: { hName: 'div', hProperties: { className: ['mono-label'] } } });
    q.data = { hName: 'div', hProperties: { className: ['callout', `is-${m[1].toLowerCase()}`] } };
  });

  // Numbers go into the page as they are in the note, also where a list is interrupted by a code block.
  visit(n.tree, 'list', (l) => { if (l.ordered) l.children.forEach((c, i) => { c.data = { hProperties: { 'data-n': (l.start ?? 1) + i } }; }); });

  // A short piece of code stays on one line, so an option like --reverse is never split.
  visit(n.tree, 'inlineCode', (c) => { if (c.value.length <= 22) c.data = { hProperties: { className: ['keep'] } }; });

  visit(n.tree, 'code', (c, i, parent) => {
    if (c.lang === 'dataview') { parent.children[i] = listOf(dataview(c.value)); return; }
    const { html, name } = highlight(c.value, c.lang);
    const meta = c.meta ? `<span class="code-meta">${escape(c.meta)}</span>` : '';
    parent.children[i] = { type: 'html', value: `<div class="code-block">${meta}<pre tabindex="0"${name ? ` data-language="${name}"` : ''}><code>${html}</code></pre><button type="button" class="replay js-only copy" data-copy>Copy</button></div>` };
  });
  n.tree.children = n.tree.children.map((c) => {
    if (c.type === 'heading' && /\(Dataview\)$/.test(toString(c))) {
      c.children = [{ type: 'text', value: 'All notes in this area' }];
      const h = n.headings.find((x) => x.id === c.data.hProperties.id); if (h) h.text = 'All notes in this area';
    }
    return c;
  }).filter((c) => c.type !== 'thematicBreak'); // sections already have room above them, as in the write-ups
}

// 5. Text to HTML.
const toHtml = unified().use(remarkRehype, {
  allowDangerousHtml: true,
  handlers: {
    table(state, node) {
      const t = state.applyData ? defaultTable(state, node) : null;
      return { type: 'element', tagName: 'div', properties: { className: ['scroll'], tabIndex: 0 }, children: [t] };
    },
  },
}).use(rehypeStringify, { allowDangerousHtml: true });
function defaultTable(state, node) {
  const align = node.align ?? [];
  const cells = (row, tag) => row.children.map((c, i) => ({ type: 'element', tagName: tag, properties: align[i] && align[i] !== 'left' ? { className: [`to-${align[i]}`] } : {}, children: state.all(c) }));
  const [head, ...body] = node.children;
  const tr = (row, tag) => ({ type: 'element', tagName: 'tr', properties: {}, children: cells(row, tag) });
  return { type: 'element', tagName: 'table', properties: node.children[0].children.length > 3 ? { className: ['wide'] } : {}, children: [
    { type: 'element', tagName: 'thead', properties: {}, children: [tr(head, 'th')] },
    { type: 'element', tagName: 'tbody', properties: {}, children: body.map((r) => tr(r, 'td')) },
  ] };
}
const summaryOf = (tree) => {
  const p = tree.children[0];
  if (p?.type !== 'paragraph') return null;
  const text = toString(p);
  return text.length > 40 && text.length <= 260 && !p.children.some((c) => c.type === 'strong') ? p : null;
};
const date = (d) => (d ? new Date(d).toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric', timeZone: 'UTC' }) : null);
for (const n of notes) {
  // Search text first, while the tree still holds only the note's own words.
  const words = [];
  const source = parser.parse(readFileSync(join(root, n.file), 'utf8'));
  visit(source, ['text', 'inlineCode', 'code'], (t) => { if (t.lang !== 'dataview') words.push(t.value); });
  n.text = words.join(' ').replace(/\[\[(?:[^\]|]*\\?\|)?([^\]]*)\]\]/g, '$1').replace(/\s+/g, ' ').trim();
  n.minutes = Math.max(1, Math.round(n.text.split(' ').length / 220));
  const lead = summaryOf(n.tree);
  if (lead) n.tree.children.shift();
  const render = (tree) => toHtml.stringify(toHtml.runSync(tree));
  n.summary = lead ? render({ type: 'root', children: lead.children }) : null;
  n.html = render(n.tree);
  n.updated = date(n.front.updated);
  n.day = n.front.updated ? new Date(n.front.updated).toISOString().slice(0, 10) : null;
  n.born = n.front.created ? new Date(n.front.created).toISOString().slice(0, 10) : null;
  n.tags = (n.front.tags ?? []).filter((t) => t !== n.front.type && t !== 'moc');
}

// 6. Areas for the sidebar and the front page, in the order of Home.md, with its descriptions.
const homeSource = readFileSync(join(root, 'Home.md'), 'utf8');
const homeOrder = [...homeSource.matchAll(/^- \[\[([^\]]+?) MOC\]\](?: — (.*))?$/gm)];
export const areas = homeOrder.map(([, name, about]) => {
  const map = byName.get(`${name.toLowerCase()} moc`);
  const inside = notes.filter((n) => n.area === map.area && n !== map);
  // An overview has little text of its own, so its description is the line that Home.md gives it.
  map.description = `${map.title}: ${about.replace(/[.\s]+$/, '')}. ${inside.length} linked cybersecurity notes with commands and diagrams.`;
  return { name: map.title, about, map, count: inside.length, tree: folder(inside.filter((n) => n), 1) };
}).sort((a, b) => a.name.localeCompare(b.name));
function folder(list, depth) {
  const here = list.filter((n) => n.folders.length === depth).sort((a, b) => Number(b.isMap) - Number(a.isMap) || a.title.localeCompare(b.title, 'en'));
  const subs = [...new Set(list.filter((n) => n.folders.length > depth).map((n) => n.folders[depth]))].sort();
  return [...here.map((n) => ({ note: n })), ...subs.map((name) => ({ name, items: folder(list.filter((n) => n.folders[depth] === name), depth + 1) }))];
}
// The "Quick Access" lists of Home.md.
export const quick = [...homeSource.split('## Quick Access')[1].split('\n## ')[0].matchAll(/^### (.+)\n([\s\S]*?)(?=\n### |$(?![\s\S]))/gm)]
  .map(([, title, text]) => ({ title, notes: [...text.matchAll(/\[\[([^\]]+)\]\]/g)].map((m) => byName.get(m[1].toLowerCase())).filter(Boolean) }));
export const pages = notes.filter((n) => n !== home);
// The name of the picture for shared links.
export const pictureOf = (n) => n.path.slice(0, -1).replaceAll('/', '--');
export const numbers = {
  notes: pages.filter((n) => !n.isMap).length,
  areas: areas.length,
  figures: used.figures.size,
  tools: pages.filter((n) => n.front.type === 'tool').length,
  techniques: pages.filter((n) => n.front.type === 'technique').length,
  updated: pages.map((n) => n.day).filter(Boolean).sort().at(-1),
};
const missing = areas.length !== new Set(notes.map((n) => n.area).filter(Boolean)).size;
if (missing) say('Home.md does not list every folder');
if (problems.length) console.warn(`vault: ${problems.length} thing(s) to look at\n  ${problems.join('\n  ')}`);
