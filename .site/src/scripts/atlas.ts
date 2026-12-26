import { starMap } from './map';

const root = document.documentElement;
const all = <T extends Element = HTMLElement>(s: string, from: ParentNode = document) => [...from.querySelectorAll<T>(s)];
const one = <T extends Element = HTMLElement>(s: string, from: ParentNode = document) => from.querySelector<T>(s);
const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
const base = document.body.dataset.base!;
// A preview that keeps all notes in one page can set its own way of writing addresses.
const address = (path: string, id = '') => (window as any).atlasAddress?.(path, id) ?? `${base}${path}${id && `#${id}`}`;

// Theme: light, dark, or whatever the device uses.
const buttons = all<HTMLButtonElement>('[data-set-theme]');
const showTheme = () => buttons.forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.setTheme === (root.dataset.theme ?? 'system'))));
buttons.forEach((b) => b.addEventListener('click', () => {
  const choice = b.dataset.setTheme!;
  const apply = () => {
    if (choice === 'system') delete root.dataset.theme;
    else root.dataset.theme = choice;
    showTheme();
  };
  try {
    if (choice === 'system') localStorage.removeItem('theme');
    else localStorage.setItem('theme', choice);
  } catch { /* storage is blocked: the choice lasts until the page closes */ }
  if (document.startViewTransition && !calm) document.startViewTransition(apply);
  else apply();
}));
showTheme();

// Underline the section you are in, in the menu and in the contents.
let links: HTMLAnchorElement[] = [];
let spots: (HTMLElement | null)[] = [];
let queued = false;
const track = () => {
  queued = false;
  root.classList.toggle('scrolled', scrollY > 8);
  let now = one('.toc nav') ? 0 : -1;
  spots.forEach((s, i) => { if (s && s.getBoundingClientRect().top < innerHeight * 0.35) now = i; });
  links.forEach((l, i) => {
    if (i !== now) { l.removeAttribute('aria-current'); return; }
    if (l.hasAttribute('aria-current')) return;
    l.setAttribute('aria-current', 'true');
    const box = l.closest<HTMLElement>('.toc');
    if (box && box.scrollHeight > box.clientHeight) box.scrollTo({ top: l.offsetTop - box.clientHeight / 2 });
  });
};
addEventListener('scroll', () => { if (!queued) { queued = true; requestAnimationFrame(track); } }, { passive: true });

// Figures run while they are on screen, and wait while they are not.
const watch = new IntersectionObserver((list) => list.forEach((x) => x.target.classList.toggle('run', x.isIntersecting)), { threshold: 0.12 });
const once = new IntersectionObserver((list) => list.forEach((x) => {
  if (!x.isIntersecting) return;
  x.target.classList.replace('wait', 'go');
  once.unobserve(x.target);
}), { threshold: 0.18 });

// Everything that depends on the note being shown.
function setup() {
  const toc = all<HTMLAnchorElement>('.toc a');
  links = toc.length ? toc : document.body.dataset.path === '' ? all<HTMLAnchorElement>('[data-tab]') : [];
  all('[data-tab]').forEach((l) => l.removeAttribute('aria-current'));
  spots = links.map((l) => document.getElementById(l.dataset.tab ?? decodeURIComponent(l.hash.slice(1))));
  watch.disconnect();
  all('[data-fig]').forEach((f) => watch.observe(f));
  if (!calm) all('[data-play]').forEach((e) => { e.classList.add('wait'); once.observe(e); });
  starMap(base, address, calm);
  track();
}
addEventListener('atlas:page', setup);
setup();

// The list of notes: beside the note on a wide screen, a drawer on a small one.
const drawer = one('#notes')!;
const opener = one('[data-open-notes]')!;
const showDrawer = (open: boolean) => {
  root.classList.toggle('notes-open', open);
  opener.setAttribute('aria-expanded', String(open));
  if (open) reveal(); else if (drawer.contains(document.activeElement)) opener.focus();
};
const reveal = () => {
  const now = one('[aria-current="page"]', drawer);
  if (now) drawer.scrollTo({ top: now.offsetTop - drawer.clientHeight / 2, behavior: 'instant' });
};
reveal();
addEventListener('atlas:page', () => { showDrawer(false); reveal(); });

// Search. The index loads the first time it is needed.
interface Entry { p: string; t: string; a: string; k: string; h: [string, string][]; x: string; low?: string; title?: string }
const box = one<HTMLDialogElement>('dialog.search')!;
const input = one<HTMLInputElement>('input', box)!;
const list = one('.search-list', box)!;
const count = one('[data-count]', box)!;
let index: Promise<Entry[]> | undefined;
const load = () => (index ??= fetch(`${base}search.json`).then((r) => { if (!r.ok) throw new Error(String(r.status)); return r.json(); })
  .then((x: Entry[]) => { x.forEach((e) => { e.low = e.x.toLowerCase(); e.title = e.t.toLowerCase(); }); return x; })
  .catch((e) => { index = undefined; throw e; }));
const openSearch = () => { if (!box.open) { box.showModal(); input.select(); load().catch(() => {}); find(); } };

const mark = (text: string, words: string[]) => {
  const out = document.createDocumentFragment();
  const low = text.toLowerCase();
  let at = 0;
  while (at < text.length) {
    let next = -1; let len = 0;
    for (const w of words) { const i = low.indexOf(w, at); if (i >= 0 && (next < 0 || i < next)) { next = i; len = w.length; } }
    if (next < 0) break;
    const m = document.createElement('mark');
    m.textContent = text.slice(next, next + len);
    out.append(text.slice(at, next), m);
    at = next + len;
  }
  out.append(text.slice(at));
  return out;
};
let turn = 0;
async function find() {
  const mine = ++turn;
  const words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) { list.replaceChildren(); count.textContent = 'Type a tool, a technique or part of a command.'; return; }
  if (!index) count.textContent = 'Loading the notes…';
  let notes: Entry[];
  try { notes = await load(); } catch { count.textContent = 'The search could not load. Check your connection and type again.'; return; }
  if (mine !== turn) return;
  const phrase = words.join(' ');
  const hits = notes.map((n) => {
    let score = n.title === phrase ? 200 : n.title!.startsWith(phrase) ? 90 : n.title!.includes(phrase) ? 60 : 0;
    let head: [string, string] | undefined;
    for (const w of words) {
      const inTitle = n.title!.includes(w);
      const inHead = n.h.find((h) => h[0].toLowerCase().includes(w));
      const inText = n.low!.includes(w);
      if (!inTitle && !inHead && !inText && !n.a.toLowerCase().includes(w)) return null;
      score += (inTitle ? 30 : 0) + (inHead ? 12 : 0) + (inText ? Math.min(8, n.low!.split(w).length - 1) : 0);
    }
    if (n.low!.includes(phrase)) score += 10;
    if (score < 60) head = n.h.find((h) => words.every((w) => h[0].toLowerCase().includes(w)));
    return { n, score, head };
  }).filter((x) => x !== null).sort((a, b) => b.score - a.score || a.n.t.localeCompare(b.n.t));
  list.replaceChildren(...hits.slice(0, 30).map(({ n, head }, i) => {
    const a = document.createElement('a');
    a.href = address(n.p, head?.[1]);
    a.className = 'hit';
    a.setAttribute('role', 'option');
    a.id = `hit-${i}`;
    const top = document.createElement('div'); top.className = 'hit-top';
    const name = document.createElement('b'); name.append(mark(n.t, words));
    const kind = document.createElement('span'); kind.className = 'kind'; kind.textContent = [n.a, head?.[0]].filter(Boolean).join(' / ');
    top.append(name, kind);
    const at = Math.max(n.low!.indexOf(phrase), 0) || Math.max(0, ...words.map((w) => n.low!.indexOf(w)).filter((x) => x >= 0).slice(0, 1));
    const from = at > 50 ? n.x.indexOf(' ', at - 50) + 1 : 0;
    const text = document.createElement('p'); text.append(mark(`${from ? '… ' : ''}${n.x.slice(from, from + 170)}…`, words));
    a.append(top, text);
    return a;
  }));
  choose(0);
  list.scrollTop = 0;
  count.textContent = hits.length ? `${hits.length} ${hits.length === 1 ? 'note' : 'notes'}${hits.length > 30 ? ', best 30 shown' : ''}` : 'Nothing found. Try fewer or shorter words.';
}
let chosen = 0;
const choose = (i: number) => {
  const hits = all('.hit', list);
  chosen = Math.max(0, Math.min(i, hits.length - 1));
  hits.forEach((h, k) => h.setAttribute('aria-selected', String(k === chosen)));
  hits[chosen]?.scrollIntoView({ block: 'nearest', behavior: 'instant' });
  if (hits[chosen]) input.setAttribute('aria-activedescendant', hits[chosen].id); else input.removeAttribute('aria-activedescendant');
};
let wait = 0;
input.addEventListener('input', () => { clearTimeout(wait); wait = window.setTimeout(find, 90); });
input.addEventListener('keydown', (e) => {
  if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); choose(chosen + (e.key === 'ArrowDown' ? 1 : -1)); }
  if (e.key === 'Enter') { e.preventDefault(); all<HTMLAnchorElement>('.hit', list)[chosen]?.click(); }
});

// A figure on a small screen can be opened large, turned to the long side of the phone.
const big = one<HTMLDialogElement>('dialog.big')!;
const enlarge = (f: Element) => {
  const svg = one<SVGElement>('svg', f)!;
  const [, , w, h] = svg.getAttribute('viewBox')!.split(' ').map(Number);
  const boxOf = one('.big-box', big)!;
  const turned = innerHeight > innerWidth && w > h;
  const [across, down] = turned ? [innerHeight - 90, innerWidth - 16] : [innerWidth - 32, innerHeight - 100];
  const scale = Math.min(across / w, down / h, 2);
  const copy = svg.cloneNode(true) as SVGElement;
  boxOf.className = `big-box fig run${turned ? ' turned' : ''}`;
  boxOf.replaceChildren(copy);
  boxOf.style.setProperty('--w', `${w * scale}px`);
  boxOf.style.setProperty('--h', `${h * scale}px`);
  big.showModal();
};
big.addEventListener('close', () => one('.big-box', big)!.replaceChildren());

document.addEventListener('click', async (e) => {
  const t = e.target as Element;
  const on = (s: string) => t.closest<HTMLElement>(s);
  if (on('[data-open-search]')) openSearch();
  else if (on('[data-open-notes]')) showDrawer(!root.classList.contains('notes-open'));
  else if (on('[data-close-notes]')) showDrawer(false);
  else if (on('.hit')) { box.close(); showDrawer(false); }
  else if (t === box) box.close();
  else if (on('[data-close]') || t === big) big.close();
  else if (on('[data-enlarge]')) enlarge(on('[data-fig]')!);
  else if (on('[data-replay]')) {
    const f = on('[data-play]')!;
    f.classList.remove('go', 'wait');
    void f.offsetWidth;
    f.classList.add('go');
  } else if (on('[data-copy]')) {
    const b = on('[data-copy]')!;
    let done = true;
    try { await navigator.clipboard.writeText(one('pre', b.parentElement!)!.innerText); } catch { done = false; }
    b.textContent = done ? 'Copied ✓' : 'Select the text to copy it';
    setTimeout(() => { b.textContent = 'Copy'; }, 2000);
  } else if (root.classList.contains('notes-open') && !drawer.contains(t)) showDrawer(false);
});
addEventListener('keydown', (e) => {
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test((e.target as Element).tagName);
  if ((e.key === 'k' && (e.ctrlKey || e.metaKey)) || (e.key === '/' && !typing && !e.ctrlKey && !e.metaKey)) { e.preventDefault(); openSearch(); }
  if (e.key === 'Escape' && root.classList.contains('notes-open')) showDrawer(false);
});
root.classList.add('ready');
