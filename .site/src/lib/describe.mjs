// The one or two sentences that Google and shared links show under a page's title.
// Always taken from the note as it is written now, so there is no second text to keep up to date.
import { toString } from 'mdast-util-to-string';

const least = 70;
const most = 170;
const clean = (s) => s.replace(/!\[\[[^\]]*\]\]/g, '').replace(/\[\[(?:[^\]|]*\\?\|)?([^\]]*)\]\]/g, '$1').replace(/^\[!\w+\][+-]?\s*/, '').replace(/\s+/g, ' ').trim();

// A dot ends a sentence only when a space and a new start follow, and not after a short form.
export function sentences(text) {
  const out = [];
  let from = 0;
  for (const m of text.matchAll(/[.!?]["')\u201d]?\s+(?=["'(\u201c`]?[\p{Lu}\p{N}])/gu)) {
    const part = text.slice(from, m.index + m[0].trimEnd().length);
    if (/(?:^|[\s(])(?:e\.g|i\.e|etc|vs|cf|approx|no|fig|st|dr|mr|ms|[A-Z])\.$/i.test(part)) continue;
    out.push(part.trim());
    from = m.index + m[0].length;
  }
  const rest = text.slice(from).trim();
  if (rest) out.push(rest);
  return out;
}
const whole = (s) => /[.!?]["')\u201d]?$/.test(s);
const plainHeading = /^(overview|introduction|intro|summary|related( notes| links)?|references?|further reading|detection and mitigation|sources?|see also|resources?|notes?|key takeaways?|all notes in this area|.*\(dataview\)|commands?|usage|example|examples|description|what it is|what is it\??)$/i;

function covers(note) {
  const top = Math.min(...note.headings.map((h) => h.depth));
  const list = note.headings.filter((h) => h.depth === top).map((h) => clean(h.text).replace(/^\d+[.)]\s*/, '').replace(/[:.]$/, '')).filter((t) => t && !/[?:]/.test(t) && !plainHeading.test(t));
  const some = [];
  for (const t of [...new Set(list)]) { if ([...some, t].join(', ').length > 110) break; some.push(t); }
  if (!some.length) return '';
  return `${some.length > 1 ? `${some.slice(0, -1).join(', ')} and ${some.at(-1)}` : some[0]}.`;
}

// Does the text name what the page is about?
const words = (s) => (s.toLowerCase().match(/[\p{L}\p{N}]{3,}/gu) ?? []).filter((w) => !/^(and|the|for|from|with|over|attacks?|scans?|basics?|windows|linux|security|techniques?)$/.test(w));
const names = (note, text) => { const have = words(text).join(' '); const own = words(note.title); return !own.length || own.some((w) => have.includes(w.replace(/s$/, ''))); };
const take = (list) => {
  let text = '';
  for (const s of list) {
    // One short sentence alone says little, so the second one may be longer.
    if (text && `${text} ${s}`.length > (text.length < 100 ? most + 50 : most)) break;
    text = text ? `${text} ${s}` : s;
  }
  return text;
};
const read = (node) => sentences(clean(toString(node, { includeImageAlt: false })).replace(/^definition:\s*/i, '')).filter(whole);
// Some notes open with a list. Its points count when they name the subject.
const listed = (note, node) => { const found = node.children.flatMap((item) => (item.children[0]?.type === 'paragraph' ? read(item.children[0]) : [])); return found.length && names(note, found[0]) ? found.slice(0, 2) : []; };

export function describe(note) {
  // Full sentences from the text above the first heading. Without any, the first paragraph below it, if that names the subject.
  const above = [];
  let below = null;
  let headings = 0;
  for (const node of note.tree.children) {
    if (node.type === 'heading' && ++headings > 1) break;
    if (node.type === 'paragraph' ? node.children.every((c) => c.type === 'image') : node.type !== 'list') continue;
    const found = node.type === 'list' ? (above.length ? [] : listed(note, node)) : read(node);
    if (!headings) above.push(...found); else if (found.length) { below ??= found; break; }
  }
  const more = covers(note);
  let text = take(above);
  if (!text && below && (more.length < 60 || names(note, below.join(' ')))) text = take(below);
  if (text.length > 300) text = `${text.slice(0, 280).replace(/\s+\S*$/, '').replace(/[,;:.]$/, '')}…`;
  if (text && text.length < least && more) text += ` Covers ${more}`;
  if (!text) return more ? `${note.title}: ${more}` : `${note.title}: a note${note.area ? ` on ${note.area}` : ''} in TrojanAtlas, a cybersecurity field guide.`;
  return names(note, text) ? text : `${note.title}: ${text}`;
}
