import { pages, areas } from '../lib/vault.mjs';
// One entry per note: address, title, area, type, headings and text.
export const GET = () => new Response(JSON.stringify(pages.map((n: any) => ({
  p: n.path, t: n.title, a: areas.find((a: any) => a.map.area === n.area)?.name ?? '', k: n.front.type ?? '',
  h: n.headings.map((h: any) => [h.text, h.id]), x: n.text,
}))), { headers: { 'content-type': 'application/json' } });
