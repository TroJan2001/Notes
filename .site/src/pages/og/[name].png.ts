import { areas, numbers, pages, pictureOf } from '../../lib/vault.mjs';
import { card } from '../../lib/card.mjs';
import { site } from '../../data/site';
// One picture per page, drawn from the note at every build. A new note gets its own without any extra work.
const foot = `${site.name} · ${site.author}`;
export const getStaticPaths = () => [
  { params: { name: 'home' }, props: { label: site.tagline, title: site.name, about: `${numbers.notes} linked notes in ${numbers.areas} areas, with ${numbers.figures} animated figures.`, foot: site.author } },
  ...pages.map((n: any) => ({ params: { name: pictureOf(n) }, props: {
    label: n.isMap ? site.name : areas.find((a: any) => a.map.area === n.area)?.name ?? site.name, title: n.title, about: n.description.replace(`${n.title}: `, ''), foot, figure: n.figures[0]?.file,
  } })),
];
export const GET = ({ props }: any) => new Response(card(props), { headers: { 'content-type': 'image/png' } });
