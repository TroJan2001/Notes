import { pages } from '../../lib/vault.mjs';
// The animations of the figures on one note.
export const getStaticPaths = () => pages.filter((n: any) => n.figures.length)
  .map((n: any) => ({ params: { name: n.path.slice(0, -1).replaceAll('/', '--') }, props: { css: n.figures.map((f: any) => f.css).join('\n') } }));
export const GET = ({ props }: any) => new Response(props.css, { headers: { 'content-type': 'text/css' } });
