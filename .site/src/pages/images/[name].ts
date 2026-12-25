import { readFileSync } from 'node:fs';
import { used } from '../../lib/vault.mjs';
export const getStaticPaths = () => [...used.images].map(([name, file]: any) => ({ params: { name }, props: { file } }));
export const GET = ({ props }: any) => new Response(readFileSync(props.file));
