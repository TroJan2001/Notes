import { map } from '../lib/map.mjs';
export const GET = () => new Response(JSON.stringify(map), { headers: { 'content-type': 'application/json' } });
