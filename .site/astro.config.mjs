import { readFileSync } from 'node:fs';
import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';

// The date of a note's `updated` line, read from its finished page, so search engines know which pages to read again.
const withDate = (item) => {
  const page = new URL(`./dist/${new URL(item.url).pathname.split('/').slice(2).join('/')}index.html`, import.meta.url);
  const day = readFileSync(page, 'utf8').match(/"dateModified":"([\d-]+)"/)?.[1];
  return day ? { ...item, lastmod: day } : item;
};

// The site is served from a folder: https://trojan2001.github.io/TrojanAtlas/
// If the repository gets another name, change `base` here and `name` in src/data/site.ts.
export default defineConfig({
  site: 'https://trojan2001.github.io',
  base: '/TrojanAtlas',
  trailingSlash: 'always',
  integrations: [sitemap({ serialize: withDate })],
  // Same rule as the portfolio: every script, style and font in its own file, so the CSP can stay at 'self'.
  build: { inlineStylesheets: 'never' },
  vite: { build: { assetsInlineLimit: 0 } },
});
