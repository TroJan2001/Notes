import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';

// The site is served from a folder: https://trojan2001.github.io/TrojanAtlas/
// If the repository gets another name, change `base` here and `name` in src/data/site.ts.
export default defineConfig({
  site: 'https://trojan2001.github.io',
  base: '/TrojanAtlas',
  trailingSlash: 'always',
  integrations: [sitemap()],
  // Same rule as the portfolio: every script, style and font in its own file, so the CSP can stay at 'self'.
  build: { inlineStylesheets: 'never' },
  vite: { build: { assetsInlineLimit: 0 } },
});
