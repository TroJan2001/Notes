# TrojanAtlas, the website

Turns the notes into a website in the style of my portfolio. Built with [Astro](https://astro.build). The notes are only read, never changed. GitHub Actions builds and publishes it on every push to `main`.

```sh
cd .site
npm ci --ignore-scripts
npm run dev
npm run build   # builds to dist/ and runs the safety check
```

| What | Where |
| --- | --- |
| Name and front page text | `src/data/site.ts` |
| Address on the web | `astro.config.mjs` |
| Style shared with the portfolio | `src/styles/site.css` |
| Style of lists, tables, figures, search | `src/styles/atlas.css` |
| Search descriptions and pictures for shared links | made from each note at every build: `src/lib/describe.mjs`, `src/lib/card.mjs` |
| How a note becomes a page | `src/lib/vault.mjs`, `src/lib/figures.mjs` |

No trackers, no cookies, no requests to other sites, and a strict Content Security Policy without inline scripts or styles. Raw HTML in a note is shown as text, so no payload can run.

Inter, Space Grotesk and JetBrains Mono (SIL Open Font License). Icons from Simple Icons, Font Awesome Free and Lucide.
