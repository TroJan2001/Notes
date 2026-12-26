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
| Name, front page text, visitor counter | `src/data/site.ts` |
| Address on the web | `astro.config.mjs` |
| Style shared with the portfolio | `src/styles/site.css` |
| Style of lists, tables, figures, search | `src/styles/atlas.css` |
| Search descriptions and pictures for shared links | made from each note at every build: `src/lib/describe.mjs`, `src/lib/card.mjs` |
| Counts of notes, areas, figures, tools and techniques | never typed in: worked out from the notes at every build, in `src/lib/vault.mjs` |
| The way to the portfolio and back | `public/passage.js`, `src/styles/passage.css`. The portfolio has the same two files |
| How a note becomes a page | `src/lib/vault.mjs`, `src/lib/figures.mjs` |

No ads, no cookies, and a strict Content Security Policy without inline scripts or styles. The one thing that can leave the site is a page view for [GoatCounter](https://www.goatcounter.com): the page, the site you came from, the screen size, the browser and a rough location. It is off while `counter` in `src/data/site.ts` is empty. Raw HTML in a note is shown as text, so no payload can run.

Inter, Space Grotesk and JetBrains Mono (SIL Open Font License). `public/count.js` is GoatCounter's own script (ISC). Icons from Simple Icons, Font Awesome Free and Lucide.

The website's code is under the [MIT License](LICENSE). The notes and figures are under [CC BY 4.0](../LICENSE).
