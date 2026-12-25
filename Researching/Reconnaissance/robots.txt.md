---
title: "robots.txt"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, recon, web]
---

## What Is It

A file at the root of a website (`/robots.txt`) that tells crawlers which paths they should or shouldn't request.

**Important:** This is a suggestion to bots, NOT a security control. You can still visit any path listed as Disallow directly in your browser. RFC 9309, the standard behind it, warns that a listed path becomes publicly known and points to real authentication instead.

## Format

```
User-agent: *
Disallow: /old-portal/
Disallow: /docs/drafts/
Disallow: /*.bak$
Allow: /docs/

Sitemap: http://example.com/sitemap.xml
```

- **User-agent** — which bot the rules apply to (`*` = all bots)
- **Allow** — paths bots may crawl
- **Disallow** — paths bots should not crawl
- **Sitemap** — link to the sitemap file. There can be several
- `*` stands for any characters and `$` for the end of the URL

When two rules fit the same URL, the longer path counts, and on a tie `Allow` wins. In the file above `/docs/report.pdf` may be crawled and `/docs/drafts/a.pdf` may not. Paths are case-sensitive.

Crawling and indexing are different things. A disallowed page can still show up in Google if another site links to it. Keeping a page out of the results takes `noindex` or a login, and the crawler has to be allowed to read the page to see the `noindex`.

## Pentest Use

By listing what they want to hide from search engines, site owners give you a **map of interesting directories**:
- Admin panels (`/admin`, `/cms-login`)
- Backup directories (`/backup`, `/old`)
- Internal tools (`/internal`, `/api`)
- Staging environments (`/staging`, `/dev`)

Always check `/robots.txt` first — it's free recon.

Request every listed path once and look at the status codes. Paths with wildcards are left out, because they aren't real URLs:

```bash
U=http://TARGET
for p in $(curl -s $U/robots.txt | tr -d '\r' | awk -F': *' 'tolower($1)=="disallow" && $2 ~ /^\/[^*$]*$/ {print $2}'); do
  printf '%s %s\n' "$(curl -s -o /dev/null -w '%{http_code}' $U$p)" $p
done
```

```text
200 /old-portal/
404 /docs/drafts/
```

`200` is worth a visit. `403` confirms that something is there. `404` may be a leftover, or a directory whose files exist although the folder itself doesn't answer: use it as a base path for [[Gobuster]] or [[ffuf]].

**Read it for hints, too:**
- **Software** — default files give the CMS away: `/wp-admin/` means WordPress, `/administrator/` Joomla
- **History** — older versions in the [[Wayback Machine]] list paths that were removed since
- **Other hosts** — each subdomain and port has its own file, so check them all
- **Comments** — lines with `#` sometimes hold names or ticket numbers

A missing file (`404`) isn't a finding. Neither is a listed path that properly asks for a login.

## Defence

- Don't list secret paths. Protect them with authentication, and leave them out of the file
- If a whole area must stay out of crawlers, disallow a general prefix instead of naming each item
- A made-up entry such as `/private-backup/` makes a cheap alarm: no legitimate visitor requests it

## Related

- [[Sitemap.xml]]
- [[Gobuster]]
- [[Google Hacking, Dorking]]

## References

- [RFC 9309: Robots Exclusion Protocol](https://www.rfc-editor.org/rfc/rfc9309.html)
- [Google Search Central: Introduction to robots.txt](https://developers.google.com/search/docs/crawling-indexing/robots/intro)
- [Google Search Central: block search indexing with noindex](https://developers.google.com/search/docs/crawling-indexing/block-indexing)
- Based on: TryHackMe, [*Content Discovery*](https://tryhackme.com/room/contentdiscovery)
