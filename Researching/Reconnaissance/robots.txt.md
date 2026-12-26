---
title: "robots.txt"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, recon, web]
---

## What Is It

`/robots.txt` is a plain text file with rules for web crawlers. Compliant crawlers such as Googlebot read it first and don't request the disallowed paths.

**The rules are advisory and not an access control.** The server doesn't enforce them, so a browser, `curl` or a non-compliant bot can request a disallowed page like any other. RFC 9309, the standard that defines the format, warns that listing a path makes it publicly known and recommends real authentication instead.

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

The file is a list of paths that the owner considered worth excluding. Many entries are harmless, such as calendar pages or search results. Prioritize entries that indicate:

| Entry type | Examples | First check |
|------------|----------|-------------|
| Non-production system | `/staging`, `/dev` | Debug output, default credentials, outdated versions |
| Internal interface | `/internal`, `/api` | Endpoints that respond without authentication |
| Login or administration page | `/cms-login`, `/admin` | Product, version and default credentials |
| Copy or old version | `/backup`, `/old` | Directory listing, downloadable archives |

Request every listed path once and review the status codes. The command skips paths with wildcards, because they aren't literal URLs:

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

- `200`: open the page
- `401` or `403`: the path usually exists but is protected
- `404`: an outdated entry, or a directory that contains files but has no index page. Use it as a base path for [[Gobuster]] or [[ffuf]]

**The file also reveals:**
- **Software** — default entries identify the CMS: `/wp-admin/` indicates WordPress, `/administrator/` Joomla
- **History** — older versions in the [[Wayback Machine]] list paths that have since been removed
- **Other hosts** — each subdomain and port has its own file, so check all of them
- **Comments** — lines with `#` sometimes hold names or ticket numbers

A missing file (`404`) isn't a finding. Neither is a listed path that properly asks for a login.

## Defence

- Don't list secret paths. Protect them with authentication, and leave them out of the file
- If a whole area must stay out of crawlers, disallow a general prefix instead of naming each item
- A decoy entry such as `/private-backup/` works as an alarm: no legitimate visitor requests it

## Related

- [[Sitemap.xml]]
- [[Gobuster]]
- [[Google Hacking, Dorking]]

## References

- [RFC 9309: Robots Exclusion Protocol](https://www.rfc-editor.org/rfc/rfc9309.html)
- [Google Search Central: Introduction to robots.txt](https://developers.google.com/search/docs/crawling-indexing/robots/intro)
- [Google Search Central: block search indexing with noindex](https://developers.google.com/search/docs/crawling-indexing/block-indexing)
- Based on: TryHackMe, [*Content Discovery*](https://tryhackme.com/room/contentdiscovery)
