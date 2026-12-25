---
title: "Sitemap.xml"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, recon, web]
---

## What Is It

A file, usually at `/sitemap.xml`, that tells search engines which pages the site owner **wants** indexed. The opposite of robots.txt — instead of hiding pages, it advertises them.

## Format

```xml
<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>http://example.com/</loc><lastmod>2026-11-02</lastmod></url>
  <url><loc>http://example.com/team/</loc><lastmod>2026-10-21</lastmod></url>
  <url><loc>http://example.com/quote?ref=1182&amp;lang=en</loc></url>
</urlset>
```

Only `<loc>` is required. `<lastmod>`, `<changefreq>` and `<priority>` are optional. An `&` in a URL is written as `&amp;`, so convert it back before you request the address.

Large sites use a **sitemap index**: a `<sitemapindex>` that lists more sitemap files, because one file holds at most 50,000 URLs and 50 MB. The files can be gzipped, and the `Sitemap:` line in [[robots.txt]] gives the location when it isn't the default.

## Collect Every URL

A single `curl` on an index shows only the names of other sitemaps. This follows one level and unpacks gzipped files:

```bash
for s in $(curl -s http://TARGET/sitemap.xml | grep -oP '(?<=<loc>)[^<]+'); do
  case $s in *.gz) curl -s "$s" | gunzip ;; *) curl -s "$s" ;; esac | grep -oP '(?<=<loc>)[^<]+'
done | sed 's/&amp;/\&/g' | sort -u
```

```text
http://127.0.0.1:8099/
http://127.0.0.1:8099/old-portal/
http://127.0.0.1:8099/quote?ref=1182&lang=en
http://127.0.0.1:8099/team/
```

In this test the archive sitemap still listed `/old-portal/`, last changed in 2019 and linked from nowhere on the site.

**No sitemap at the default place?** Try the `Sitemap:` lines in `robots.txt`, then the names common software uses, such as `/sitemap_index.xml` and WordPress's `/wp-sitemap.xml`.

## Pentest Use

Sitemaps can reveal:
- **Hidden or forgotten pages** — staging areas, old content, secret paths
- **URL parameters** — `?ref=1182` hints at potential [[IDOR]] or SQL injection points
- **Full site structure** — maps the application without needing to crawl
- **Pages not linked from the UI** — endpoints only accessible if you know the URL
- **User names** — many WordPress sites list author pages in `/wp-sitemap-users-1.xml`
- **Age** — pages with the oldest `<lastmod>` are the least maintained, so start there

Combined with robots.txt, you get a quick picture of the site's structure before running any tools. Two or three requests that every search engine also makes don't stand out in a log.

The list isn't complete: it holds what somebody or some plugin chose to publish. Pages that are missing there but found by [[Gobuster]] are often the interesting ones, so compare both lists.

## Defence

Generate the file from published content only, exclude user archives and test pages, and look at it after each CMS or plugin update. A page that must not be found needs a login, not just a missing entry.

## Related

- [[robots.txt]]
- [[Gobuster]]
- [[Wayback Machine]] — old sitemaps

## References

- [sitemaps.org: protocol](https://www.sitemaps.org/protocol.html)
- Based on: TryHackMe, [*Content Discovery*](https://tryhackme.com/room/contentdiscovery)
