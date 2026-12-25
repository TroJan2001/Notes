---
title: "Wayback Machine"
created: 2026-03-11
updated: 2026-12-24
type: tool
tags: [tool, osint, recon]
---

# Wayback Machine

Web archive at `archive.org/web/` that stores historical snapshots of websites. Useful in recon to find pages, endpoints, or files that have been removed from the live site.

---

## What to Look For

- **Removed pages** — old admin panels, staging URLs, test endpoints
- **Old JavaScript files** — may contain hardcoded API keys, internal endpoints, debug flags
- **robots.txt history** — previously disallowed paths that reveal hidden directories
- **Old sitemaps** — sitemap.xml snapshots listing pages no longer linked
- **Login pages** — old auth flows that may still be active at different paths
- **Source code comments** — developers sometimes remove comments in later versions

---

## Web UI

1. Go to `web.archive.org`
2. Enter the target domain
3. Browse the calendar timeline — each dot is a snapshot, and its color is the answer the crawler got: blue for a normal page, green for a redirect, orange for a client error such as 404, red for a server error
4. Compare old and new snapshots to spot removed content

A snapshot address holds the capture time: `web.archive.org/web/20190507101500/http://example.com/`. Add `id_` after the time (`.../20190507101500id_/http://...`) to get the page as it was archived, without the archive's own toolbar and rewritten links. That matters when you compare files or read JavaScript.

---

## The CDX API

Every capture is one line in an index you can query directly. The tools below use the same data:

```bash
curl -s 'http://web.archive.org/cdx/search/cdx?url=*.example.com&fl=timestamp,original,statuscode&collapse=urlkey&filter=statuscode:200&limit=500'
```

| Parameter | Purpose |
|-----------|---------|
| `url=example.com/*` or `url=*.example.com` | Everything under a path, or all subdomains |
| `fl=` | Which fields to print |
| `collapse=urlkey` | One line per URL instead of one per capture |
| `collapse=digest` | Skips neighbouring captures with the same content, so you see only real changes |
| `filter=mimetype:application/javascript` | Match a field. `filter=!statuscode:404` excludes |
| `limit=` | Always set one: large sites have millions of lines |

All versions of one file, for example `robots.txt`, one line per change:

```bash
curl -s 'http://web.archive.org/cdx/search/cdx?url=example.com/robots.txt&fl=timestamp,digest&collapse=digest'
```

---

## CLI Tools

### waybackurls

Fetches all URLs the Wayback Machine has archived for a domain and its subdomains:

```bash
echo target.com | waybackurls > urls.txt
cat domains.txt | waybackurls > urls.txt
```

Filter for interesting files:

```bash
echo target.com | waybackurls | grep -E "\.(js|json|xml|config|env|bak|sql)$"
```

### gau (Get All URLs)

Similar to waybackurls but pulls from multiple sources (Wayback, Common Crawl, URLScan, AlienVault):

```bash
gau target.com > all_urls.txt
gau --subs --blacklist png,jpg,css,woff target.com > all_urls.txt    # with subdomains, without static files
gau --fp --from 202401 target.com                                    # one line per endpoint, only since January 2024
```

---

## From URL List to Finding

1. **Collect** with `gau`, and remove duplicates
2. **Group:** parameters (`grep '='`), API paths, documents, JavaScript
3. **Check what still answers**, slowly and within scope: `httpx`, or `curl -s -o /dev/null -w '%{http_code}'`
4. **Read the archived copy** of whatever is gone. A key in an old script may still be valid even though the file was deleted

Reading the archive sends nothing to the target. Requesting the URLs you found does, so check that they are in scope first.

## Limits and Defence

- The archive has gaps: pages behind a login, pages no link points to and content loaded by scripts are often missing
- A capture shows what the server sent on that day, not what is true now
- For defenders: deleting a page doesn't delete its copies. Change the secret itself. Site owners can ask the Internet Archive by email to exclude their pages

---

## Related Notes

- [[robots.txt]] — check historical versions for hidden paths
- [[Sitemap.xml]] — old sitemaps may list removed pages
- [[Google Hacking, Dorking]] — another way to find cached/removed content

## References

- [Internet Archive Help: using the Wayback Machine](https://help.archive.org/help/using-the-wayback-machine/)
- [internetarchive/wayback: CDX server API](https://github.com/internetarchive/wayback/tree/master/wayback-cdx-server)
- [tomnomnom/waybackurls: README](https://github.com/tomnomnom/waybackurls)
- [lc/gau: README](https://github.com/lc/gau)
