---
title: "Google Hacking, Dorking"
created: 2026-03-11
updated: 2026-12-25
type: technique
tags: [osint, recon, technique]
---

## What Is It

Google dorking, also called Google hacking, uses search operators to find content of a target that Google has indexed but that the owner didn't intend to expose, such as login pages, directory listings, logs and internal documents. Each operator restricts the results to a domain, a file type or a part of the page. The technique is passive: the queries go to Google, not to the target. Opening a result is a request to the target and shows in its logs.

## Operators

| Operator | Description | Example |
|----------|-------------|---------|
| **site:** | Results only from this domain | `site:example.com` |
| **inurl:** | Word must be in the URL | `inurl:admin` |
| **filetype:** | Specific file type | `filetype:pdf` |
| **intitle:** | Word must be in the page title | `intitle:admin` |
| **intext:** | Word must be in the page body | `intext:password` |
| **"..."** | This exact phrase | `"index of /backup"` |
| **-** | Leave out a word or a whole operator | `site:example.com -site:www.example.com` |
| **before:** / **after:** | Only results from before or after a date | `site:example.com after:2026-06-01` |
| ~~**cache:**~~ | No longer works. Google removed it from its documentation in September 2024. Use the [[Wayback Machine]] for old copies | n/a |

No space after the colon: `site: example.com` is an ordinary word search. Google documents `site:`, `filetype:`, quotes, minus, `before:` and `after:`. The `in...:` operators work, but aren't on those help pages, so they can change without notice.

## Practical Examples

| Target | Query |
|-------------|-------|
| Login and admin pages | `site:example.com (inurl:login OR inurl:admin OR intitle:"sign in")` |
| Open directory listings | `site:example.com intitle:"index of"` |
| Logs and database dumps | `site:example.com (filetype:log OR filetype:sql)` |
| Configuration files | `site:example.com (filetype:env OR filetype:cfg)` |
| Error messages with paths or queries | `site:example.com ("stack trace" OR "SQL syntax")` |
| Published documents | `site:example.com filetype:pdf` |
| Documents hosted elsewhere | `"Example Corp" "confidential" filetype:pdf -site:example.com` |

Add a keyword such as `password` or `backup` to narrow a long result list, for example `site:example.com filetype:log "password"`.

## A Workflow That Finds Things

1. **Start wide:** `site:example.com`, and look at which hosts appear
2. **Exclude known hosts:** add `-site:www.example.com`, then each host already seen. The remaining results show less known subdomains
3. **Search by file type:** `filetype:` with `pdf`, `xlsx`, `docx`, `sql`, `log`, `bak`. Download documents and read their metadata with [[ExifTool]]
4. **Search outside the domain:** search the company name and email domain on code hosts, paste sites and shared document services, for example `site:docs.google.com "example.com"`
5. **Use the GHDB:** the [Google Hacking Database](https://www.exploit-db.com/google-hacking-database) on Exploit-DB collects queries by category

According to Google, operator results are limited by what is indexed and retrieved, so an empty result doesn't prove that nothing is exposed. Other engines have other indexes: repeat the best queries in Bing and DuckDuckGo. Fast automated queries bring CAPTCHAs, so do this by hand or through an official search API.

## Defence

- Run the same queries against your own domain on a schedule
- **`robots.txt` is the wrong tool.** A blocked page can still appear in the results when other sites link to it, and the crawler never gets to see a `noindex` on it
- Put sensitive files behind a login. For pages that may be public but not listed, send `noindex` and let the crawler read it
- After a leak: remove or protect the file first, then ask for removal in Google Search Console, then change every secret that was in it

## Related Notes

- [[robots.txt]]
- [[Wappalyzer]]
- [[Wayback Machine]]
- [[S3 Buckets]]

## References

- [Google Search Help: refine Google searches](https://support.google.com/websearch/answer/2466433?hl=en)
- [Google Search Central: search operators](https://developers.google.com/search/docs/monitor-debug/search-operators)
- [Google Search Central: block search indexing with noindex](https://developers.google.com/search/docs/crawling-indexing/block-indexing)
- [Google Search Central: documentation updates, cache: operator](https://developers.google.com/search/updates)
- Based on: TryHackMe, [*Content Discovery*](https://tryhackme.com/room/contentdiscovery)
