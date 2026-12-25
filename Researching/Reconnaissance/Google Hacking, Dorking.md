---
title: "Google Hacking, Dorking"
created: 2026-03-11
updated: 2026-12-24
type: technique
tags: [osint, recon, technique]
---

## What Is It

Using Google's advanced search operators to find sensitive content indexed from a target — exposed admin panels, leaked documents, login pages, and more. It is passive: the queries go to Google, not to the target. Opening a result is a request to the target and shows in its logs.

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

- Find admin panels: `site:example.com inurl:admin`
- Find log files with passwords: `filetype:log "password" site:example.com`
- Find directory listings: `intitle:"index of" "backup" site:example.com`
- Find exposed config files: `site:example.com (filetype:env OR filetype:cfg)`
- Find login pages: `site:example.com intitle:login`
- Find PDFs from a target: `site:example.com filetype:pdf`
- Find documents hosted elsewhere: `"Example Corp" "confidential" filetype:pdf -site:example.com`

## A Workflow That Finds Things

1. **Start wide:** `site:example.com`, and look at which hosts appear
2. **Subtract what you know:** add `-site:www.example.com`, then each host you have already seen. What is left are the forgotten subdomains
3. **Go by type:** `filetype:` with `pdf`, `xlsx`, `docx`, `sql`, `log`, `bak`. Download documents and read their metadata with [[ExifTool]]
4. **Leave the domain:** search the company name and email domain on code hosts, paste sites and shared document services, for example `site:docs.google.com "example.com"`
5. **Take ideas from the GHDB:** the [Google Hacking Database](https://www.exploit-db.com/google-hacking-database) on Exploit-DB collects working queries by category

Google says itself that operator results are limited by what is indexed and retrieved, so an empty result doesn't prove that nothing is exposed. Other engines have other indexes: repeat the best queries in Bing and DuckDuckGo. Fast automated queries bring CAPTCHAs, so do this by hand or through an official search API.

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
