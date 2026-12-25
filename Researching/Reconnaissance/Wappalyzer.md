---
title: "Wappalyzer"
created: 2026-03-11
updated: 2026-12-24
type: tool
tags: [tool, osint, recon]
---

# Wappalyzer

Identifies what technologies a website uses — frameworks, CMS, server software, JS libraries, analytics, CDNs, and version numbers.

---

## How to Use

| Method | Details |
|--------|---------|
| **Browser extension** | Install for Chrome/Firefox → click icon on any page → see tech stack |
| **Online lookup** | `wappalyzer.com/lookup/` → enter any URL |
| **CLI** | No longer maintained. The npm package `wappalyzer` had its last release in August 2023. Use `whatweb`, or a tool built on the community fork of its fingerprints, [enthec/webappanalyzer](https://github.com/enthec/webappanalyzer) |

The extension looks at the page your own browser has loaded, so it also works behind a login. That means it can see every page you visit: check its privacy settings before you use it on a client's internal site.

---

## How Detection Works

A long list of patterns is matched against what the server sent. Each technology has its own clues:

| Clue | Example |
|------|---------|
| Response headers | `Server: nginx/1.24.0`, `X-Powered-By: PHP/8.2` |
| Cookie names | `PHPSESSID`, `laravel_session`, `JSESSIONID` |
| Meta tags and HTML | `<meta name="generator" content="WordPress 6.8.1">` |
| Script and link paths | `/wp-content/themes/`, `/wp-content/plugins/` |
| JavaScript variables | `jQuery.fn.jquery` holds the version |

One pattern can also imply another technology: WordPress implies PHP.

---

## What It Reveals

| Category | Examples |
|----------|----------|
| **CMS** | WordPress, Joomla, Drupal, Magento |
| **Frameworks** | React, Angular, Laravel, Django, Express |
| **Server** | Apache, Nginx, IIS + version numbers |
| **JS Libraries** | jQuery, Bootstrap, Vue.js |
| **Programming Language** | PHP, Python, Ruby, Node.js |
| **Analytics** | Google Analytics, Hotjar |
| **CDN / Hosting** | Cloudflare, AWS, Akamai |

---

## Pentest Relevance

**A result is a hint, not proof.** Detection reads headers, cookies, HTML and scripts, and each of those can be hidden, outdated or faked. Confirm a version before you build on it.

A test shows how easy that is. A static page served by Python, with one invented `generator` tag in the HTML:

```text
$ whatweb http://127.0.0.1:8099/
http://127.0.0.1:8099/ [200 OK] HTTPServer[SimpleHTTP/0.6 Python/3.13.18], MetaGenerator[WordPress 6.8.1],
Python[3.13.18], Title[Harbourline Logistics], WordPress[6.8.1]
```

WhatWeb reports WordPress 6.8.1, and there is no WordPress. The contradiction is in the same line: WordPress runs on PHP, not on Python's `SimpleHTTP`. Look for a second, independent clue, such as `/wp-login.php` or `/wp-json/` answering.

**The version isn't the whole story either.** Ubuntu and other distributions put security fixes into the version they shipped and leave its number alone. `Apache/2.4.58 (Ubuntu)` can be fully patched although it looks old, and scanners that go by the banner report it anyway.

What to do with a confirmed result:

1. **Version numbers → exploit search** — if it shows `Apache 2.4.49`, search [[ExploitDB]] for known CVEs
2. **CMS identification → pick the right scanner** — WordPress → [[WPScan]], Joomla → `joomscan`
3. **Framework identification → pick the right wordlist** — Laravel app → use SecLists Laravel routes in [[ffuf]]
4. **Tech stack → narrow attack surface** — PHP + MySQL → test for [[SQL Injection]], Node.js + MongoDB → test for NoSQL injection

---

## Alternatives

- **BuiltWith** — similar online service, more detailed for analytics/advertising tech
- **WhatWeb** — CLI tool on Kali: `whatweb <url>`. Level 1, the default, sends one request. The aggression level `-a 3` sends extra requests to confirm a match, `-a 4` tries the URLs of all plugins and is loud. `whatweb -i hosts.txt --log-json out.json` covers a list of hosts

## Defence

Remove version numbers from headers and error pages (`ServerTokens Prod` in Apache, `server_tokens off` in Nginx, `expose_php = Off`). This takes away an easy clue and stops no attacker who tests the exploit anyway, so patching comes first.

---

## Related Notes

- [[WPScan]] — WordPress-specific scanning
- [[Custom Wordlists]] — tech stack informs wordlist choice
- [[Vulnerability Searching]] — version numbers feed exploit research

## References

- [enthec/webappanalyzer: README and fingerprint format](https://github.com/enthec/webappanalyzer)
- [urbanadventurer/WhatWeb: README](https://github.com/urbanadventurer/WhatWeb)
- [Ubuntu security documentation: daemon version banners](https://documentation.ubuntu.com/security/security-features/network/version-banners/)
- [Snyk Advisor: npm package wappalyzer](https://snyk.io/advisor/npm-package/wappalyzer)
