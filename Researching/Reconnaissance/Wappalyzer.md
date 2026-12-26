---
title: "Wappalyzer"
created: 2026-03-11
updated: 2026-12-25
type: tool
tags: [tool, osint, recon]
---

# Wappalyzer

Wappalyzer is a browser extension that fingerprints the technology stack of a website: CMS, web server, programming language, JavaScript libraries, analytics and CDN, often with version numbers. It matches known patterns against the loaded page and its response headers.

---

## How to Use

| Method | Details |
|--------|---------|
| **Browser extension** | Install it in Chrome or Firefox, open the site and click the icon to see the detected technologies |
| **Online lookup** | `wappalyzer.com/lookup/` checks a URL without installing anything |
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

Example: a static page served by Python, with a false `generator` tag added to the HTML:

```text
$ whatweb http://127.0.0.1:8099/
http://127.0.0.1:8099/ [200 OK] HTTPServer[SimpleHTTP/0.6 Python/3.13.18], MetaGenerator[WordPress 6.8.1],
Python[3.13.18], Title[Harbourline Logistics], WordPress[6.8.1]
```

WhatWeb reports WordPress 6.8.1 although WordPress isn't installed. The same output contradicts the result: WordPress runs on PHP, not on Python's `SimpleHTTP`. Confirm a detection with a second, independent indicator, such as a response from `/wp-login.php` or `/wp-json/`.

**A version number doesn't show the patch level.** Ubuntu and other distributions backport security fixes without changing the upstream version. `Apache/2.4.58 (Ubuntu)` can be fully patched, yet scanners that rely on the banner still report it as vulnerable.

Next steps for a confirmed result:

| Confirmed | Next step |
|-----------|-----------|
| Exact version | Search [[ExploitDB]] and the vendor's advisories. Apache 2.4.49, for example, has a path traversal, CVE-2021-41773 |
| CMS | Run its dedicated scanner: [[WPScan]] for WordPress, `joomscan` for Joomla |
| Framework | Use a matching wordlist in [[ffuf]], such as `Java-Spring-Boot.txt` from SecLists for Spring Boot |
| Language and database | Select the injection tests: [[SQL Injection]] for PHP with MySQL, NoSQL injection for Node.js with MongoDB |

---

## Alternatives

- **BuiltWith** — similar online service, more detailed for analytics/advertising tech
- **WhatWeb** — CLI tool on Kali: `whatweb <url>`. Level 1, the default, sends one request. The aggression level `-a 3` sends extra requests to confirm a match, `-a 4` tries the URLs of all plugins and is loud. `whatweb -i hosts.txt --log-json out.json` covers a list of hosts

## Defence

Remove version numbers from headers and error pages (`ServerTokens Prod` in Apache, `server_tokens off` in Nginx, `expose_php = Off`). This removes an easy source of information but doesn't stop an attacker who simply tries an exploit, so patching has priority.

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
- Based on: TryHackMe, [*Content Discovery*](https://tryhackme.com/room/contentdiscoveryx)
