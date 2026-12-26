---
title: "Nikto"
created: 2026-03-11
updated: 2026-12-25
type: tool
tags: [enumeration, linux, recon, tool]
---

Nikto is an open source web server scanner. It works against any web server, regardless of the application on it, whereas a tool such as [[WPScan]] covers one application in depth. Its checks fall into two groups:

- **Requests for known paths:** default and installation files, CGI scripts, backups and other files that shouldn't be reachable
- **Analysis of the responses:** missing security headers, directory indexing and outdated server versions. Compare an Apache version with the [Apache 2.4 vulnerability list](https://httpd.apache.org/security/vulnerabilities_24.html)

Nikto makes no attempt to avoid detection. In a local test, a default scan sent over 6,000 requests with "Nikto" in the User-Agent.

## Useful Commands

```bash
nikto -h http://TARGET                       # basic scan
nikto -h TARGET -p 80,8080,443               # several ports
nikto -h http://TARGET -id "user:pass"       # HTTP Basic/Digest authentication
nikto -h https://TARGET -ssl                 # force TLS
```

`-id` covers HTTP authentication only. It doesn't fill in a login form.

Scan the web servers that Nmap finds in a network range:

```bash
nmap -p80,8080 192.0.2.0/24 -oG - | nikto -h -
```

Nikto queues only open ports that Nmap names as HTTP, so a web server on an unusual port is skipped.

## Plugins

```bash
nikto -list-plugins
nikto -h http://TARGET -Plugins "headers"
nikto -h http://TARGET -Plugins "apacheusers(enumerate,dictionary:users.txt)"
```

| Plugin | Purpose |
| --- | --- |
| `headers` | Checks the response headers, for example for information disclosure |
| `outdated` | Checks whether the detected server and module versions are outdated |
| `robots` | Parses [[robots.txt]] and adds its paths to the other checks |
| `cgi` | Finds the CGI directories that later tests use |
| `apacheusers` | Requests `/~user` paths, which reveal system accounts on some Apache servers. Does nothing without the `enumerate` option |

Plugin names and options differ between releases, so list them on the installed version.

## Display

`-Display` adds information to the output. Values can be combined, for example `-Display 1E`:

| Value | Shows | Use |
| --- | --- | --- |
| `V` | Verbose output | Follow the scan, or see where it stalls |
| `P` | Scan progress | Estimate the remaining time |
| `E` | All HTTP errors | Diagnose an empty report, for example a blocked scan or a wrong address |
| `1` | Redirects | Identify another host name or path that should be scanned as well |
| `2` | Cookies received | Check the cookie flags, and whether a value contains readable data |
| `3` | All `200` responses | List every path that exists, not only those reported as findings |
| `4` | URLs that require authentication | Find protected areas |

## Tuning

`-Tuning` limits the scan to some categories. Combine them (`-Tuning 23`) or exclude with `x` (`-Tuning x6` is everything except denial of service).

| Option | Category |
| --- | --- |
| `0` | File upload |
| `1` | Interesting files, seen in logs |
| `2` | Misconfigurations and default files |
| `3` | Information disclosure |
| `4` | Injection ([[XSS]], script, HTML) |
| `5` | Remote file retrieval, inside the web root |
| `6` | Denial of service. Exclude it on production systems |
| `7` | Remote file retrieval, server-wide |
| `8` | Command execution or remote shell |
| `9` | [[SQL Injection]] |
| `a` | Authentication bypass |
| `b` | Software identification |
| `c` | Remote source inclusion |
| `d` | Web services (not in older releases) |

## Saving the Report

Nikto takes the format from the file extension, or from `-Format`:

```bash
nikto -h http://TARGET -o report.html
```

## Versions

Distribution packages can be far behind. Ubuntu 24.04 ships 2.1.5, while the project has released 2.6. Results differ a lot between them:

- **2.5** replaced hundreds of OSVDB references and changed the JSON and XML output
- **2.6** removed the OSVDB references as part of a cleanup, sends received cookies by default, and picks a random User-Agent for each request

## Related Notes

- [[Vulnerability Scanning]] — how to read Nikto findings
- [[WPScan]]
- [[ffuf]]

## References

- [CIRT.net: Nikto 2.6.0 release](https://cirt.net/blog/nikto-2-6-0/)
- [CIRT.net: Nikto 2.5.0 release](https://cirt.net/blog/nikto-2-5-0-released/)
- Based on: TryHackMe, [*Web Enumeration*](https://tryhackme.com/room/webenumerationv2)
