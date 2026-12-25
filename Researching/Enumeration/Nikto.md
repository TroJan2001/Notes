---
title: "Nikto"
created: 2026-03-11
updated: 2026-12-24
type: tool
tags: [enumeration, linux, recon, tool]
---

Nikto is a web server scanner. It works on any web server, unlike application-specific tools such as [[WPScan]], and looks for:

- Sensitive and default files
- Outdated servers and programs (compare with the [Apache 2.4 vulnerability list](https://httpd.apache.org/security/vulnerabilities_24.html))
- Server and software misconfigurations, such as directory indexing, CGI scripts and missing security headers

It is loud by design. A default scan sent over 6,000 requests to a local test server, with "Nikto" in the User-Agent.

## Useful Commands

```bash
nikto -h http://TARGET                       # basic scan
nikto -h TARGET -p 80,8080,443               # several ports
nikto -h http://TARGET -id "user:pass"       # HTTP Basic/Digest authentication
nikto -h https://TARGET -ssl                 # force TLS
```

`-id` covers HTTP authentication only. It doesn't fill in a login form.

Feed it web servers that Nmap found, across a network range:

```bash
nmap -p80,8080 192.0.2.0/24 -oG - | nikto -h -
```

Nikto queues only open ports that Nmap names as HTTP, so a web server on an unusual port is skipped.

## Plugins

```bash
nikto -list-plugins
nikto -h http://TARGET -Plugins "apacheusers"
nikto -h http://TARGET -Plugins "apacheusers(enumerate,dictionary:users.txt)"
```

| Plugin Name | Description |
| --- | --- |
| `apacheusers` | Tries to enumerate system users through Apache (`/~user`) |
| `cgi` | Looks for CGI directories |
| `robots` | Reads [[robots.txt]] and passes the paths to other checks |
| `headers` | Checks the response headers |
| `outdated` | Compares the server version with the latest known one |

Names and options differ between releases, so list them on the version you run.

## Display

Set with `-Display`:

| Argument | Description | Use |
| --- | --- | --- |
| `1` | Show redirects | The server may send you to another path that you should scan instead |
| `2` | Show cookies received | Session handling, and sometimes data that shouldn't be in a cookie |
| `3` | Show all 200/OK responses | See everything that exists |
| `E` | Show HTTP errors | Find out why a scan returns nothing |
| `V` | Verbose | Follow the scan request by request |

## Tuning

`-Tuning` limits the scan to some categories. Combine them (`-Tuning 23`) or exclude with `x` (`-Tuning x6` is everything except denial of service).

| Option | Category |
| --- | --- |
| `0` | Uploading files to the server |
| `1` | Paths known from attack logs |
| `2` | Default files and wrong settings |
| `3` | Pages that give away internal information |
| `4` | [[XSS]] and other injection into the page |
| `5` | Reading files within the web root |
| `6` | Tests that can crash the service. Leave them out on production |
| `7` | Reading files anywhere on the server |
| `8` | Running commands on the server |
| `9` | [[SQL Injection]] |
| `a` | Getting past a login |
| `b` | Recognising the installed software |
| `c` | Loading code from another server into a page |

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
