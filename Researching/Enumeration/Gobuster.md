---
title: "Gobuster"
created: 2026-03-11
updated: 2026-12-25
type: tool
tags: [enumeration, linux, recon, tool]
---

Gobuster is a fast brute-forcer written in Go. It tries every word of a wordlist as a directory, file, DNS subdomain, virtual host, S3 or Google Cloud bucket name, or TFTP file.

**Flags changed in version 3.7.** Distribution packages can be older (Ubuntu 24.04 ships 3.6), so check with `gobuster version` (up to 3.6) or `gobuster --version` (newer). The changes are listed under each mode.

## Modes

| Mode | Finds |
| --- | --- |
| `dir` | Directories and files |
| `dns` | Subdomains, by resolving names |
| `vhost` | Virtual hosts, by changing the `Host` header |
| `fuzz` | Anything: replaces the keyword `FUZZ` in the URL, headers or body |
| `s3` / `gcs` | Open Amazon S3 / Google Cloud buckets |
| `tftp` | Files on a TFTP server |

## Common Flags

| Flag | Long Flag | Description |
| --- | --- | --- |
| `-w` | `--wordlist` | Path to the wordlist, or `-` for stdin |
| `-t` | `--threads` | Concurrent threads (default 10) |
| `-o` | `--output` | Write results to a file |
| `-q` | `--quiet` | No banner |
| | `--no-progress` | No progress display. The short form `-z` is gone since 3.7 |
| | `--delay` | Wait between requests per thread, e.g. `1500ms` |
| | `--no-error` | Hide errors |

`-v` / `--verbose` existed up to 3.6. Newer versions have `--debug` instead.

## dir Mode

```bash
gobuster dir -u http://TARGET -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt -t 64 -x txt,php
```

| Flag | Long Flag | Description |
| --- | --- | --- |
| `-x` | `--extensions` | File extensions to try with each word |
| `-c` | `--cookies` | Cookies to send |
| `-H` | `--headers` | Add a header, e.g. `-H 'Header1: val1' -H 'Header2: val2'` |
| `-k` | `--no-tls-validation` | Skip TLS certificate verification |
| `-n` | `--no-status` | Don't print status codes |
| `-U` / `-P` | `--username` / `--password` | Basic Auth |
| `-s` | `--status-codes` | Show only these status codes |
| `-b` | `--status-codes-blacklist` | Hide these status codes (default 404). Because of that default, `-s` works only with `-b ""` next to it |
| `-r` | `--follow-redirect` | Follow redirects |
| | `--exclude-length` | Hide responses of this length. Use it when the site answers 200 for pages that don't exist |

![Gobuster requests one path per word and sorts answers by status code: 404 hidden, 301 a directory, 200 a file, 403 exists but closed.](../../Attachments/figures/directory-brute-force-loop.svg)

A run against a local test server:

```text
$ gobuster dir -u http://127.0.0.1:8099 -w dirs.txt --no-progress
old-portal           (Status: 301) [Size: 0] [--> /old-portal/]
team                 (Status: 301) [Size: 0] [--> /team/]
docs                 (Status: 301) [Size: 0] [--> /docs/]
robots.txt           (Status: 200) [Size: 119]
```

Gobuster doesn't recurse. Run it again on each directory it finds.

## dns Mode

```bash
gobuster dns --domain example.com -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt
```

`--domain` works in every version. The short forms don't:

| Purpose | Up to 3.6 | 3.7 and later |
| --- | --- | --- |
| Domain | `-d` | `--do`, `-do` (`-d` is now `--delay`) |
| Custom resolver | `-r`, `--resolver` | `--resolver` only |
| Show IP addresses | `-i`, `--show-ips` | Always shown |
| CNAME records | `-c`, `--show-cname` | `-c`, `--check-cname` |

![Zone without a wildcard: dev.example.com resolves, nosuch.example.com gives NXDOMAIN.](../../Attachments/figures/dns-brute-force-normal.svg)

If the domain has a wildcard record every name resolves. Gobuster stops and tells you, and `--wildcard` forces it to go on.

![Zone with a wildcard: a random name resolves to 192.0.2.10 like every wrong guess, and only a name with another address has a record of its own.](../../Attachments/figures/dns-brute-force-wildcard.svg)

## vhost Mode

Name-based virtual hosting lets one web server serve many sites from the same IP address and select the site by the `Host` header. A site without a public DNS record, such as an internal one, can't be found in `dns` mode, but the server still returns it when the header contains the right name. `vhost` mode sends one request per name and compares the responses.

```bash
gobuster vhost -u http://example.com -w WORDLIST --append-domain
gobuster vhost -u http://192.0.2.10 --domain example.com -w WORDLIST --append-domain
```

**`--append-domain` is needed** when the wordlist holds only the first label (`admin`, `dev`). Without it Gobuster sends the bare word as the host name.

Unknown names usually return the default site. Filter it by size with `--exclude-length`. The options for cookies, headers, proxy and TLS are the same as in `dir` mode.

## Related Notes

- [[ffuf]] — more flexible fuzzing
- [[dirb]] — older scanner that recurses
- [[Custom Wordlists]]

## References

- [OJ/gobuster: README and mode options](https://github.com/OJ/gobuster)
- Based on: TryHackMe, [*Web Enumeration*](https://tryhackme.com/room/webenumerationv2)
