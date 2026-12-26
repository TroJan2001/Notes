---
title: "dirb"
created: 2026-03-11
updated: 2026-12-25
type: tool
tags: [tool, enumeration, recon]
---

# dirb

dirb is a command-line tool that finds directories and files on a web server by requesting every entry of a wordlist and reporting the paths that exist. It needs no options beyond the URL and searches recursively by default. Because it sends one request at a time, [[ffuf]] or [[Gobuster]] are better suited to large wordlists.

---

## Basic Usage

```bash
dirb http://example.com
```

Uses the default wordlist at `/usr/share/dirb/wordlists/common.txt`.

With a custom wordlist:

```bash
dirb http://example.com /usr/share/wordlists/dirb/big.txt
```

With extensions:

```bash
dirb http://example.com -X .php,.html,.txt
```

---

## Flags

| Flag | Purpose |
|------|---------|
| `-o <file>` | Save output to file |
| `-r` | Don't search recursively. By default dirb also scans every directory it finds |
| `-X <exts>` | Append extensions (e.g., `.php,.html,.bak`) |
| `-a <agent>` | Custom User-Agent string |
| `-c <cookie>` | Send a cookie (e.g., `session=abc123`) |
| `-H <header>` | Add a custom header |
| `-p <proxy[:port]>` | Use a proxy (e.g., `http://127.0.0.1:8080`). The default port is 1080 |
| `-z <ms>` | Delay between requests (milliseconds) |
| `-N <code>` | Ignore responses with this status code |
| `-w` | Don't stop on warning messages |
| `-u <user:pass>` | HTTP authentication |
| `-S` | Silent mode — don't show tested words |

---

## Default Wordlists

Located at `/usr/share/dirb/wordlists/`:

| List | Size | Use |
|------|------|-----|
| `common.txt` | ~4,600 | Quick scan, default |
| `big.txt` | ~20,400 | Thorough scan |
| `small.txt` | ~960 | Very fast, low coverage |
| `vulns/` | varies | Vulnerability-specific paths (Apache, IIS, CGI) |

---

## When to Use dirb vs ffuf/Gobuster

| | dirb | [[ffuf]] / [[Gobuster]] |
|---|------|---------|
| **Speed** | Slow (single-threaded) | Fast (multi-threaded) |
| **Features** | Basic directory scanning | Subdomain, parameter, header fuzzing |
| **Recursion** | On by default | ffuf with `-recursion`, Gobuster has none |
| **Best for** | Quick checks, small lists | Large lists, complex fuzzing |

For serious enumeration, prefer ffuf or Gobuster. dirb is fine for a quick default-wordlist scan.

---

## Related Notes

- [[ffuf]] — fast multi-purpose fuzzer
- [[Gobuster]] — fast directory brute-forcer
- [[Custom Wordlists]] — building targeted wordlists

## References

- [Kali Linux Tools: dirb](https://www.kali.org/tools/dirb/)
