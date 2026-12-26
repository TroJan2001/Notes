---
title: "ffuf"
created: 2026-03-11
updated: 2026-12-25
type: tool
tags: [tool, enumeration, recon, fuzzing]
---

# ffuf

Fast web fuzzer written in Go. Replaces `FUZZ` in any part of a request with each line from a wordlist. Used for directory discovery, subdomain enumeration, parameter fuzzing, and login brute-forcing.

![The keyword FUZZ in the path, a query parameter, the Host header or the POST body, with what each position finds.](../../Attachments/figures/ffuf-keyword-positions.svg)

---

## Directory Discovery

```bash
ffuf -w /usr/share/wordlists/dirb/common.txt -u http://example.com/FUZZ
```

With extensions:

```bash
ffuf -w wordlist.txt -u http://example.com/FUZZ -e .php,.html,/ -mc 200,301,302
```

## Subdomain Discovery

```bash
ffuf -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
     -H "Host: FUZZ.example.com" -u http://example.com -fs 0
```

`-fs 0` filters out empty responses. If subdomains return varied content, use the two-pass technique: run once without `-fs`, note the response size that most results share (the "default" page), then re-run with `-fs {size}` to filter those out and surface real subdomains. `-ac` does that calibration for you.

## Parameter Fuzzing

GET parameters:

```bash
ffuf -w wordlist.txt -u http://example.com/page?FUZZ=value
```

POST parameters:

```bash
ffuf -w wordlist.txt -X POST -d "FUZZ=value" \
     -H "Content-Type: application/x-www-form-urlencoded" -u http://example.com/login
```

## Username Enumeration

```bash
ffuf -w names.txt -X POST \
     -d "login=FUZZ&mail=a%40example.com&pass1=zq7&pass2=zq7" \
     -H "Content-Type: application/x-www-form-urlencoded" \
     -u http://example.com/register -mr "name is taken"
```

## Multi-Wordlist (Login Brute-Force)

Give each wordlist its own keyword after a colon, here `USER` and `PASS`:

```bash
ffuf -w users.txt:USER,passwords.txt:PASS -X POST \
     -d "username=USER&password=PASS" \
     -H "Content-Type: application/x-www-form-urlencoded" \
     -u http://example.com/login -fc 200
```

ffuf tries every combination by default (`-mode clusterbomb`). Use `-mode pitchfork` to pair line 1 with line 1, for example with leaked username and password pairs. `-fc 200` assumes that a failed login returns 200 and a successful one redirects, so check that first.

---

## Flags

| Flag | Purpose |
|------|---------|
| `-w <file>` | Wordlist (use `:NAME` for multi-wordlist) |
| `-u <url>` | Target URL with `FUZZ` keyword |
| `-X <method>` | HTTP method (GET, POST, etc.) |
| `-d <data>` | POST body |
| `-H <header>` | Add/override a header |
| `-e <exts>` | Extensions to append (`.php,.html,/`) |
| `-mc <codes>` | Match HTTP status codes (default: 200-299,301,302,307,401,403,405,500) |
| `-fc <codes>` | Filter (exclude) status codes |
| `-fs <size>` | Filter by response size |
| `-fl <lines>` | Filter by line count |
| `-fw <words>` | Filter by word count |
| `-mr <regex>` | Match response body regex |
| `-fr <regex>` | Filter response body regex |
| `-t <threads>` | Thread count (default 40) |
| `-r` | Follow redirects |
| `-o <file>` | Output to file |
| `-of <fmt>` | Output format (json, ejson, html, md, csv, ecsv, all). Default json |
| `-ac` | Calibrate filters automatically |
| `-mode <mode>` | Combine wordlists: clusterbomb, pitchfork, sniper |
| `-request <file>` | Read a raw request, e.g. saved from Burp |

---

## Related Notes

- [[Gobuster]] — simpler directory brute-forcer
- [[dirb]] — older directory scanner
- [[Custom Wordlists]] — building targeted wordlists
- [[Nikto]] — web vulnerability scanner

## References

- [ffuf/ffuf: README and usage](https://github.com/ffuf/ffuf)
- Based on: TryHackMe, [*Authentication Bypass*](https://tryhackme.com/room/authenticationbypass)
