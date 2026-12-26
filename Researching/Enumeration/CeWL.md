---
title: "CeWL"
created: 2026-11-15
updated: 2026-12-25
type: tool
tags: [tool, recon, wordlists, osint]
---

# CeWL

CeWL (Custom Word List generator) is a crawler written in Ruby. It follows the links of a website and collects every unique word on its pages, and it can also extract email addresses and document metadata. The output is a base wordlist that contains the organization's own vocabulary, for password attacks or content discovery.

---

## Basic Usage

```bash
cewl http://example.com -w output.txt
```

## Full Example

```bash
cewl -d 2 -m 3 --lowercase --with-numbers -e --email_file emails.txt -w words.txt http://example.com
```

## Flags

| Flag | Purpose |
|------|---------|
| `-w <file>` | Write words to file |
| `-d <depth>` | Spider depth (default 2) |
| `-m <min>` / `-x <max>` | Minimum word length (default 3) and maximum (none) |
| `--lowercase` | Convert all words to lowercase |
| `--with-numbers` | Include words containing digits |
| `-g <n>` | Also return groups of `n` words, for passphrases |
| `-e` | Enable email extraction |
| `--email_file <file>` | Save emails to separate file |
| `-c` | Show word count next to each word |
| `-u <agent>` / `-H <name:value>` | Set the User-Agent, add a header such as a session cookie |
| `-v` | Verbose output |
| `-o`, `--offsite` | Follow links to other sites. Off by default |
| `-a`, `--meta` | Include metadata from documents. Needs `exiftool` |
| `--meta_file <file>` | Save metadata words to file |

---

## Worked Example

Against a small test site of a made-up logistics company:

```text
$ cewl http://127.0.0.1:8099/ -c -e -m 5
Osprey, 3
Harbourline, 2
Kestrel, 2
Logistics, 1
...
Nadia, 1
Haddad, 1
Piraeus, 1

Email addresses found
---------------------
nadia.haddad@example.com
```

The useful entries are the proper nouns: `Osprey` and `Kestrel` are project names and `Piraeus` is a site. Employees often build passwords from such words, but rarely use them unchanged, so apply mangling rules before cracking:

```bash
hashcat --stdout -r rules/best66.rule words.txt | sort -u > candidates.txt
```

Rules turn `Osprey` into variants that satisfy a password policy, such as `Osprey2026!` (see [[Custom Rules]]).

---

## Tips

- Raise the depth with `-d 3` for a deeper crawl — it takes longer, but stays on the target site unless you add `--offsite`. Leave that off, since other sites are out of scope
- Extracted emails can be converted to usernames: `grep -Po '^[^@]+' emails.txt > users.txt`
- Combine CeWL output with document strings for a more complete wordlist (see [[Custom Wordlists]])

## Common Mistakes

- **Pages built by JavaScript.** CeWL reads the HTML the server sends. A single page application gives almost no words, so save the rendered page or read the API answers instead
- **Assuming the email list is complete.** In a test, version 6.1 found an address written in the text but missed one that stood only in a `mailto:` link. `grep -Eoh 'mailto:[^"?]+'` over a saved copy catches those
- **Crawling with a session cookie.** CeWL requests every linked page, which includes logout and delete links

---

## Related Notes

- [[Custom Wordlists]] — full OSINT wordlist building strategy
- [[Crunch]] — pattern-based wordlist generation
- [[ffuf]] — uses wordlists for fuzzing

## References

- [digininja/CeWL: README](https://github.com/digininja/CeWL)
- Based on: TryHackMe, [*Introduction to Wordlists*](https://tryhackme.com/room/introductiontowordlists)
