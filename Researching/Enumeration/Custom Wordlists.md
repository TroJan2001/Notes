---
title: "Custom Wordlists"
created: 2026-11-15
updated: 2026-12-25
type: technique
tags: [technique, recon, wordlists, osint, brute-force]
---

# Custom Wordlists

A custom wordlist is built from information about the target instead of from generic leaked passwords. Users base passwords on company, product and place names, and developers name directories after their projects, so a few thousand targeted entries can succeed where the 14 million lines of `rockyou.txt` don't. Small lists matter most where each guess is expensive: online logins with a lockout policy, and slow hashes such as bcrypt.

The purpose of the list determines its content:

| Purpose | Words to collect | Sources |
|---------|------------------|----------------------|
| **Passwords** | Company name and abbreviations, products, projects, locations, slogans | Website, press releases, job ads, social media |
| **Usernames** | Employee names, converted to the login format | LinkedIn, document metadata, email addresses |
| **Paths and files** | Routes and plugin directories of the software in use, plus common names such as `admin`, `api`, `dev`, `backup` | [[Wappalyzer]], BuiltWith, response headers, SecLists |

---

## Collecting Words

### Website Crawling

[[CeWL]] crawls the target's website and saves the unique words, and optionally the email addresses, that it finds:

```bash
cewl -d 2 -m 4 -e --email_file emails.txt -w words1.txt http://example.com
```

### Document Harvesting

Published manuals, brochures and reports often contain internal terms that the website itself doesn't use. Download them, convert them to text and split the text into words:

```bash
wget -r -A pdf http://example.com/docs/
find example.com/docs -name '*.pdf' -exec pdftotext {} \;      # writes a .txt next to each PDF
cat example.com/docs/*.txt | tr -cs '[:alnum:]._-' '\n' > raw_words.txt
```

Use `pdftotext` (package `poppler-utils`), not `strings`. Page text inside a PDF is normally compressed, so `strings` and `grep` on the PDF itself find almost none of it.

Extract emails from documents:

```bash
grep -RhioP --include='*.txt' '[A-Za-z0-9._%+-]+@example\.com' example.com/docs > emails_docs.txt
sort -u emails_docs.txt > emails_unique.txt
```

### Name → Username Conversion

One known email address reveals the format an organization uses. If the format is unknown, generate the three most common ones (`nadia.haddad`, `nhaddad`, `nadiah`) from a list of full names, for example from LinkedIn:

```bash
awk '{print tolower($1)"."tolower($2)}' names.txt > users_first.last.txt
awk '{print tolower(substr($1,1,1))tolower($2)}' names.txt > users_flast.txt
awk '{print tolower($1)tolower(substr($2,1,1))}' names.txt > users_firstl.txt
```

### Other Sources

- **Job ads and LinkedIn:** products and versions in use, team names, employee names
- **Certificate Transparency (crt.sh):** hostnames, which often contain project names
- **WHOIS:** contacts and name servers, although most personal data is redacted today
- **Social media:** hashtags, abbreviations, event and project names

---

## Cleaning the Wordlist

Collected lists contain mixed case, Windows line endings, single characters and leftover markup. This pipeline normalizes them and removes duplicates:

```bash
cat words1.txt words2.txt \
  | tr '[:upper:]' '[:lower:]' \
  | tr -d '\r' \
  | grep -P '^[a-z0-9][a-z0-9._-]{4,}$' \
  | sort -u > words_clean.txt
```

The `grep` pattern keeps an entry only if it:

- starts with a letter or digit,
- contains nothing but `a-z`, `0-9`, `.`, `_` and `-`,
- has at least five characters. Lower `{4,}` if the company or a product has a shorter name.

For passwords, generate variants with rules at cracking time ([[Custom Rules]]) instead of storing them in the file.

---

## Pattern-Based Generation

When the format is known, for example a default password made of `dock` and four digits, [[Crunch]] generates every matching value:

```bash
crunch 8 8 -t dock%%%% -o dock.txt      # 10,000 lines
```

---

## Pre-Made Wordlist Locations

| List | Path | Use |
|------|------|-----|
| **rockyou.txt** | `/usr/share/wordlists/rockyou.txt` | General password cracking (14M entries). Kali ships it compressed: `sudo gunzip /usr/share/wordlists/rockyou.txt.gz` |
| **SecLists** | `/usr/share/seclists/` | Passwords, directories, subdomains, usernames, payloads |

---

## Related Notes

- [[CeWL]] — website word scraping
- [[Crunch]] — pattern-based password generation
- [[ffuf]] — directory and subdomain fuzzing
- [[Gobuster]] — directory brute-forcing
- [[Hydra]] — login brute-forcing
- [[John Basics]] — offline password cracking

## References

- [Kali Linux Tools: wordlists](https://www.kali.org/tools/wordlists/)
- [danielmiessler/SecLists: README](https://github.com/danielmiessler/SecLists)
- Based on: TryHackMe, [*Introduction to Wordlists*](https://tryhackme.com/room/introductiontowordlists)
