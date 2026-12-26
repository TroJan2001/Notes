---
title: "Python Recon Scripts"
created: 2026-11-17
updated: 2026-12-25
type: technique
tags: [python, recon, scripting, technique]
---

Python scripts for web reconnaissance and enumeration. [[Gobuster]] and [[ffuf]] are faster for plain brute-forcing. A custom script is justified when the target needs special handling, such as a login before each request, a non-standard "not found" page, or a wordlist built from the target's own content.

## Subdomain and Directory Enumeration with `requests`

Both tasks use the same method: build a URL from each word, request it, and compare the response with a baseline, which is the response for a name that doesn't exist. `find_hosts` places the word in front of the domain, `find_paths` places it in the path:

```python
import requests

def probe(url, timeout=3):
    """Return (status, size, redirect target), or None if there is no answer."""
    try:
        r = requests.get(url, timeout=timeout, allow_redirects=False)
    except (requests.ConnectionError, requests.Timeout):
        return None
    return r.status_code, len(r.content), r.headers.get("Location", "")

def find_hosts(domain, words, scheme="http"):
    if probe(f"{scheme}://zz9x7q.{domain}"):
        print("[!] Random name answers as well (wildcard DNS): compare sizes")
    for word in words:
        answer = probe(f"{scheme}://{word}.{domain}")
        if answer:
            yield f"{word}.{domain}", *answer

def find_paths(base, words, suffix=""):
    missing = probe(f"{base}/zz9x7q{suffix}")      # baseline: a path that doesn't exist
    if missing is None:
        raise SystemExit("No answer from the server")
    for word in words:
        answer = probe(f"{base}/{word}{suffix}")
        if answer and answer[:2] != missing[:2]:
            yield f"/{word}{suffix}", *answer

for hit in find_paths("http://192.0.2.45", ["admin", "backup", "login"], ".php"):
    print(hit)
```

| Status | Interpretation | Next step |
|--------|----------------|-----------|
| `200` | The path exists, unless the baseline returns `200` as well | Compare the size with the baseline |
| `301`, `302` | Redirect | Read the target: a trailing slash indicates a directory, a login page indicates protected content |
| `401`, `403` | The path usually exists, but access is refused. Some servers block a name pattern whether or not the file exists | Enumerate below it, and repeat the request after a login |
| `404` | Not found | Ignore |

- **Baseline request.** With wildcard DNS every subdomain resolves, and some sites answer `200` for every path. The status and size of the baseline show which responses to ignore. If the "not found" page repeats the requested path, its size varies with every word, so compare sizes with a small tolerance.
- **`allow_redirects=False`** keeps the `301` or `302` and its target visible. By default `requests` follows redirects and returns only the final page.
- **Limitation of `find_hosts`:** it sends HTTP requests, so hosts without a web server on that port are missed. `gobuster dns` and `dnspython` query the DNS server directly, which is faster and also finds those hosts.

## Web Scraping with `BeautifulSoup`

Extract links, emails, credentials, or hidden fields from HTML:

```python
import requests
from bs4 import BeautifulSoup

r = requests.get("http://example.com")
soup = BeautifulSoup(r.text, "html.parser")

# Extract all links
links = [a["href"] for a in soup.find_all("a", href=True)]

# Extract all form fields (find hidden inputs, CSRF tokens)
for form in soup.find_all("form"):
    for inp in form.find_all("input"):
        print(inp.get("name"), inp.get("value"), inp.get("type"))

# Extract emails with regex
import re
emails = re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', r.text)
```

Install: `pip3 install beautifulsoup4`

## Automated File Downloads

By default `requests` loads the whole response body into memory, which fails for large files such as database backups. With `stream=True` the body is read in chunks, and each chunk is written to disk before the next one is fetched:

```python
def download(url, path):
    with requests.get(url, stream=True, timeout=30) as r:
        r.raise_for_status()                 # stop on 403 or 404 instead of saving the error page
        with open(path, "wb") as f:
            for part in r.iter_content(chunk_size=65536):
                f.write(part)
```

The file must be opened in binary mode (`"wb"`). The chunks are `bytes`, and writing them to a file opened in text mode raises a `TypeError`.

## Programmatic Nmap with `python-nmap`

`python-nmap` starts Nmap and returns the results as Python dictionaries:

```python
import nmap

scanner = nmap.PortScanner()
scanner.scan("192.168.1.0/24", "22,80,443", arguments="-sV")

for host in scanner.all_hosts():
    for port in scanner[host].all_tcp():
        state = scanner[host]["tcp"][port]["state"]
        service = scanner[host]["tcp"][port]["name"]
        print(f"{host}:{port} — {state} ({service})")
```

Install: `pip3 install python-nmap` (requires nmap installed on system)

## Related Notes

- [[Python Network Scripts]] — ARP scanning, packet manipulation
- [[Python Exploitation Scripts]] — hash cracking, brute-force, Impacket
- [[Python Pentest Libraries]] — full library reference

## References

- [Requests documentation: redirection and history](https://requests.readthedocs.io/en/latest/user/quickstart/#redirection-and-history)
- Based on: TryHackMe, [*Python: Pentesting Scripts*](https://tryhackme.com/room/pythonpentestingscripts)
