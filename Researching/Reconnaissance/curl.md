---
title: "curl"
created: 2026-03-11
updated: 2026-12-25
type: tool
tags: [tool, recon, http]
---

# curl

curl is a command-line client that sends a single request and prints the response. In web testing it gives full control over the method, headers, cookies and body, without the changes a browser makes. Besides HTTP and HTTPS it supports FTP, SFTP, SCP, SMTP and many other protocols.

---

## Basic Usage

```bash
curl http://example.com
```

## Flags

| Flag | Purpose |
|------|---------|
| `-X <method>` | HTTP method (GET, POST, PUT, DELETE) |
| `-d <data>` | Send POST data. Sets the method to POST by itself |
| `--data-urlencode <data>` | Same, but URL-encodes the value. Use it for payloads with `&`, `+` or spaces |
| `--json <data>` | Send JSON with the right headers (curl 7.82 and later) |
| `-F <name=value>` | Send a multipart form, e.g. `-F "file=@shell.php"` for uploads |
| `-H <header>` | Add/override a header |
| `-b <cookies>` | Send cookies (string or file) |
| `-c <file>` | Save response cookies to file |
| `-L` | Follow redirects |
| `-s` | Silent mode (no progress bar) |
| `-v` | Verbose — show request/response headers |
| `-I` | Fetch headers only (HEAD request) |
| `-o <file>` | Save output to file |
| `-O` | Save with remote filename |
| `-k` | Skip TLS certificate verification |
| `-A <agent>` | Set User-Agent string |
| `-x <proxy>` | Use a proxy (e.g., Burp: `http://127.0.0.1:8080`) |
| `-u user:pass` | Basic authentication |
| `--path-as-is` | Don't collapse `../` in the URL. Needed for path traversal tests |
| `--resolve <host:port:addr>` | Use this IP for a host name, e.g. to test a virtual host |
| `-w <format>` | Print details after the transfer, e.g. `-w "%{http_code}\n"` |

---

## Common Pentest Examples

### GET with custom header

```bash
curl -H "Authorization: Bearer <token>" http://example.com/api/users
```

### POST with form data

```bash
curl -X POST -d "username=admin&password=test" http://example.com/login
```

### POST with JSON

```bash
curl -X POST -H "Content-Type: application/json" -d '{"user":"admin"}' http://example.com/api
```

### Send cookies

```bash
curl -b "session=abc123; admin=true" http://example.com/dashboard
```

### View response headers only

```bash
curl -I http://example.com
```

### Follow redirects and save output

```bash
curl -L -o page.html http://example.com/redirect
```

### Path traversal

```bash
curl --path-as-is "http://example.com/static/../../../../etc/passwd"
```

Without the flag curl turns that into `/etc/passwd` before it sends the request.

### Proxy through Burp Suite

```bash
curl -x http://127.0.0.1:8080 -k http://example.com
```

---

## Related Notes

- [[ffuf]] — automated fuzzing
- [[Hydra]] — login brute-forcing
- [[HTTP Server]]

## References

- [curl: manual page](https://curl.se/docs/manpage.html)
