---
tags: [moc, shells]
---

# Shells

## Core
- [[Shells and Listeners]] — reverse/bind shells, netcat, socat, stabilisation, encryption, one-liners, what to do when nothing connects
- [[Windows Shells]] — how a PowerShell shell works, ConPTY, what Windows records
- [[Restricted Shells]] — recognizing rbash, the way out, better alternatives

## Web Shells
- [[Web Shells]] — PHP, ASP, JSP webshells for HTTP-based access

## Post-Access
- [[File Transfers]] — tools in, results out, also without curl or any connection
- [[Post-Shell Actions]] — first look, credentials, persistence, cleanup

---

## Auto-Index (Dataview)

> [!info] All notes in this section, auto-updated by Dataview

```dataview
LIST WITHOUT ID file.link + " — *" + type + "*"
FROM "Shells"
WHERE type != null AND !contains(file.name, "MOC")
SORT file.name ASC
```
