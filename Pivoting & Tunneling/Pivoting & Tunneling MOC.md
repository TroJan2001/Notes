---
updated: 2026-12-25
tags: [moc, network, pivoting]
---

# Pivoting & Tunneling

## Start Here
- [[Pivoting Basics]] — what a pivot is, how to find the next network, which shape and tool to pick, how far to trust a scan

## Tunnels
- [[SSH Tunnels]] — local, remote and dynamic forwarding with an SSH login
- [[Chisel]] — SOCKS and port forwards over HTTP, without SSH access
- [[Ligolo-ng]] — a route into the network instead of a proxy

## Using a Tunnel
- [[SOCKS Proxies]] — what your tool asks for, and who is server and client
- [[Proxychains]] — send programs through a SOCKS proxy, one or several in a row

---

## Auto-Index (Dataview)

> [!info] All notes in this section, auto-updated by Dataview

```dataview
LIST WITHOUT ID file.link + " — *" + type + "*"
FROM "Pivoting & Tunneling"
WHERE type != null AND !contains(file.name, "MOC")
SORT file.name ASC
```
