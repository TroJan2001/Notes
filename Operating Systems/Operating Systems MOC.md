---
tags: [moc, operating-systems, linux]
---

# Operating Systems

How the system under all the other notes works. Read the Linux part in this order: a process has an identity, the identity decides about permissions, systemd starts the processes, and the logs tell what they did.

## Linux Basics
- [[Linux Processes]] — birth, states, identity, open files, reading a process list
- [[Linux Permissions]] — how the kernel decides, umask, ACLs, attributes
- [[systemd]] — units, timers, locking a service in, persistence
- [[Linux Logging]] — the way of a log line, what to trust, how logs disappear

## Communication
- [[Inter-Process Communication (IPC)]] — pipes, sockets, shared memory, signals
- [[Sessions and Full-Duplex Communication]] — who may talk when

## Where It Continues
- [[Logs]] — the most important log files on Linux and Windows
- [[Privilege Escalation MOC]] — when permissions are set wrong
- [[Linux Sandboxing & Access Control]] — seccomp, AppArmor, capabilities
- [[Windows MOC]] — the Windows side

---

## Auto-Index (Dataview)

> [!info] All notes in this section, auto-updated by Dataview

```dataview
LIST WITHOUT ID file.link + " — *" + type + "*"
FROM "Operating Systems"
WHERE type != null AND !contains(file.name, "MOC")
SORT file.name ASC
```
