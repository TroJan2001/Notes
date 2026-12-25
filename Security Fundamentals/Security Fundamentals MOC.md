---
updated: 2026-12-24
tags: [moc, security, fundamentals]
---

# Security Fundamentals

Core security concepts, principles, and governance.

## Concepts
- [[Security Principles]] — CIA triad, defense in depth, least privilege
- [[Security Models]] — Bell-LaPadula, Biba, Clark-Wilson, microsegmentation
- [[Risk Management]] — risk formula, context, management cycle, risk responses
- [[Auditing]] — Linux audit log: rules, aureport and ausearch, a worked example from brute force to sudo rule
- [[Incident Response]] — IR phases, containment, recovery

---

## Auto-Index (Dataview)

> [!info] All notes in this section, auto-updated by Dataview

```dataview
LIST WITHOUT ID file.link + " — *" + type + "*"
FROM "Security Fundamentals"
WHERE type != null AND !contains(file.name, "MOC")
SORT file.name ASC
```
