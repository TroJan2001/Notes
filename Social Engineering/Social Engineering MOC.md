---
updated: 2026-12-25
tags: [moc, social-engineering]
---

# Social Engineering

## Concepts
- [[Social Engineering Principles]] — six levers, biases, what a pretext is made of, defenses

## Attacks
- [[Phishing Attacks]] — types, email spoofing, SPF/DKIM/DMARC, QR codes, ClickFix, campaign lifecycle
- [[Vishing and Help Desk Attacks]] — phone calls, password resets, MFA fatigue, cloned voices
- [[Device Code and Consent Phishing]] — access without a password on the real login page
- [[Business Email Compromise]] — payment fraud, taken-over mailboxes, first hours
- [[Physical Social Engineering]] — doors, badges, USB sticks, running a test safely

## Practical
- [[Credential Harvesting with SET]] — SET credential harvester setup and usage

---

## Auto-Index (Dataview)

> [!info] All notes in this section, auto-updated by Dataview

```dataview
LIST WITHOUT ID file.link + " — *" + type + "*"
FROM "Social Engineering"
WHERE type != null AND !contains(file.name, "MOC")
SORT file.name ASC
```
