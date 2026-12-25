---
title: "Resources"
created: 2026-03-11
updated: 2026-12-24
type: tool
tags: [linux, tool]
---

External pages I come back to during a test, sorted by when they are needed.

## Recon and Enumeration

- [SecLists](https://github.com/danielmiessler/SecLists/tree/master) — wordlists for directories, users, passwords and payloads
- [crt.sh](https://crt.sh/) and [Entrust CT search](https://ui.ctsearch.entrust.com/ui/ctsearchui) — certificate transparency logs, a passive way to find host names
- [OWASP favicon database](https://community.owasp.org/favicons_database) — hash of a favicon to the software behind it
- [Gobuster](https://github.com/OJ/gobuster) — directories, DNS names and virtual hosts

## Nmap

- [NSE usage](https://nmap.org/book/nse-usage.html) — script categories and arguments
- [NSE script list](https://nmap.org/nsedoc/) — every script with its options
- [Firewall and IDS evasion switches](https://nmap.org/book/man-bypass-firewalls-ids.html)

## Vulnerability Research

- [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) — what is used in real attacks
- [CVE records as JSON](https://github.com/CVEProject/cvelistV5) — the official records, easy to script
- [FIRST: EPSS](https://www.first.org/epss/) — probability that a CVE is exploited in the next 30 days
- [Exploit-DB](https://www.exploit-db.com/) — public exploit code, see [[ExploitDB]]

## Web and AI

- [HackTricks](https://book.hacktricks.xyz/welcome/readme) — techniques by service and vulnerability class
- [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/index.html#div-bestpractices_configuration-proposal) — recommended response headers with values
- [OWASP Top 10 for LLM Applications 2026](https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/tree/main/2026) — see [[OWASP LLM Top 10]] and [[OWASP Top 10 for Agentic Applications]]

## Privilege Escalation

- [GTFOBins](https://gtfobins.org/) — what a Unix binary can do with SUID, sudo or capabilities
- [InternalAllTheThings: Linux privilege escalation](https://swisskyrepo.github.io/InternalAllTheThings/redteam/escalation/linux-privilege-escalation/)
- [netbiosX checklist: Linux privilege escalation](https://github.com/netbiosX/Checklists/blob/master/Linux-Privilege-Escalation.md)
- [Total OSCP Guide: Linux privilege escalation](https://sushant747.gitbooks.io/total-oscp-guide/privilege_escalation_-_linux.html)
- [Payatu: guide to Linux privilege escalation](https://payatu.com/guide-linux-privilege-escalation)

## Traffic and Files

- [Wireshark documentation](https://www.wireshark.org/docs/)
- [Wireshark display filters](https://wiki.wireshark.org/DisplayFilters) and [how to build them](https://www.wireshark.org/docs/wsug_html_chunked/ChWorkBuildDisplayFilterSection.html)
- [List of file signatures](https://en.wikipedia.org/wiki/List_of_file_signatures#External_links) — magic numbers
- [How email protocols work](https://computer.howstuffworks.com/e-mail-messaging/email3.htm)
