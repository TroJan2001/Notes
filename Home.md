---
updated: 2026-12-25
tags: [home, index]
---

# Cybersecurity Notes

## Maps of Content

- [[Network Exploitation MOC]] — Nmap, services, Metasploit, firewalls
- [[Web Pentesting MOC]] — XSS, SQLi, LFI, command injection, recon tools
- [[Privilege Escalation MOC]] — Linux & Windows privesc techniques
- [[Shells MOC]] — Reverse shells, Windows shells, web shells, file transfers
- [[Pivoting & Tunneling MOC]] — SOCKS, SSH tunnels, Chisel, Ligolo-ng, Proxychains
- [[Encryption & Hashing MOC]] — Crypto, John the Ripper, hashing
- [[Windows MOC]] — Processes, AD, Kerberos, networking protocols
- [[Binary Exploitation MOC]] — Stack and heap overflows, ROP, format strings, protections
- [[Operating Systems MOC]] — Linux processes, permissions, systemd, logging
- [[Social Engineering MOC]] — Phishing, vishing, payment fraud, device codes, physical tests
- [[DevSecOps MOC]] — Docker, Kubernetes, container security
- [[Researching MOC]] — OSINT, vulnerability research, file discovery, forensics

## Quick Access

### Top Tools
- [[Nmap NSE & Commands]] / [[Nmap Basic Port Scans]]
- [[Gobuster]] / [[ffuf]] / [[Nikto]]
- [[Hydra]] / [[John Basics]]
- [[Metasploit]] / [[Msfvenom]] / [[Meterpreter]]
- [[Sqlmap]] / [[WPScan]] / [[Burp Suite]]

### Common Attacks
- [[SQL Injection]] / [[Command Injection]] / [[XSS]]
- [[LFI & RFI]] / [[Log Poisoning]]
- [[JWT Attacks]] / [[NoSQL Injection]] / [[Prototype Pollution]]
- [[NTLM Relay and Coercion]] / [[AD CS Attacks (ESC1 to ESC17)]]
- [[LLM Prompt Injection]] / [[OWASP Top 10 for Agentic Applications]]
- [[Shells and Listeners]] / [[SSH Tunnels]]

### Privilege Escalation Cheat Sheet
- [[SUID & SGID Files]] / [[Exploiting Crontab]] / [[Exploiting PATH Variable]]
- [[Automated Enumeration Tools]] / [[Basic Enumeration]]

## Other Topics
- [[Wireless Security MOC]] — Wi-Fi, Bluetooth, RFID/NFC, IoT protocols
- [[Mobile Security MOC]] — App architecture, static/dynamic analysis, OWASP Mobile Top 10
- [[Cloud Security MOC]] — Service models, IAM, storage, networking, IMDS & SSRF
- [[AI Security MOC]] — AI security umbrella: ML security (adversarial ML, poisoning, drift, CSCE 704) + LLM security (prompt injection, jailbreaking, OWASP lists for LLMs and agents)
- [[Pentesting Methodology MOC]] — PTES, Kill Chain, threat modeling (STRIDE/DREAD/PASTA/ATT&CK), frameworks
- [[Security Fundamentals MOC]] — CIA triad, security models, risk management, auditing, IR
- [[Blue Team MOC]] — SOC operations, SIEM/Splunk, Event IDs, IR lifecycle, MITRE ATT&CK, Pyramid of Pain
- [[Python Scripting MOC]] — Pentest scripts, network tools, exploitation patterns, library reference

## Resources
- [[Resources]] — External links, cheatsheets, references

---

## Vault Stats (Dataview)

> [!tip] Install the **Dataview** community plugin to see these queries live

### Recently Modified
```dataview
LIST WITHOUT ID file.link + " — *" + type + "*"
FROM ""
WHERE type != null
SORT file.mtime DESC
LIMIT 10
```

### All Tools
```dataview
LIST
FROM ""
WHERE type = "tool"
SORT file.name ASC
```

### All Techniques
```dataview
LIST
FROM ""
WHERE type = "technique"
SORT file.name ASC
```

### Orphan Notes (no backlinks)
```dataview
LIST
FROM ""
WHERE length(file.inlinks) = 0 AND !contains(file.name, "MOC") AND file.name != "Home" AND file.name != "Readme"
```
