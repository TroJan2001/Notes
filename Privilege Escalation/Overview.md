---
title: "Privilege Escalation Overview"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [privesc, concept]
---

Privilege escalation is getting more access than your account was given, by abusing a software bug, a design flaw, or a configuration mistake. MITRE ATT&CK tracks it as tactic TA0004.

It is rarely the goal in itself. It is the step that makes the next one possible: reading other users' data, dumping credentials for lateral movement, installing persistence that survives a password change, or switching off the security tools that would report you.

## Two Variants

**Horizontal privilege escalation:** Taking over another user at the same level. It gives you that user's files, keys, and group memberships, which can open a path to root that your first account didn't have.

**Vertical privilege escalation (privilege elevation):** Moving from a lower privilege level to a higher one — typically from a standard user to administrator or root.

![From www-data a reused password leads sideways to the user maria, and a sudo rule of maria leads up to root.](../Attachments/figures/privilege-escalation-directions.svg)

## The Levels

"Admin" isn't the top of the scale on Windows, and root isn't always unlimited on Linux:

| | Windows | Linux |
| --- | --- | --- |
| **Lowest** | Low integrity, app container: a browser's own sandbox | Service account such as `www-data`, or a container user |
| **Normal** | Standard user, medium integrity | Normal user |
| **In between** | Administrator with a filtered token, medium integrity until UAC elevates it | A user with some `sudo` rights, or a member of `docker` or `disk` |
| **High** | Elevated administrator, high integrity | root |
| **Highest** | `NT AUTHORITY\SYSTEM`, system integrity | root with every capability. Inside a container, root can lack most of them |

Two borders are worth knowing by name:

- **UAC isn't a security boundary.** Microsoft says so itself, and doesn't promise a fix when someone bypasses it. Moving from medium to high integrity as the same administrator is therefore a UAC bypass (ATT&CK **T1548.002**), while moving from a standard user to administrator is a real escalation
- **Administrator to kernel isn't one either.** An administrator can load drivers and turn protections off, so a report should treat local administrator as full control of the host

## Where It Comes From

| Source | Example | Look in |
| --- | --- | --- |
| **Credentials left behind** | Password in a script, history or registry | [[Passwords Usual Spots]], [[History, Config and SSH Files]] |
| **Something privileged runs a file you can change** | Service binary, scheduled task, cron job | [[Windows Services]], [[Scheduled Tasks & Installer Abuse]], [[Exploiting Crontab]] |
| **A right that is stronger than it looks** | `SeImpersonatePrivilege`, `sudo vim`, a SUID binary | [[Abusing Windows Privileges]], [[Sudo Exploitation]], [[SUID & SGID Files]] |
| **A bug in a program or the kernel** | A public CVE with an exploit | [[Abusing vulnerable software]], [[Known Exploits]] |

Try them in this order. The first three use the system as it was configured, so they work again every time. A kernel exploit can crash the host, which makes it the last choice in a real engagement.

## Worked Example: Horizontal, Then Vertical

A web application on a Linux host runs as `www-data`.

1. As `www-data`, a readable backup of the application's configuration holds a database password
2. The user `maria` has the same password for SSH. That is a **horizontal** step: another ordinary account
3. `sudo -l` as `maria` lists one command that runs as root without a password, and it is an editor
4. An editor can start a shell, and that shell runs as root. That is the **vertical** step

Each finding alone would be rated low or medium. Report the chain as one critical path, and name the cheapest link to break, here the reused password.

## Proving It and Leaving Clean

- **Prove it once** — `whoami /all` or `id`, with the host name and the time. Reading `/etc/shadow` or dumping the SAM isn't needed to show that you could
- **Write down every change** — replaced files, changed services, new accounts, and put each one back
- **Ask before a reboot or a kernel exploit** on a production host

## What Defenders See

- **Windows** — a logon with sensitive privileges (4672) by an unexpected account, a new service (7045), a changed group (4732), or a program that runs as SYSTEM although an ordinary user started its parent. See [[Windows Event IDs & Attack Patterns]]
- **Linux** — `sudo` entries in the authentication log, a new SUID file, or a root shell whose parent is a web server

Prevention is mostly housekeeping: least privilege for services and tasks, no write access for users on anything a privileged account runs, unique local administrator passwords, and patches.

---

## Related Notes

- [[Methodology]] — structured approach to finding and exploiting privesc vectors
- [[Privilege Escalation MOC]] — full index of techniques

## References

- [MITRE ATT&CK: Privilege Escalation (TA0004)](https://attack.mitre.org/tactics/TA0004/)
- [Microsoft: Security Servicing Criteria for Windows](https://www.microsoft.com/en-us/msrc/windows-security-servicing-criteria) (what is and isn't a security boundary)
- [Microsoft Learn: Mandatory Integrity Control](https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control)
- [Docker Docs: Docker security, Linux kernel capabilities](https://docs.docker.com/engine/security/)
- [GTFOBins: vim](https://gtfobins.org/gtfobins/vim/)
- Based on: TryHackMe, [*Common Linux Privesc*](https://tryhackme.com/room/commonlinuxprivesc) and [*Linux Privilege Escalation*](https://tryhackme.com/room/linprivesc)
