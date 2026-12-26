---
title: "Methodology"
created: 2026-11-16
updated: 2026-12-25
type: methodology
tags: [methodology, privesc, enumeration]
---

# Privilege Escalation Methodology

Local privilege escalation follows the same process on every host: establish the context, enumerate systematically, record all findings, then exploit the most direct and least risky path. The enumeration below is organized into four areas:

1. **Privileges and group memberships**: rights that the current account already has
2. **Credentials and readable files**: passwords, keys and hashes
3. **Writable resources of privileged processes**: scripts, service binaries, libraries and configuration
4. **Outdated software**: kernel, SUID programs and services with a public exploit

The first three areas cover configuration weaknesses, the fourth covers software vulnerabilities:

| | Configuration weakness | Software vulnerability |
|--|------------------------|------------------------|
| **Example** | `sudo vim`, a writable service binary | An unpatched kernel |
| **Effect of patching** | None, the weakness remains on a fully updated system | Removes the vulnerability |
| **Reliability** | High and repeatable | Depends on the exact version, build and settings |
| **Risk to the host** | Low | A kernel exploit can crash the system |

Check for configuration weaknesses first and keep kernel exploits for last.

---

## Situational Awareness

These facts determine which checks and tools apply:

| Check | Linux | Windows | Relevance |
|-------|-------|---------|-----------|
| Role of the host | `hostname`, `ss -tlnp` | `hostname`, `netstat -ano` | Which credentials and services to expect |
| Domain membership | `realm list` | `systeminfo` (Domain) | Domain credentials and policies are in scope of the search |
| Account and groups | `id` | `whoami /all` | The account may already be in a privileged group |
| System and version | `cat /etc/os-release`, `uname -r` | `systeminfo` | Applicable exploits and tool builds |

---

## Enumeration

### Command Reference

Linux:

```bash
sudo -l                                                      # sudo rules
find / -perm /6000 -type f 2>/dev/null                       # SUID and SGID files
getcap -r / 2>/dev/null                                      # file capabilities
grep -riE 'passw|secret|api_?key' /etc /opt /var/www 2>/dev/null | head -50
cat /etc/crontab; ls -la /etc/cron.*; systemctl list-timers --all
find / -writable -type f -not -path '/proc/*' -not -path '/sys/*' 2>/dev/null
ss -tulpn                                                    # listening services
```

Windows (PowerShell):

```powershell
whoami /all                                                  # groups and privileges
cmdkey /list                                                 # saved credentials
schtasks /query /fo LIST /v                                  # scheduled tasks
Get-CimInstance Win32_Service | Select-Object Name, StartName, PathName
Get-HotFix                                                   # installed updates
netstat -ano                                                 # listening services
```

### 1. Privileges and Group Memberships

| Check | Linux | Windows |
|-------|-------|---------|
| Privileged groups | `sudo`, `wheel`, `docker`, `disk` | Administrators, Backup Operators |
| Individual rights | `sudo -l`, see [[Sudo Exploitation]] | `whoami /priv`, see [[Abusing Windows Privileges]] |
| Programs that run as another user | SUID and SGID files, see [[SUID & SGID Files]] | |
| File capabilities | `getcap -r /`, see [[Capabilities]]. A SUID search doesn't show them | |

A SUID program that can run commands or access arbitrary files provides the rights of its owner directly.

Review the other accounts as well:

| Question | Linux | Windows |
|----------|-------|---------|
| Who has administrator rights without needing them, service accounts included? | `getent group sudo wheel` | `net localgroup Administrators` |
| Is password guessing practical? | `/etc/security/pwquality.conf`, `/etc/login.defs` | `net accounts` |
| Are guest or default accounts enabled, possibly with their default password? | `getent passwd` (accounts with a login shell) | `Get-LocalUser` (column `Enabled`) |

### 2. Credentials and Readable Files

A stored password for a privileged account is the most direct path, because it requires no exploit.

| System | Locations | Details |
|--------|-----------|---------|
| **Linux** | `/etc/shadow`, SSH private keys, shell history, environment variables, application configuration with database passwords or API keys | [[History, Config and SSH Files]] |
| **Windows** | Saved credentials (`cmdkey /list`, used with `runas /savecred`), PowerShell history, `Unattend.xml` and other Sysprep files, `web.config`, registry | [[Passwords Usual Spots]] |

Test each password against the other accounts on the host.

### 3. Writable Resources of Privileged Processes

Identify everything that runs with higher privileges, list the files it uses, and check for write access to each file **and its directory**.

| Privileged process | Check |
|--------------------|-------|
| Cron job or systemd timer | The script, every file it calls, and the directories in its `PATH`. See [[Exploiting Crontab]] |
| Cron job with a wildcard, such as `tar czf /srv/backup/www.tgz *` | Write access to the working directory. `tar` treats files named `--checkpoint=1` and `--checkpoint-action=exec=sh stage.sh` as options and runs the script |
| Windows scheduled task | Permissions of the program it starts. See [[Scheduled Tasks & Installer Abuse]] |
| Service running as root or SYSTEM | Binary, libraries and configuration files. On Windows also the access list of the service. See [[Windows Services]] |
| Windows service with an unquoted path | For `C:\Program Files\Stock Sync\agent.exe` without quotes, Windows tries `C:\Program.exe` first, then `C:\Program Files\Stock.exe`. A program placed there runs as the service account |
| Software installed on Windows | Write access to directories in the system `PATH`, program directories and registry keys |
| World-writable files on Linux | Whether a privileged process runs or reads them |

A service that runs as root or SYSTEM without needing to isn't an escalation path by itself, but it increases the impact of any other weakness in it.

### 4. Outdated Software

Compare the versions of the kernel, SUID programs and services with known vulnerabilities, see [[Legacy Packages]] and [[Known Exploits]].

### Network Exposure

Check the listening services from the inside:

- Databases and management interfaces bound to `127.0.0.1` don't appear in an external port scan and are often less protected.
- Services bound to `0.0.0.0` with weak authentication, unnecessary open ports and overly permissive firewall rules belong in the report, even if they don't lead to root on this host.

---

## Prioritization

Rank findings by what still has to happen before they lead to a privileged shell:

| Priority | Finding | Remaining requirement |
|----------|---------|-----------------------|
| **Highest** | Password of root or an administrator | None |
| **High** | `sudo` rule or SUID program that can start a shell | None beyond the right syntax |
| **Medium** | Writable script in a root cron job | The next run |
| **Lower** | Weak permissions on a service | A restart of the service, which may not be permitted |
| **Last** | Kernel exploit | A matching version, and the client's agreement to the risk of a crash |

A SUID root binary that you can write to isn't a direct path on Linux, because modifying the file clears the SUID bit. Check for a writable library or configuration file that it loads instead.

### Chaining Findings

Review the findings in combination. Two weaknesses with low severity can form a complete escalation path if they concern the same file, account or service:

```
pspy:   UID=0  /usr/bin/python3 /srv/tools/cleanup.py      runs every hour
ls -l:  -rw-rw-r-- deploy staff  /srv/tools/cleanup.py     current user is in the group staff
```

The first line shows an ordinary scheduled job, the second an ordinary group permission. Combined, they allow every member of `staff` to run code as root at the next full hour. Report such a chain as one finding, rated by its combined impact.

---

## Tools

### Offensive Enumeration

| Tool | System | Purpose |
|------|--------|---------|
| **LinPEAS** | Linux | Checks most of the areas above, see [[Automated Enumeration Tools]] |
| **WinPEAS** | Windows | The Windows counterpart, see [[Windows Automated Enumeration Tools]] |
| **PowerUp** | Windows | PowerShell script for service misconfigurations and unquoted paths |

Verify each result manually. The tools report false positives and can't assess the logic of custom scripts.

### Compliance Scanners

These compare a host with a published baseline. If the client has a recent report, ask for it. Failed checks on permissions, services and accounts are leads for escalation.

| Tool | Description |
|------|-------------|
| **CIS-CAT** | CIS's own assessment tool for the CIS Benchmarks |
| **OpenSCAP** | Open source, evaluates SCAP content, common in government environments |
| **Lynis** | Open source, runs as a script on Unix systems, so it can also be used during a test |
| **Nessus** | Commercial vulnerability scanner from Tenable with CIS and STIG compliance audits |

### Security Baselines

| | CIS Benchmarks | DISA STIGs |
|--|----------------|------------|
| **Published by** | Center for Internet Security, developed by community consensus | Defense Information Systems Agency (US Department of Defense) |
| **Status** | Voluntary | Mandatory for DoD systems |
| **Levels** | Level 1: practical for most systems. Level 2: stricter, may reduce functionality | CAT I (most severe) to CAT III |

Each entry describes a setting and how to verify it. The same checks can be used to find weaknesses, which makes a benchmark a useful checklist for an unfamiliar system.

---

## Related Notes

- [[Overview]] — privilege escalation concepts
- [[Basic Enumeration]] — Linux enumeration commands
- [[SUID & SGID Files]] — finding and exploiting SUID binaries
- [[Exploiting Crontab]] — cron job exploitation
- [[Windows Services]] — Windows service misconfigurations
- [[Passwords Usual Spots]] — Windows credential locations

## References

- [MITRE ATT&CK: Privilege Escalation (TA0004)](https://attack.mitre.org/tactics/TA0004/)
- Based on: TryHackMe, [*Host-Server Configuration Reviews*](https://tryhackme.com/room/hostserverconfigurationreviews)
