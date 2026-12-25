---
title: "Legacy Packages"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, enumeration, linux, privesc]
---

Software that nobody has patched for months is a common way to root, and it needs no misconfiguration. On a Linux host three groups matter most: the kernel, SUID programs, and services that run as root.

# How Old Is This System?

Start with the big picture. A release without support gets no fixes, whatever `apt` says:

```bash
cat /etc/os-release                      # release name
ls -lt /var/log/apt/ /var/log/dnf* 2>/dev/null | head     # when was something last installed?
stat -c '%y' /var/lib/apt/lists          # when were the package lists last refreshed?
uptime -s                                # running since
```

- **Look the release up** on the vendor's page before you go package by package. Ubuntu LTS and Debian stable have fixed end dates.
- **Long uptime** can mean an old kernel even if a newer one is installed. Compare `uname -r` with the newest package:

```bash
uname -r
dpkg -l 'linux-image*' | grep '^ii'      # Debian and Ubuntu
rpm -q --last kernel | head -3           # RHEL and Fedora
```

# What Is Installed, What Is Outdated

```bash
dpkg -l                          # Debian and Ubuntu
apt list --upgradable
rpm -qa --last                   # RHEL, Fedora, SUSE, newest first
dnf check-update                 # RHEL and Fedora
```

```
jq/noble-updates,noble-security 1.7.1-3ubuntu0.24.04.4 amd64 [upgradable from: 1.7.1-3ubuntu0.24.04.3]
```

**Read the middle part first:** `noble-security` says that the waiting update is a security fix. To see only those:

```bash
apt list --upgradable 2>/dev/null | grep -- '-security'
```

None of these commands needs root, and none of them contacts the network: `apt list` compares with the lists from the last `apt update`. That is also their weakness. On a host that nobody refreshes, the output is short because the lists are old, not because the system is current.

**Not everything is a package.** Look for software that no package manager updates, which often stays at the version of the day it was set up:

```bash
ls -l /opt /usr/local/bin /usr/local/sbin /srv
ps -eo user,args | grep '^root'          # root services started from those places
```

# Is This Version Really Vulnerable?

Debian, Ubuntu and RHEL keep the upstream version of a release and add security fixes to it. An old number can be patched, so check in this order:

1. The upstream version against the advisory. Outside the range means you are done.
2. The **package version** against the distribution's page for the CVE, for example the Debian Security Tracker or `ubuntu.com/security/CVE-...`.
3. Without internet, the package's own changelog:

```bash
zgrep CVE-2021-4034 /usr/share/doc/policykit-1/changelog.Debian.gz     # Debian and Ubuntu
rpm -q --changelog polkit | grep CVE-2021-4034                         # RHEL and Fedora
```

A match means that the fix is **in**. [[Known Exploits]] has a worked example with sudo, where the upstream number says vulnerable and the package is patched.

**An updated package can still run the old code.** A service keeps the old library in memory until it restarts. As root, `lsof +c0 | grep 'DEL.*\.so'` lists processes that use a deleted library file.

# From List to Exploit

| Candidate | Where to go |
|-----------|-------------|
| Kernel | [[Automated Enumeration Tools\|Linux Exploit Suggester]], then the vendor's advisory. Last choice on a client system, because a failed kernel exploit can crash it |
| SUID program | [[Known Exploits]] |
| Service running as root | Its version banner and [[Vulnerability Searching]] |
| Library such as glibc | Only useful with a privileged program that uses it |

# Defense

- Turn on automatic security updates (`unattended-upgrades`, `dnf-automatic`) and plan reboots for the kernel.
- Track end of support dates as part of the inventory.
- Scan package versions with a tool that knows the distribution's backports. One that compares only upstream numbers reports false positives.

## Related Notes

- [[Known Exploits]] — matching SUID binaries to exploits
- [[Vulnerability Searching]]
- [[Dirty COW (CVE-2016-5195)]] / [[Fragnesia Page Cache Corruption]] — kernel examples

## References

- [Debian Security FAQ: why versions look old](https://www.debian.org/security/faq)
- [Sudo project: advisory used in the worked example](https://www.sudo.ws/security/advisories/chroot_bug/)
