---
title: "Auditing"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, linux, recon]
---

Auditing answers one question after the fact: who did what, when, and from where? On Linux the audit system records logins, authentication and watched file access in `/var/log/audit/audit.log`. `auditctl` sets what is recorded, `aureport` summarizes the log, `ausearch` pulls out single events. All of them need root, and you only find what `auditd` was running to record.

![A failed login goes from sshd through the kernel to auditd and into audit.log, where ausearch finds it](../Attachments/figures/linux-audit-path-of-one-login.svg)

## Summaries with aureport

```bash
# Overview: logins, failed logins, authentications, executables
aureport --summary

# Same overview, failed events only
aureport --failed --summary

# Failed logins, one line each: time, account, source, event number
aureport --login --failed

# Failed logins counted per account
aureport --login --failed --summary -i
```

The last column of a list is the event number. Pass it to `ausearch -a <NUMBER>` to see the full record.

## Finding Logins with ausearch

```bash
# Successful
ausearch --message USER_LOGIN --success yes --interpret

# Failed
ausearch --message USER_LOGIN --success no --interpret

# Count the failed ones for one account. Same command with short flags
ausearch -m USER_LOGIN -sv no -i | grep -c 'acct=root'

# Only recent events
ausearch -m USER_LOGIN -sv no -i -ts today
```

`--interpret` turns numeric IDs and hex values into names. In the raw log a failed login shows `acct="root"`; a successful one shows `id=0` instead, so grep for `id=root` there.

## Watching Files and Commands

Logins are recorded without any rule, changes to files are not. A rule says what to watch and gives it a **key** to search by:

```bash
# Every write or attribute change under /etc/sudoers.d
auditctl -a always,exit -F arch=b64 -F dir=/etc/sudoers.d -F perm=wa -k sudoers

# Every program started as root by somebody who logged in as a normal user
auditctl -a always,exit -F arch=b64 -S execve -F euid=0 -F 'auid>=1000' -F 'auid!=unset' -k rootcmd

auditctl -l                    # list active rules
ausearch -k sudoers -i         # events of that rule
```

- `auditctl` rules are gone after a reboot. Put them into a file in `/etc/audit/rules.d/`, which `augenrules` compiles into `audit.rules`
- Older guides use `-w /path -p wa`. The manual calls that form deprecated because it slows the system down
- On 64-bit systems write a second rule with `arch=b32`, or a 32-bit program slips past
- Every syscall rule costs time on every syscall. Watch a few things that matter, not everything

## Worked Example

A small log written for this example, read with audit 3.1.2 (columns trimmed):

```
# aureport --login --failed -i
1. 12/14/26 10:00:00 deploy 198.51.100.23 ssh /usr/sbin/sshd no 801
2. 12/14/26 10:00:02 deploy 198.51.100.23 ssh /usr/sbin/sshd no 802
...
7. 12/14/26 10:05:00 mira   203.0.113.77  ssh /usr/sbin/sshd no 807
8. 12/14/26 10:05:40 tomas  203.0.113.77  ssh /usr/sbin/sshd no 808
9. 12/14/26 10:06:20 backup 203.0.113.77  ssh /usr/sbin/sshd no 809

# ausearch -m USER_LOGIN -sv yes -i
12/14/26 10:11:40 ... addr=198.51.100.23 res=success ses=12 ID="deploy"

# ausearch -k sudoers -i
12/14/26 10:13:15 ... name=/etc/sudoers.d/90-tmp nametype=CREATE
12/14/26 10:13:15 ... ses=12 comm=tee AUID="deploy" UID="root" key=sudoers
```

1. `198.51.100.23` tries one account every two seconds: brute force
2. `203.0.113.77` tries each account once, 40 seconds apart: the pattern of password spraying, and a separate case
3. The brute force works. `deploy` logs in from the same address and gets session 12
4. In session 12 somebody creates a sudo rule. The command ran as root, but **`auid` still says `deploy`**

The **audit user ID** is the point of the exercise. It is set at login and stays the same through `sudo` and `su`, and so does the session number. That is how a root action leads back to a person.

## Reading the Result

- **Many failures, one account, one address** — brute force
- **Many accounts, one or two failures each** — password spraying
- **A success right after the failures, same address** — treat the account as compromised
- **`auid=unset`** — nobody had logged in yet when the event was written, normal for a failed SSH login
- **A gap in the event numbers or times** — can mean that records were lost or removed. `auditctl -s` shows a `lost` counter
- **An attacker with root can edit this log** — forward it to another host

## Related Notes

- [[Linux Logging]] — journald, rsyslog and log servers
- [[Logs]]
- [[Incident Response]]
- [[Security Principles]] — accountability, the A this note is about
- [[Windows Event IDs & Attack Patterns]] — the same questions on Windows

## References

- [audit-userspace: ausearch(8)](https://github.com/linux-audit/audit-userspace/blob/master/docs/ausearch.8)
- [audit-userspace: aureport(8)](https://github.com/linux-audit/audit-userspace/blob/master/docs/aureport.8)
- [audit-userspace: auditctl(8)](https://github.com/linux-audit/audit-userspace/blob/master/docs/auditctl.8)
