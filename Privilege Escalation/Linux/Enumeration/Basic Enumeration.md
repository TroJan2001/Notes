---
title: "Basic Enumeration"
created: 2026-03-11
updated: 2026-12-25
type: technique
tags: [enumeration, linux, privesc, technique]
---

Manual checks to run right after getting a shell on a Linux host. They show who you are, what the system is, and where to look next. Automated tools cover most of this, but these commands always work and make little noise.

## Quick Reference

| Question | Command |
|----------|---------|
| Who am I, and in which groups? | `id` |
| What can I run as root? | `sudo -l` |
| What host is this? | `hostname`, `cat /etc/os-release` |
| Which kernel? | `uname -a`, `cat /proc/version` |
| What is running? | `ps aux`, `ps axjf` |
| Who else has an account? | `grep -vE 'nologin\|false' /etc/passwd` |
| Which networks and ports? | `ip a`, `ip route`, `ss -tulpn` |
| Any secrets in the environment? | `env`, history files |

---

## System

### hostname

```bash
hostname
```

Naming schemes often encode the department, role and number of a host. `FIN-DB-02` suggests a finance database server, and that a `FIN-DB-01` may exist.

### OS and kernel

```bash
cat /etc/os-release      # distribution and version
uname -a                 # kernel version and architecture
cat /proc/version        # kernel version and the compiler that built it
cat /etc/issue           # login banner, may be customized
```

- The **distribution release** shows whether the system still receives updates.
- The **full kernel version**, including the package suffix, is the basis for finding kernel exploits, see [[Automated Enumeration Tools|Linux Exploit Suggester]]. The upstream version alone is misleading, because distributions backport fixes.
- `uname` and `/proc/version` report the running kernel. `/etc/issue` is a banner that is often replaced with a legal notice, so don't rely on it.
- `/proc/version` names the compiler that built the kernel, not one installed on this host. Check for a compiler with `which gcc cc`.

## Users and Privileges

### id

```bash
id                       # yourself
id nadia                 # another user
```

Look for groups that lead to root on their own: `sudo`, `wheel`, `docker`, `lxd`, `disk`, `shadow`, `adm`.

### sudo -l

```bash
sudo -l
```

Lists the commands you may run through sudo, as which user, and whether a password is needed. Run it early, because a single rule for an exploitable program is enough for root. It may prompt for your password, and sudo can log the call (`COMMAND=list`). [[Sudo Exploitation]] explains the output.

### /etc/passwd

```bash
cat /etc/passwd
cut -d ":" -f 1 /etc/passwd              # user names only, for a wordlist
grep -E ':(/bin/|/usr/bin/)?(ba|z|da|k)?sh$' /etc/passwd     # accounts with a login shell
awk -F: '$3 == 0 {print $1}' /etc/passwd   # every account with UID 0
```

### History

```bash
history
cat ~/.bash_history
```

Look for passwords passed as arguments, paths of scripts and backups, and other hosts the user connects to. More in [[History, Config and SSH Files]].

### Environment

```bash
(env || set) 2>/dev/null
```

- Passwords, tokens, and API keys are often passed to services in environment variables.
- Directories in `PATH` such as `/opt/...` or `/usr/local/go/bin` point to manually installed software.
- A writable directory in `PATH` can be exploited, see [[Exploiting PATH Variable]].

## Processes

```bash
ps aux       # all processes with owner and full command line
ps axjf      # process tree, shows which process started which
ps -A        # all processes, program names only
```

| Column of `ps aux` | What to look for |
|--------------------|------------------|
| `USER` | Services that run as root without needing to |
| `COMMAND` | Passwords in arguments, scripts in writable directories |
| `PID` | Process ID, for `/proc/PID/` |
| `TTY` | `?` means no terminal, usually a service |
| `START` | When the process was started |
| `TIME` | CPU time consumed, not the running time. An idle service can show `0:00` after a month |

Short-lived processes rarely appear in this output, see [[Process Snooping]].

## Files

`ls -la` also lists hidden entries such as `.ssh`, `.env` and `.git`, together with the owner and mode. For searching the whole system, see [[Find Command]].

## Network

### Interfaces and routes

```bash
ip a                     # or ifconfig on older systems
ip route
ip neigh                 # hosts it talked to recently
```

Compare the networks with the scope of the test. If the host is connected to a range you can't reach directly, it can serve as a pivot, see [[Pivoting Basics]] and [[SSH Tunnels]].

### Connections and listening ports

```bash
ss -tulpn                # listening TCP and UDP ports, numeric, with process
ss -tan                  # all TCP connections
```

Services on `127.0.0.1` matter most: they can't be seen from outside, and they are often less protected. `ss` replaces `netstat`, which many current distributions no longer install. The options are largely the same:

| Output | `ss` | `netstat` |
|--------|------|-----------|
| Listening TCP and UDP ports with their programs | `ss -tulpn` | `netstat -tulpn` |
| TCP only, UDP only | `ss -ta`, `ss -ua` | `netstat -ta`, `netstat -ua` |
| All sockets, including established connections | `ss -an` | `netstat -an` |
| All sockets, with timers | `ss -ano` | `netstat -ano` |
| Totals per protocol | `ss -s` (shorter) | `netstat -s` |
| Traffic per interface | `ip -s link` | `netstat -i` |

Without root, both tools show the process only for sockets of your own processes.

## Related Notes

- [[Automated Enumeration Tools]] — LinPEAS and similar scripts
- [[Capabilities]]
- [[SUID & SGID Files]]
- [[Methodology]] — where this fits in the full process

## References

- [Linux manual: ps(1)](https://man7.org/linux/man-pages/man1/ps.1.html)
- [Linux manual: ss(8)](https://man7.org/linux/man-pages/man8/ss.8.html)
- Based on: TryHackMe, [*Linux Privilege Escalation*](https://tryhackme.com/room/linprivesc)
