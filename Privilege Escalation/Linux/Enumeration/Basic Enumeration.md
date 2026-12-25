---
title: "Basic Enumeration"
created: 2026-03-11
updated: 2026-12-24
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

The name can be meaningless, but on company networks it often gives the role away, such as `FIN-DB-02`.

### OS and kernel

```bash
cat /etc/os-release      # distribution and version
cat /etc/issue           # login banner, may be customized
uname -a                 # kernel version and architecture
cat /proc/version        # kernel version and the compiler that built it
```

- The kernel version tells you which kernel exploits to consider, see [[Automated Enumeration Tools|Linux Exploit Suggester]].
- Distributions backport fixes, so compare the full package version and not only the upstream number.
- Any of these text files can be edited by an administrator. Check more than one.
- `/proc/version` names the compiler used to **build** the kernel. It doesn't mean that `gcc` is installed. Check that with `which gcc cc`.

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

Lists what you may run through sudo, as which user, and whether a password is needed. See [[Sudo Exploitation]].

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

Old commands show how the system is used and sometimes hold passwords. More in [[History, Config and SSH Files]].

### Environment

```bash
(env || set) 2>/dev/null
```

Look for passwords, tokens, and API keys. `PATH` may show a compiler or a scripting language, or a directory you can write to, see [[Exploiting PATH Variable]].

## Processes

```bash
ps aux
```

| Column | Meaning |
|--------|---------|
| `USER` | Owner of the process |
| `PID` | Process ID |
| `TTY` | Terminal it is attached to, `?` for none |
| `TIME` | CPU time used, not how long it has been running |
| `COMMAND` | Command line with its arguments |

- **`ps -A`** — every process, short format without arguments.
- **`ps aux`** — processes of all users (`a`), with the owner (`u`), including those without a terminal (`x`).
- **`ps axjf`** — the same processes as a tree, so you can see what started what.

Look for services running as root that don't need to, and for passwords in arguments. Short-lived processes don't show up here, see [[Process Snooping]].

## Files

Always use `ls -la`, so hidden files and permissions are shown. For searching the whole system, see [[Find Command]].

## Network

### Interfaces and routes

```bash
ip a                     # or ifconfig on older systems
ip route
ip neigh                 # hosts it talked to recently
```

A second interface or an unknown route can mean that this host is a way into another network, see [[SSH Tunnels]].

### Connections and listening ports

```bash
ss -tulpn                # listening TCP and UDP ports, numeric, with process
ss -tan                  # all TCP connections
```

Services on `127.0.0.1` matter most: they can't be seen from outside, and they are often less protected. `ss` replaces `netstat`, which many current distributions no longer install. When you do have `netstat`:

| Command | Shows |
|---------|-------|
| `netstat -a` | All listening ports and connections |
| `netstat -at`, `netstat -au` | TCP only, UDP only |
| `netstat -lt` | TCP ports in listening mode |
| `netstat -tpl` | Listening TCP ports with PID and program name |
| `netstat -ano` | All sockets, numeric, with timers |
| `netstat -s` | Statistics per protocol |
| `netstat -i` | Interface statistics |

The PID column is empty for processes of other users unless you are root.

## Related Notes

- [[Automated Enumeration Tools]] — LinPEAS and similar scripts
- [[Capabilities]]
- [[SUID & SGID Files]]
- [[Methodology]] — where this fits in the full process

## References

- [Linux manual: ps(1)](https://man7.org/linux/man-pages/man1/ps.1.html)
- [Linux manual: ss(8)](https://man7.org/linux/man-pages/man8/ss.8.html)
- Based on: TryHackMe, [*Linux Privilege Escalation*](https://tryhackme.com/room/linprivesc)
