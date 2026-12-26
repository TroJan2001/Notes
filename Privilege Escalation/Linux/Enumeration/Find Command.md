---
title: "Find Command"
created: 2026-03-11
updated: 2026-12-25
type: tool
tags: [enumeration, linux, privesc, tool]
---

`find` searches a directory tree by name, type, owner, permissions, size, and time. It is installed on almost every Linux system, which makes it the standard tool for locating files that allow privilege escalation.

```bash
find START_DIR TESTS [ACTION]
find / -type f -user root -writable 2>/dev/null     # files owned by root that you can modify
```

A file is printed when it passes all tests. `2>/dev/null` hides the errors for directories you can't read.

# By Name and Type

| Command | Finds |
|---------|-------|
| `find /home /opt -iname '*.kdbx'` | KeePass databases, in upper or lower case |
| `find / -user nadia -not -path '/proc/*'` | Everything that `nadia` owns, including files outside the home directory |
| `find / -group backup -type f` | Files that belong to a group you are a member of |
| `find / -name deploy.key` | Files with exactly this name |
| `find / -type d -name '*backup*'` | Directories with `backup` in the name |

Quote patterns that contain `*`. Otherwise the shell expands them first, and `find` fails if the current directory has matching files.

# By Permission

The character in front of the mode decides how it is compared:

| Form | Meaning | Example |
|------|---------|---------|
| `-perm 0777` | Mode is **exactly** 0777 | `find / -type f -perm 0777` |
| `-perm -0002` | **All** these bits are set, others may be too | `find / -perm -0002 -type d` |
| `-perm /6000` | **Any** of these bits is set | `find / -perm /6000 -type f` |

Symbolic modes work the same way: `-perm -u=s` is the SUID bit, `-perm -o=w` is writable by others.

Common searches:

```bash
find / -perm -u=s -type f 2>/dev/null                         # SUID
find / -perm -g=s -type f 2>/dev/null                         # SGID
find / -perm /6000 -type f -exec ls -l {} + 2>/dev/null       # SUID or SGID, with details
find / -perm -o=w -type f -not -path '/proc/*' 2>/dev/null    # world-writable files
find / -perm -o=w -type d -not -perm -1000 2>/dev/null        # world-writable directories without the sticky bit
find /opt /srv /usr/local -perm /a=x -type f 2>/dev/null      # executables in directories for local software
find /home /root -maxdepth 1 -perm -o=x -type d 2>/dev/null   # home directories that every user can enter
```

**`-writable`** asks a different question: can the **current user** write to it, through any of owner, group, or others? It is usually the more useful test:

```bash
find / -writable -type d 2>/dev/null
find / -writable -type f -not -path '/proc/*' -not -path '/sys/*' 2>/dev/null
```

# By Time and Size

Each file has three timestamps, which can be tested in days or in minutes:

| Time | Changes when | Days | Minutes |
|------|--------------|------|---------|
| Modification | The content is written | `-mtime` | `-mmin` |
| Change | The content, owner, mode, or name changes | `-ctime` | `-cmin` |
| Access | The file is read. Unreliable, because most systems mount with `relatime` or `noatime` | `-atime` | `-amin` |

The sign sets the comparison. `find` drops the fraction of the age before comparing, which shifts the limits:

| Form | Meaning | Example |
|------|---------|---------|
| `-n` | Less than n | `-mtime -7`: modified less than 7 days ago |
| `n` | Exactly n | `-mtime 3`: modified between 3 and 4 days ago |
| `+n` | More than n | `-mtime +7`: modified at least 8 days ago |

```bash
find /etc -mtime -7 -type f 2>/dev/null                    # configuration modified in the last 7 days
find / -xdev -cmin -60 -type f 2>/dev/null                 # changed in the last hour, on this file system only
find / -xdev -amin -60 -type f 2>/dev/null                 # accessed in the last hour
find /home /var -type f -size +200M 2>/dev/null            # larger than 200 MiB, such as dumps and archives
```

# Development Tools

Before choosing an exploit, check which compilers and interpreters the target has:

```bash
for c in gcc cc python3 perl ruby php; do command -v "$c"; done
```

`command -v` searches only your `PATH`. To find copies elsewhere, such as in an application directory:

```bash
find / -type f -perm /a=x \( -name 'python*' -o -name 'perl*' -o -name 'gcc*' \) 2>/dev/null
```

## Related Notes

- [[SUID & SGID Files]] — what to do with the SUID results
- [[Basic Enumeration]]
- [[Weak File Permissions]]

## References

- [Linux manual: find(1)](https://man7.org/linux/man-pages/man1/find.1.html)
- Based on: TryHackMe, [*Linux Privilege Escalation*](https://tryhackme.com/room/linprivesc)
