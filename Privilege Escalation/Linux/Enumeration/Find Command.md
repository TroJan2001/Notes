---
title: "Find Command"
created: 2026-03-11
updated: 2026-12-24
type: tool
tags: [enumeration, linux, privesc, tool]
---

`find` searches a directory tree by name, type, owner, permissions, size, and time. It is on almost every Linux system, so it is the default tool for spotting files that lead to privilege escalation.

Add `2>/dev/null` when searching from `/` to hide permission errors.

# By Name and Type

| Command | Finds |
|---------|-------|
| `find . -name deploy.key` | Files with that name under the current directory |
| `find /home -iname '*.kdbx'` | Any case, with a wildcard |
| `find / -type d -name backups` | Directories named `backups` |
| `find /home -user nadia` | Everything owned by `nadia` |

Quote patterns that contain `*`. Otherwise the shell expands them first, and `find` fails if the current directory has matching files.

# By Permission

The character in front of the mode decides how it is compared:

| Form | Meaning | Example |
|------|---------|---------|
| `-perm 0777` | Mode is **exactly** 0777 | `find / -type f -perm 0777` |
| `-perm -0002` | **All** these bits are set, others may be too | `find / -perm -0002 -type d` |
| `-perm /6000` | **Any** of these bits is set | `find / -perm /6000 -type f` |

Symbolic modes work the same way: `-perm -u=s` is the SUID bit, `-perm -o=w` is writable by others.

```bash
find / -perm -u=s -type f 2>/dev/null            # SUID
find / -perm -g=s -type f 2>/dev/null            # SGID
find / -perm /6000 -type f -exec ls -l {} + 2>/dev/null    # either, with details
find / -perm -o=w -type d 2>/dev/null            # world-writable directories
find / -perm -o=x -type d 2>/dev/null            # directories anyone can enter
find / -perm /a=x -type f 2>/dev/null            # files executable by someone
```

**`-writable`** asks a different question: can the **current user** write to it, through any of owner, group, or others? It is usually the more useful test:

```bash
find / -writable -type d 2>/dev/null
find / -writable -type f -not -path '/proc/*' -not -path '/sys/*' 2>/dev/null
```

# By Time and Size

A plain number means exactly that many, `-` means less, and `+` means more:

| Command | Finds |
|---------|-------|
| `find / -mtime -7` | Content modified in the last 7 days |
| `find / -mtime 3` | Modified between 3 and 4 days ago |
| `find / -atime -7` | Accessed in the last 7 days |
| `find / -cmin -60` | Metadata or content changed in the last hour |
| `find / -amin -60` | Accessed in the last hour |
| `find / -size +200M` | Larger than 200 MiB |

- `-mtime`, `-atime`, and `-ctime` count in days. `-mmin`, `-amin`, and `-cmin` count in minutes.
- Access times are unreliable, because most systems mount with `relatime` or `noatime`.

# Development Tools

Shows which languages you can use on the target:

```bash
find / \( -name 'perl*' -o -name 'python*' -o -name 'gcc*' \) -type f 2>/dev/null
```

`which perl python3 gcc` is faster if they are in your `PATH`.

## Related Notes

- [[SUID & SGID Files]] — what to do with the SUID results
- [[Basic Enumeration]]
- [[Weak File Permissions]]

## References

- [Linux manual: find(1)](https://man7.org/linux/man-pages/man1/find.1.html)
- Based on: TryHackMe, [*Linux Privilege Escalation*](https://tryhackme.com/room/linprivesc)
