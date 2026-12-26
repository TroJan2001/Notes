---
title: "SUID & SGID Files"
created: 2026-03-11
updated: 2026-12-25
type: technique
tags: [linux, privesc, suid, technique]
---

A SUID or SGID binary runs with the privileges of its **owner** or **group**, not of the user who starts it. If a root-owned SUID program can be made to run a command or read and write files, you do that as root.

# Permission Basics

Every file has three permission sets: owner, group, and others.

| Permission | Letter | Value |
|------------|--------|-------|
| Read | `r` | 4 |
| Write | `w` | 2 |
| Execute | `x` | 1 |

Add the values for each set, so `chmod 755` gives `rwxr-xr-x`. A fourth digit in front holds the special bits:

| Bit | Value | Looks Like | Effect on a File | Effect on a Directory |
|-----|-------|------------|------------------|-----------------------|
| **SUID** | 4 | `rwsr-xr-x` | Runs with the owner's UID | None on Linux |
| **SGID** | 2 | `rwxr-sr-x` | Runs with the group's GID | New files inherit the directory's group |
| **Sticky** | 1 | `rwxrwxrwt` | None | Only a file's owner can delete it, as in `/tmp` |

A capital `S` or `T` means the special bit is set but the execute bit under it is not.

# Finding SUID and SGID Binaries

[[Automated Enumeration Tools|LinPEAS and LinEnum]] list them. By hand:

```bash
find / -perm -u=s -type f 2>/dev/null                    # SUID
find / -perm -g=s -type f 2>/dev/null                    # SGID
find / -type f -perm /6000 -exec ls -l {} + 2>/dev/null  # either one, with details
```

| Form | Matches |
|------|---------|
| `-perm -u=s` | Files with the SUID bit set, regardless of the other bits |
| `-perm u=s` | Files whose mode is exactly the SUID bit, so practically none |
| `-perm /6000` | Files with the SUID bit, the SGID bit, or both |

`2>/dev/null` discards the errors for directories you can't read. [[Find Command]] explains the permission tests in detail.

# What to Do With Them

Most entries are normal (`su`, `sudo`, `passwd`, `mount`). Look for ones that don't belong:

1. **Compare with a clean install.** On Debian and Ubuntu, `dpkg -S /path/to/binary` tells you if a package owns it.
2. **Look standard tools up on GTFOBins.** `find`, `vim`, `cp`, or `python` with SUID set is a direct path.
3. **Check versions of known software** against public exploits, see [[Known Exploits]].
4. **Study custom binaries:**
   - `strings` shows commands run without a full path, see [[Environment Variables Exploitation]].
   - `strace` shows missing libraries, see [[Shared Object Injection Exploitation]].

### Why `bash -p`

`bash` and `dash` drop the effective UID at startup if it differs from the real UID. `-p` turns that off, so a SUID copy of bash needs it:

```bash
$ /tmp/suidsh -c id
uid=1000(user) gid=1000(user) groups=1000(user)
$ /tmp/suidsh -p -c id
uid=1000(user) gid=1000(user) euid=0(root) egid=0(root) groups=0(root),1000(user)
```

![A SUID root program runs with real UID 1000 and effective UID 0. bash resets the effective UID to 1000 unless it is started with -p or the program called setuid(0) first](../../../Attachments/figures/suid-uid-change.svg)

# When SUID Is Ignored

- The file system is mounted `nosuid`. Check with `findmnt -T /path/to/binary`.
- The file is a script. Linux honours SUID on binaries only.
- The process is traced, for example by your own `strace`.
- The process has `NoNewPrivs` set, as many containers and services do. Check with `grep NoNewPrivs /proc/self/status`.

# Mitigation

- Remove the bit where it isn't needed: `chmod u-s /path/to/binary`.
- Mount `/tmp`, `/home`, and removable media with `nosuid`.
- Use [[Capabilities]] when a program needs one privilege and not full root.

## Related Notes

- [[Linux Permissions]] — how the kernel decides, directories, umask, ACLs
- [[Capabilities]]
- [[Systemctl]]
- [[Exploiting PATH Variable]]

## References

- [Linux manual: find(1), -perm](https://man7.org/linux/man-pages/man1/find.1.html)
- [GTFOBins](https://gtfobins.org/)
- Based on: TryHackMe, [*Common Linux Privesc*](https://tryhackme.com/room/commonlinuxprivesc)
