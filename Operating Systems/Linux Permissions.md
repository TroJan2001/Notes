---
title: "Linux Permissions"
created: 2026-12-25
updated: 2026-12-25
type: concept
tags: [concept, fundamentals, linux, permissions, access-control]
---

# Linux Permissions

`rwxr-x---` looks simple, and most people read it correctly. The surprises come from the rules around it: which of the three groups counts, what the letters mean on a directory, where the default comes from, and what can overrule the nine bits.

The table of values (`4`, `2`, `1`) and the special bits are in [[SUID & SGID Files]]. This note is about **how the kernel decides**.

---

## The Decision

Every file has one owner, one group and three sets of bits. The kernel picks **one set** and looks at nothing else:

![Is it the owner? Then only the first set counts. If not, is it in the group? Then only the second. Otherwise the third.](../Attachments/figures/permission-decision.svg)

The first match wins, even when another set would allow more. This file belongs to `mira` and the group `finance`, with the mode `0047`:

```text
----r--rwx 1 mira finance 7 plan.txt

mira   (owner)         cat plan.txt    → Permission denied
tomas  (in finance)    cat plan.txt    → budget
olga   (anyone else)   echo x >> plan.txt  → works
```

The owner has the fewest rights here, and a stranger has the most. Nobody sets it up like that on purpose, but it shows the rule: **the sets aren't added up**.

Three more points:

- **The process counts, not the person.** The kernel compares the IDs of the process, see [[Linux Processes]]. New group memberships apply at the next login.
- **The owner can always change the mode.** Locking a file against its own owner with `chmod` only stops accidents.
- **Root skips the check.** More precisely, a process with the capability `CAP_DAC_OVERRIDE` does. Without it, UID 0 is refused like everyone else:

```text
# capsh --drop=cap_dac_override,cap_dac_read_search -- -c 'id -u; cat report.txt'
0
cat: report.txt: Permission denied
```

One limit holds for root as well: a program with no `x` in any of the three sets doesn't run.

---

## Directories Are Different

A directory is a list of names. The same letters control that list:

| Bit | On a file | On a directory |
|-----|-----------|----------------|
| `r` | Read the content | List the names |
| `w` | Change the content | Add, rename and **delete** names (needs `x` too) |
| `x` | Run it | Pass through it, and reach what is inside |

`olga` tries it with a file of mode `644` inside a directory of root:

| Directory mode | For others | `ls d` | `cat d/f` |
|----------------|------------|--------|-----------|
| `711` | `--x` | Denied | Works, if you know the name |
| `744` | `r--` | Shows the name | Denied |
| `755` | `r-x` | Works | Works |

### Deleting Is Up to the Directory

Whether you can delete a file depends on the **directory**, not on the file:

```text
drwx-wx-wx root d/          -rw-r--r-- root d/f
olga$ rm -f d/f             → deleted
```

That is why shared directories such as `/tmp` have the sticky bit (`1777`, shown as `t`). With it, only the owner of the file, the owner of the directory or root can delete or rename:

```text
rm: cannot remove 'd/g': Operation not permitted
```

It is also why a writable directory in a script's path or in `/etc` matters as much as a writable file. See [[Weak File Permissions]].

### Every Directory on the Way Counts

To open `/srv/lab/d/g`, the process needs `x` on `/`, `srv`, `lab` and `d`. One missing `x` stops it, however open the file is. `namei` shows the whole way:

![The kernel walks through each directory of the path and needs x on every one. The third refuses, so the file is never reached.](../Attachments/figures/permission-path-walk.svg)

```text
# namei -l /srv/lab/d/g
drwxr-xr-x root root /
drwxr-xr-x root root srv
drwx------ root root lab       ← stops everyone but root
drwxrwxrwt root root d
-rw-r--r-- root root g
```

---

## Where the Default Comes From: umask

A program asks for a mode when it creates a file, usually `666` for files and `777` for directories. The **umask** of the process says which bits to take away:

| umask | New file | New directory | Meaning |
|-------|----------|---------------|---------|
| `022` | `644` `rw-r--r--` | `755` | Everyone may read |
| `002` | `664` `rw-rw-r--` | `775` | The group may write |
| `027` | `640` `rw-r-----` | `750` | Nothing for others |
| `077` | `600` `rw-------` | `700` | Only the owner |

```bash
umask            # show it
umask 027        # change it for this shell and its children
```

- **It takes away, it doesn't subtract.** `666` with umask `077` is `600`, and with `027` it is `640`, not `637`.
- **It never adds `x`.** New files aren't executable, because programs don't ask for it.
- **It is inherited.** A service has its own value. For a [[systemd]] service that is `UMask=`.
- **It only counts at creation.** Existing files don't change, and a later `chmod` overrules it.
- Ubuntu gives normal users `002`, because each has a private group of the same name. Home directories are `750`.

A umask that is too open is a common reason for [[Weak File Permissions]]: the backup script that creates its archive with `644` leaves it readable for everyone.

---

## More Than Three Sets: ACLs

Nine bits can't say "this one user as well". Access control lists can. `report.txt` belongs to `mira` with the mode `640`, and `olga` needs it too:

```text
$ setfacl -m u:olga:rw report.txt
$ ls -l report.txt
-rw-rw----+ 1 mira mira 2 report.txt
$ getfacl report.txt
user::rw-
user:olga:rw-
group::r--
mask::rw-
other::---
```

- **The `+` is the only hint in `ls -l`.** Anyone who checks permissions with `ls` alone misses `olga`.
- **The middle set now shows the mask.** It is the upper limit for all named users and groups. The group itself still has only `r--`.
- **`chmod` changes the mask.** After `chmod 600 report.txt` the entry is still there but has no effect:

```text
user:olga:rw-      #effective:---
mask::---
```

A **default ACL** on a directory is passed on to everything created in it. For a team directory it solves what the umask can't:

```bash
chgrp finance /srv/team && chmod 2770 /srv/team     # SGID: new files belong to finance
setfacl -d -m g:finance:rwx /srv/team               # and the group can write, unless the program asks for a stricter mode
```

Find all files with an ACL, for an audit or after a break-in:

```bash
getfacl -Rs /etc /srv /home 2>/dev/null
```

---

## Attributes: Locks That chmod Doesn't Show

On ext4, XFS and others, files have extra attributes:

| Attribute | Effect |
|-----------|--------|
| `+i` immutable | No change, no deletion, no renaming, no new link. Not even for root, until it is removed |
| `+a` append only | New lines can be added at the end, nothing else. Good for logs |

```text
# chattr +i report.txt
# echo x >> report.txt       → Operation not permitted
# rm -f report.txt           → Operation not permitted
# lsattr report.txt
----i---------e------- report.txt
```

Root can take the attribute off again (`chattr -i`), so it slows an attacker down but doesn't stop one. It works the other way round as well: malware sets `+i` on its own files, and the administrator wonders why `rm` fails as root. Think of `lsattr` when "Operation not permitted" makes no sense.

---

## Everything Together

A request has to pass every layer that is in place:

| Layer | Error when it refuses | Look with |
|-------|-----------------------|-----------|
| Mount options (`ro`, `noexec`, `nosuid`) | `Read-only file system` or `Permission denied`. `nosuid` gives no error, the SUID bit is just ignored | `findmnt -T FILE` |
| Every directory on the path | `Permission denied` | `namei -l FILE` |
| Mode and ACL | `Permission denied` | `stat FILE`, `getfacl FILE` |
| Attributes | `Operation not permitted` | `lsattr FILE` |
| AppArmor or SELinux | `Permission denied` | `aa-status`, `ausearch -m avc`, see [[Linux Sandboxing & Access Control]] |

Linux has two different errors for this. `Permission denied` (`EACCES`) mostly means mode, ACL or path. `Operation not permitted` (`EPERM`) means the action itself isn't allowed for you, whatever the mode says.

---

## Audit Commands

```bash
stat -c '%a %U:%G %n' /etc/shadow /etc/sudoers          # exact modes
find / -xdev -type f -perm -0002 2>/dev/null            # files anyone can change
find / -xdev -type d -perm -0002 ! -perm -1000 2>/dev/null   # open directories without sticky bit
find / -xdev \( -nouser -o -nogroup \) 2>/dev/null      # files whose owner no longer exists
sudo -l -U olga                                         # and what sudo adds
```

`-perm -0002` means "at least this bit". `-perm 0002` without the minus means "exactly this mode" and finds almost nothing.

A file without an owner still belongs to a number. The next account that gets this number owns the file.

### Good Habits

- Give access through groups, not through `chmod 777`. If only one more user needs it, use an ACL.
- Secrets are `600`, or `640` with a group for the service that reads them.
- A service shouldn't own its own program and configuration. It only needs to read them.
- After copying a directory, check the modes. `cp` takes away the bits of your umask, `cp -a` keeps the old modes.

---

## Related Notes

- [[SUID & SGID Files]] — the numbers, and the bits that change who a program runs as
- [[Weak File Permissions]] — what an attacker does with a mode that is too open
- [[Capabilities]] — parts of root's power for a single program
- [[Linux Processes]] — where the IDs in this check come from
- [[Linux Sandboxing & Access Control]] — AppArmor, SELinux and seccomp on top
- [[Security Models]] — the theory behind owner-controlled and central rules

---

## References

- [Linux manual: path_resolution(7)](https://man7.org/linux/man-pages/man7/path_resolution.7.html) — how a path is walked and which set of bits counts
- [Linux manual: umask(2)](https://man7.org/linux/man-pages/man2/umask.2.html)
- [Linux manual: acl(5)](https://man7.org/linux/man-pages/man5/acl.5.html) — ACL entries, mask and default ACLs
- [Linux manual: capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html) — `CAP_DAC_OVERRIDE` and the rest
- [Linux manual: chattr(1)](https://man7.org/linux/man-pages/man1/chattr.1.html)
- [CWE-732: Incorrect Permission Assignment for Critical Resource](https://cwe.mitre.org/data/definitions/732.html)
