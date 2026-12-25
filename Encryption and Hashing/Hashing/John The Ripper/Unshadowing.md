---
title: "Unshadowing"
created: 2026-03-11
updated: 2026-12-24
type: technique
tags: [technique, cracking, hashing, linux]
---

# Unshadowing

John needs both user info and hash data in one file. On Linux, these live in two separate files — `unshadow` combines them.

---

## Why It's Needed

| File | Contains |
|------|----------|
| `/etc/passwd` | Usernames, UIDs, home dirs, shells — readable by all |
| `/etc/shadow` | Password hashes, aging info — root only |

John needs fields from both to crack effectively (especially for [[Single Crack Mode]] which uses the username).

![unshadow matches the login name in both files and puts the hash from the shadow file in place of the x in the passwd line.](../../../Attachments/figures/unshadow-join.svg)

## Read a Shadow Line

```text
nadia:$6$Jq2vLr8d$eOw..avK68...:20440:0:99999:7:::
```

| Field | Here | Meaning |
|-------|------|---------|
| 1 | `nadia` | Login name |
| 2 | `$6$Jq2vLr8d$...` | Algorithm, salt and hash. See the prefix table below |
| 3 | `20440` | Last change, in days since January 1, 1970. An old date suggests an old password habit |
| 4 to 6 | `0:99999:7` | Minimum age, maximum age, warning period |
| 7 to 9 | empty | Inactivity period, account expiry, reserved |

Field 2 without a hash is worth a look too: **empty** means login without a password, `!` in front means the password is locked, and `*` means no password login. Such an account may still accept an SSH key.

## Combine the Files

```bash
unshadow /etc/passwd /etc/shadow > unshadowed.txt
```

Copies work just as well, and so do single lines from an arbitrary file read:

```bash
unshadow local_passwd local_shadow > unshadowed.txt
```

```text
nadia:$6$Jq2vLr8d$eOw..avK68...:1001:1001:Nadia Haddad,,,:/home/nadia:/bin/bash
```

If you only have `/etc/shadow`, John reads it as it is. You lose the full name and home directory, so single crack mode finds less.

## Crack It

```bash
john --single unshadowed.txt
john --wordlist=/usr/share/wordlists/rockyou.txt unshadowed.txt
john --show unshadowed.txt
```

John auto-detects the hash format from the `$6$` prefix (SHA-512). In the jumbo edition you can also specify it:

```bash
john --wordlist=/usr/share/wordlists/rockyou.txt --format=sha512crypt unshadowed.txt
```

Leave out service accounts with `--shells=-nologin`.

---

## Common Shadow Hash Prefixes

| Prefix | Algorithm | John Format |
|--------|-----------|-------------|
| `$1$` | MD5 | md5crypt |
| `$5$` | SHA-256 | sha256crypt |
| `$6$` | SHA-512 | sha512crypt |
| `$2b$` | bcrypt | bcrypt |
| `$y$` | yescrypt | crypt |

`$y$` is the default for new passwords on Debian 11 and later, and on current Ubuntu. John has no `yescrypt` format of its own and doesn't detect it: use the generic `crypt` format, which calls the system's own library. Run it on a Linux host that supports yescrypt, and expect it to be slow.

```bash
john --format=crypt --wordlist=/usr/share/wordlists/rockyou.txt unshadowed.txt
```

An old prefix is a finding by itself. The `crypt(5)` manual says `$1$` should not be used for new hashes. A hash keeps its old algorithm until the user changes the password, so an upgraded server can still hold weak ones.

## Defence

- `/etc/shadow` readable by anyone but root, or in a backup anyone can read, is a critical finding
- Watch reads of `/etc/shadow` with an audit rule: few programs have a reason to open it
- After a leak, change every password in the file. Cracking happens offline, so nothing on the host shows it

---

## Related Notes

- [[John Basics]] — cracking commands
- [[Single Crack Mode]] — uses the username from the unshadowed file
- [[Password Hashing]] — hashing algorithms and salting

## References

- [John the Ripper jumbo: source and docs](https://github.com/openwall/john)
- [man7.org: shadow(5)](https://man7.org/linux/man-pages/man5/shadow.5.html)
- [Debian manpages: crypt(5), hashing methods](https://manpages.debian.org/trixie/libcrypt-dev/crypt.5.en.html)
