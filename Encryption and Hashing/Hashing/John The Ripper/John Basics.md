---
title: "John Basics"
created: 2026-03-11
updated: 2026-12-25
type: tool
tags: [tool, cracking, hashing]
---

# John the Ripper

Password cracker that runs mainly on the CPU. It reads Unix shadow files directly, detects many hash formats automatically, and includes converters for encrypted files such as SSH keys and archives. For large jobs on fast hashes, [[Hashcat]] on a GPU is faster.

Two editions exist. **Jumbo** is the one these notes assume: it has the `raw-*` and `nt` formats, the `*2john` tools and GPU support for some formats. **Core** only knows a handful of Unix hashes, and it is what `apt install john` gives you on Ubuntu 24.04. If `--format=raw-md5` answers `Unknown ciphertext format name requested`, you have core.

---

## Basic Syntax

```bash
john [options] <hash_file>
```

---

## Dictionary Attack

```bash
john --format=raw-md5 --wordlist=/usr/share/wordlists/rockyou.txt hashes.txt
```

Specify `--format=` whenever you know the hash type. Without it, John chooses a format from the length and characters of the hash, and 32 hex characters fit several formats. An MD5 hash loaded as LM never cracks, even if the password is in the wordlist. John prints the loaded format at the start of each run, so check that line.

## Auto-Detect (when unsure)

```bash
john --wordlist=/usr/share/wordlists/rockyou.txt hashes.txt
```

Automatic detection is reliable for hashes with a prefix, such as `$6$` or `$2b$`. If John loads the wrong format, stop and run it again with `--format=`.

## Rule-Based Attack

```bash
john --format=raw-md5 --wordlist=/usr/share/wordlists/rockyou.txt --rules=wordlist hashes.txt
```

| Rule Set | Description |
|----------|-------------|
| `--rules` or `--rules=wordlist` | Default mutations (capitalize, append numbers, etc.) |
| `--rules=single` | Name/username-based mutations |

---

## Common Formats (`--format=`)

| Algorithm | Format |
|-----------|--------|
| MD5 | `raw-md5` |
| SHA-1 | `raw-sha1` |
| SHA-256 | `raw-sha256` |
| SHA-512 | `raw-sha512` |
| NTLM | `nt` |
| bcrypt | `bcrypt` |

`raw-` means the plain algorithm without a salt. Schemes that build on MD5 or SHA, such as `md5crypt`, have their own format names. Search the list of formats:

```bash
john --list=formats | grep -iF "md5"
```

---

## Viewing Cracked Passwords

```bash
john --show --format=raw-md5 hashes.txt
```

Use the same `--format` for `--show` as for the cracking run. John loads the hash file again and looks the hashes up in the potfile, and it finds none if it detects a different format.

Potfile location: `~/.john/john.pot` for a packaged install, `run/john.pot` in a source build.

---

## Hash Identification

```bash
hashid '<hash_string>'
```

With 32 hex characters, use `--format=nt` if the hash comes from Windows (SAM or Active Directory) and try `--format=raw-md5` first for anything else, such as a web application database. [[Password Hashing]] explains the difference and lists more prefixes and lengths.

---

## Specialized Converters

John can't attack an encrypted file directly. A `*2john` converter extracts the salt, the key derivation settings and the check data into a hash line that John can load:

| Tool | Converts |
|------|----------|
| [[SSH2John]] | SSH private keys |
| [[GPG2John]] | GPG/PGP keys |
| `zip2john` | Password-protected ZIP files |
| `rar2john` | Password-protected RAR files |
| `keepass2john` | KeePass databases |

Each converter is used in the same way:

```bash
ssh2john id_rsa > ssh_hash.txt
john --wordlist=/usr/share/wordlists/rockyou.txt ssh_hash.txt
```

---

## Related Notes

- [[Password Hashing]] — how passwords are stored, algorithm comparison
- [[Hashcat]] — GPU-accelerated alternative
- [[Hydra]] — online brute-forcing (live services)
- [[Unshadowing]] — combining /etc/passwd and /etc/shadow
- [[Single Crack Mode]] — username-based mutations
- [[Custom Rules]] — writing custom John rules

## References

- [Openwall: John the Ripper documentation](https://www.openwall.com/john/doc/)
- [John the Ripper jumbo: source and docs](https://github.com/openwall/john)
- Based on: TryHackMe, [*Password Cracking*](https://tryhackme.com/room/passwordcracking)
- Based on: TryHackMe, [*John the Ripper: The Basics*](https://tryhackme.com/room/johntheripperbasics)
