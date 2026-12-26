---
title: "Single Crack Mode"
created: 2026-03-11
updated: 2026-12-25
type: technique
tags: [technique, cracking, hashing]
---

# Single Crack Mode

John generates password candidates from what it knows about each account — the **username**, the full name (GECOS field) and the home directory name — and applies a large set of mangling rules (capitalize, reverse, append numbers, etc.). Useful when people base their password on their own name.

---

## Usage

```bash
john --single --format=raw-md5 hashes.txt
```

## File Format Requirement

Each line needs the login name, a colon and the hash, as in a passwd file. John builds its candidates from the name:

```
rima:227612654eebfa9de89c08c333f55ef3
deploy:3c2ab11c3d30df5a27812dd9295b4b22
```

Without the username, John has nothing to mangle: the run ends at once after zero guesses. A full `unshadow` line is better still, because it adds the full name and home directory.

![The unshadowed line of an example account gives the words tomasz, Brandt and osprey, rules change them, and osprey99 matches the hash.](../../../Attachments/figures/john-single-crack-words.svg)

Candidates built for one account are tried only against that account's hash, so the mode stays fast on salted hashes even with many rules. A password that cracks is then tried against the others.

---

## Worked Example

Three accounts with `sha512crypt` hashes, joined with `unshadow` (see [[Unshadowing]]):

```text
nadia:$6$Jq2vLr8d$...:1001:1001:Nadia Haddad,,,:/home/nadia:/bin/bash
tomasz:$6$pX4cWn7e$...:1002:1002:Tomasz Brandt,,,:/srv/projects/osprey:/bin/bash
backup:$6$mT9kSd3b$...:1003:1003::/home/backup:/usr/sbin/nologin
```

```text
$ john --single unshadowed.txt
Loaded 3 password hashes with 3 different salts (crypt, generic crypt(3) [?/64])
Haddad1          (nadia)
osprey99         (tomasz)
2g 0:00:00:06 100% 0.2994g/s 1489p/s ... backup2011..backup1900
```

Seven seconds on four CPU cores, no wordlist. `Haddad1` came from the full name and `osprey99` from the last part of the home directory. With only `nadia:hash` in the file, the same password was **not** found: the username alone doesn't contain `Haddad`. `backup` held out because its password had nothing to do with the account.

## What It Tries

For username `rima`, John 1.9.0 found each of these passwords in a test:
- `rima`, `Rima`, `RIMA`
- `rima1`, `rima99`, `rima123`, `rima!`
- `amir` (reversed), `rimarima` (doubled)

It did not find `Rima2024` or `r1ma`, and the rules in `john.conf` show why. They append years only up to 2019 and only to the lowercase word, so add your own rule for current years (see [[Custom Rules]]). Their leetspeak swaps cover `a`, `e`, `l`, `o` and `s`, not `i`: `rose` becomes `r0$e`. With a name in the GECOS field it also joins words, such as `rosehaddad` and `rhaddad`.

---

## When to Use

- Usernames are known and passwords are likely derived from them
- First, before any dictionary: the run takes seconds to minutes, and the John documentation itself recommends starting here
- Combined with [[Custom Rules]] for targeted mangling, or with `--single-seed=CompanyName` (jumbo) to add a common word to every account
- **Not** for a list of bare hashes, and not when a policy enforces random passwords

## Defence

Check new passwords against the user's own name, login and department. On Linux, `pam_pwquality` rejects passwords that contain the user name (`usercheck`) and words from the GECOS field (`gecoscheck`, off by default).

---

## Related Notes

- [[John Basics]] — dictionary and other attack modes
- [[Custom Rules]] — defining your own mangling patterns
- [[Unshadowing]] — preparing Linux shadow hashes (includes usernames)

## References

- [Openwall: John the Ripper cracking modes](https://www.openwall.com/john/doc/MODES.shtml)
- [libpwquality: pam_pwquality options](https://github.com/libpwquality/libpwquality/blob/master/doc/man/pam_pwquality.8.pod)
- Based on: TryHackMe, [*John the Ripper: The Basics*](https://tryhackme.com/room/johntheripperbasics)
