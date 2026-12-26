---
title: "Password Hashing"
created: 2026-11-15
updated: 2026-12-25
type: concept
tags: [concept, hashing, authentication, defense]
---

# Password Hashing

A system stores a **hash** of each password instead of the password. At login it hashes the submitted password again and compares the result with the stored value. An attacker who steals the hashes has to guess: hash a candidate, compare, repeat. Password storage therefore aims to make each guess expensive.

---

## Properties of a Password Hash

| Property | Requirement | Why it matters for passwords |
|----------|-------------|------------------------------|
| **Slow, with an adjustable cost** | Each calculation takes noticeable time, and the cost can be raised as hardware improves | Limits the number of guesses per second. General-purpose hashes fail here |
| **Memory-hard** (scrypt, Argon2) | Each calculation needs a configurable amount of memory | Limits how many guesses a GPU can run in parallel |
| **One-way** | No practical method derives the input from the hash | Leaves guessing as the only attack |
| **Deterministic** | The same password and salt always give the same hash | Makes the comparison at login possible |
| **Fixed output length** | The hash doesn't grow with the input | Hides the length of the password |
| **Collision-resistant** | No practical method finds two inputs with the same hash | Broken for MD5 and SHA-1. This affects signatures and file checks far more than stored passwords |

MD5, SHA-1, SHA-256 and the MD4 inside NTLM were designed to process large amounts of data quickly. One GPU tests billions of candidates per second against them, with or without a salt.

---

## Algorithms for Storage

| Algorithm | Use for passwords | Cost setting | Minimum (OWASP) |
|-----------|-------------------|--------------|-----------------|
| **Argon2id** | Yes, first choice | Memory, iterations, parallelism | 19 MiB memory, 2 iterations, 1 lane |
| **scrypt** | Yes, if Argon2id isn't available | N (CPU and memory), r, p | N = 2^17, r = 8, p = 1 |
| **bcrypt** | Legacy systems. Only the first 72 bytes of a password count | Work factor | Work factor 10 |
| **PBKDF2** | Yes, when FIPS 140 is required | Iterations | 600,000 iterations with HMAC-SHA256 |
| **NTLM** | No. Windows still uses it | None | |
| **MD5, SHA-1, SHA-256, SHA-512** | No, not even with a salt | None | |

---

## Salting

Without a salt, equal passwords have equal hashes. If two users both chose `Lantern42`, one cracked hash opens both accounts. An attacker can also compare the hashes with a **precomputed table**, such as a rainbow table, instead of cracking them.

A **salt** is a random value, unique for each user, that is hashed together with the password:

```
stored_value = salt + hash(salt, password)
```

- Equal passwords produce different hashes
- Precomputed tables become useless, because each salt would need its own table
- The salt isn't secret. It is stored next to the hash, because the login check needs it
- bcrypt and Argon2 libraries normally generate the salt and include it in the output string

A **pepper** is a secret value shared by all hashes and kept outside the database, so the hashes can't be cracked from a database dump alone.

![Without a salt: two users with the same password have the same hash, and one table lookup reveals both.](../../Attachments/figures/hash-without-salt.svg)

![With a random salt per user: the hashes differ and the precomputed table finds nothing.](../../Attachments/figures/hash-with-salt.svg)

A salt doesn't make one guess slower. An attacker who wants **one** account still tests the wordlist at full speed, which is why the algorithm must be slow as well.

### Speed Comparison

`hashcat -b` (6.2.6) on one 4-core server CPU, no GPU. A GPU is faster in every row. What matters is the ratio between the fast and the slow hashes:

| Algorithm | Guesses per second | Time for 14 million words |
|-----------|--------------------|---------------------------|
| NTLM | 1,130 million | Under a second |
| MD5 | 533 million | Under a second |
| sha512crypt, 5,000 rounds | 1,678 | About 2.3 hours |
| bcrypt, cost 5 | 80 | About 2 days |

Hashcat's bcrypt benchmark uses cost 5. Each step doubles the work, so cost 10 takes 32 times longer: about 66 days for the same list.

---

## Hash Identification

Check for a prefix first, because it names the algorithm. A plain hex string has only its length, which can fit several algorithms.

| Hash | Prefix or length | Hashcat `-m` | John `--format=` |
|------|------------------|--------------|------------------|
| MD5 | 32 hex | 0 | raw-md5 |
| NTLM | 32 hex | 1000 | nt |
| SHA-1 | 40 hex | 100 | raw-sha1 |
| SHA-256 | 64 hex | 1400 | raw-sha256 |
| SHA-512 | 128 hex | 1700 | raw-sha512 |
| md5crypt | `$1$` | 500 | md5crypt |
| sha256crypt | `$5$` | 7400 | sha256crypt |
| sha512crypt | `$6$` | 1800 | sha512crypt |
| bcrypt | `$2a$`, `$2b$` or `$2y$`, 60 characters in total | 3200 | bcrypt |
| Argon2id | `$argon2id$` | 34000, from Hashcat 7 | argon2 |
| scrypt | Depends on the software | 8900 | scrypt |
| PBKDF2-HMAC-SHA256 | Depends on the software | 10900 | PBKDF2-HMAC-SHA256 |

**MD5 or NTLM?** The strings look the same, so the origin has to settle it. Windows stores account passwords as NTLM and never as plain MD5, which covers every dump of a SAM file or of `NTDS.dit`. Outside Windows, for example in a web application's user table, expect MD5. If the origin is unknown, run a short wordlist in both modes (`-m 0` and `-m 1000`).

### Tools

```bash
hashid '<hash_string>'
hashcat --identify '<hash_string>'
```

Both list every algorithm that fits the format. Hashcat 6.2.6 returns 11 modes for a 32-character hex string, MD5 and NTLM among them.

### Online Lookups

Use these for CTF hashes only. Submitting a client's hash discloses a credential to a third party.

- **crackstation.net**: searches a large precomputed table of unsalted hashes
- **hashes.com**: identifies the type and searches for known results

---

## Related Notes

- [[Hashcat]] — GPU-accelerated cracking
- [[John Basics]] — CPU-based cracking
- [[NTLM]] — Windows password hashing
- [[Authentication Bypass]]

## References

- [OWASP Cheat Sheet Series: Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [hashcat wiki: example hashes](https://hashcat.net/wiki/doku.php?id=example_hashes)
- Based on: TryHackMe, [*Password Cracking*](https://tryhackme.com/room/passwordcracking)
