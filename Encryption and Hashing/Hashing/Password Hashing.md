---
title: "Password Hashing"
created: 2026-11-15
updated: 2026-12-25
type: concept
tags: [concept, hashing, authentication, defense]
---

# Password Hashing

A system never needs to know a user's password, only to recognise it. So it stores a **hash** — when a user logs in, hash what they typed and compare it to the stored hash. The original password is never kept.

---

## Properties of a Good Hash Function

| Property | Meaning |
|----------|---------|
| **One-way** | Can't reverse the hash to recover the original input |
| **Deterministic** | Same input always produces the same output |
| **Fixed-length** | Output is always the same size regardless of input length |
| **Collision-resistant** | Computationally infeasible for two inputs to produce the same hash |

---

## Common Algorithms

| Algorithm | Output | Good for Passwords? | Speed |
|-----------|--------|---------------------|-------|
| **MD5** | 32 hex chars | No — fast, collision-prone | Billions/sec on GPU |
| **SHA-1** | 40 hex chars | No — deprecated | Billions/sec on GPU |
| **SHA-256** | 64 hex chars | No — fast, even with a salt | Billions/sec on GPU |
| **NTLM** | 32 hex chars | Legacy Windows only | Billions/sec on GPU |
| **PBKDF2** | Variable | Yes, when FIPS 140 is required | Iteration count |
| **bcrypt** | 60 chars, `$2a$`/`$2b$`/`$2y$` prefix | Legacy systems — slow, but only reads the first 72 bytes | Cost-configurable |
| **scrypt** | Variable | Yes, if Argon2id isn't available | Memory-hard |
| **Argon2id** | Variable, `$argon2id$` prefix | Yes — first choice | Memory-hard |

The key: MD5/SHA/NTLM were designed for **speed** (file integrity, signatures). That's terrible for passwords — attackers can test their whole wordlist in seconds. bcrypt, scrypt and Argon2 are deliberately **slow**, with a tunable cost factor.

### Minimum Settings (OWASP)

| Algorithm | Minimum |
|-----------|---------|
| Argon2id | 19 MiB memory, 2 iterations, 1 lane |
| scrypt | N = 2^17, r = 8, p = 1 |
| bcrypt | Work factor 10, passwords up to 72 bytes |
| PBKDF2-HMAC-SHA256 | 600,000 iterations |

---

## Salting

Without a salt, identical passwords produce identical hashes → vulnerable to **rainbow tables** (pre-computed hash lookups).

A **salt** is a unique random string per user, combined with the password before hashing:

```
stored_value = hash(password + salt)
```

- Salt is stored alongside the hash (not secret)
- Every user gets a different salt → same password = different hash
- Rainbow tables become useless
- bcrypt and Argon2 libraries usually generate and store the salt themselves
- A **pepper** is a second secret shared by all hashes and kept outside the database, so a database dump alone can't be cracked

![Without a salt: two users with the same password have the same hash, and one table lookup reveals both.](../../Attachments/figures/hash-without-salt.svg)

![With a random salt per user: the hashes differ and the precomputed table finds nothing.](../../Attachments/figures/hash-with-salt.svg)

A salt doesn't make one guess slower. An attacker who wants **one** account still tests the wordlist at full speed, which is why the algorithm must be slow as well.

### How Big the Difference Is

`hashcat -b` (6.2.6) on one 4-core server CPU, no GPU. A GPU is far faster in every row, but the distance between the rows is the point:

| Algorithm | Guesses per second | Time for 14 million words |
|-----------|--------------------|---------------------------|
| NTLM | 1,130 million | Under a second |
| MD5 | 533 million | Under a second |
| sha512crypt, 5,000 rounds | 1,678 | About 2.3 hours |
| bcrypt, cost 5 | 80 | About 2 days |

Hashcat's bcrypt benchmark uses cost 5. Each step doubles the work, so cost 10 takes 32 times longer: about 66 days for the same list.

---

## Hash Identification

### Visual — Length and Prefix

| Type | Length | Distinguishing Feature |
|------|--------|----------------------|
| MD5 | 32 hex | Ambiguous with NTLM |
| SHA-1 | 40 hex | — |
| SHA-256 | 64 hex | — |
| NTLM | 32 hex | Ambiguous with MD5 — use context |
| bcrypt | 60 chars | `$2a$`, `$2b$`, or `$2y$` prefix |

MD5 vs NTLM: same length, context resolves it. Windows SAM/AD → NTLM. Web app database → likely MD5.

### Tools

```bash
hashid '<hash_string>'
hashcat --identify '<hash_string>'
```

`--identify` lists every mode that fits the shape. A 32 character hex string gives 11 candidates in Hashcat 6.2.6, MD5 and NTLM among them.

### Online Lookups (CTF only — never on real engagements)

- **crackstation.net** — pre-computed lookup table
- **hashes.com** — identifies type + attempts lookup

---

## Mode/Format Reference

| Algorithm | Hashcat `-m` | John `--format=` |
|-----------|-------------|------------------|
| MD5 | 0 | raw-md5 |
| SHA-1 | 100 | raw-sha1 |
| SHA-256 | 1400 | raw-sha256 |
| SHA-512 | 1700 | raw-sha512 |
| NTLM | 1000 | nt |
| bcrypt | 3200 | bcrypt |

---

## Related Notes

- [[Hashcat]] — GPU-accelerated cracking
- [[John Basics]] — CPU-based cracking
- [[NTLM]] — Windows password hashing
- [[Authentication Bypass]]

## References

- [OWASP Cheat Sheet Series: Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
