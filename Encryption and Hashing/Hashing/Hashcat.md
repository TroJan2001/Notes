---
title: "Hashcat"
created: 2026-11-15
updated: 2026-12-24
type: tool
tags: [tool, cracking, hashing]
---

# Hashcat

GPU-accelerated password cracker. Significantly faster than CPU cracking with [[John Basics|John the Ripper]] on fast hashes — billions of MD5 or NTLM candidates per second on a modern GPU. Slow hashes such as bcrypt and Argon2 are built to shrink that gap.

Current release: **8.1.0** (November 2026). Distributions often lag, and some names changed on the way: `best64.rule` became `best66.rule` in 7.0.0. Check with `hashcat --version`.

---

## Basic Syntax

```bash
hashcat -m <mode> -a <attack> <hash_file> <wordlist_or_mask> [options]
```

---

## Attack Modes (`-a`)

| Mode | Name | Description |
|------|------|-------------|
| `0` | Dictionary | Test each word in a wordlist |
| `1` | Combination | Combine words from two wordlists |
| `3` | Mask/Brute-force | Generate candidates from a pattern |
| `6` | Hybrid wordlist+mask | Wordlist words + appended mask |
| `7` | Hybrid mask+wordlist | Mask prefix + wordlist words |
| `9` | Association | One hint per hash (username, email), for slow salted hashes |

---

## Common Hash Modes (`-m`)

| Algorithm | Mode |
|-----------|------|
| MD5 | 0 |
| SHA-1 | 100 |
| SHA-256 | 1400 |
| SHA-512 | 1700 |
| NTLM | 1000 |
| NetNTLMv1 / NetNTLMv2 | 5500 / 5600 |
| sha512crypt (`$6$`) | 1800 |
| bcrypt | 3200 |
| Kerberos TGS-REP / AS-REP (RC4) | 13100 / 18200 |
| WPA/WPA2 | 22000 |

Full list: `hashcat --help | grep -i <algorithm>`

---

## Dictionary Attack

```bash
hashcat -m 0 -a 0 hashes.txt /usr/share/wordlists/rockyou.txt
```

## Rule-Based Attack

```bash
hashcat -m 0 -a 0 hashes.txt /usr/share/wordlists/rockyou.txt -r /usr/share/hashcat/rules/best64.rule
# Hashcat 7 and later: rules/best66.rule
```

| Rule File | Description |
|-----------|-------------|
| `best64.rule` / `best66.rule` | Small set of high-value mutations — good first choice. The 6.2.6 file holds 77 rules, not 64 |
| `rockyou-30000.rule` | 30,000 rules from RockYou analysis |
| `d3ad0ne.rule` | About 34,000 rules |
| `dive.rule` | About 99,000 rules |
| `OneRuleToRuleThemAll.rule` | Popular community compilation. Not shipped with Hashcat, download it separately |

Rules apply common mutations: capitalize first letter, append numbers/symbols, leetspeak substitutions. [[Custom Rules]] shows one rule step by step. `hashcat --stdout -r my.rule words.txt` prints the candidates without cracking anything, so check a new rule that way first.

This approach exploits the predictable behavior password policies create.

## Mask Attack

```bash
hashcat -m 0 -a 3 hashes.txt '?u?l?l?l?l?l?d?d?d?d?s'
```

| Placeholder | Character Set |
|-------------|---------------|
| `?l` | Lowercase (a–z) |
| `?u` | Uppercase (A–Z) |
| `?d` | Digits (0–9) |
| `?s` | Special characters |
| `?a` | All printable ASCII (`?l?u?d?s`) |
| `?b` | Every byte, 0x00–0xff |

Use when you know the password pattern — far fewer candidates than full brute force.

---

## Useful Flags

| Flag | Purpose |
|------|---------|
| `-m <mode>` | Hash type |
| `-a <mode>` | Attack mode |
| `-r <file>` | Rule file |
| `-o <file>` | Save cracked results to file |
| `--show` | Display previously cracked hashes from potfile |
| `--identify` | Identify hash type (no cracking) |
| `--session=<name>` | Name a session for resuming |
| `--restore` | Resume a named session |
| `--force` | Ignore warnings (can give wrong results) |
| `-D 1` | Use the CPU only (`-D 2` for GPU) |
| `-O` | Optimised kernels: faster, but limits password length |
| `-w <level>` | Workload profile (1=low, 2=default, 3=high, 4=nightmare) |

---

## Potfile

Results are stored in `hashcat.potfile`, under `~/.local/share/hashcat/` for an installed package or in the program folder for the portable release. `--potfile-path` overrides it. Hashcat skips already-cracked hashes automatically — no wasted time on re-runs.

View previous results:

```bash
hashcat -m 0 hashes.txt --show
```

---

## Decision Flow

1. **Dictionary** (`-a 0` + rockyou.txt) — always start here
2. **Dictionary + rules** (`-a 0 -r best64.rule`, or `best66.rule` on 7+) — if dictionary fails
3. **Mask** (`-a 3`) — when you know the pattern
4. **Brute force** (`-a 3` with broad mask) — only for short passwords

---

## Related Notes

- [[Password Hashing]] — how passwords are stored, algorithm comparison
- [[John Basics]] — CPU-based alternative
- [[Hydra]] — online brute-forcing (live services, not offline hashes)
- [[Custom Wordlists]] — building targeted wordlists

## References

- [hashcat: official site and downloads](https://hashcat.net/hashcat/)
- [hashcat changelog](https://github.com/hashcat/hashcat/blob/master/docs/changes.txt)
