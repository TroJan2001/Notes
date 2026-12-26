---
title: "Hashcat"
created: 2026-11-15
updated: 2026-12-25
type: tool
tags: [tool, cracking, hashing]
---

# Hashcat

Password cracker that uses the GPU. The gain is largest with fast hashes: one modern GPU tests billions of MD5 or NTLM candidates per second, far more than [[John Basics|John the Ripper]] on a CPU. Slow hashes such as bcrypt and Argon2 are designed to reduce that advantage.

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

A rule modifies each word before it is tested: it changes case, appends or inserts characters, or replaces letters (`harbour` → `Harbour1!`, `h4rbour`). Users often meet a password policy with exactly these changes, so rules reach many real passwords without a larger wordlist.

[[Custom Rules]] shows one rule step by step. `hashcat --stdout -r my.rule words.txt` prints the candidates without cracking anything, so check a new rule that way first.

## Mask Attack

```bash
hashcat -m 0 -a 3 hashes.txt '?u?l?l?l?l?l?l?d?d'
```

| Placeholder | Character Set |
|-------------|---------------|
| `?l` | Lowercase (a–z) |
| `?u` | Uppercase (A–Z) |
| `?d` | Digits (0–9) |
| `?s` | Special characters |
| `?a` | All printable ASCII (`?l?u?d?s`) |
| `?b` | Every byte, 0x00–0xff |

A mask defines the characters allowed at each position, so it suits a known password pattern. The example covers one uppercase letter, six lowercase letters and two digits: about 803 billion candidates, or 13 minutes at a billion guesses per second. Nine positions of `?a` would take about 20 years at the same speed.

---

## Useful Flags

| Flag | Purpose |
|------|---------|
| `-m <mode>` | Hash type |
| `-a <mode>` | Attack mode |
| `-r <file>` | Rule file |
| `-o <file>` | Save cracked results to file |
| `--show` | Show the cracked passwords that the potfile holds for these hashes |
| `--identify` | Identify hash type (no cracking) |
| `--session=<name>` | Name a session for resuming |
| `--restore` | Resume a named session |
| `--force` | Ignore warnings (can give wrong results) |
| `-D 1` | Use the CPU only (`-D 2` for GPU) |
| `-O` | Optimised kernels: faster, but limits password length |
| `-w <level>` | Workload profile (1=low, 2=default, 3=high, 4=nightmare) |

---

## Potfile

Results are stored in `hashcat.potfile`, under `~/.local/share/hashcat/` for an installed package or in the program folder for the portable release. `--potfile-path` overrides it. Hashcat skips hashes that are already in it, so a repeated run may stop immediately with `All hashes found as potfile and/or empty entries!`. Print the cracked passwords with `--show`:

```bash
hashcat -m 0 hashes.txt --show
```

---

## Choosing an Attack

Work from the cheapest attack to the most expensive one:

1. **Dictionary**: `-a 0` with `rockyou.txt`, or first a short list made for the target ([[Custom Wordlists]])
2. **Dictionary with rules**: add `-r best64.rule` (`best66.rule` since 7.0.0)
3. **Mask**: `-a 3`, once the policy or the passwords cracked so far show a pattern
4. **Full brute force**: `-a 3` with `?a` in every position, only for short passwords and fast hashes

The number of candidates and the speed of the hash decide how far you get. `hashcat -b -m <mode>` measures the speed on your machine.

| Attack | Candidates | Fast hash (MD5, NTLM) on a GPU | bcrypt, cost 10, on a fast GPU |
|--------|------------|--------------------------------|--------------------------------|
| `rockyou.txt` | 14 million | Seconds | Under an hour per hash |
| `rockyou.txt` with `best64.rule` | About 1 billion | Seconds | Days per hash |
| Mask | Product of the character sets | Minutes to days | Only very short masks |
| Full brute force | 95 times more for each added character | Up to about 8 characters | Not practical |

Each step of the bcrypt cost doubles the time.

---

## Related Notes

- [[Password Hashing]] — how passwords are stored, algorithm comparison
- [[John Basics]] — CPU-based alternative
- [[Hydra]] — online brute-forcing (live services, not offline hashes)
- [[Custom Wordlists]] — building targeted wordlists

## References

- [hashcat: official site and downloads](https://hashcat.net/hashcat/)
- [hashcat changelog](https://github.com/hashcat/hashcat/blob/master/docs/changes.txt)
- Based on: TryHackMe, [*Password Cracking*](https://tryhackme.com/room/passwordcracking)
