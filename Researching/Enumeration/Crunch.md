---
title: "Crunch"
created: 2026-11-15
updated: 2026-12-25
type: tool
tags: [tool, wordlists, brute-force]
---

# Crunch

Crunch generates every combination for a given length and character set, or for a template. Use it when the structure of a password is known but its value isn't, for example a fixed word followed by four digits.

---

## Basic Syntax

```bash
crunch <min_len> <max_len> [charset] -o <output_file>
```

## Examples

Generate all 6-character hex strings:

```bash
crunch 6 6 0123456789abcdef -o hex6.txt
```

Generate passwords matching a pattern:

```bash
crunch 11 11 -t Osprey20%%! -o passwords.txt
```

Generate 4–8 character passwords from lowercase + digits:

```bash
crunch 4 8 abcdefghijklmnopqrstuvwxyz0123456789 -o short.txt
```

Combine whole words in every order (`-p` comes last, and the two lengths are ignored but still required):

```bash
crunch 1 1 -p Osprey Kestrel 2026
# 2026KestrelOsprey, 2026OspreyKestrel, Kestrel2026Osprey ... 6 lines
```

---

## Template Characters

| Char | Meaning |
|------|---------|
| `%` | Digit (0–9) |
| `@` | Lowercase letter (a–z) |
| `,` | Uppercase letter (A–Z) |
| `^` | Symbol (`!@#$...`, space included) |

With `-t`, the minimum and maximum length must both equal the length of the pattern.

## Flags

| Flag | Purpose |
|------|---------|
| `-o <file>` | Output to file |
| `-t <pattern>` | Use a pattern template |
| `-l <pattern>` | Same length as `-t`: marks which template characters are meant literally, for a password that really contains `@` or `%` |
| `-d <n><symbol>` | At most `n` equal characters in a row, e.g. `-d 2@` |
| `-s <string>` | Start at this string. Continues a run you stopped |
| `-b <size>` | Split output into files of this size (e.g., `1mb`). Works only with `-o START` |
| `-z <method>` | Compress the `-o` file (gzip, bzip2, lzma, 7z) |

---

## Count Before You Generate

The number of words is the size of each position multiplied together. Fixed characters don't increase the size, while every open position multiplies it by the size of its character set (10 for digits, 26 for lowercase letters):

![Three 8 character patterns: dock2 with three digits gives 1,000 words, dock with two letters and two digits gives 67,600, eight open lowercase letters give 208.8 billion.](../../Attachments/figures/crunch-pattern-keyspace.svg)

Crunch prints the size and the number of lines before it starts. Check it, and stop with Ctrl+C if the output is too large:

```text
$ crunch 8 8 -t @@@@@@@@
Crunch will now generate the following amount of data: 1879443581184 bytes
1792377 MB
1750 GB
Crunch will now generate the following number of lines: 208827064576
```

Adding digits to that charset makes it 2.8 **trillion** words. Use patterns (`-t`) or short charsets to keep it manageable. Targeted [[Custom Wordlists]] from OSINT are usually more efficient.

---

## Using It with Other Tools

Hydra needs a real file. It reads the list more than once, so `-P -` and a pipe don't work (Hydra 9.5 answers `File for passwords not found: -`):

```bash
crunch 8 8 -t dock20%% -o pass.txt
hydra -t 4 -l admin -P pass.txt target ssh
```

Hashcat does read candidates from stdin:

```bash
crunch 8 8 -t dock20%% | hashcat -m 0 hashes.txt
```

For cracking, a **mask** is the better choice: `hashcat -a 3 hashes.txt 'dock20?d?d'` tests the same candidates, but generates them on the GPU instead of reading them from a pipe. Use Crunch for tools that only accept a wordlist, such as Hydra or [[ffuf]]. For a login form over the network even 1,000 words are a lot, so check the lockout policy first.

---

## Related Notes

- [[Custom Wordlists]] — when to use crunch vs OSINT-based lists
- [[CeWL]] — website-based wordlist generation
- [[Hashcat]] — masks do the same job on the GPU
- [[Hydra]] — consumes wordlists for login brute-forcing

## References

- [Debian manpages: crunch(1)](https://manpages.debian.org/bookworm/crunch/crunch.1.en.html)
- Based on: TryHackMe, [*Introduction to Wordlists*](https://tryhackme.com/room/introductiontowordlists)
