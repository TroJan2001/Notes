---
title: "Custom Rules"
created: 2026-03-11
updated: 2026-12-24
type: technique
tags: [technique, cracking, hashing]
---

# Custom Rules

Define your own mangling patterns for John the Ripper. Useful when you know the target's password policy (e.g., "must contain a capital, a number, and a symbol") — rules generate exactly those mutations.

---

## Where to Define

Rules go in `john.conf`:
- Package install: `/etc/john/john.conf`
- Built from source: `run/john.conf` in the source folder
- Your own rules, without touching the shipped file: `~/.john/john.conf` (core) or `john-local.conf` (jumbo)

Named rule sets need the jumbo edition. Core only takes `--rules`, which always reads `[List.Rules:Wordlist]`.

## Rule Syntax

```ini
[List.Rules:RuleName]
cAz"[0-9][!@#$%]"
```

A rule line is a small program. John runs its commands from left to right on every word:

![The rule c so0 $2 $6 $! turns marigold into Marigold, Marig0ld, Marig0ld2, Marig0ld26 and finally Marig0ld26!.](../../../Attachments/figures/password-rule-steps.svg)

### Modifiers

| Modifier | Action |
|----------|--------|
| `c` | Capitalize first letter |
| `Az"..."` | Append a string to the end |
| `A0"..."` | Prepend a string to the start |
| `$X` / `^X` | Append / prepend one character |
| `l` | Lowercase entire word |
| `u` | Uppercase entire word |
| `r` | Reverse the word |
| `d` | Duplicate the word |
| `sXY` | Replace every `X` with `Y`, e.g. `so0` |

### Character Sets

| Pattern | Characters |
|---------|-----------|
| `[0-9]` | Digits 0–9 |
| `[A-Z]` | Uppercase letters |
| `[a-z]` | Lowercase letters |
| `[A-Za-z]` | All letters (upper + lower). Not `[A-z]`: that range also contains ``[ \ ] ^ _ ` `` |
| `[!@#$%]` | Specific symbols |
| `[0]` | Only the character 0 |

---

## Example

Password policy: must start with a capital, end with a number and a symbol.

Word `marigold` → target `Marigold7!`

```ini
[List.Rules:CapDigitSymbol]
cAz"[0-9][!$%@]"
```

Breakdown:
- `c` — capitalize first letter → `Marigold`
- `Az` — append to end
- `[0-9]` — a digit → `Marigold7`
- `[!$%@]` — a symbol → `Marigold7!`

That single line produces 40 candidates per word. Keep to ASCII symbols: `£` is two bytes in UTF-8, so John treats it as two separate characters.

## Usage

Preview what a rule generates before spending time on it:

```bash
echo marigold > word.txt
john --wordlist=word.txt --rules=CapDigitSymbol --stdout
```

```bash
john --wordlist=/usr/share/wordlists/rockyou.txt --rules=CapDigitSymbol hashes.txt
```

### Where Good Rules Come From

- **Cracked passwords of the same target.** Look at the first ten finds: a trailing `!`, a year, a department code. Write a rule for exactly that
- **The current year.** The rules shipped with John 1.9.0 append years only up to 2019: `$2$0$2$6` is a useful first line of your own
- **The policy.** If 12 characters are required, short words with short endings are wasted work

Every bracket multiplies the run: `[0-9][0-9][0-9][!$%@]` makes 4,000 guesses per word. That is nothing for NTLM and far too much for bcrypt.

---

## Built-In Rule Sets

| Flag | Description |
|------|-------------|
| `--rules=wordlist` | Default mutations (capitalize, append numbers, etc.) |
| `--rules=single` | Username-based mutations (used with [[Single Crack Mode]]) |
| `--rules=extra` | Extended rules |
| `--rules=jumbo` | Large comprehensive set |
| `--rules=all` | Everything included, only sensible for fast hashes |

---

## Related Notes

- [[John Basics]] — basic cracking commands
- [[Single Crack Mode]] — username-based mangling
- [[Hashcat]] — Hashcat's rule files (`best64.rule`, `dive.rule`, etc.). Jumbo ships several of them as `--rules=best64`, `--rules=dive`

## References

- [Openwall: John the Ripper wordlist rules syntax](https://www.openwall.com/john/doc/RULES.shtml)
- [John the Ripper jumbo: source and docs](https://github.com/openwall/john)
