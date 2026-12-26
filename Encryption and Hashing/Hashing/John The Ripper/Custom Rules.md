---
title: "Custom Rules"
created: 2026-03-11
updated: 2026-12-25
type: technique
tags: [technique, cracking, hashing]
---

# Custom Rules

A mangling rule tells John how to modify each word of a wordlist before testing it. The shipped rules cover common patterns. Write your own when you know the target's password policy or see a pattern in passwords you have already cracked.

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

Square brackets list the characters to try at one position. John expands the line into one rule per character, so the candidates multiply:

| Written in a rule | Tries | Candidates per word |
|-------------------|-------|---------------------|
| `[0-9]` | One digit | 10 |
| `[a-z]`, `[A-Z]` | One lowercase or one uppercase letter | 26 |
| `[A-Za-z]` | One letter of either case | 52 |
| `[!@#$%]` | One of the listed symbols | 5 |
| `[0-9!]` | A digit or `!`: ranges and single characters can be mixed | 11 |
| `[0-9][0-9]` | Two digits, `00` to `99` | 100 |
| `\[` or `\]` | The bracket itself | 1 |

Don't use `[A-z]` for letters. The range also contains ``[ \ ] ^ _ ` ``, which lie between `Z` and `a` in the ASCII table.

---

## Example

The policy requires an uppercase letter, a digit and a symbol. Users commonly capitalise the first letter and append the rest, so `marigold` becomes `Marigold7!`:

```ini
[List.Rules:CapDigitSymbol]
cAz"[0-9][!$%@]"
```

| Part | Effect | Result for `marigold` |
|------|--------|-----------------------|
| `c` | Capitalises the first letter | `Marigold` |
| `Az"..."` | Appends the text in quotes | |
| `[0-9]` | One digit, 10 choices | `Marigold7` |
| `[!$%@]` | One symbol, 4 choices | `Marigold7!` |

The line gives 10 × 4 = 40 candidates per word, from `Marigold0!` to `Marigold9@`.

Keep to ASCII symbols: `£` is two bytes in UTF-8, so John treats it as two separate characters.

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

- **Cracked passwords of the same target.** Look for repeated endings in the first results, such as a trailing `!`, a year or a department code, and write a rule for them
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
- Based on: TryHackMe, [*John the Ripper: The Basics*](https://tryhackme.com/room/johntheripperbasics)
