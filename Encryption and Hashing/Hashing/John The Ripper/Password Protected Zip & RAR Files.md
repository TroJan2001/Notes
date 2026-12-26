---
title: "Password Protected Zip & RAR Files"
created: 2026-03-11
updated: 2026-12-25
type: technique
tags: [technique, cracking, hashing]
---

# Password Protected Zip & RAR Files

John's `zip2john` and `rar2john` tools convert password-protected archives into crackable hash format. Same workflow as [[SSH2John]] and [[GPG2John]] — convert first, crack second.

![Flow of cracking a locked file: a converter copies salt, cost and check data into one line of text, and John guesses against that line until the check fits.](../../../Attachments/figures/file-to-hash-cracking.svg)

---

## Zip Files

### 1. Check which encryption it uses

A zip file can be locked in two very different ways, and the file names are readable in both:

```bash
7z l -slt protected.zip | grep -E 'Path|Method'
# Path = figures.txt
# Method = ZipCrypto Store          <- legacy, weak
# Method = AES-256 Deflate          <- WinZip AES
```

| | ZipCrypto (legacy) | WinZip AES |
|---|--------------------|------------|
| Made by | `zip -P`, many default settings | 7-Zip with `-mem=AES256`, WinZip |
| Password to key | CRC-based, no salt and no repeated rounds | PBKDF2-HMAC-SHA1, 1,000 rounds, 16-byte salt for AES-256 |
| Hashcat 6.2.6 on a 4-core CPU | 34.6 million guesses per second | 108,000 guesses per second |
| `unzip` opens it | Yes | No |

ZipCrypto is weak even with a strong password. If you know 12 bytes of one file inside, 8 of them in a row, `bkcrack` recovers the internal keys without the password.

### 2. Extract the hash

```bash
zip2john protected.zip > zip_hash.txt
```

ZipCrypto lines start with `$pkzip$`, AES lines with `$zip2$`.

### 3. Crack it

```bash
john --wordlist=/usr/share/wordlists/rockyou.txt zip_hash.txt
```

### 4. Extract the archive

`unzip` can't open AES-encrypted archives (`need PK compat. v5.1`), so use `7z`:

```bash
7z x protected.zip
# Enter the cracked password
```

---

## RAR Files

### 1. Extract the hash

```bash
rar2john protected.rar > rar_hash.txt
```

### 2. Crack it

```bash
john --wordlist=/usr/share/wordlists/rockyou.txt rar_hash.txt
```

### 3. Extract the archive

```bash
unrar x protected.rar
# Enter the cracked password
```

---

## Other Archive Types

The same pattern works for other formats. Hashcat reads the same data, but wants only the hash part, without the `file:` prefix John adds:

| Tool | Archive Type | Hashcat mode |
|------|-------------|--------------|
| `zip2john` | ZIP, legacy ZipCrypto | 17200, 17210, 17220, 17225 |
| `zip2john` | ZIP, AES (WinZip) | 13600 |
| `rar2john` | RAR3 / RAR5 | 12500, 23700, 23800 / 13000 |
| `7z2john.pl` | 7-Zip | 11600 |
| `keepass2john` | KeePass databases | 13400 |
| `bitlocker2john` | BitLocker volumes | 22100 |

```bash
cut -d: -f2 zip_hash.txt > hc.txt                 # keep only the $zip2$...$/zip2$ part
hashcat -m 13600 hc.txt wordlist.txt -r rules/best66.rule
```

## Common Mistakes

- **Uploading a client's archive or hash to an online cracker.** The hash line of a small file can contain the whole encrypted file
- **Stopping at a listing.** Zip shows file names and sizes without the password, and those are often a finding by themselves. 7-Zip hides them only when the header is encrypted too (`-mhe=on`)

---

## Related Notes

- [[John Basics]] — cracking commands
- [[SSH2John]] / [[GPG2John]] — same workflow for keys
- [[Hashcat]] — rules and masks for the cracking step

## References

- [John the Ripper jumbo: source, with doc/README-ZIP](https://github.com/openwall/john)
- [hashcat wiki: example hashes](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [bkcrack: known plaintext attack on ZipCrypto](https://github.com/kimci86/bkcrack)
- Based on: TryHackMe, [*John the Ripper: The Basics*](https://tryhackme.com/room/johntheripperbasics)
