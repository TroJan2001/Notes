---
title: "GPG2John"
created: 2026-03-11
updated: 2026-12-24
type: tool
tags: [tool, cracking, hashing, crypto]
---

# GPG2John

Converts a passphrase-protected GPG/PGP **private** key into a hash format John can crack. Used when you find encrypted `.pgp` files and a `.asc` key that's locked with a passphrase.

---

## File Types

| Extension | What It Is |
|-----------|-----------|
| `.asc` | ASCII-armored GPG key (public or private), or an armored message: text format |
| `.gpg` / `.pgp` | Binary encrypted file or keyring |
| `.key` | Sometimes used for private keys |

The extension proves nothing. Let GPG say what is inside:

```bash
gpg --show-keys found.asc
# sec   ed25519 2026-12-24 [SC]                        <- sec = private key, worth cracking
#       C470D2E9BE4F67C446FB44C98A99F599F3F8A877
# uid                      Backup Operator <backup@example.com>
# ssb   cv25519 2026-12-24 [E]                         <- subkey that decrypts files
```

`pub` instead of `sec` means a public key, which is no use here. Then check that the encrypted file was made for this key:

```bash
gpg --list-packets secret_file.pgp | head -2
# gpg: encrypted with cv25519 key, ID 251F331DD39C0ABC
```

---

## Workflow

### 1. Convert the key to a crackable hash

The file should hold a single private key.

```bash
gpg2john private_key.asc > gpg_hash.txt
```

### 2. Crack the passphrase

```bash
john --wordlist=/usr/share/wordlists/rockyou.txt gpg_hash.txt
```

### 3. Import the key and decrypt

```bash
gpg --import private_key.asc
# Enter the cracked passphrase

gpg --decrypt secret_file.pgp
# Enter the passphrase again to decrypt
```

---

## Why It Is Slow

OpenPGP turns the passphrase into a key with **iterated and salted S2K**: the salt and passphrase are repeated and hashed until a set number of bytes has gone through. `gpg --list-packets` shows the setting:

```text
iter+salt S2K, algo: 7, SHA1 protection, hash: 2, salt: B4878B3D77757E3C
protect count: 65011712 (255)
```

This is a key exported by GnuPG 2.4.4: 65,011,712 bytes of SHA-1 (`hash: 2`) for **one** guess, the highest value the format allows. Keys from other or older software can have a much lower count and crack faster, so look at this line before you plan the attack. SHA-1 needs almost no memory, so GPUs still help, unlike with Argon2.

Two cases look alike but differ:

| You have | Crack with |
|----------|------------|
| A private key (`sec`) with a passphrase | `gpg2john` on the key file |
| A file made with `gpg --symmetric` | `gpg2john` on the encrypted file. There is no key at all |

## Common Mistakes

- **Converting the encrypted message instead of the key.** If the message was encrypted to a public key, its session key is random and can't be guessed
- **Feeding a whole keyring.** Export one key and convert that
- **Trying `gpg` guesses against a key you already imported.** The agent caches a correct passphrase, so a wrong one can seem to work. Test with an empty `GNUPGHOME`

---

## Related Notes

- [[John Basics]] — cracking commands
- [[SSH2John]] — same concept for SSH keys
- [[Password Protected Zip & RAR Files]] — same concept for archives
- [[GPG]] — how GPG encryption works

## References

- [John the Ripper jumbo: source, with doc/README.gpg](https://github.com/openwall/john)
- [RFC 4880: OpenPGP Message Format, S2K in section 3.7](https://www.rfc-editor.org/rfc/rfc4880.txt)
