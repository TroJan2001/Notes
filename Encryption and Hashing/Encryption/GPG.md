---
title: "GPG"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, crypto, encryption, linux]
---

GnuPG (GPG) is the GNU project's free implementation of the OpenPGP standard. It encrypts and signs files and mail with public key pairs, and can also encrypt with only a passphrase (see [[Symmetric Encryption]]).

Private keys are usually protected by a passphrase, like SSH private keys. If you find an exported key during an engagement or CTF, that passphrase can be attacked offline with [[GPG2John]] and John the Ripper.

## Keys

Generate a key pair (`--full-generate-key` asks for algorithm, size and expiry):

```bash
gpg --gen-key
gpg --full-generate-key
```

List, export and import:

```bash
gpg --list-keys                                  # public keys
gpg --list-secret-keys                           # private keys
gpg --export --armor user@example.com > pub.asc
gpg --export-secret-keys --armor user@example.com > priv.asc
gpg --import pub.asc
gpg --fingerprint user@example.com               # check this over another channel
```

## Encrypt and Sign

```bash
gpg --encrypt --sign --armor -r user@example.com message.txt
```

| Option | Purpose |
|--------|---------|
| `--encrypt` | Encrypt to the recipient's public key |
| `--sign` | Sign with your private key, so the recipient can check the sender |
| `--armor` | ASCII output (`message.txt.asc`) instead of binary, safe to paste into mail |
| `-r` | Recipient: email address, key ID or fingerprint |

GPG looks the recipient up in the local keyring, so import their public key first. An email address is only a label anyone can put on a key. The fingerprint is what identifies it.

### What Happens Inside

Public key encryption is slow and only fits small data, so GPG combines two kinds. A random **session key** encrypts the file, and the public key encrypts only that session key:

![GPG hybrid encryption: a random session key encrypts the compressed file, the recipient public key encrypts the session key, and both parts form the gpg file.](../../Attachments/figures/gpg-hybrid-encryption.svg)

`gpg --list-packets` shows the two parts, and the key ID tells you which key you need:

```text
:pubkey enc packet: version 3, algo 18, keyid 251F331DD39C0ABC
:aead encrypted packet: cipher=9 aead=2 cb=16
```

With `--sign`, the signature is made first and travels inside the encryption, so an outsider doesn't see who signed.

## Decrypt and Verify

```bash
gpg --output message.txt --decrypt message.txt.asc
gpg --verify file.sig file
```

`Good signature` means the signature matches the key. A warning that the key is not certified with a trusted signature means nothing links that key to the person yet.

## Common Mistakes

- **No encryption subkey.** `--quick-gen-key` with an explicit algorithm such as `rsa3072` makes a key that can only sign, and encrypting to it fails with `Unusable public key`. Leave the algorithm at `default` to get both
- **Forgetting yourself.** After encrypting to somebody else you can't read the file either. Add a second `-r` with your own key
- **The passphrase stays in memory.** `gpg-agent` keeps it for a while, so other processes of the same user can use the key in that time. `gpgconf --kill gpg-agent` clears it

## Where to Look on a Host

- `~/.gnupg/` — keyring, with private keys in `private-keys-v1.d/`
- `*.asc`, `*.gpg`, `*.pgp`, `*.key` — exported keys and encrypted files
- Keys with no passphrase decrypt straight away: import one and try

## Related Notes

- [[GPG2John]] — cracking the key passphrase
- [[Symmetric Encryption]] — `gpg --symmetric`
- [[RSA - Asymmetric Encryption]] — one of the algorithms underneath

## References

- [The GNU Privacy Guard: documentation](https://www.gnupg.org/documentation/)
- [RFC 4880: OpenPGP Message Format, section 2](https://www.rfc-editor.org/rfc/rfc4880.txt)
- Based on: TryHackMe, [*Encryption - Crypto 101*](https://tryhackme.com/room/encryptioncrypto101)
