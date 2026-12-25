---
title: "Symmetric Encryption"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, crypto, encryption]
---

Symmetric encryption uses **one shared key** to encrypt and decrypt. It is fast, so it carries the bulk data in TLS, disk encryption, VPNs and archives. The hard part is getting the key to the other side, which is what [[DH - Asymmetric Encryption]] and [[RSA - Asymmetric Encryption]] solve.

## Algorithms

| Algorithm | Key | Status |
|-----------|-----|--------|
| AES | 128, 192, 256 bits | Standard choice |
| ChaCha20 | 256 bits | Standard choice, fast without AES hardware |
| 3DES | 112 or 168 bits | Legacy, specification withdrawn by NIST on January 1, 2024 |
| RC4 | Variable | Broken, banned from TLS |

### Modes Matter as Much as the Cipher

- **ECB** — equal plaintext blocks give equal ciphertext blocks, so patterns show. Avoid
- **CBC** — needs a random IV, gives no integrity, open to padding oracle attacks
- **CTR** — stream mode, no integrity: flipping a ciphertext bit flips the same plaintext bit
- **GCM**, **ChaCha20-Poly1305** — authenticated (AEAD): tampering is detected. Never reuse a nonce with the same key

![ECB: the block ROLE=USER;ID=042 three times gives the ciphertext 53f7a25ecdc1 three times.](../../Attachments/figures/ecb-blocks.svg)

![CBC: the same three blocks give three different ciphertexts, because each one is mixed with the block before.](../../Attachments/figures/cbc-blocks.svg)

The ECB figure can be reproduced in one line. `-nopad` keeps the output at exactly three blocks:

```bash
printf 'ROLE=USER;ID=042%.0s' 1 2 3 | openssl enc -aes-128-ecb -K 000102030405060708090a0b0c0d0e0f -nopad | od -An -tx1 -w16
```

`od` prints one line and a `*`, its sign for "the same again". That is also a quick test for real data: equal 16-byte blocks in a token or file point to ECB.

## GPG

```bash
gpg --version                                              # supported ciphers
gpg --symmetric --cipher-algo AES256 message.txt           # writes message.txt.gpg
gpg --armor --symmetric --cipher-algo AES256 message.txt   # writes message.txt.asc
gpg --output original.txt --decrypt message.txt.gpg
```

`--armor` gives ASCII output that survives mail and text editors. The default is binary.

## OpenSSL

```bash
openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -in message.txt -out message.enc
openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -in message.enc -out original.txt
```

- Decryption needs the same cipher, `-pbkdf2` and `-iter` value, because the file doesn't store them
- `-pbkdf2` derives the key with PBKDF2. Without it OpenSSL falls back to one weak hash round and prints `deprecated key derivation used`. The default count is 10000
- `openssl enc` refuses GCM (`AEAD ciphers not supported`), so its output has no integrity protection. For files, GPG is the better tool

## Pentest Relevance

- An `openssl enc` file starts with `Salted__` (`U2FsdGVkX1` in Base64). Passphrase-based files can be guessed offline
- Look for the key before attacking the cipher: source code, environment variables, config files, shell history
- ECB and CBC without a MAC in cookies or tokens are worth testing for block shuffling, bit flipping and padding oracles

## Related Notes

- [[GPG]] — public key mode of the same tool
- [[LUKS]] — symmetric encryption for whole disks
- [[TLS and SSL]] — symmetric keys after the handshake
- [[HMAC]] — adding integrity

## References

- [OpenSSL documentation: openssl-enc](https://docs.openssl.org/3.0/man1/openssl-enc/)
- [RFC 7465: Prohibiting RC4 Cipher Suites](https://www.rfc-editor.org/rfc/rfc7465)
- [NIST: withdrawal of the 3DES specification, SP 800-67](https://csrc.nist.gov/news/2023/nist-to-withdraw-sp-800-67-rev-2)
- [RFC 8439: ChaCha20 and Poly1305](https://www.rfc-editor.org/rfc/rfc8439)
- Based on: TryHackMe, [*Introduction to Cryptography*](https://tryhackme.com/room/cryptographyintro)
