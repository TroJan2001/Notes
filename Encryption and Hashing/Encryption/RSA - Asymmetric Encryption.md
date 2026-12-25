---
title: "RSA - Asymmetric Encryption"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, crypto, encryption, linux]
---

RSA (Rivest-Shamir-Adleman) is an asymmetric algorithm: anything encrypted with the public key can only be decrypted with the private key. It is used for signatures and for moving small secrets such as session keys, not for bulk data.

## The Maths

RSA rests on factoring being hard. Multiplying two primes is quick (131 × 173 = 22663). Going back from 22663 to its two primes takes work, and with primes of 1024 bits each (more than 300 digits) it is out of reach.

### Variables

| Symbol | Meaning |
|--------|---------|
| `p`, `q` | Large random primes, kept secret |
| `n` | Modulus, `p × q` |
| `e` | Public exponent, usually 65537 |
| `d` | Private exponent |
| `m` | Message as a number, smaller than `n` |
| `c` | Ciphertext |

The public key is `(n, e)`. The private key is `(n, d)`.

### Algorithm

1. Pick two random primes `p` and `q`, and compute `n = p × q`.
2. Compute `ϕ(n) = (p − 1)(q − 1) = n − p − q + 1`. Pick `e` and `d` so that `e × d ≡ 1 mod ϕ(n)`.
3. Encrypt: c = m$^e$ mod n
4. Decrypt: m = c$^d$ mod n. This works because m$^{ed}$ = m$^{kϕ(n)+1}$ = m (mod n), which is why step 2 ties `e` and `d` together.

### Worked Example

1. `p = 211`, `q = 241`, so `n = 50851`.
2. `ϕ(n) = 50851 − 211 − 241 + 1 = 50400`. With `e = 17` and `d = 20753`, `e × d = 352801` and `352801 mod 50400 = 1`. Public key `(50851, 17)`, private key `(50851, 20753)`.
3. To send `m = 2024`: c = 2024$^{17}$ mod 50851 = 16967
4. To decrypt: m = 16967$^{20753}$ mod 50851 = 2024

```python
p, q, e = 211, 241, 17
n, phi = p * q, (p - 1) * (q - 1)
d = pow(e, -1, phi)          # 20753
c = pow(2024, e, n)          # 16967
print(d, c, pow(c, d, n))    # 20753 16967 2024
```

![RSA encryption with tiny numbers. The public key turns 2024 into 16967, and only the private key turns it back.](../../Attachments/figures/rsa-encrypt.svg)

A **signature** runs the same maths the other way round. The signer raises the hash of the file to `d`, and anyone can undo that with `e` and compare:

![RSA signature with tiny numbers. The private key turns hash 7031 into the signature 340, and anyone turns it back with the public key and compares.](../../Attachments/figures/rsa-sign.svg)

This is textbook RSA. Real use needs randomised padding: **OAEP** for encryption, **PSS** for signatures. PKCS#1 v1.5 encryption padding survives in old software and has a history of padding oracle attacks, so new code should not use it. Use one key pair for one purpose, not the same key for encrypting and signing.

## Attacking RSA (CTFs)

Challenges usually break the key generation, not the maths:

- **Small or known `n`** — factor it, or look it up, then compute `d`
- **Shared primes** — two moduli with a common factor fall to `gcd(n1, n2)`
- **Close `p` and `q`** — Fermat factorisation
- **Small `e`, no padding** — if m$^e$ < n, the ciphertext is just an integer root away
- **Weak randomness** — if `p` and `q` can be guessed, nothing else matters

Tools: [RsaCtfTool](https://github.com/RsaCtfTool/RsaCtfTool) automates most of these. [rsatool](https://github.com/ius/rsatool) rebuilds a private key file from `p` and `q` or from `n` and `d`.

## Useful Commands

Generate a private key, then extract the public key:

```bash
openssl genrsa -out private-key.pem 2048
openssl rsa -in private-key.pem -pubout -out public-key.pem
```

Read the real variables out of a key. `modulus` is `n`, `publicExponent` is `e`, `privateExponent` is `d`, and `prime1` and `prime2` are `p` and `q`:

```bash
openssl rsa -in private-key.pem -text -noout
```

Encrypt with the public key and decrypt with the private key. `pkeyutl` uses PKCS#1 v1.5 padding unless told otherwise, so ask for OAEP on both sides:

```bash
openssl pkeyutl -encrypt -in plaintext.txt -out ciphertext -inkey public-key.pem -pubin -pkeyopt rsa_padding_mode:oaep
openssl pkeyutl -decrypt -in ciphertext -inkey private-key.pem -out decrypted.txt -pkeyopt rsa_padding_mode:oaep
```

RSA encrypts less than one modulus of data. A larger file fails with `data too large for key size`: encrypt it with AES and use RSA only for the AES key.

## Related Notes

- [[DH - Asymmetric Encryption]] — agreeing on a key instead of sending one
- [[Symmetric Encryption]] — what carries the actual data
- [[SSH Authentication]] / [[TLS and SSL]] — where RSA keys show up
- [[PKI]] — certificates around the public key

## References

- [RFC 8017: PKCS #1 v2.2, RSA Cryptography Specifications](https://www.rfc-editor.org/rfc/rfc8017)
- [OpenSSL documentation: openssl-pkeyutl](https://docs.openssl.org/3.0/man1/openssl-pkeyutl/)
- Based on: TryHackMe, [*Encryption - Crypto 101*](https://tryhackme.com/room/encryptioncrypto101)
