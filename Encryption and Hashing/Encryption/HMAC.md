---
title: "HMAC"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, crypto, encryption, linux]
---

A hash-based message authentication code (HMAC) combines a secret key with a hash function. A plain hash shows that data changed; an HMAC also shows that whoever produced it holds the key. It gives integrity and authenticity, not confidentiality.

## How It Works

Defined in RFC 2104 as:

```text
HMAC(K, m) = H( (K' XOR opad) || H( (K' XOR ipad) || m ) )
```

| Part | Meaning |
|------|---------|
| `H` | Hash function (SHA-256, SHA-512, ...) |
| `B` | Block size of `H` in bytes: 64 for SHA-256, 128 for SHA-512 |
| `K'` | Key padded with zero bytes to length `B`. A key longer than `B` is replaced by its hash first |
| `ipad` | Inner constant: `B` bytes of `0x36` |
| `opad` | Outer constant: `B` bytes of `0x5C` |

1. Pad the key to `B` bytes.
2. XOR it with `ipad`, append the message, hash the result (inner hash).
3. XOR the padded key with `opad`, append the inner hash, hash again (outer hash).

![HMAC-SHA256 with key tango-7. The key XOR 0x36 and the message give the inner hash 6efabc95. The key XOR 0x5c and that hash give the tag b5fb5581.](../../Attachments/figures/hmac-two-passes.svg)

The two passes matter: `H(key || message)` alone is open to **length extension** with MD5, SHA-1 and SHA-256, where an attacker who knows the hash appends data and computes a valid new hash without the key.

```python
import hashlib, hmac

key, msg, B = b"tango-7", b"amount=25&to=ana", 64
k = key.ljust(B, b"\0")
inner = hashlib.sha256(bytes(x ^ 0x36 for x in k) + msg).digest()
outer = hashlib.sha256(bytes(x ^ 0x5C for x in k) + inner).hexdigest()

print(outer[:8], outer == hmac.new(key, msg, "sha256").hexdigest())   # b5fb5581 True
```

Changing one digit to `amount=95&to=ana` gives a completely different tag (`7cdfd9c7...`), and without the key nobody can compute it.

Use a random key at least as long as the hash output. RFC 2104 strongly discourages shorter ones.

## Useful Commands

OpenSSL is on almost every system:

```bash
openssl dgst -sha256 -hmac 'KEY' message.txt
```

`hmac256` ships with Libgcrypt (`libgcrypt20-dev` on Debian and Ubuntu) and gives the same value:

```bash
hmac256 'KEY' message.txt
```

Some distributions also package `sha224hmac`, `sha256hmac`, `sha384hmac` and `sha512hmac`, which take the key with `--key`:

```bash
sha256hmac message.txt --key 'KEY'
```

Put the key in single quotes: an interactive bash expands `!` otherwise. A key on the command line also lands in shell history and shows in the process list, so use these for checks, not production secrets.

## Pentest Relevance

- **Weak key** — an HMAC over known data can be cracked offline like a password hash. JWTs signed with `HS256` are the common case: `hashcat -m 16500 jwt.txt wordlist.txt`
- **Comparison timing** — code should compare MACs with a constant-time function (`hmac.compare_digest` in Python), not `==`
- **Missing scope** — check what the HMAC covers. Parameters left out of the signed data can be changed freely

## Related Notes

- [[md5sum]] — integrity without a key
- [[Password Hashing]] — a different job for hash functions
- [[TLS and SSL]] — HMAC inside the protocol
- [[JWT Attacks]] — HS256 tokens are signed this way

## References

- [RFC 2104: HMAC, Keyed-Hashing for Message Authentication](https://www.rfc-editor.org/rfc/rfc2104)
- Based on: TryHackMe, [*Introduction to Cryptography*](https://tryhackme.com/room/cryptographyintro)
