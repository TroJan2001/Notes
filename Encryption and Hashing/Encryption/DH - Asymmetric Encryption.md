---
title: "DH - Asymmetric Encryption"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, crypto, encryption, linux]
---

Diffie-Hellman (DH) lets two parties agree on a shared secret over a public network. Nothing secret is sent: each side combines its own private number with the other's public value and both land on the same key.

## The Maths

| Value | Known by |
|-------|----------|
| `q` (prime) and `g` (generator) | Everyone |
| `a`, `b` | Alice only, Bob only |
| A = g$^a$ mod q, B = g$^b$ mod q | Everyone |
| Shared key | Alice and Bob |

Worked example with `q = 467`, `g = 2`:

1. Alice picks `a = 153` and sends A = 2$^{153}$ mod 467 = 224.
2. Bob picks `b = 197` and sends B = 2$^{197}$ mod 467 = 87.
3. Alice computes B$^a$ mod q = 87$^{153}$ mod 467 = 367.
4. Bob computes A$^b$ mod q = 224$^{197}$ mod 467 = 367.

![Diffie-Hellman with prime 467 and generator 2. Alice sends 224, Bob sends 87, and both compute the key 367, which is never sent.](../../Attachments/figures/dh-key-agreement.svg)

An eavesdropper sees 467, 2, 224 and 87. Getting the key from those means solving a discrete logarithm, which is easy here and infeasible with a 2048-bit `q`:

```python
q, g, A, B = 467, 2, 224, 87
a = next(x for x in range(q) if pow(g, x, q) == A)   # try every exponent: 153
print(pow(B, a, q))                                  # 367
```

## Security Notes

- **No authentication** — plain DH doesn't prove who is on the other side, so an attacker in the middle can run one exchange with each party. TLS and SSH fix this by signing the exchange (see [[PKI]] and the figure below).
- **Forward secrecy** — with a fresh `a` and `b` for every session (ephemeral, `DHE` or `ECDHE`), stealing the server's long-term key later doesn't decrypt old traffic.
- **Weak groups** — 512-bit export groups are breakable in practice (**Logjam**, 2015) and 1024-bit groups are within reach of a state-level attacker. Use 2048 bits or more, or elliptic curves.

![An attacker between Alice and Bob swaps the public values, shares key 357 with Alice and key 241 with Bob, and can read and change everything.](../../Attachments/figures/dh-man-in-the-middle.svg)

## Useful Commands

Generate DH parameters (4096 also works, and takes much longer):

```bash
openssl dhparam -out dhparams.pem 2048
```

View the prime `P` and the generator `G`:

```bash
openssl dhparam -in dhparams.pem -text -noout
```

Run a full exchange with X25519, the elliptic curve version most protocols use now. Swap the keys and you get the same secret:

```bash
openssl genpkey -algorithm X25519 -out a.pem
openssl genpkey -algorithm X25519 -out b.pem
openssl pkey -in b.pem -pubout -out b.pub
openssl pkeyutl -derive -inkey a.pem -peerkey b.pub -hexdump
```

## Related Notes

- [[RSA - Asymmetric Encryption]] — the other classic public key algorithm
- [[TLS and SSL]] — ephemeral DH in the handshake
- [[Symmetric Encryption]] — what the shared key is used for

## References

- [Weak Diffie-Hellman and the Logjam Attack](https://weakdh.org/)
- [RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446)
- Based on: TryHackMe, [*Introduction to Cryptography*](https://tryhackme.com/room/cryptographyintro)
