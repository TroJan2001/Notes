---
title: "TLS and SSL"
created: 2026-11-09
updated: 2026-12-25
type: concept
tags: [concept, crypto, encryption, network]
---

## What Is TLS

Transport Layer Security (TLS) protects the connection between a client and a server. It runs between TCP and the application protocol and provides three properties:

- **Confidentiality**: the traffic is encrypted, so an eavesdropper can't read it
- **Integrity**: a modified or injected message is detected
- **Authentication**: a certificate proves the identity of the server and, optionally, of the client

SSL is the predecessor of TLS, which replaced it in 1999. The term survives in expressions such as "SSL certificate", although all SSL versions are obsolete.

| Version | Status |
|---------|--------|
| SSL 2.0, SSL 3.0 | Prohibited |
| TLS 1.0, TLS 1.1 | Deprecated by RFC 8996 (2021) |
| TLS 1.2 | Acceptable with ECDHE and AEAD cipher suites |
| TLS 1.3 | Current (RFC 8446) |

## Why It Matters

The original versions of HTTP, FTP and the mail protocols have no encryption. Anyone who can capture their packets, for example after ARP spoofing on the same network, can read credentials and content. TLS was added in two ways: on a separate port, or as an upgrade inside the cleartext connection:

| Cleartext Protocol | Implicit TLS (own port) | Upgrade on the cleartext port |
|-------------------|-------------------------|-------------------------------|
| HTTP (80) | HTTPS (443) | — |
| FTP (21) | FTPS (990) | `AUTH TLS` on 21 |
| SMTP (25, submission 587) | Submissions (465) | `STARTTLS` on 25 and 587 |
| POP3 (110) | POP3S (995) | `STLS` on 110 |
| IMAP (143) | IMAPS (993) | `STARTTLS` on 143 |

With an upgrade, the session starts in cleartext and switches. If the client doesn't insist, an attacker in the middle can strip the offer and keep the session in cleartext.

## TLS Handshake (Simplified)

TLS 1.3, one round trip:

1. **Client Hello** — supported versions and cipher suites, plus the client's Diffie-Hellman public value
2. **Server Hello** — chosen version and cipher suite, plus the server's public value. Both sides now derive the shared keys, and everything after this message is encrypted
3. **Certificate and signature** — the server sends its certificate and signs the handshake with the matching private key
4. **Verification** — the client checks the certificate against trusted CAs and the signature against the certificate
5. **Finished** — both sides confirm the handshake wasn't altered, then application data flows

![TLS 1.3 handshake: ClientHello and ServerHello with key shares in cleartext, then encrypted certificate, signature and Finished, then application data.](../../Attachments/figures/tls13-handshake.svg)

`openssl s_client -connect HOST:443 -msg` prints each handshake message in this order.

What a listener still learns from a TLS 1.3 connection: the IP addresses, the amount and timing of data, and usually the host name, because the SNI field in the ClientHello is sent in cleartext.

TLS 1.2 takes two round trips, sends the certificate in cleartext before the key exchange, and still allows RSA key transport, which has no forward secrecy. TLS 1.3 removed static RSA and static DH, so recorded traffic stays safe if the server key leaks later.

Asymmetric cryptography is used only during the handshake. Application data is encrypted with a symmetric cipher such as AES or ChaCha20, which is much faster (see [[Symmetric Encryption]]).

## Certificates

A certificate binds a public key to the host names it is valid for. A **Certificate Authority (CA)** signs it. Before a client continues, it checks:

- **Trust**: the chain of signatures ends at a CA in the client's trust store
- **Name**: the requested host name is listed in the Subject Alternative Name (SAN)
- **Validity**: the current date is inside the validity period
- **Possession**: the server's handshake signature matches the public key in the certificate

[[PKI]] covers the chain, revocation and the OpenSSL commands.

A **self-signed** certificate isn't issued by a CA, so browsers show a warning. It is common in labs and on internal devices. The traffic is encrypted all the same, but the client can't verify the server, and users who are used to clicking through the warning will also accept an attacker's certificate.

## Pentest Relevance

- **Expired/self-signed certs** — finding, indicates poor security hygiene
- **Mixed content** — HTTPS page loading HTTP resources leaks data
- **SSL stripping** — an attacker in the middle keeps the victim on HTTP while talking HTTPS to the server (tools: sslstrip, bettercap). HSTS stops it for sites the browser already knows
- **Old versions and weak suites** — SSLv3, TLS 1.0 and 1.1, RC4, DES, export ciphers, static RSA
- **Certificate transparency logs** — public records of issued certs, useful for subdomain enumeration

```bash
openssl s_client -connect target.com:443 -servername target.com -tls1_2 </dev/null
openssl s_client -connect mail.target.com:587 -starttls smtp </dev/null
nmap --script ssl-enum-ciphers -p 443 target.com
```

## Related Notes

- [[Common Protocols Ports]]
- [[SSH Authentication]]
- [[DH - Asymmetric Encryption]]
- [[PKI]]

## References

- [RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446)
- [RFC 8996: Deprecating TLS 1.0 and TLS 1.1](https://www.rfc-editor.org/rfc/rfc8996)
- [RFC 8314: Cleartext Considered Obsolete, Use of TLS for Email Submission and Access](https://www.rfc-editor.org/rfc/rfc8314)
