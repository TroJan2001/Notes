---
title: "TLS and SSL"
created: 2026-11-09
updated: 2026-12-24
type: concept
tags: [concept, crypto, encryption, network]
---

## What Is TLS

Transport Layer Security — encrypts communication between client and server. Successor to SSL. When someone says "SSL" today, they usually mean TLS.

| Version | Status |
|---------|--------|
| SSL 2.0, SSL 3.0 | Prohibited |
| TLS 1.0, TLS 1.1 | Deprecated by RFC 8996 (2021) |
| TLS 1.2 | Acceptable with ECDHE and AEAD cipher suites |
| TLS 1.3 | Current (RFC 8446) |

**Purpose:** Confidentiality (encryption), Integrity (tamper detection), Authentication (certificates prove identity).

## Why It Matters

Without TLS, protocols like HTTP, FTP, SMTP, POP3, and IMAP send everything in **cleartext** — including credentials. Anyone on the network path (man-in-the-middle) can sniff the traffic.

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

`openssl s_client -connect HOST:443 -msg` prints each message in this order, which is a good way to see a handshake once with your own eyes.

What a listener still learns from a TLS 1.3 connection: the IP addresses, the amount and timing of data, and usually the host name, because the SNI field in the ClientHello is sent in cleartext.

TLS 1.2 takes two round trips, sends the certificate in cleartext before the key exchange, and still allows RSA key transport, which has no forward secrecy. TLS 1.3 removed static RSA and static DH, so recorded traffic stays safe if the server key leaks later.

After the handshake, symmetric encryption is used (faster than asymmetric) for the actual data transfer.

## Certificates

- Issued by **Certificate Authorities (CAs)** — trusted third parties
- Contain: domain names (Subject Alternative Name), public key, issuer, validity dates
- Client checks: is the CA trusted? Is the domain correct? Is it in date? Details in [[PKI]]
- **Self-signed certificates** — not trusted by browsers (no CA verification), common in labs/internal systems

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
