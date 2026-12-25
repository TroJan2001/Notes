---
title: "PKI"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, crypto, encryption, linux]
---

Public key infrastructure (PKI) ties public keys to identities. A **certificate authority (CA)** signs a certificate that says "this key belongs to this name", and anyone who trusts the CA can check it.

## The Chain

| Piece | Role |
|-------|------|
| **Root CA** | Self-signed, shipped in the operating system or browser trust store, kept offline |
| **Intermediate CA** | Signed by the root, signs the end certificates |
| **Leaf certificate** | Names the server in the Subject Alternative Name (SAN) and carries its public key |
| **CSR** | Request sent to the CA: public key and names, signed by the matching private key |
| **CRL / OCSP** | How a CA says a certificate was revoked before it expired |

A client checks that the chain ends in a trusted root, the name matches a SAN, the dates are valid and the certificate isn't revoked.

![Certificate chain from the leaf shop.example.com through the issuing CA to the root in the trust store, and the OpenSSL errors for a missing intermediate, a wrong name and an expired date.](../../Attachments/figures/certificate-chain-validation.svg)

A missing intermediate is the most confusing of these. Browsers can hide it: some download the missing certificate from the address in the leaf (AIA), and Firefox reuses intermediates it has seen elsewhere. OpenSSL does neither, so `curl` and scripts fail against a server that looks fine in the browser.

## Useful Commands

Generate a private key and a certificate signing request:

```bash
openssl req -new -newkey rsa:4096 -noenc -keyout key.pem -out cert.csr
```

| Option | Purpose |
|--------|---------|
| `req -new` | Create a new certificate signing request |
| `-newkey rsa:4096` | Generate a 4096-bit RSA key with it |
| `-noenc` | Leave the private key without a passphrase. `-nodes` is the older name, deprecated in OpenSSL 3 |
| `-keyout` | Where to write the private key |
| `-out` | Where to write the request |

Generate a self-signed certificate. With `-x509` the request step is skipped and OpenSSL signs the key itself. `-days` sets the lifetime. Add the SAN, because modern clients no longer look at the common name:

```bash
openssl req -x509 -newkey rsa:4096 -noenc -keyout key.pem -out cert.pem -sha256 -days 365 \
  -subj "/CN=lab.local" -addext "subjectAltName=DNS:lab.local"
```

Read a certificate, a request, or the one a server presents:

```bash
openssl x509 -in cert.pem -text -noout
openssl req -in cert.csr -text -noout -verify
openssl s_client -connect example.com:443 -servername example.com -showcerts </dev/null
```

Check a chain and that a key belongs to a certificate (the two hashes must match):

```bash
openssl verify -CAfile root.pem -untrusted intermediate.pem -verify_hostname shop.example.com cert.pem
openssl x509 -in cert.pem -pubkey -noout | sha256sum
openssl pkey -in key.pem -pubout | sha256sum
```

## Pentest Relevance

- **SANs and Certificate Transparency logs** reveal host names
- **Private keys** left in repositories, images and backups let an attacker impersonate the server
- **Internal CAs** — in Active Directory, weak certificate templates in AD CS lead to domain compromise
- **Clients that skip validation** accept any certificate, so traffic can be intercepted

## Related Notes

- [[TLS and SSL]] — where certificates are used
- [[RSA - Asymmetric Encryption]] — the key inside

## References

- [OpenSSL documentation: openssl-req](https://docs.openssl.org/3.0/man1/openssl-req/)
- [RFC 5280: X.509 Certificate and CRL Profile](https://www.rfc-editor.org/rfc/rfc5280)
- [Mozilla bug 399324: fetching missing intermediates](https://bugzilla.mozilla.org/show_bug.cgi?id=399324)
- [RFC 9525: Service Identity in TLS](https://www.rfc-editor.org/rfc/rfc9525)
