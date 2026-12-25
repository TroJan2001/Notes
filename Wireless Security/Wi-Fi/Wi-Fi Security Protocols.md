---
title: "Wi-Fi Security Protocols"
created: 2026-11-16
updated: 2026-12-24
type: concept
tags: [wireless, wifi, encryption, concept]
---

Wi-Fi security protocols control who can connect (authentication) and protect data in transit (encryption). They've evolved through four generations, each fixing the previous one's flaws.

## WEP (Wired Equivalent Privacy) — 1999

The original Wi-Fi security protocol. **Broken beyond repair.**

- Uses RC4 stream cipher with static encryption keys
- The key never changes — every packet uses the same key
- The Initialization Vector (IV) is only 24 bits, so it repeats quickly
- An attacker capturing enough packets can recover the key in **minutes**
- Tools: `aircrack-ng` cracks WEP with tens of thousands of captured IVs, which packet injection produces in minutes

Never use WEP. If you see it on a pentest, it's an instant finding.

## WPA (Wi-Fi Protected Access) — 2003

An emergency fix for WEP, designed to work on existing WEP hardware.

- Still uses RC4 but adds **TKIP** (Temporal Key Integrity Protocol)
- TKIP generates a new key for every packet instead of reusing one
- Uses the same 4-way handshake as WPA2, so the passphrase can be cracked offline in the same way
- Better than WEP but still built on a weak foundation
- Superseded by WPA2 — considered legacy

## WPA2 (Wi-Fi Protected Access 2) — 2004

The standard for most networks today.

- Replaced RC4/TKIP with **AES encryption** and **CCMP** protocol — much stronger
- Two modes:
  - **Personal (PSK):** Pre-shared key — everyone uses the same password. The 4-way handshake verifies the device knows the key.
  - **Enterprise (802.1X):** Each user authenticates individually via a **RADIUS** server with their own credentials or certificate.

### The 4-Way Handshake

Client and access point never send the shared secret (the **PMK**). In Personal mode it is computed from passphrase and network name. The handshake proves that both have it and creates fresh session keys (the **PTK**):

![WPA2 four-way handshake: ANonce from the access point, SNonce and MIC from the client, the encrypted group key, and a confirmation.](../../Attachments/figures/wpa2-four-way-handshake.svg)

**Weaknesses of WPA2-Personal:**

- **Offline dictionary attacks** — an attacker who captures the 4-way handshake (by forcing a reconnection with a deauth attack) can guess the password at their own pace. The defense is a long, random passphrase
- **PMKID** — many APs hand out a crackable value in the first handshake message, so the attacker doesn't need a client at all
- **No forward secrecy** — anyone who knows the passphrase and records the handshake can decrypt that client's traffic
- **KRACK** (2017) — handshake replay forced nonce reuse in clients. Fixed by updates, not by changing the password

## WPA3 (Wi-Fi Protected Access 3) — 2018

The newest standard. The big improvement is **SAE (Simultaneous Authentication of Equals)**.

![WPA3 SAE: both sides send a commit frame and a confirm frame, compute the same fresh secret, and use it as PMK for the usual four-way handshake.](../../Attachments/figures/wpa3-sae-handshake.svg)

- SAE is a password-authenticated key exchange, the **Dragonfly** handshake of RFC 7664. It runs first, during the authentication frames, and gives both sides a fresh high-entropy key (the PMK). The familiar **4-way handshake still follows** and derives the session keys from it
- An attacker who captures the exchange **can't brute-force it offline**, because the 4-way handshake is no longer keyed by the password itself
- Each password guess requires real-time interaction with the AP, making dictionary attacks impractical
- Also adds **forward secrecy** — compromising today's key doesn't decrypt past traffic
- **Protected Management Frames (PMF, 802.11w)** are mandatory, so spoofed deauth frames are ignored
- Enterprise mode adds an optional 192-bit security level

**Limits:**

- **Transition mode** — one network accepting both WPA2 and WPA3 with the same password. An attacker can push a client to WPA2 and crack that handshake
- **Dragonblood** (2019) — timing and cache side channels in early SAE implementations leaked enough for offline guessing, plus downgrade attacks. Fixed by updates, and the standard itself was revised to encode the password in constant time

## Comparison

| | WEP | WPA | WPA2 | WPA3 |
|---|-----|-----|------|------|
| **Encryption** | RC4 (static key) | RC4 + TKIP | AES-CCMP | AES-CCMP or GCMP |
| **Key exchange (Personal)** | None, static key | PSK + 4-way handshake | PSK + 4-way handshake | SAE + 4-way handshake |
| **Management frames** | Unprotected | Unprotected | PMF optional | PMF required |
| **Offline cracking** | Key recovery in minutes | Possible (handshake) | Possible (handshake or PMKID) | Resistant, unless in transition mode |
| **Status** | Broken | Legacy | Current standard | Newest |

## Common Misconfigurations

- Using WEP or WPA instead of WPA2/WPA3
- WPA3 transition mode left on when every client supports WPA3
- Weak passwords (short, dictionary words)
- WPS enabled — the 8-digit PIN is checked in two halves (4+4), reducing combinations from 100M to ~11K. Tools like `reaver` crack it in hours
- Default admin credentials on the AP management interface

## Related Notes

- [[Wi-Fi Fundamentals]] — how Wi-Fi works
- [[Wi-Fi Attacks]] — attack concepts
- [[Wi-Fi Hacking]] — practical cracking commands

## References

- [Vanhoef and Ronen: Dragonblood, Analyzing the Dragonfly Handshake of WPA3 and EAP-pwd](https://papers.mathyvanhoef.com/dragonblood.pdf)
- [Dragonblood: attack overview and patches](https://wpa3.mathyvanhoef.com/)
- [RFC 7664: Dragonfly Key Exchange](https://www.rfc-editor.org/rfc/rfc7664)
- [Wi-Fi Alliance: security](https://www.wi-fi.org/discover-wi-fi/security)
- [KRACK Attacks: Breaking WPA2](https://www.krackattacks.com/)
- [Vanhoef and Piessens: Key Reinstallation Attacks, section 2 on the 4-way handshake](https://papers.mathyvanhoef.com/ccs2017.pdf)
