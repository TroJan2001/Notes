---
title: "Bluetooth Attacks"
created: 2026-11-16
updated: 2026-12-25
type: technique
tags: [wireless, bluetooth, technique]
---

Bluetooth attacks require the attacker to be within radio range of the target, typically 10 to 100 m depending on the transmit power of the device. Public places such as conference halls and airports put many devices in range at once.

## The Three "Blue" Attacks

The three attacks differ in impact: unwanted messages, data theft, and control of the phone.

| Attack | How it works | Impact |
|--------|--------------|--------|
| **Bluejacking** | Sends a contact card whose name field holds the attacker's text, and the phone shows it | **Low.** Unwanted messages. No data is stolen, but the text can be used for phishing |
| **Bluesnarfing** | Asks the phone's object exchange service (OBEX) for files such as the phone book, which faulty firmware hands out without authentication | **High.** Contacts and calendar entries are copied, on some phones also messages and mail, without any sign to the owner |
| **Bluebugging** | Sends AT commands to a hidden service on the phone | **Critical.** Control of phone functions: place calls, send and read texts, set call forwarding, listen in through a call |

Bluesnarfing and bluebugging are historic: NIST ties them to firmware flaws in phones from around 2003 and 2004. The names are still used to describe impact.

## Protocol Attacks

These hit the standard itself, so they affected most vendors at once:

| Attack | Year | What it breaks |
|--------|------|----------------|
| **KNOB** (CVE-2019-9506) | 2019 | Classic: forces the encryption key down to 1 byte of entropy, then brute-forces it |
| **BIAS** (CVE-2020-10135) | 2020 | Classic: impersonates an already paired device without knowing the link key |
| **BLUFFS** (CVE-2023-24023) | 2023 | Classic: forces short session keys and reuses them, breaking forward and future secrecy |

![KNOB: the attacker changes 16 bytes to 1 byte in the key length negotiation in both directions, and both devices accept.](../../Attachments/figures/bluetooth-knob-attack.svg)

KNOB works because the two devices agree on the key length before encryption starts, in messages that nothing protects. BIAS and KNOB can be combined: first pose as the paired device, then force a short key.

All need an attacker within radio range, and fixes come as firmware and operating system updates that enforce a minimum key length. The Bluetooth SIG recommends at least 7 bytes, and 16 where both devices support Secure Connections.

## Hardening

| Measure | Classic | BLE | Reduces |
|---------|---------|-----|---------|
| Enforce a minimum encryption key length in the firmware | Yes | n/a | KNOB, BLUFFS |
| Require Secure Connections pairing | SSP (2.1+) with Secure Connections (4.1+) | LE Secure Connections (4.2+) | Key recovery from recorded pairings |
| Refuse unauthenticated and legacy pairing on sensitive devices | PIN, Just Works | LE Legacy Pairing, Just Works | Man-in-the-middle attacks during pairing |
| Install firmware updates, and replace devices that no longer get them | Yes | Yes | All known protocol and firmware flaws |
| Make the device discoverable only while pairing | Yes | Yes | Discovery and unsolicited contact |
| Decline pairing requests that you didn't start | Yes | Yes | Unauthorized pairing |
| Disable Bluetooth while it isn't used | Yes | Yes | All attacks |

## Related Notes

- [[Bluetooth Fundamentals]] — Classic vs BLE, pairing process

## References

- Based on: TryHackMe, [*Wireless Security*](https://tryhackme.com/room/wirelesssecurity)
- [trifinite.org: BlueSnarf](https://trifinite.org/stuff/bluesnarf/)
- [Black Hat Europe 2005, trifinite: BlueSnarf and BlueBug (PDF)](https://www.blackhat.com/presentations/bh-europe-05/bh-eu-05-trifinite-up.pdf)
- [NIST SP 800-121 Rev. 2: Guide to Bluetooth Security](https://csrc.nist.gov/pubs/sp/800/121/r2/upd1/final)
- [Bluetooth SIG: statement on the BLUFFS vulnerability](https://www.bluetooth.com/learn-about-bluetooth/key-attributes/bluetooth-security/bluffs-vulnerability/)
- [CERT/CC VU#918987: KNOB](https://kb.cert.org/vuls/id/918987)
- [CERT/CC VU#647177: BIAS](https://kb.cert.org/vuls/id/647177)
