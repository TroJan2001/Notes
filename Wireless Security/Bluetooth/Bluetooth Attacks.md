---
title: "Bluetooth Attacks"
created: 2026-11-16
updated: 2026-12-24
type: technique
tags: [wireless, bluetooth, technique]
---

Bluetooth attacks require the attacker to be within range of the target device (typically 10-100m). Common locations: offices, conferences, airports.

## The Three "Blue" Attacks

Listed in escalating severity:

### Bluejacking — Spam

Sending unsolicited messages to a Bluetooth-enabled device. The attacker abuses the Bluetooth name/contact sharing feature to push messages to nearby devices.

**Impact:** Annoying but mostly harmless. Like someone AirDropping memes on the train.

### Bluesnarfing — Steal

Exploiting a Bluetooth vulnerability to **access and steal data** (contacts, messages, emails, calendar) from a device without the owner knowing.

**Impact:** Data theft. The victim has no indication it's happening.

### Bluebugging — Control

Exploiting a Bluetooth vulnerability to **take control of device functions**. The attacker can make calls, send texts, eavesdrop on conversations — basically remote-control the phone.

**Impact:** Full device compromise. The worst of the three.

The last two are historic: NIST ties bluesnarfing and bluebugging to firmware flaws in phones from around 2003 and 2004. They stay useful as names for impact.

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

## Security Considerations

| Measure | Classic | BLE |
|---------|---------|-----|
| Disable Bluetooth when not in use | Yes | Yes |
| Turn off discoverable mode | Yes | Yes |
| Reject unknown pairing requests | Yes | Yes |
| Use SSP (2.1+) with Secure Connections (4.1+) | Yes | — |
| Use LE Secure Connections (4.2+) | — | Yes |
| Keep firmware updated | Yes | Yes |
| Avoid "Just Works" pairing for sensitive devices | Yes | Yes |

## Related Notes

- [[Bluetooth Fundamentals]] — Classic vs BLE, pairing process

## References

- [NIST SP 800-121 Rev. 2: Guide to Bluetooth Security](https://csrc.nist.gov/pubs/sp/800/121/r2/upd1/final)
- [Bluetooth SIG: statement on the BLUFFS vulnerability](https://www.bluetooth.com/learn-about-bluetooth/key-attributes/bluetooth-security/bluffs-vulnerability/)
- [CERT/CC VU#918987: KNOB](https://kb.cert.org/vuls/id/918987)
- [CERT/CC VU#647177: BIAS](https://kb.cert.org/vuls/id/647177)
