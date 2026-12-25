---
title: "Bluetooth Fundamentals"
created: 2026-11-16
updated: 2026-12-24
type: concept
tags: [wireless, bluetooth, concept]
---

Bluetooth enables direct wireless communication between devices over short range (typically 10-100m) on the 2.4 GHz band. No router or AP needed — devices talk peer-to-peer.

Common devices: wireless keyboards/mice, headphones, smartwatches, car infotainment, IoT/smart home devices.

## Classic Bluetooth vs BLE

| | Classic Bluetooth | BLE (Bluetooth Low Energy) |
|---|------------------|---------------------------|
| **Purpose** | Continuous streams (audio, file transfer) | Small data bursts (heart rate, sensor readings) |
| **Power** | Higher | Very low |
| **Connection** | Stays connected | Quick send, back to sleep |
| **Analogy** | Phone call | Text message |
| **Devices** | Headphones, speakers, keyboards | Fitness trackers, smart locks, beacons |
| **Pairing** | PIN (legacy), SSP (2.1+) | LE Legacy Pairing, LE Secure Connections (4.2+) |

Both can use **Just Works** pairing when a device has no screen or buttons. It encrypts the link but verifies nothing, so an attacker in the middle during pairing isn't noticed. It is common on low-cost IoT devices.

## How Pairing Works

Before two Bluetooth devices communicate, they must pair — establish a secure connection.

### Old Way (pre-2.1): PIN-Based

Both devices agree on a PIN code. One displays it, the other enters it (or both enter the same code). Problem: most people leave it as `0000` or `1234`, and the exchange can be intercepted or brute-forced.

### Modern Classic Bluetooth (2.1+): Secure Simple Pairing (SSP)

Replaced PIN-based pairing with cryptographic key exchange (Elliptic Curve Diffie-Hellman). How the user confirms it depends on what the devices can display or type:

| Method | What happens | Stops MITM? |
|--------|--------------|-------------|
| **Numeric Comparison** | Both screens show a 6-digit number, the user confirms they match | Yes |
| **Passkey Entry** | One device shows 6 digits, the user types them on the other | Yes |
| **Out of Band** | Keys checked over another channel, such as NFC | Yes, if that channel is safe |
| **Just Works** | Nothing to check | No |

![Numeric comparison with an attacker in the middle: each device sees a different public key, so the phone shows 418 206 and the lock shows 730 951.](../../Attachments/figures/ble-numeric-comparison.svg)

The six digits are a check value over both public keys, not a password. The protection depends on the user really comparing them, and on the attacker not being able to push both devices into Just Works by claiming to have no display. Devices that need protection should refuse unauthenticated keys.

### Modern BLE (4.2+): LE Secure Connections

Similar cryptographic approach to SSP, with the same four methods. BLE 4.0 and 4.1 only have **LE Legacy Pairing**. There the keys depend on one small temporary value: zero with Just Works, or a number below one million with Passkey Entry. Whoever records the pairing tries them all and gets the long-term key. NIST calls every Legacy method broken except Out of Band with a full 128-bit value.

## Security Risks

- **Unnecessary discoverability** — leaving a device in discoverable mode exposes it to nearby attackers
- **Weak pairing** — older devices with simple PINs or "Just Works" mode
- **Open services** — many BLE devices let anyone connect and read or write GATT characteristics without pairing at all
- **Lack of updates** — outdated firmware with known vulnerabilities
- **Proximity ≠ safety** — Bluetooth's limited range gives a false sense of security, but conferences, airports, and offices are full of potential attackers within range

## Related Notes

- [[Bluetooth Attacks]] — bluejacking, bluesnarfing, bluebugging
- [[Wi-Fi Fundamentals]] — another 2.4 GHz technology

## References

- [NIST SP 800-121 Rev. 2: Guide to Bluetooth Security](https://csrc.nist.gov/pubs/sp/800/121/r2/upd1/final)
