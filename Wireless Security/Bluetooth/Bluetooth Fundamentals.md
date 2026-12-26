---
title: "Bluetooth Fundamentals"
created: 2026-11-16
updated: 2026-12-25
type: concept
tags: [wireless, bluetooth, concept]
---

Bluetooth is a short-range wireless standard that connects devices directly over the 2.4 GHz band, without a router or access point. The typical range is 10 to 100 m, depending on the transmit power. Common devices are headsets, keyboards, watches, cars, door locks and other smart home products.

## Classic Bluetooth vs BLE

Both use the same band, but they are separate radio systems and aren't compatible with each other. A device that supports both is called dual-mode.

| | Classic Bluetooth | BLE (Bluetooth Low Energy) |
|---|------------------|---------------------------|
| **Built for** | A steady stream: audio, file transfer | Short, occasional messages: a heart rate, a sensor reading |
| **Connection** | Stays open | Opened briefly, then the radio sleeps |
| **Power use** | Higher | Very low, a small battery can last for months |
| **Found in** | Headphones, car kits, keyboards | Beacons, smart locks, fitness trackers |
| **Pairing** | PIN (legacy), SSP (2.1+) | LE Legacy Pairing, LE Secure Connections (4.2+) |

Both can use **Just Works** pairing when a device has no screen or buttons. It encrypts the link but verifies nothing, so an attacker in the middle during pairing isn't noticed. It is common on low-cost IoT devices.

## How Pairing Works

Pairing gives two devices shared keys, which they use to encrypt the link. If they also store the keys (**bonding**), they reconnect later without asking the user again. How much the pairing protects depends on the Bluetooth version.

### Legacy Pairing (Before 2.1): PIN

Both sides derive the link key from a PIN. Many devices have a fixed PIN such as `0000` or `1234`, and PINs chosen by users are usually short. An attacker who records the pairing can test PINs offline against the recorded messages.

### Classic Bluetooth (2.1+): Secure Simple Pairing (SSP)

Replaced PIN-based pairing with cryptographic key exchange (Elliptic Curve Diffie-Hellman). How the user confirms it depends on what the devices can display or type:

| Method | What happens | Stops MITM? |
|--------|--------------|-------------|
| **Numeric Comparison** | Both screens show a 6-digit number, the user confirms they match | Yes |
| **Passkey Entry** | One device shows 6 digits, the user types them on the other | Yes |
| **Out of Band** | Keys checked over another channel, such as NFC | Yes, if that channel is safe |
| **Just Works** | Nothing to check | No |

![Numeric comparison with an attacker in the middle: each device sees a different public key, so the phone shows 418 206 and the lock shows 730 951.](../../Attachments/figures/ble-numeric-comparison.svg)

The six digits are a check value over both public keys, not a password. The protection depends on the user comparing them, and on the attacker not being able to push both devices into Just Works by claiming to have no display. Devices that need protection should refuse unauthenticated keys.

### BLE (4.2+): LE Secure Connections

Similar cryptographic approach to SSP, with the same four methods. BLE 4.0 and 4.1 only have **LE Legacy Pairing**. There the keys depend on one small temporary value: zero with Just Works, or a number below one million with Passkey Entry. An attacker who records the pairing can test every value and obtain the long-term key. NIST calls every Legacy method broken except Out of Band with a full 128-bit value.

## Security Risks

| Weakness | Consequence |
|----------|---------------------------|
| **Device stays discoverable** | A scan reveals its name, address and device type |
| **PIN or Just Works pairing** | The key can be recovered from a recorded PIN pairing, and Just Works doesn't detect a man in the middle |
| **Open GATT services** | Many BLE devices let anyone connect and read or write characteristics without pairing at all |
| **Old firmware** | Published attacks still work. See [[Bluetooth Attacks]] |

The short range is not a security control. In offices, at conferences and in airports, many untrusted devices are within range.

## Related Notes

- [[Bluetooth Attacks]] — bluejacking, bluesnarfing, bluebugging
- [[Wi-Fi Fundamentals]] — another 2.4 GHz technology

## References

- Based on: TryHackMe, [*Wireless Security*](https://tryhackme.com/room/wirelesssecurity)
- [NIST SP 800-121 Rev. 2: Guide to Bluetooth Security](https://csrc.nist.gov/pubs/sp/800/121/r2/upd1/final)
