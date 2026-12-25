---
title: "RFID & NFC"
created: 2026-11-16
updated: 2026-12-25
type: concept
tags: [wireless, rfid, nfc, concept]
---

RFID and NFC are short-range wireless technologies used for identification, access control, and contactless transactions. NFC is a specific subset of RFID.

## RFID (Radio-Frequency Identification)

Uses electromagnetic fields to identify and track tags. A system has two components:

**Reader (Interrogator):** Emits radio waves. When a tag enters its field, the tag responds with stored data.

**Tags:**
- **Passive** — no battery. Harvests energy from the reader's electromagnetic field (like wireless charging). Cheap, small, limited range. Used in: office badges, library books, warehouse inventory.
- **Active** — has its own battery. Reaches much farther than a passive tag. Larger, more expensive, and the battery runs out. Used for: shipping containers, vehicle tracking.

**How passive tags work:** The reader's radio waves hit the tag's antenna coil, inducing a small electrical current (electromagnetic induction). That current powers the microchip for a fraction of a second — long enough to modulate the field with its stored data. The reader detects those changes.

**Frequency bands:**

| Band | Frequency | Typical use |
|------|-----------|-------------|
| **LF** | 125 and 134 kHz | Older office badges (HID Prox, EM410x), animal chips |
| **HF** | 13.56 MHz | Contactless smart cards and NFC. ISO/IEC 14443 cards read at 7 to 15 cm |
| **UHF** | 860-960 MHz | Inventory and logistics, read at up to about 3 m |
| **Microwave** | 2.45 GHz | Active tags |

LF badges are the easiest target: they usually just broadcast a fixed number, with no authentication.

## NFC (Near-Field Communication)

A specific type of RFID that operates at **13.56 MHz** with a range of **a few centimetres**.

The key difference from RFID: NFC supports **two-way communication**. Both devices can send and receive — that's why it works for contactless payments (phone and terminal actively negotiate the transaction).

Used in: contactless payments, transit cards, device pairing (tap to pair), hotel key cards.

## Attacks

### Eavesdropping
Intercepting the signal between a card and reader as someone scans their badge.

### Cloning
Copying data from one card to a blank card. Tools like the **Proxmark3** can clone unencrypted badges in seconds. The attacker gets a working copy that opens the same doors.

![A badge that sends a fixed number is copied after one read. A card that answers a random challenge with a secret key can not be copied that way.](../Attachments/figures/badge-fixed-id-vs-challenge.svg)

In the Proxmark3 client, `lf search` and `hf search` identify the card first. For a MIFARE Classic, `hf mf autopwn` picks the right key recovery for the card's generation:

| MIFARE Classic generation | Attack without a reader |
|---------------------------|-------------------------|
| Original, weak random numbers | `hf mf darkside`, then `hf mf nested` |
| Later cards with a repaired random generator | `hf mf hardnested`, needs one known key |
| Clones with a static nonce | `hf mf staticnested` |

"Encrypted" isn't enough by itself. **MIFARE Classic** uses the proprietary Crypto1 cipher, which has been broken since 2008, and its keys can be recovered with a reader. Cards built on a standard cipher such as AES are the replacement.

### Skimming (Unauthorized Scanning)
Secretly reading a card without the owner knowing — attacker walks past with a concealed reader.

### Relay Attack
The clever one. Two attackers, two relay devices:
1. Attacker A stands near the victim (picks up the card's NFC signal from their pocket)
2. Attacker B stands at a payment terminal in a shop
3. The two devices relay the communication in real-time over the internet
4. The terminal thinks the card is physically present and processes the payment

![NFC relay: phone 1 at the reader and phone 2 at the victim card forward challenge and answer, so the reader accepts a card that is far away.](../Attachments/figures/nfc-relay-attack.svg)

This extends NFC's few centimetres across any distance, and works even when the card's cryptography is sound, because nothing is decrypted.

## Protections

- Use cards with standard mutual authentication (AES), not LF badges or MIFARE Classic
- Don't trust the card's serial number (UID) alone: it can be copied
- Use distance bounding or transaction limits against relays
- Limit sensitive data stored on cards (use tokenisation)
- Immediately deactivate lost or stolen cards
- Use **Faraday pouches/sleeves** to block unauthorized scanning
- Implement secondary biometric authentication where possible
- Update access controls regularly

## Related Notes

- [[Physical Social Engineering]] — where copied cards are used
- [[Bluetooth Fundamentals]] — another short-range wireless technology
- [[Wi-Fi Fundamentals]] — wireless networking

## References

- [NIST SP 800-98: Guidelines for Securing RFID Systems](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-98.pdf)
- [NFC Forum: NFC technology](https://nfc-forum.org/learn/nfc-technology)
- [Francis, Hancke, Mayes and Markantonakis: practical relay attack with NFC phones](https://eprint.iacr.org/2011/618)
- [Proxmark3 (Iceman fork)](https://github.com/RfidResearchGroup/proxmark3)
- [Radboud University: security flaw in Mifare Classic](https://sos.cs.ru.nl/applications/rfid/main.html)
