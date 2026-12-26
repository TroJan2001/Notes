---
title: "RFID & NFC"
created: 2026-11-16
updated: 2026-12-25
type: concept
tags: [wireless, rfid, nfc, concept]
---

RFID identifies a tag by radio, without contact and often without a battery in the tag. NFC is a subset of RFID with a range of a few centimetres and two-way communication. Security tests encounter both mainly in access badges and payment cards.

## RFID (Radio-Frequency Identification)

A **reader** (also called an interrogator) generates a radio field, and a **tag** inside that field responds with its data. Tags differ mainly in their power source:

| | Passive tag | Active tag |
|---|---|---|
| **Power** | The reader's field | Its own battery |
| **Range** | Centimetres to a few metres, depending on the band | Longer than with passive tags |
| **Cost and size** | Cheap, and small enough for a sticker or a card | Larger, more expensive, limited battery life |
| **Used for** | Door badges, library books, goods in a warehouse | Containers, vehicles in a yard |

A passive LF or HF tag is a coil with a chip. The reader's field induces a current in the coil, which powers the chip while the tag is in the field. The tag has no transmitter of its own. It varies its load on the field (**load modulation**), and the reader detects its data in these variations.

**Frequency bands:**

| Band | Frequency | Typical use |
|------|-----------|-------------|
| **LF** | 125 and 134 kHz | Older office badges (HID Prox, EM410x), animal chips |
| **HF** | 13.56 MHz | Contactless smart cards and NFC. ISO/IEC 14443 cards read at 7 to 15 cm |
| **UHF** | 860-960 MHz | Inventory and logistics, read at up to about 3 m |
| **Microwave** | 2.45 GHz | Active tags |

LF badges are the easiest target: they usually just broadcast a fixed number, with no authentication.

## NFC (Near-Field Communication)

NFC operates at **13.56 MHz** over **a few centimetres**. Unlike a simple tag, it supports communication in **both directions**. A phone can act as a reader, as a card, or exchange data with another device.

This makes contactless payment possible: the terminal sends new data to the card or phone for each transaction, and the response is computed from it. Other uses are hotel keys, transit cards and Bluetooth pairing.

## Attacks

### Eavesdropping
The attacker records the exchange between the card and a legitimate reader with an antenna nearby. For an unencrypted badge, the recording contains the number that opens the door.

### Cloning
A badge that only sends a fixed number can be written to a rewritable card, and the reader can't distinguish the copy from the original. With a **Proxmark3** this takes seconds.

![A badge that sends a fixed number is copied after one read. A card that answers a random challenge with a secret key can not be copied that way.](../Attachments/figures/badge-fixed-id-vs-challenge.svg)

In the Proxmark3 client, `lf search` and `hf search` identify the card first. For a MIFARE Classic, `hf mf autopwn` picks the right key recovery for the card's generation:

| MIFARE Classic generation | Attack without a reader |
|---------------------------|-------------------------|
| Original, weak random numbers | `hf mf darkside`, then `hf mf nested` |
| Later cards with a repaired random generator | `hf mf hardnested`, needs one known key |
| Clones with a static nonce | `hf mf staticnested` |

"Encrypted" isn't enough by itself. **MIFARE Classic** uses the proprietary Crypto1 cipher, which has been broken since 2008, and its keys can be recovered with a reader. Cards built on a standard cipher such as AES are the replacement.

### Skimming (Unauthorized Scanning)
The attacker reads the card with a concealed reader, for example in a bag, while passing the owner. Unlike eavesdropping, this doesn't require the owner to use the card. The short range is the main limitation.

### Relay Attack
A relay attack extends the range of the victim's card instead of copying it. It needs two devices with a network link between them:

1. One device is held at the reader and acts as the card. It receives the reader's challenge.
2. It forwards the challenge to the second device, which is held close to the victim's card and acts as a reader.
3. The card computes a valid response, and the second device sends it back over the same link.
4. The first device passes the response to the reader, which accepts the payment or opens the door.

![NFC relay: phone 1 at the reader and phone 2 at the victim card forward challenge and answer, so the reader accepts a card that is far away.](../Attachments/figures/nfc-relay-attack.svg)

Strong cryptography on the card doesn't prevent this, because the attackers only forward the messages and never decrypt them.

## Protections

| Threat | Measure |
|--------|---------|
| Cloning | Use cards with standard mutual authentication (AES) instead of LF badges or MIFARE Classic. Don't identify a card by its serial number (UID) alone, because it can be copied |
| Relay | Use distance bounding, which measures the response time, or limits on contactless transactions |
| Skimming | Keep the card in a shielded sleeve (**Faraday pouch**) |
| A lost or stolen card | Block it in the access system as soon as the loss is reported, and require a second factor such as a PIN or fingerprint at sensitive doors |
| Data read from the card | Store only a random reference on the card (tokenisation), and keep personal data on the server |
| Outdated access rights | Review access rights regularly and remove those that are no longer needed. This also limits what a cloned card can open |

## Related Notes

- [[Physical Social Engineering]] — where copied cards are used
- [[Bluetooth Fundamentals]] — another short-range wireless technology
- [[Wi-Fi Fundamentals]] — wireless networking

## References

- Based on: TryHackMe, [*Wireless Security*](https://tryhackme.com/room/wirelesssecurity)
- [NIST SP 800-98: Guidelines for Securing RFID Systems](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-98.pdf)
- [NFC Forum: NFC technology](https://nfc-forum.org/learn/nfc-technology)
- [Francis, Hancke, Mayes and Markantonakis: practical relay attack with NFC phones](https://eprint.iacr.org/2011/618)
- [Proxmark3 (Iceman fork)](https://github.com/RfidResearchGroup/proxmark3)
- [Radboud University: security flaw in Mifare Classic](https://sos.cs.ru.nl/applications/rfid/main.html)
