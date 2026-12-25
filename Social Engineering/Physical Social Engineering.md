---
title: "Physical Social Engineering"
created: 2026-12-25
updated: 2026-12-25
type: technique
tags: [social-engineering, physical-security, pentest, technique]
---

# Physical Social Engineering

The strongest firewall is of little use if a stranger can sit down at a desk behind it. **Physical social engineering** gets people to let someone into a place where they don't belong: through a door, to a computer, or to a network socket.

It relies less on tricks than on politeness. Asking a stranger for a badge feels rude, and holding a door open feels right.

This note explains the common ways in, how to test them safely, and what really helps. Written permission matters here more than anywhere else, because the wrong letter can end in an arrest.

---

## Common Ways In

| Way | What happens | Why it works |
|-----|--------------|--------------|
| **Tailgating** | Walking through behind someone, unnoticed | The door is slow, people look at their phones |
| **Piggybacking** | The same, but the person holds the door open | Full hands, a friendly thank you |
| **A role** | Technician, courier, auditor, new colleague | A role explains why someone is there |
| **A visitor who stays** | A real appointment, then alone in the building | The badge is genuine |
| **A device that is left behind** | A USB stick in the car park, a small box on a network socket | Curiosity, or nobody feels responsible |
| **Looking and listening** | Screens on the train, passwords on notes, calls in the café | It breaks no rule |
| **Rubbish** | Papers and disks that weren't destroyed | It is outside, and nobody guards it |

Cloned access cards are a technical attack and are covered in [[RFID & NFC]].

---

## Layers

A building is protected like a network, in layers. A test asks at which one an outsider is stopped:

![Four layers from the car park to an unlocked computer. At each one someone or something could stop the stranger.](../Attachments/figures/physical-layers.svg)

| Layer | Good control | Typical gap |
|-------|--------------|-------------|
| Outside | Few entrances, light, cameras | The smokers' door is wedged open |
| Reception | Visitors are announced, registered and **collected** | "I know the way" |
| Inner doors | One person per card, doors close by themselves | Tailgating at lunchtime |
| Workplace | Locked screen, locked cabinets | Unlocked computers, papers in the printer |
| Network | Ports switched off or protected (802.1X) | The socket in the meeting room is live |

If one layer always fails, the next one has to be stronger. If reception can't check everyone, the meeting room must not lead into the internal network.

---

## The USB Stick Question

Do people really plug in sticks they find? Researchers left 297 of them on a university campus in 2015:

| Result | |
|--------|--|
| Sticks that were picked up | 290 of 297 (98%) |
| Sticks on which someone opened a file | 135 (45%) |
| First one | After less than six minutes |
| Median | 6.9 hours |
| Main reason given (62 people answered) | To return it to the owner (68%) |

Most of those who answered said that they wanted to **help**, but nearly half opened the holiday photos first, which don't say much about the owner. Training has to cover both reasons. A message that does: "bring it to IT, they will find the owner".

Some sticks aren't storage at all but act as a **keyboard** and type commands within a second. Switching off autorun doesn't help against these. What helps is device control, which allows only known USB devices.

---

## Running a Test

### Before

1. **Permission from whoever may give it.** For a rented building, that also means the owner or the building management. The Coalfire case in [[Planning & Scoping]] shows what happens otherwise.
2. **Letter of authorization** on paper, with names, dates, addresses, permitted methods and two people who can be reached **at night too**.
3. **Fix the limits.** No force, no damage, no emergency exits, no fire alarms. No pretext as police, fire service or medical staff: that is a crime in many places and endangers people.
4. **Decide who knows.** Usually one person in security or management. Decide too whether the police are told.
5. **Set a proof** that hurts nobody: a photo of a sticker you placed, or a file on a prepared computer.

### During

- Always two people, one of them outside with a telephone.
- Write down time and place of every step. Photograph rooms, not people or documents.
- **If someone stops you, the test is over at this point.** Be friendly, show the letter, call the contact. Never run, never argue. Being stopped is the best result for the client.
- Don't take anything with you that can't be replaced, and nothing private.

### After

- Remove every device and sticker, with the list in your hand. A forgotten box in a network is a real risk.
- Praise the person who stopped you, with their name if they agree.
- Report by layer: what worked, what didn't, and what one change would have prevented most.

---

## An Example Report Entry

| | |
|--|--|
| **Finding** | Access to the second floor without a card |
| **How** | Tuesday 12:20, entered behind three employees through the side door. Nobody asked |
| **Reached** | Meeting room 2.14, network socket with access to the internal network |
| **Stopped by** | Nobody within 25 minutes |
| **Risk** | High. An attacker could have placed a device permanently |
| **Recommendation** | 1. Protect sockets in meeting rooms with 802.1X or a guest network. 2. A turnstile or a guard at the side door during lunch. 3. Practise "May I help you?" |

The first recommendation is technical on purpose. It works even if the door stays open.

---

## Prevention

- **Make asking easy.** "May I help you find someone?" is friendly and does the same as "Show me your badge". Managers have to do it too, and thank people who ask them.
- **Visible badges** for everyone, another color for visitors, and visitors are never alone.
- **Technology for what politeness can't do:** turnstiles, doors that close by themselves, an alarm if a door stays open.
- **Assume that someone gets in.** Lock screens automatically, encrypt disks, see [[TPM & BitLocker]], protect network ports, keep server rooms separate.
- **A place for found things.** One box at reception, and a clear rule.
- **Shred paper and destroy disks**, with a certificate if a company does it.

---

## Detection

| Signal | Source |
|--------|--------|
| One card opens two doors that are too far apart | Access control system |
| A card is used to enter but never to leave | The same |
| Door open too long | Door contact |
| New device on a port that is normally empty | Switch, 802.1X, DHCP |
| New USB device, above all a second keyboard | Windows event log, [[EDR]] |
| A visitor who wasn't signed out | Visitor list, checked every evening |

ATT&CK: **T1200** (Hardware Additions), **T1091** (Replication Through Removable Media).

---

## Related Notes

- [[Social Engineering Principles]] — why roles and politeness work
- [[Planning & Scoping]] — letter of authorization, the Coalfire case
- [[RFID & NFC]] — copying access cards
- [[Vishing and Help Desk Attacks]] — the call that announces the "technician"
- [[TPM & BitLocker]] — when a computer is taken away
- [[Risk Management]]

---

## References

- [Tischer et al.: Users Really Do Plug in USB Drives They Find (IEEE S&P 2016)](https://zakird.com/papers/usb.pdf)
- [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) — PE-2, PE-3 and PE-6: access authorizations, physical access control, monitoring
- [PTES: Pre-engagement Interactions](http://www.pentest-standard.org/index.php/Pre-engagement) — permission and rules for physical tests
- [MITRE ATT&CK: T1200 Hardware Additions](https://attack.mitre.org/techniques/T1200/)
- [MITRE ATT&CK: T1091 Replication Through Removable Media](https://attack.mitre.org/techniques/T1091/)
