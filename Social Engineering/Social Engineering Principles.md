---
title: "Social Engineering Principles"
created: 2026-11-15
updated: 2026-12-25
type: concept
tags: [social-engineering, psychology, concept]
---

# Social Engineering Principles

Social engineering attacks a person's judgment instead of a system's code. The same six levers appear in phishing, vishing, pretexting and tailgating, and good lures pull two or three of them at once.

---

## The Six Levers

| Lever | What it does to the target | Signals | Example pretext |
|-------|---------------------------|---------|-----------------|
| **Scarcity** | A limited **quantity** makes losing out feel worse than being wrong | "only 3 left", "limited seats", "last chance" | Free places on a certification course |
| **Urgency** | A limited **time** cuts the checking short | "within 24 hours", "immediately", "act now" | Password expires today |
| **Authority** | A title or department replaces the question "is this right?" | "From: IT Administrator", "per the CEO's request" | Finance director asks for a transfer |
| **Fear** | A personal threat makes people fix first and think later | "breach detected", "unauthorized access" | Your account was used from another country |
| **Curiosity** | A gap in what they know is hard to leave open | "Confidential:", "see who viewed your profile" | Salary review spreadsheet sent "by mistake" |
| **Trust** | Something familiar lowers the guard | Known logo, ticket number, "as discussed yesterday" | The monthly report, from a colleague's name |

**Scarcity or urgency?** Scarcity is about how many, urgency about how long. "Three seats left, closes at noon" uses both.

Robert Cialdini's better known six are **not** the same list: reciprocity, scarcity, authority, commitment and consistency, social proof, and liking. Two of them make good pretexts that the table above misses: **reciprocity** (help first, then ask) and **social proof** ("your whole team has already signed").

---

## Biases That Help the Attacker

| Bias | What happens | Example |
|------|-------------|---------|
| **Overconfidence** | "I would never fall for that" leads to less checking | A suspicious link gets clicked because the reader feels sure of their own judgment |
| **Confirmation** | A message that fits what the person expects gets less scrutiny | Someone waiting for a bank email trusts the fake one |
| **Authority bias** | A request from the top is carried out before it is questioned | An email from "the CEO" |

---

## What a Pretext Is Made Of

A **pretext** is the invented situation in which a request makes sense. The levers above are only the pressure. The pretext has to answer the questions the other person asks silently:

| Silent question | A convincing pretext has | Where an attacker gets it |
|-----------------|--------------------------|---------------------------|
| Who are you? | A role that fits, not too high and not too low | Website, LinkedIn |
| Why me? | A reason why this person is the right one | Department, job title |
| Why now? | An occasion | A move, a new system, the end of the quarter, holidays |
| Why this way? | An explanation for the unusual path | "The portal is down", "I'm travelling" |
| What do you want? | A **small** first request | The next one builds on it |

The fourth line is the weakest one in every story, and the best place to ask. A real colleague can wait until you call back on the known number. A pretext can't.

For defenders the table works in the other direction. Information such as "we are moving to the new payroll system in March" on a public page fills two of the five lines. It doesn't have to be secret, but the people in payroll should know that others know it.

---

## Using This on an Engagement

- **Agree on limits first** — get the pretext approved in writing, see [[Planning & Scoping]]. Involve HR before the first mail goes out, and agree that nobody is punished for a click. The UK's NCSC warns that this "starts to resemble entrapment"
- **Measure reports, not only clicks** — a click rate depends on how good the lure was. How many people raised the alarm, and how fast, tells the client whether an attack would be noticed. The NCSC prefers this number too

## Defenses to Recommend

- **Second channel** — call the person back on a number you already have, never on one from the message. The FBI asks for a second channel for any change of account details
- **Known ways of working** — when staff know how payments and access requests normally happen, an unusual one stands out
- **Easy reporting** — one clear, quick way to report, with feedback on what was done
- **No blame** — someone who expects trouble keeps quiet, and the hours until the first report belong to the attacker

## Related Notes

- [[Phishing Attacks]] — by mail, text message and QR code
- [[Vishing and Help Desk Attacks]] — by telephone
- [[Business Email Compromise]] — when it is about money
- [[Physical Social Engineering]] — at the door
- [[Credential Harvesting with SET]]

## References
- Based on: TryHackMe, [*Phishing Basics*](https://tryhackme.com/room/phishingbasics)
- [eCampusOntario: Cialdini's six principles of persuasion](https://ecampusontario.pressbooks.pub/persuasion/chapter/cialdini/)
- [NCSC: Phishing attacks, defending your organisation](https://www.ncsc.gov.uk/guidance/phishing)
- [FBI IC3: Business Email Compromise](https://www.ic3.gov/CrimeInfo/BEC)
