---
title: "Social Engineering Principles"
created: 2026-11-15
updated: 2026-12-25
type: concept
tags: [social-engineering, psychology, concept]
---

# Social Engineering Principles

Social engineering targets a person's judgment instead of a flaw in a system. The attacker applies psychological pressure so that the target skips a check they would normally make. The same six levers appear in phishing, vishing, pretexting and tailgating, and most lures combine two or three of them.

---

## The Six Levers

Fear, urgency and scarcity push the target to act quickly. Trust, authority and curiosity make a check seem unnecessary, impolite or less interesting than the content:

| Lever | Effect on the target | Typical wording | Example pretext | Control that counters it |
|-------|----------------------|-----------------|-----------------|--------------------------|
| **Fear** | A personal threat makes repair more important than checking | "sign-in from another country", "your salary is on hold" | A security alert about the target's own account | Alerts are opened from a bookmark, not from the message |
| **Urgency** | A deadline leaves no time to verify | "by 2 pm today", "before the account is closed" | A payroll correction due before the monthly run | Verification is allowed to delay any request |
| **Scarcity** | A limited quantity makes hesitation look like a loss | "two places remaining", "while stock lasts" | The last seats on a funded training course | Offers are checked on the official site |
| **Trust** | Familiar details lower scrutiny | A known logo, a valid ticket number, a colleague's name | A weekly report in its usual layout | The sender is confirmed on a second channel |
| **Authority** | Rank or department makes a question feel inappropriate | "on behalf of the CFO", "Legal requires" | A finance director requests a transfer | The same approval process for every rank |
| **Curiosity** | Incomplete information invites a click | "Restructuring, draft 3", "you were mentioned" | A salary spreadsheet shared "by mistake" | Unexpected files are reported, not opened |

Urgency and scarcity are easy to confuse: urgency limits **time**, scarcity limits **quantity**.

The example below combines four levers in one message:

```text
From:    Lena Brandt, Payroll                                     (trust)
Subject: Your December salary is on hold                          (fear)

The bank has rejected your account details. Please confirm them in
the portal by 2 pm, otherwise the payment moves to January.       (urgency)
The finance director has asked for a list of all open cases today. (authority)
```

To assess a suspicious message, ignore the levers and read only the action it requests. Here that action is "enter your account details on a page behind this link", which has no legitimate justification on its own.

Robert Cialdini's six principles of persuasion are a **different** list: reciprocity, scarcity, authority, commitment and consistency, social proof, and liking. Two of them produce useful pretexts that the table does not cover: **reciprocity** (offer help first, then ask for something) and **social proof** ("the rest of your team has already signed").

---

## Biases That Help the Attacker

The levers are applied by the attacker. Cognitive biases are already present in the target and make the levers more effective.

| Bias | Effect | Example | Consequence for defense |
|------|--------|---------|-------------------------|
| **Confirmation bias** | A message that matches an expectation is examined less closely | A courier notification arrives while a parcel is on its way | Timing matters more than polish, so spelling mistakes are not a reliable indicator |
| **Authority bias** | A request is judged by who sends it instead of by what it asks for | An unusual payment order in an executive's name is processed without a question | Controls have to apply to senior staff too |
| **Overconfidence** | People who consider themselves hard to deceive verify less | An administrator approves an unexpected sign-in prompt | Awareness training alone is not enough, technical controls are needed as well |

---

## What a Pretext Is Made Of

A **pretext** is the invented situation in which a request makes sense. The levers supply the pressure, and the pretext supplies the explanation. It has to answer the questions the target is likely to have:

| Question | A convincing pretext provides | Where an attacker finds it |
|----------|-------------------------------|----------------------------|
| Who are you? | A plausible role, neither too senior nor too junior | Website, LinkedIn |
| Why me? | A reason why this person is responsible | Department, job title |
| Why now? | An occasion | A move, a new system, the end of the quarter, holidays |
| Why this way? | An explanation for the unusual channel | "The portal is down", "I'm travelling" |
| What do you want? | A **small** first request that later requests build on | Knowledge of the target process |

The fourth question is usually the weakest point of a pretext and the best one to challenge. A real colleague can wait for a call back on a known number, while an attacker has to prevent it.

Defenders can use the same table to review public information. A published statement such as "we are moving to the new payroll system in March" answers two of the five questions. It does not have to be removed, but the payroll team should know that outsiders can refer to it.

---

## Using This on an Engagement

- **Agree on limits first** — get the pretext approved in writing, see [[Planning & Scoping]]. Involve HR before the first mail goes out, and agree that nobody is punished for a click. The UK's NCSC warns that this "starts to resemble entrapment"
- **Measure reports, not only clicks** — a click rate depends on how good the lure was. How many people raised the alarm, and how fast, tells the client whether an attack would be noticed. The NCSC also recommends measuring reports as well as clicks

## Defenses to Recommend

- **Second channel** — call the person back on a number you already have, never on one from the message. The FBI asks for a second channel for any change of account details
- **Known ways of working** — when staff know how payments and access requests normally happen, an unusual one stands out
- **Easy reporting** — one clear, quick way to report, with feedback on what was done
- **No blame** — people who expect to be punished do not report, which gives the attacker more time before the first alert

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
