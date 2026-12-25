---
title: "Vishing and Help Desk Attacks"
created: 2026-12-25
updated: 2026-12-25
type: technique
tags: [social-engineering, vishing, mfa, identity, technique]
---

# Vishing and Help Desk Attacks

A phone call has advantages that no email has. It demands an answer now, it leaves no link to check, and no filter stands in between. **Vishing** is phishing by voice.

Its most expensive form doesn't call the victim at all. It calls the **help desk** and asks for a new password in the victim's name. Then the best login protection in the company is reset by the company itself.

This note covers both directions, the flood of login requests that often comes with them (MFA fatigue), cloned voices, how to test all of this with permission, and which process stops it.

---

## Two Directions

| | The attacker calls an employee | The attacker calls the help desk |
|--|-------------------------------|----------------------------------|
| **Pretends to be** | IT support, a bank, a supplier | The employee |
| **Wants** | A code, a confirmed login request, a remote access tool | A new password, a new phone for MFA |
| **Works because** | The caller knows internal names and sounds helpful | Helping quickly is the help desk's job |
| **What stops it** | Hang up and call back | A fixed way to check who is calling |

The group known as Scattered Spider uses both. The joint advisory AA23-320A describes help desks being convinced to reset passwords and MFA tokens, and employees being called by a false IT department that wants a remote access tool installed.

---

## The Help Desk Reset

![The caller gives personal data that can be bought or read online. The help desk resets password and MFA. The caller registers their own phone and logs in, and every step looks normal.](../Attachments/figures/helpdesk-reset-attack.svg)

The weak point is step 2: **questions about facts**. Date of birth, employee number, manager, last four digits of an ID: all of it is found in old data leaks, on LinkedIn, or in the answers of the last phishing campaign. Whoever knows a fact isn't necessarily the person.

From the system's view nothing is wrong. A help desk account reset a password, a user registered a phone and logged in with a correct second factor.

### What Stops It

Check something the person **has or can do**, not something they know:

![The help desk doesn't answer on the line. It calls the number from the personnel system, and the real employee says that they never asked.](../Attachments/figures/helpdesk-callback.svg)

| Check | Strength | Notes |
|-------|----------|-------|
| Personal data, employee number | None | Can be bought or looked up |
| The number shown on the phone | None | Caller ID can be forged |
| Call back on the number **in the personnel system** | Good | Never a number that the caller gives. SIM swapping gets around it, so not for administrators |
| The manager confirms through a second channel | Good | The help desk contacts the manager, not the caller |
| Video call with an ID document | Medium | Deepfakes and forged pictures exist |
| In person, or a digital ID checked by a tool | Strong | For administrators and other accounts with many rights |

Three more rules make the difference:

- **Never reset password and MFA in the same call.** Together they are the whole login.
- **A waiting time and a message.** Tell the user on every known channel that something was reset, before it takes effect.
- **No exceptions for rank or hurry.** The help desk needs the written right to say no, also to a board member. Without that, the rule falls at the first loud voice.

---

## MFA Fatigue

The attacker already has the password, for example from a leak. What is missing is the confirmation on the phone. So they log in again and again:

![The attacker logs in repeatedly, the phone shows one request after another, a call from the false IT department asks to confirm, and the user taps yes](../Attachments/figures/mfa-fatigue.svg)

The requests come at night or during a meeting. Sometimes a call follows: "This is IT, we're fixing your account, please confirm the next one."

| Protection | Effect |
|------------|--------|
| **Number matching** | The user has to type a number that is shown on the login page. Whoever didn't start the login doesn't know it |
| Limit the number of requests | After a few refusals the account waits |
| Show place and application in the request | The user can see that it isn't theirs |
| **Passkeys or security keys** | There is no request to confirm from far away |

Number matching stops the blind tap, but not a caller who reads the number to the victim, and not a proxy page. CISA therefore calls it an interim solution on the way to phishing-resistant MFA. The background is in [[Phishing Attacks]].

---

## Cloned Voices

A short recording is enough to imitate a voice, and recordings of managers are public. The FBI's report for 2025 counts 135 business email compromise complaints that mention AI, with losses of about 30 million dollars. That is a small part of the total, but the average loss was about 224,000 dollars, compared with about 123,000 for all complaints of this kind.

**Don't try to hear the difference.** Good copies can't be recognized reliably, especially on a phone line. What helps doesn't depend on the voice:

- Hang up and call back on a number you already know.
- Agree on a code word for urgent requests, for the family as well as for the finance team.
- No payment and no access because of a call alone, whoever is speaking.

---

## Testing It

A vishing test needs more preparation than a phishing campaign, because a real person answers.

1. **Put it into the contract.** Which numbers, which departments, which pretexts, which hours, and who can stop it. See [[Planning & Scoping]].
2. **Check the law on recording.** In many countries and some US states, everyone on the line has to agree. If in doubt, don't record and take notes.
3. **Use accounts made for the test.** Ask the help desk to reset an account that belongs to the test, never one of a real employee.
4. **Prepare the call as a tree, not as a script:** who you are, what you want, and what you do if they ask to call back. A refusal is a good result. End the call politely.
5. **Stop at the proof.** "The reset was carried out" is enough. Don't log in and look around unless that was agreed.
6. **Report the process, not the person.** "4 of 10 calls led to a reset, because the script only asks for the date of birth" helps. A name doesn't.

| Measure | What it says |
|---------|--------------|
| Share of calls that led to a reset or a code | How strong the check is |
| Share of calls that were passed on as suspicious | Whether the company would notice |
| Time until the first report | How long an attacker could go on |

---

## Detection

| Signal | Source |
|--------|--------|
| Password reset **and** new MFA device for the same account within an hour | Identity provider logs. The best single alarm here |
| Login from a new device or country right after a reset | Sign-in logs |
| Many refused MFA requests, then one that is accepted | Sign-in logs |
| Several resets by one help desk agent, or for several administrators | Ticket system and audit log |
| A remote access tool that the company doesn't use | [[EDR]], software list |
| A reset without a ticket, or a ticket without a callback note | Ticket system |

ATT&CK: **T1566.004** (Spearphishing Voice), **T1621** (MFA Request Generation), **T1684.001** (Impersonation), **T1556.006** (changing MFA).

### If It Happened

1. Disable the account. A new password alone isn't enough, because sessions continue.
2. End all sessions and remove every MFA device, then register the real ones again in person.
3. Look at what the account did since the reset: mail rules, files, new applications, other accounts.
4. Warn the help desk at once. The next call usually comes on the same day.

---

## Common Mistakes

- Training only the staff who receive mail. The help desk, reception and the finance team get the calls.
- A strong login and a weak recovery. The recovery **is** the login for an attacker.
- An outside service provider runs the help desk, and its contract says nothing about checking callers.
- Punishing the person who fell for it. The next one stays silent.

---

## Related Notes

- [[Social Engineering Principles]] — why pressure and authority work
- [[Phishing Attacks]] — passkeys, proxies and the email side
- [[Business Email Compromise]] — what follows when the call is about money
- [[Device Code and Consent Phishing]] — logins without a password
- [[Planning & Scoping]] — permission for tests with people
- [[Incident Response]] — when it was real

---

## References

- [CISA, FBI and partners: Scattered Spider (AA23-320A)](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a)
- [CISA: Implementing Number Matching in MFA Applications](https://www.cisa.gov/sites/default/files/publications/fact-sheet-implement-number-matching-in-mfa-applications-508c.pdf)
- [FBI IC3: 2025 Internet Crime Report](https://www.ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf)
- [FBI IC3: Criminals use generative AI](https://www.ic3.gov/PSA/2024/PSA241203) — hang up, call back, agree on a word
- [Microsoft Learn: Verified helpdesk](https://learn.microsoft.com/en-us/entra/verified-id/helpdesk-with-verified-id)
- [MITRE ATT&CK: T1566.004 Spearphishing Voice](https://attack.mitre.org/techniques/T1566/004/)
- [MITRE ATT&CK: T1621 Multi-Factor Authentication Request Generation](https://attack.mitre.org/techniques/T1621/)
