---
title: "Business Email Compromise"
created: 2026-12-25
updated: 2026-12-25
type: technique
tags: [social-engineering, phishing, fraud, email, technique]
---

# Business Email Compromise

Someone asks for a payment by email, and the company pays. No malware, no exploit, often not even a link. **Business Email Compromise** (BEC) is fraud that uses ordinary business mail.

The simplicity is the reason for its success. A mail that only contains a polite sentence and a bank account gives a filter nothing to find.

For 2025, the FBI's Internet Crime Complaint Center (IC3) counted 24,768 complaints and losses of about 3.05 billion dollars. Only investment fraud cost more.

---

## The Usual Stories

| Story | Who seems to write | What is wanted |
|-------|--------------------|----------------|
| **Changed bank details** | A real supplier | The next real invoice goes to a new account |
| **Urgent payment** | The CEO or a lawyer | A transfer today, in confidence |
| **Salary** | An employee, to HR | The next salary to another account |
| **Gift cards** | The boss, from the phone | Buy cards and send the codes |
| **Data** | A manager or auditor | Lists of staff, tax forms, open invoices |

The first is the most dangerous one, because everything in it is real except the account number.

---

## Three Levels

How the mail is made decides what can be recognized:

| Level | The mail comes from | What gives it away |
|-------|---------------------|--------------------|
| 1. Display name | Any address, with the right name | The address itself |
| 2. Lookalike domain | `harbor-parts.example` instead of `harborparts.example` | The domain, if someone looks closely |
| 3. **Taken-over mailbox** | The real mailbox | **Nothing in the mail.** SPF, DKIM and DMARC all pass |

Levels 1 and 2 belong to [[Phishing Attacks#Email Spoofing|email spoofing]]. Level 3 needs another way of thinking, because there is no technical sign left on the receiver's side.

### Inside a Taken-Over Mailbox

![The attacker logs in to the supplier's mailbox, reads along, waits for a real invoice, hides the answers with a rule, and sends new bank details in the same thread](../Attachments/figures/bec-mailbox-takeover.svg)

1. **Access.** The password comes from a phishing page, a leak, or a session stolen through a proxy.
2. **Reading.** For days or weeks nothing happens. The attacker learns who pays whom, when, and in which tone.
3. **Hiding.** A mail rule moves answers with words such as "invoice" or "bank" into a folder nobody opens.
4. **The one mail.** It is an answer in an existing conversation, at the right moment, with the right invoice number.

The victim of the loss is often **not** the company that was broken into. The customer pays, and the supplier's mailbox was the problem.

---

## A Worked Example

All names are invented. The accounting department of Lindgren Tools receives this answer in a conversation that has been going on for weeks:

```text
From:    Dana Reyes <dana.reyes@harborparts.example>
Subject: Re: Invoice 2026-1187

Hi Sam,
our bank is closing the old account at the end of the month. Please use the
new details in the attached letter for 2026-1187 and everything after it.
Could you confirm when it has gone out? I'm in meetings today, mail is best.
Dana
```

Nothing here is technically suspicious. The content is:

| Line | Why it matters |
|------|----------------|
| New bank details | The one change that has to be checked every time |
| "Everything after it" | All future payments go there too |
| "Mail is best" | Keeps Sam away from the telephone |
| "Confirm when it has gone out" | The time for the fraudster to move the money on |

Sam does what the process says and calls the number from the **supplier file**, not the one in the mail:

![Sam gets new bank details by mail, calls the number stored in the supplier file, Dana knows nothing about it, and the payment stops](../Attachments/figures/bec-callback.svg)

---

## Prevention

**The process stops the loss, technology only reduces the number of attempts.**

| Rule | Detail |
|------|--------|
| **Every change of bank details is confirmed by phone** | On a number that was on file before. Without exception, also for good customers |
| Two people for payments above a limit | The second one checks the change, not only the amount |
| A waiting period for new accounts | The first payment waits for a day, or starts with a small amount |
| The process also applies to the boss | Written down and signed by the boss |
| Tell suppliers how changes work | "We will never announce new bank details by mail alone" |

**Technology** for the mailboxes:

- Phishing-resistant MFA, first for finance, HR and management.
- Block automatic forwarding to outside addresses.
- Mark mail from outside, and warn when a name matches an employee but the address doesn't.
- DMARC with `p=reject` for your own domain. It makes exact forgeries of your address much harder to deliver, see [[Phishing Attacks#Email Security Defenses|Phishing Attacks]].
- Register obvious lookalikes of your domain, or watch for them.

---

## Detection

| Signal | Where |
|--------|-------|
| New mail rule that forwards, deletes, or moves mail to folders such as `Notes`, `Junk Email` or `RSS Subscriptions` | Mailbox audit log |
| Rule names without meaning, or words like "invoice" and "payment" in the condition | The same |
| Login from a hosting provider or an unusual country | Sign-in logs |
| Reading many mails through an interface or a new application | Audit log, see [[Device Code and Consent Phishing]] |
| Bank details changed, then paid within a day | Accounting system |
| A domain registered a few days ago that looks like a partner's | Mail gateway |

In Exchange Online, all inbox rules of a mailbox, the hidden ones too, and then the forwarding that is set on the mailbox itself:

```powershell
Get-InboxRule -Mailbox sam@lindgren.example -IncludeHidden |
    Select-Object Name, Enabled, ForwardTo, ForwardAsAttachmentTo, RedirectTo, MoveToFolder, DeleteMessage
Get-Mailbox sam@lindgren.example | Format-List Forwarding*Address, DeliverTo*
```

---

## When the Money Is Gone

**The first hours decide.** Money can often be stopped while it is still at the first bank.

1. **Call your bank** and ask for a recall of the transfer. Phone, not mail.
2. **Report it to the police.** In the USA that is [ic3.gov](https://www.ic3.gov). Its recovery team froze about 679 million of 1.16 billion dollars in the cases it took on in 2025, that is 58%. This number covers all kinds of fraud, not only BEC.
3. **Keep the mails** with their full headers. Don't delete or forward them.
4. **Find out whose mailbox it was.** End sessions, remove rules and applications, change the password, check MFA devices.
5. **Warn the partners**, by phone, because the attacker may still be reading along.

---

## Testing It

- Send the test mail only to people named in the contract, with an account number that belongs to the client.
- **Agree with finance management** that a payment is stopped before it leaves the company. No real transfer, not even one cent.
- Test the process: does someone call back? On which number? What happens when "the boss" is in a hurry?
- The result is a sentence about the process, such as "3 of 5 changes were entered without a call". Names stay out.
- Reading real conversations in a mailbox is rarely needed. If it was agreed, limit time and content in writing.

---

## Related Notes

- [[Phishing Attacks]] — spoofing, DMARC, proxies that steal sessions
- [[Vishing and Help Desk Attacks]] — the call that often comes with it
- [[Social Engineering Principles]] — authority and hurry
- [[Device Code and Consent Phishing]] — staying in a mailbox without a password
- [[Risk Management]] — what a check costs and what it saves
- [[Incident Response]]

---

## References

- [FBI IC3: 2025 Internet Crime Report](https://www.ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf) — complaints, losses, recovery
- [FBI IC3: Business Email Compromise, the $55 billion scam](https://www.ic3.gov/PSA/2024/PSA240911) — protection and first steps
- [Microsoft: From cookie theft to BEC](https://www.microsoft.com/en-us/security/blog/2022/07/12/from-cookie-theft-to-bec-attackers-use-aitm-phishing-sites-as-entry-point-to-further-financial-fraud/)
- [Microsoft Learn: Responding to a compromised email account](https://learn.microsoft.com/en-us/defender-office-365/responding-to-a-compromised-email-account) — folders, order of the steps
- [Microsoft Learn: Get-InboxRule](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/get-inboxrule)
- [MITRE ATT&CK: T1114.003 Email Forwarding Rule](https://attack.mitre.org/techniques/T1114/003/)
- [MITRE ATT&CK: T1564.008 Email Hiding Rules](https://attack.mitre.org/techniques/T1564/008/)
- [MITRE ATT&CK: T1657 Financial Theft](https://attack.mitre.org/techniques/T1657/)
