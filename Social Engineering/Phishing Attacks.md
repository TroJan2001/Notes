---
title: "Phishing Attacks"
created: 2026-11-15
updated: 2026-12-25
type: technique
tags: [social-engineering, phishing, technique]
---

# Phishing Attacks

Phishing uses social engineering to trick people into revealing sensitive information or running malware. Attackers impersonate legitimate sources via email, SMS, phone, or fake websites. It exploits [[Social Engineering Principles|human psychology]], not technical vulnerabilities.

---

## Types of Phishing

| Type | Target | Scale | Goal |
|------|--------|-------|------|
| **Phishing** | Anyone | Mass — same message to thousands | Quick wins: stolen passwords, card details |
| **Spear Phishing** | Specific person | Targeted — researched and customized | Foothold into the organization |
| **Whaling** | C-level executives (CEO, CFO) | Targeted | Money transfers, regulated data, override controls |
| **Smishing** | Anyone | Mass or targeted via **SMS** | Credential theft, malware install |
| **Vishing** | Anyone, often the help desk | Targeted via **voice calls** | Credential theft, a reset password. See [[Vishing and Help Desk Attacks]] |
| **Quishing** | Anyone | Mass or targeted via **QR codes** | The same as phishing, but on the phone |

---

## URL and Domain Manipulation

| Technique | How It Works | Example |
|-----------|-------------|---------|
| **URL Masking** | Display a legitimate URL as hyperlink text, actual link goes elsewhere | Shows `https://portal.example.com`, links to `http://login.attacker.example` |
| **Homograph Attacks** | Use visually similar characters (Cyrillic, zero vs O) | `go0gle.com` looks like `google.com` |
| **Typosquatting** | Register domains with common typos | `exmaple.com` instead of `example.com` |
| **URL Shorteners** | Hide the real destination behind a short link | `bit.ly/x3kf9` → malicious site |

### QR Codes

A QR code is a link that nobody can read before opening it. For the attacker it has two advantages: many filters check text and links but not pictures, and the victim moves from the managed work computer to a **private phone**, where the company sees nothing.

Microsoft counted 18.7 million such mails in March 2026, up from 7.6 million in January. Most codes were inside a PDF attachment.

- **As a reader:** look at the address the phone shows before you open it. Log in to work accounts only through the app or a bookmark, never through a scanned code.
- **As a defender:** use a filter that reads codes in pictures and PDF files, and require a managed device for company logins. Then the stolen password is of no use on the attacker's machine.
- **In public places** a sticker over the real code is the usual trick, for example on parking meters. According to the NCSC, most fraud with QR codes happens in open spaces such as stations and car parks, but it is small compared with other online fraud. It also sees more and more codes in phishing mails.

---

## Email Spoofing

SMTP has no built-in sender authentication. Attackers exploit this to forge the "From" field.

### Techniques

- **Header spoofing:** Modify email headers so the From field shows a trusted address. Check Return-Path, Received and Authentication-Results for where it really came from. Reply-To shows where the attacker wants the answers to go
- **Display name spoofing:** Set the sender name to "IT Support" while using a random email address. Mobile clients often only show the display name
- **Lookalike domains:** `support@example-secure.com` instead of `support@example.com`. SPF, DKIM and DMARC don't help here, because the attacker owns the domain and can pass all three

### Email Security Defenses

| Protocol | What It Does |
|----------|-------------|
| **SPF** (Sender Policy Framework) | DNS record listing which mail servers can send for a domain. Receiving server checks if the sending IP is authorized |
| **DKIM** (DomainKeys Identified Mail) | Cryptographic signature on the email. Receiving server verifies the signature against a public key in DNS |
| **DMARC** (Domain-based Message Authentication, Reporting & Conformance) | Policy that tells receiving servers what to do when a message fails (reject, quarantine, or none). A message passes if SPF **or** DKIM passes for a domain that **aligns** with the visible From address. Also enables reporting |

All three work together. SPF checks the server, DKIM checks the message integrity, DMARC sets the policy.

**The part people miss is alignment.** SPF looks at the envelope sender and DKIM at the domain in the signature (`d=`). The reader sees neither. Only DMARC compares them with the visible From address:

![A mail shows ceo at example.com but is sent and signed by evil.example. SPF and DKIM pass for evil.example, neither domain matches the visible sender, so DMARC fails.](../Attachments/figures/dmarc-alignment-check.svg)

| Situation | SPF | DKIM | DMARC |
|-----------|-----|------|-------|
| The attacker sends From `example.com` with their own server and signature | pass | pass | **fail**, not aligned |
| A lookalike domain `example-secure.com` with its own records | pass | pass | pass, for the lookalike |
| A real mail that is forwarded unchanged | usually fails | pass | pass, thanks to DKIM |

`p=reject` is a request to the receiver, not a switch. RFC 9989 lets receivers accept a failing mail anyway, and tells them not to reject **only** because of `p=reject`: without further analysis they should treat it like `quarantine`. So expect the spam folder as a possible result when you test a domain with `p=reject`.

DMARC was rewritten in May 2026: **RFC 9989** (protocol), **9990** (aggregate reports) and **9991** (failure reports) replace RFC 7489 and are now on the Standards Track. For a tester, the useful change is the new `np=` tag, a policy for subdomains that don't exist (without it, `sp=` applies, then `p=`). Check it along with `p=` and `sp=` when you look for a name you can spoof. The `pct=` tag is deprecated.

```bash
dig +short TXT _dmarc.<DOMAIN>
```

---

## Credential Harvesting

Clone a legitimate login page, host it on a deceptive domain. Victim enters credentials → sent to attacker's server → victim redirected to real site. Victim thinks they had a failed login. Attacker has the password.

See [[Credential Harvesting with SET]] for a practical walkthrough.

### When the Fake Page Is a Proxy

A cloned page only collects a password. A proxy passes everything between the victim and the real site, so the login succeeds and the proxy keeps what matters, the **session cookie**:

![The victim logs in through a proxy with password and MFA code. The real site answers with a session cookie, the proxy keeps it, and the attacker uses it in another browser.](../Attachments/figures/phishing-aitm-proxy.svg)

**What gives it away:** a session that suddenly continues from another address or browser right after the login, a sign-in from a country the user can't have reached in that time, and new inbox rules soon after. **What helps:** ending sessions when a device or location changes, and allowing logins only from managed devices.

**Ordinary MFA doesn't end this.** Codes by SMS, codes from an app and push approvals can all be phished through a proxy like Evilginx. Only **phishing-resistant MFA** holds: FIDO/WebAuthn (security keys, passkeys) or PKI smart cards. CISA calls it the gold standard, so make it the headline recommendation when a campaign collects credentials. NIST SP 800-63B-4 says it as plainly: one-time codes and out-of-band codes are not phishing-resistant, and verifiers at AAL2 must offer at least one option that is.

The reason is technical and has nothing to do with training. A passkey belongs to a domain, and the **browser** compares it with the page that asks:

![The proxy passes on the challenge of the real site. The browser sees that the page is evil.example and the passkey belongs to portal.example, and refuses to sign.](../Attachments/figures/phishing-passkey-origin.svg)

The weak point moves to the fallback: if "I lost my key" still accepts a code by SMS, the attacker asks for that one instead. Test the recovery path too.

---

## Payload Delivery

### Macro Documents

1. Attacker sends a `.docm` file (Word with macros)
2. Victim opens it, sees "Enable Content" prompt
3. Victim enables macros
4. VBA macro runs silently — downloads malware or beacons back to attacker
5. In pentests, replaced with a benign beacon that just confirms execution

**Since 2022 this rarely works by email alone.** Microsoft 365 Apps on Windows block macros in files that came from the internet (Mark of the Web), and the red **Security Risk** banner has no "Enable Content" button. The victim has to unblock the file in Properties first.

Where the default block does **not** apply, so check what the client runs:

- Perpetual versions such as Office 2019 and Office LTSC 2021
- Office on Mac, mobile and web (other rules there)
- Files without Mark of the Web, for example copied from a FAT32 drive
- Trusted Locations, trusted sites, and macros signed by a trusted publisher

**Fix to recommend:** the policy "Block macros from running in Office files from the Internet", which covers the versions the default misses.

### ClickFix: The Victim Runs It

Since attachments are blocked so well, attackers let the victim do the work. A web page claims that something has to be repaired or that you have to prove you are human. It gives instructions, and the "solution" is a command:

![A page shows a fake check and puts a command into the clipboard. The user opens the Run dialog, pastes and presses Enter, and Windows starts PowerShell for the user.](../Attachments/figures/clickfix-flow.svg)

No file is attached and no weakness is used. For Windows it looks as if the user typed a command, because that is what happened. The clipboard is filled by the page, and the visible part of the line often ends with a harmless comment such as "verification ID".

| | |
|--|--|
| **Rule for users** | No CAPTCHA, error message or meeting page needs `Win+R` or a terminal. If one asks for it, close it |
| **Trace** | The Run dialog keeps its history in the registry: `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU` |
| **Process** | `explorer.exe` starts `powershell.exe`, `mshta.exe` or `curl.exe` with a long command line |
| **Block** | Remove the Run dialog by policy for people who don't need it, an allow list for programs, and the logging from [[Windows Shells]] |

```powershell
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU'
```

ATT&CK: **T1204.004**, Malicious Copy and Paste. Variants use the terminal on macOS or the address bar of the file explorer.

---

## Phishing Campaign Lifecycle

For penetration testing engagements:

### 1. Planning & Scoping
- Define goals, target groups, techniques in scope
- Separate metrics: "clicked link" vs "submitted credentials"
- Get legal sign-off, set kill switch and emergency contacts

### 2. Reconnaissance
- OSINT only: company website, press releases, LinkedIn, public social media
- Find pretexts: recent announcements, policy changes, org structure
- Stay within scope, document all sources

### 3. Scenario & Payload Development
- Craft realistic but harmless messages (invoice reminder, IT notification, HR update)
- Tracking links, branded landing pages, benign attachments
- No real malware — simulated login pages and fake accounts only

### 4. Exploitation
- Send in waves or single batch per the plan
- Monitor opens, clicks, submissions, and reports in real time
- Keep kill switch ready, pause if anything leaks outside scope

### 5. Reporting & Debriefing
- Analyze results without naming individuals
- Present metrics with recommendations
- Agree on follow-up actions and re-testing cadence

---

## Campaign Metrics & Benchmarks

The benchmark column holds vendor averages from simulated campaigns, not pass marks. Results depend on how hard the lure is, so compare a client with its own earlier campaigns first. For scale: KnowBe4's 2026 report says that **33.2%** of staff worldwide fall for a simulated phish before training, 20.1% after 90 days and 4.2% after a year (vendor data from its own customers).

| Metric | What It Measures | Benchmark | Recommendation |
|--------|-----------------|-----------|----------------|
| **Open Rate** | % who opened the email | None worth using: Apple Mail can download remote content in the background whether or not the message is opened, so tracking pixels overcount | Targeted refresher training |
| **Click Rate** | % who clicked a link | 5.4% average (Fortra 2025) | Focused security awareness training |
| **Credential Entry Rate** | % who entered credentials | 2.0% (Fortra 2025), 2.5% (Proofpoint, 2024 data) | Phishing site ID training, MFA |
| **Attachment Detonation Rate** | % who opened/executed attachment | 6.6% (Proofpoint, 2024 data) | Safe attachment handling training, sandboxing |
| **Reporting Rate (24h)** | % who reported within 24h | 10.5% (Fortra 2025), 18.7% (Proofpoint, 2024 data). These are overall rates, not 24-hour ones | Reporting awareness campaign |

---

## Tools

| Tool | Purpose |
|------|---------|
| **GoPhish** | Web-based phishing campaign framework — templates, scheduling, analytics dashboard |
| **Evilginx** | Man-in-the-middle proxy that gets past MFA — captures credentials AND session cookies in real time |
| **SET** (Social Engineering Toolkit) | Spear phishing, credential harvesting, fake websites. See [[Credential Harvesting with SET]] |

---

## Related Notes

- [[Social Engineering Principles]]
- [[Vishing and Help Desk Attacks]] — the same goal by telephone, MFA fatigue
- [[Device Code and Consent Phishing]] — when the login page is real
- [[Business Email Compromise]] — when the goal is a payment
- [[Credential Harvesting with SET]]
- [[Authentication Bypass]]
- [[Session Management]]

## References
- [Microsoft: Macros from the internet are blocked by default](https://learn.microsoft.com/en-us/microsoft-365-apps/security/internet-macros-blocked)
- [dmarc.org: updated DMARC specification, May 2026](https://dmarc.org/2026/05/ietf-publishes-updated-dmarc-specification/)
- [RFC 9989: DMARC](https://www.rfc-editor.org/rfc/rfc9989.txt)
- [Microsoft: From cookie theft to BEC, how AiTM phishing works](https://www.microsoft.com/en-us/security/blog/2022/07/12/from-cookie-theft-to-bec-attackers-use-aitm-phishing-sites-as-entry-point-to-further-financial-fraud/)
- [NIST SP 800-63B-4: Authentication and Authenticator Management](https://pages.nist.gov/800-63-4/sp800-63b.html)
- [W3C: Web Authentication Level 3, relying party identifier](https://www.w3.org/TR/webauthn-3/)
- [KnowBe4: 2026 Phishing by Industry Benchmarking Report](https://blog.knowbe4.com/2026-phishing-industry-benchmarking-report)
- [Microsoft: Analyzing the ClickFix social engineering technique](https://www.microsoft.com/en-us/security/blog/2025/08/21/think-before-you-clickfix-analyzing-the-clickfix-social-engineering-technique/)
- [Microsoft: Email threat landscape, Q1 2026](https://www.microsoft.com/en-us/security/blog/2026/04/30/email-threat-landscape-q1-2026-trends-and-insights/) — QR code numbers
- [NCSC: QR codes, what's the real risk?](https://www.ncsc.gov.uk/blog-post/qr-codes-whats-real-risk)
- [MITRE ATT&CK: T1204.004 Malicious Copy and Paste](https://attack.mitre.org/techniques/T1204/004/)
- Based on: TryHackMe, [*Phishing Basics*](https://tryhackme.com/room/phishingbasics)
- [CISA: Implementing Phishing-Resistant MFA](https://www.cisa.gov/sites/default/files/publications/fact-sheet-implementing-phishing-resistant-mfa-508c.pdf)
- [Fortra: 2025 Phishing Simulation Benchmark Report](https://static.fortra.com/corporate/pdfs/other/fta-phishing-simulation-benchmark-report.pdf)
- [Proofpoint: phishing simulation results by template type](https://www.proofpoint.com/us/blog/email-and-cloud-threats/phish-tests-reveal-human-targeted-threats-evolving)
- [Apple: Mail Privacy Protection](https://www.apple.com/legal/privacy/data/en/mail-privacy-protection/)
