---
title: "Phishing Attacks"
created: 2026-11-15
updated: 2026-12-25
type: technique
tags: [social-engineering, phishing, technique]
---

# Phishing Attacks

Phishing is a social engineering attack in which a message that appears to come from a trusted sender persuades the recipient to disclose credentials, open a malicious file or run a command. The delivery is often technically simple. The attack depends on a credible pretext and on pressure such as urgency or authority, see [[Social Engineering Principles]].

---

## Types of Phishing

The terms describe either the target group or the delivery channel, so they can be combined, for example a spear phishing campaign by text message.

| Type | Defined by | Characteristics | Typical objective |
|------|------------|-----------------|-------------------|
| **Phishing** (bulk) | Target: any recipient | One generic message to many addresses, with a common pretext such as a parcel or a full mailbox. A very low success rate is sufficient | Account credentials, payment card data |
| **Spear phishing** | Target: a selected person or team | Tailored with details about the recipient's work, which requires research | Initial access to an organization |
| **Whaling** | Target: senior management | Spear phishing against executives. Requests sent from a compromised executive mailbox are rarely questioned | Fraudulent payments, confidential data, see [[Business Email Compromise]] |
| **Smishing** | Channel: text message | Bypasses the email filter. Short links are common in legitimate messages as well | Credentials, installation of a malicious app |
| **Vishing** | Channel: telephone | Pressure in real time, often directed at the help desk | Password or MFA reset, see [[Vishing and Help Desk Attacks]] |
| **Quishing** | Channel: QR code | Moves the login from the managed computer to a phone | Credentials |

---

## URL and Domain Manipulation

The first two techniques use a false domain. The other two hide the destination of the link:

| Technique | Method | Example | Check |
|-----------|--------|---------|-------|
| **Typosquatting** | The attacker registers a common misspelling of the domain, which also catches users who mistype the address | `protal.example` for `portal.example` | Compare the domain letter by letter, and monitor new registrations |
| **Lookalike characters** (homograph) | A character is replaced by one that looks similar, such as `0` for `o` or a Cyrillic letter for a Latin one | `p0rtal.example`, or `portаl.example` with a Cyrillic `а`, encoded as `xn--portl-7ve.example` | Look for the encoded form, which starts with `xn--`. Browsers display it for many mixed-script names |
| **Link masking** | The visible link text differs from the link target | Text `https://portal.example.com`, target `http://login.attacker.example` | Hover over the link, or read the `href` in the message source |
| **URL shortener** | A redirect service hides the destination | `https://short.example/x3kf9` | Expand the link in a sandbox, or with a link scanner |

### QR Codes

A QR code hides its URL until it is scanned. This gives an attacker two advantages: many email filters check text and links but not images, and the victim moves from the managed work computer to a **private phone** without corporate monitoring.

Microsoft counted 18.7 million QR code phishing emails in March 2026, up from 7.6 million in January. Most of the codes were inside a PDF attachment.

- **Users:** check the address that the phone displays before opening it. Open work logins only through the app or a bookmark, never through a scanned code.
- **Defenders:** use an email filter that decodes QR codes in images and PDF files, and require a managed device for company logins, so that a stolen password can't be used from the attacker's device.
- **Public places:** attackers place a sticker over a legitimate code, for example on a parking meter. According to the NCSC, most QR code fraud happens in open spaces such as stations and car parks, but it is small compared with other online fraud. The NCSC also reports increasing use of QR codes in phishing emails.

---

## Email Spoofing

An email has two sender addresses: the envelope sender, which the servers exchange in the SMTP dialogue, and the From header, which the recipient sees. SMTP itself verifies neither of them, so a sending server can claim any address.

### Techniques

- **Header spoofing:** the From header contains a forged address of the real domain. Check the other headers: `Return-Path` and `Received` show the route of the message, `Authentication-Results` shows the SPF, DKIM and DMARC results of the receiving server, and `Reply-To` shows where replies are sent
- **Display name spoofing:** only the name is false, such as "Service Desk" with an address at a free email provider. SPF, DKIM and DMARC pass, because the address itself is genuine. On a phone the address is often visible only after tapping the name
- **Lookalike domains:** `support@example-secure.com` instead of `support@example.com`. SPF, DKIM and DMARC don't help here, because the attacker owns the domain and can pass all three

### Email Security Defenses

| Protocol | What It Does |
|----------|-------------|
| **SPF** (Sender Policy Framework) | DNS record listing which mail servers can send for a domain. Receiving server checks if the sending IP is authorized |
| **DKIM** (DomainKeys Identified Mail) | Cryptographic signature on the email. Receiving server verifies the signature against a public key in DNS |
| **DMARC** (Domain-based Message Authentication, Reporting & Conformance) | Policy that tells receiving servers what to do when a message fails (reject, quarantine, or none). A message passes if SPF **or** DKIM passes for a domain that **aligns** with the visible From address. Also enables reporting |

**Alignment** connects these results with the sender that the recipient sees. SPF checks the domain of the envelope sender, and DKIM checks the domain in the signature (`d=`). The recipient sees neither of them. Only DMARC compares them with the domain in the From header:

![A mail shows ceo at example.com but is sent and signed by evil.example. SPF and DKIM pass for evil.example, neither domain matches the visible sender, so DMARC fails.](../Attachments/figures/dmarc-alignment-check.svg)

| Situation | SPF | DKIM | DMARC |
|-----------|-----|------|-------|
| The attacker sends From `example.com` with their own server and signature | pass | pass | **fail**, not aligned |
| A lookalike domain `example-secure.com` with its own records | pass | pass | pass, for the lookalike |
| A real mail that is forwarded unchanged | usually fails | pass | pass, because of DKIM |

**`p=reject` is a request that the receiver can override.** RFC 9989 lets receivers accept a message that fails DMARC, and tells them not to reject it **only** because of `p=reject`. Without further analysis they should treat the policy like `quarantine`. When you test a domain with `p=reject`, the message can therefore arrive in the spam folder.

DMARC was revised in May 2026: **RFC 9989** (protocol), **9990** (aggregate reports) and **9991** (failure reports) replace RFC 7489 and are on the Standards Track.

| Tag | Meaning |
|-----|---------|
| `p=` | Policy for the domain: `none`, `quarantine` or `reject` |
| `sp=` | Policy for subdomains. Without it, `p=` applies |
| `np=` | New: policy for subdomains that don't exist. Without it, `sp=` applies, then `p=` |
| `pct=` | Deprecated |

Check all three policy tags when you look for a name that can be spoofed:

```bash
dig +short TXT _dmarc.<DOMAIN>
```

---

## Credential Harvesting

The attacker hosts a copy of a login page that the target uses, on a domain that resembles the real one. The target notices little, because the visible result is a login that works on the second attempt:

| Action of the target | What the target sees | Attacker's server |
|----------------------|----------------------|-------------------|
| Opens the link | A familiar login page | Serves the copy |
| Submits the form | The login page again, this time the real one | Stores the username and password, and answers with a redirect |
| Logs in again | A successful login. Most users blame a typing error for the first attempt | No longer involved |

See [[Credential Harvesting with SET]] for a practical walkthrough.

### Adversary-in-the-Middle Proxies

A cloned page captures only the password. An adversary-in-the-middle (AiTM) proxy such as Evilginx relays all traffic between the victim and the real site. The login, including MFA, succeeds, and the proxy captures the **session cookie**:

![The victim logs in through a proxy with password and MFA code. The real site answers with a session cookie, the proxy keeps it, and the attacker uses it in another browser.](../Attachments/figures/phishing-aitm-proxy.svg)

- **Detection:** a session that continues from another address or browser directly after the login, impossible travel between two sign-ins, and new inbox rules shortly afterwards
- **Mitigation:** end sessions when the device or location changes, and allow logins only from managed devices

### Phishing-Resistant MFA

Codes sent by SMS, codes from an authenticator app and push approvals can all be relayed by a proxy. Only **phishing-resistant MFA** prevents this attack:

| MFA method | Resists an AiTM proxy |
|------------|-----------------------|
| SMS or voice code | No |
| Authenticator app code (TOTP) | No |
| Push approval, with or without number matching | No |
| FIDO/WebAuthn (security key, passkey) | Yes |
| PKI smart card | Yes |

CISA calls phishing-resistant MFA the gold standard. NIST SP 800-63B-4 states that one-time codes and out-of-band codes are not phishing-resistant, and that verifiers at AAL2 must offer at least one option that is. Make it the main recommendation when a campaign collects credentials.

The protection is technical and doesn't depend on the user recognizing the attack. A passkey is bound to a domain, and the **browser** compares that domain with the page that requests the login:

![The proxy passes on the challenge of the real site. The browser sees that the page is evil.example and the passkey belongs to portal.example, and refuses to sign.](../Attachments/figures/phishing-passkey-origin.svg)

The remaining weakness is the fallback method. If account recovery still accepts an SMS code, an attacker requests that code instead, so include the recovery process in the test.

---

## Payload Delivery

### Macro Documents

A macro is a VBA program embedded in an Office file, such as a `.docm`. A typical attack runs as follows:

1. The target receives a document by email or through a download link
2. The document displays a pretext, for example "protected content", that instructs the user to click **Enable Content**
3. The macro runs with the user's rights and usually downloads the actual malware

In a pentest, the macro should send only one web request that contains the recipient's tracking ID. The entry in your web server log proves execution, and no cleanup is needed on the computer.

**Since 2022 this rarely works by email alone.** Microsoft 365 Apps on Windows block macros in files that came from the internet (Mark of the Web), and the red **Security Risk** banner has no "Enable Content" button. The victim has to unblock the file in Properties first.

The default block does **not** apply in these cases, so check which versions and settings the client uses:

- Perpetual versions such as Office 2019 and Office LTSC 2021
- Office on Mac, mobile and web, which follow other rules
- Files without Mark of the Web, for example copied from a FAT32 drive
- Trusted Locations, trusted sites, and macros signed by a trusted publisher

**Recommended fix:** the policy "Block macros from running in Office files from the Internet", which also covers the versions without the default block.

### ClickFix

In a ClickFix attack, the victim runs the malicious command. A web page displays a fake error message or a fake CAPTCHA and gives instructions to resolve it. The page places a command in the clipboard, and the instructions tell the user to paste and run it:

![A page shows a fake check and puts a command into the clipboard. The user opens the Run dialog, pastes and presses Enter, and Windows starts PowerShell for the user.](../Attachments/figures/clickfix-flow.svg)

The attack needs no attachment and no software vulnerability, and Windows records the command as normal user activity. The visible part of the pasted line often ends with a harmless comment such as "verification ID".

| Aspect | Details |
|--------|---------|
| **User guidance** | No legitimate CAPTCHA, error message or meeting page requires `Win+R` or a terminal. Close any page that does |
| **Forensic trace** | History of the Run dialog in the registry: `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU` |
| **Process trace** | `explorer.exe` starts `powershell.exe`, `mshta.exe` or `curl.exe` with a long command line |
| **Prevention** | Disable the Run dialog by policy for users who don't need it, use application allowlisting, and enable the logging described in [[Windows Shells]] |

```powershell
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU'
```

MITRE ATT&CK lists the technique as **T1204.004**, Malicious Copy and Paste. Variants use the terminal on macOS or the address bar of File Explorer.

---

## Phishing Campaign Lifecycle

An authorized phishing test involves employees, so it requires more coordination than a technical scan.

### Agree with the Client

The objective determines most of the other choices:

| Objective | Sending | Main result |
|-----------|---------|-------------|
| Measure how many recipients respond | In small groups, so that one internal warning doesn't end the test early | Opened links and submitted forms, counted separately |
| Test how quickly the attack is reported and handled | To all recipients at once | Time to the first report, and the actions of the security team |

Also required in writing, see [[Planning & Scoping]]:

- authorization, target groups, permitted techniques, dates and data handling
- the contacts who know about the test
- a procedure to stop it

### Prepare the Message

- **Pretext:** use sources the organization publishes itself, such as job ads that name internal systems, news about a new office and public posts by employees. Private accounts and leaked data need separate permission. Record the source of every detail for the report
- **Landing page:** assign one tracking ID per recipient and store no passwords. Recording that the form was submitted is sufficient
- **Payload:** harmless only, such as a document that sends one web request
- **Trial run:** send the message to yourself and the client contact, to check filters, links and tracking

### Run the Campaign

Monitor deliveries, clicks, submissions and reports. Stop if the message leaves the agreed scope, for example if it is forwarded to a customer or reported to the police.

### Evaluate the Results

- Report results by department at most, never by name
- Explain what made the message credible, and which control would have stopped it
- Agree on corrective actions and a date for the next campaign, because a trend requires at least two measurements

---

## Campaign Metrics & Benchmarks

The benchmarks are vendor averages from simulated campaigns, not targets. Results depend on the difficulty of the lure, so compare a client with its own earlier campaigns first. For scale: KnowBe4's 2026 report states that **33.2%** of staff worldwide fall for a simulated phish before training, 20.1% after 90 days and 4.2% after a year (vendor data from its own customers).

| Metric | Recipients who | Benchmark | Response to a poor result |
|--------|----------------|-----------|---------------------------|
| **Report rate** | Reported the message to the security team | 10.5% (Fortra 2025), 18.7% (Proofpoint, 2024 data), both without a time limit | Simplify reporting, for example with a button in the mail client, and publicize it |
| **Credential submission rate** | Submitted data in the form | 2.0% (Fortra 2025), 2.5% (Proofpoint, 2024 data) | Introduce phishing-resistant MFA, and train users to check the domain |
| **Click rate** | Opened the link | 5.4% average (Fortra 2025) | Improve web filtering, and provide awareness training |
| **Attachment execution rate** | Opened or ran the file | 6.6% (Proofpoint, 2024 data) | Restrict macros and scripts, and sandbox attachments |
| **Open rate** | Loaded the tracking image | None. Apple Mail can download remote content in the background whether or not the message is opened, so tracking pixels overcount | Don't use this metric as a result |

Also record the **time to first report**, and the number of reports within a fixed period such as 24 hours. Both show how much time the security team has to respond.

---

## Tools

| Tool | Purpose |
|------|---------|
| **SET** (Social-Engineer Toolkit) | Clones login pages, records submitted credentials and sends emails. See [[Credential Harvesting with SET]] |
| **GoPhish** | Phishing campaign framework with a web interface: email templates, landing pages, scheduled sending, and results per recipient |
| **Evilginx** | AiTM proxy for testing MFA. Captures credentials and session cookies |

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
