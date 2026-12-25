---
title: "Credential Harvesting with SET"
created: 2026-11-15
updated: 2026-12-25
type: technique
tags: [social-engineering, phishing, tool, technique]
---

# Credential Harvesting with SET

The **Social Engineering Toolkit (SET)** can clone a login page and host it locally. When a target submits credentials on the fake page, SET captures them and displays them in the terminal.

---

## Setup Steps

### 1. Launch SET

```bash
sudo setoolkit
```

### 2. Navigate the Menus

```
1) Social-Engineering Attacks
  → 2) Website Attack Vectors
    → 3) Credential Harvester Attack Method
      → 3) Custom Import     (or 2 for Site Cloner in real engagements)
```

### 3. Configure the Harvester

- **IP for POST back:** your attacker IP (where credentials get sent)
- **Path to website:** folder containing your `index.html` (e.g., `/srv/campaign/login/`). Custom Import expects only that one file
- **Copy option:** `1` (Copy just the index.html)
- **URL of imported site:** the typosquatted domain (e.g., `http://portal.exmaple.com`). Victims are sent here after they submit, so in practice use the **real** login page

SET starts listening on port 80. Leave the terminal open, and press **Ctrl+C** when you're finished: that is what writes the report.

Settings worth changing in the SET config file before a campaign:

| Setting | Default | Use |
|---------|---------|-----|
| `WEB_PORT` | `80` | Listening port |
| `WEBATTACK_SSL` | `OFF` | Serve the page over HTTPS |
| `HARVESTER_LOG_PASSWORDS` | `ON` | Set to `OFF` so real passwords are not shown or kept. Most clients only need proof that someone submitted |
| `HARVESTER_REDIRECT` / `HARVESTER_URL` | `OFF` | Send victims somewhere else afterwards, such as a training page |

### 4. Send the Phishing Email

Use a mail client, GoPhish, or SET's own Mass Mailer to send an email containing the fake URL to the target. Key techniques:

- **From address:** use an alias or spoofed address that looks internal (e.g., `support@example.com`)
- **Subject:** something urgent — "Password Expiration Notice", "Account Verification Required"
- **Body:** reference a real policy, include the fake URL, apply [[Social Engineering Principles|urgency/authority]]
- **Domain:** use a typosquatted domain for the link (e.g., one letter missing)

### 5. Capture Credentials

When the target submits the form, SET displays:

```
[*] WE GOT A HIT! Printing the output:
POSSIBLE USERNAME FIELD FOUND: username=<USER>
POSSIBLE PASSWORD FIELD FOUND: password=<PASSWORD>
[*] WHEN YOU'RE FINISHED, HIT CONTROL-C TO GENERATE A REPORT.
```

The target sees a login page again, this time the real one. They try again, it works, and most people blame a typing mistake.

![The target submits name and password to the cloned page. SET prints them and sends the browser on to the real login page, where the second attempt works.](../../Attachments/figures/set-credential-harvester.svg)

---

## Harvester Modes

| Mode | Use Case |
|------|----------|
| **Web Templates** | Pre-built clones of common sites (Google, Facebook, etc.) |
| **Site Cloner** | Clones any URL automatically — best for real engagements |
| **Custom Import** | Use your own HTML — full control over the fake page |

---

## Tips for Real Engagements

- **Site Cloner** is usually better than Custom Import — it replicates the real page perfectly
- Host the harvester on a typosquatted domain with a valid TLS certificate for credibility
- Keep sessions short — the captured credentials might rotate or get invalidated
- A harvester only gets the password. If the client uses MFA, a proxy such as Evilginx, which also takes the session cookie, is the realistic test. The fix to recommend is phishing-resistant MFA (FIDO/WebAuthn). See [[Phishing Attacks]]
- Combine with email spoofing (display name + lookalike domain) for maximum effectiveness
- Always have legal authorization before running credential harvesting

---

## What the Defender Can See

A cloned page is a copy, and copies leave traces. Tell the client which of these their monitoring noticed:

| Trace | Where |
|-------|-------|
| The copied page still loads pictures or styles from the real site. The real server sees requests with a foreign `Referer` | Web server log of the client |
| A login after which the user comes from an outside page to the real login page | The same |
| A new certificate for a similar name | Certificate Transparency logs, for example on `crt.sh` |
| A young domain that resembles your own | DNS and proxy logs, mail gateway |
| The first employee who reports it | The report button. Usually the fastest source |

After a hit: block the address, search the proxy log for everyone who opened it, end their sessions, and reset their passwords. Someone who only opened the page and entered nothing needs no reset, only a friendly word.

---

## Related Notes

- [[Phishing Attacks]]
- [[Social Engineering Principles]]
- [[Authentication Bypass]]

## References
- [TrustedSec: Social-Engineer Toolkit](https://github.com/trustedsec/social-engineer-toolkit)
- [Evilginx README](https://github.com/kgretzky/evilginx2)
- Based on: TryHackMe, [*Phishing Basics*](https://tryhackme.com/room/phishingbasics)
