---
title: "Credential Harvesting with SET"
created: 2026-11-15
updated: 2026-12-25
type: technique
tags: [social-engineering, phishing, tool, technique]
---

# Credential Harvesting with SET

The credential harvester of the **Social-Engineer Toolkit (SET)** is a web server that serves a copy of a login page, records the submitted form data and redirects the browser to the real login page. This note covers its use in an authorized phishing test. The campaign around it is covered in [[Phishing Attacks]].

---

## Harvester Modes

| Mode | Source of the page | Use |
|------|--------------------|-----|
| **Site Cloner** | SET downloads the URL you specify | Simple HTML login forms, and most real tests |
| **Custom Import** | Your own `index.html` | Pages rendered by JavaScript that don't clone correctly, or pages you need to modify |
| **Web Templates** | Generic pages supplied with SET | Demonstrations. They are dated and rarely match a client |

## Setup Steps

**1. Start SET** as root:

```bash
sudo setoolkit
```

**2. Select the harvester** and the mode:

```
1) Social-Engineering Attacks
   2) Website Attack Vectors
      3) Credential Harvester Attack Method
         2) Site Cloner     or     3) Custom Import
```

**3. Answer the prompts:**

| Prompt | Mode | Value |
|--------|------|-------|
| IP address for the POST back | Both | The address at which the target reaches your machine. Behind NAT this is the public address, not the one of the network interface |
| Path to the website | Custom Import | The directory with your `index.html`, for example `/srv/campaign/login/`. SET expects only that file in it |
| Copy only `index.html` or the entire folder | Custom Import | `1` copies only `index.html`, `2` the folder |
| URL to clone, or URL of the imported website | Both | The client's **real** login page. SET redirects the target to this URL after the form is submitted |

**4. Test the page.** SET now listens on port 80. Open the page in a browser and submit a test entry. Check that images and styles load, that the form data appears in the terminal, and that the redirect works.

**5. Send the message** with the link to the page, see [[#Delivering the Message]].

**6. Stop SET with Ctrl+C** when the test is over. SET writes the report at this point, so keep the terminal open until then.

### Configuration

Review these settings in the SET configuration file before a campaign:

| Setting | Default | Use |
|---------|---------|-----|
| `WEB_PORT` | `80` | Listening port |
| `WEBATTACK_SSL` | `OFF` | Serve the page over HTTPS |
| `HARVESTER_LOG_PASSWORDS` | `ON` | Set to `OFF` to keep real passwords out of the output and the report. Most clients only need proof that a form was submitted. The configuration file warns that this filter isn't always reliable, so submit a test entry first and check the report |
| `HARVESTER_REDIRECT` / `HARVESTER_URL` | `OFF` | Redirect targets to another page after the submission, such as a training page |

### Delivering the Message

The sender, the pretext and the landing page have to be consistent:

| Element | Requirement |
|---------|-------------|
| **Sender** | A name and address that match the pretext. A forged address of a DMARC-protected domain fails the check, so use a lookalike domain registered for the test |
| **Pretext** | A plausible business reason that refers to a system the staff really use, combined with [[Social Engineering Principles\|urgency or authority]] |
| **Link** | A domain that resembles the real one, such as `portal.example.net` for `portal.example.com`, with a valid TLS certificate so that the browser shows no warning |
| **Approval** | The client has approved the pretext, and every person or brand that it names |

SET includes a Mass Mailer. By default it doesn't record who clicked. That requires `TRACK_EMAIL_ADDRESSES`, `WEBATTACK_EMAIL` and `APACHE_SERVER` in the configuration file. For larger campaigns GoPhish is better suited, because it tracks each recipient.

### Captured Credentials

SET searches the submitted form for field names such as `username` and `password` and prints them:

```
[*] WE GOT A HIT! Printing the output:
POSSIBLE USERNAME FIELD FOUND: username=<USER>
POSSIBLE PASSWORD FIELD FOUND: password=<PASSWORD>
[*] WHEN YOU'RE FINISHED, HIT CONTROL-C TO GENERATE A REPORT.
```

After the redirect the target sees the real login page. The second login succeeds, so most users assume that they mistyped the password the first time.

![The target submits name and password to the cloned page. SET prints them and sends the browser on to the real login page, where the second attempt works.](../../Attachments/figures/set-credential-harvester.svg)

---

## Requirements for an Engagement

- **Written authorization.** The harvester receives real employee passwords. Obtain written approval, and keep password logging off unless the client explicitly requires it
- **Data handling.** If passwords were stored, agree on a deletion date and ask the client to have them reset
- **MFA.** The harvester captures only the password, and SET doesn't relay the login. If the client uses MFA, a proxy such as Evilginx, which also captures the session cookie, is the realistic test. Recommend phishing-resistant MFA (FIDO/WebAuthn), see [[Phishing Attacks]]
- **Timing.** Record the time of each submission and of the first report. The interval shows how long an attacker could have used the credentials before the response began

---

## What the Defender Can See

A cloned page leaves traces. Report which of them the client's monitoring detected:

| Trace | Where |
|-------|-------|
| The cloned page loads images or styles from the real site, so the real server receives requests with a foreign `Referer` | The client's web server log |
| The redirect after the submission: a user arrives at the real login page from an external page | The client's web server log |
| A new certificate for a similar name | Certificate Transparency logs, for example on `crt.sh` |
| A recently registered domain that resembles the organization's own | DNS and proxy logs, mail gateway |
| A report from an employee | The report button or the help desk. Often the fastest source |

Response to a confirmed submission:

1. Block the domain and address of the page
2. Search the proxy and DNS logs for all users who opened it
3. Reset the passwords and end the sessions of everyone who submitted credentials
4. Inform the users who only opened the page. They don't need a reset

---

## Related Notes

- [[Phishing Attacks]]
- [[Social Engineering Principles]]
- [[Authentication Bypass]]

## References
- [TrustedSec: Social-Engineer Toolkit](https://github.com/trustedsec/social-engineer-toolkit)
- [Evilginx README](https://github.com/kgretzky/evilginx2)
- Based on: TryHackMe, [*Phishing Basics*](https://tryhackme.com/room/phishingbasics)
