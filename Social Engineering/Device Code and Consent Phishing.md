---
title: "Device Code and Consent Phishing"
created: 2026-12-25
updated: 2026-12-25
type: technique
tags: [social-engineering, phishing, oauth, identity, cloud, technique]
---

# Device Code and Consent Phishing

Both attacks end with the attacker inside the account, and neither needs the password. There is no fake login page either. The victim logs in at the **real** provider, with the real MFA, on the real domain, and approves something without understanding what.

That makes the usual advice useless. "Check the address in the browser" says that everything is fine, because it is.

| | Device code phishing | Consent phishing |
|--|----------------------|------------------|
| The victim | Types a short code at the real login page | Clicks "Accept" for an application |
| The attacker gets | Tokens for the victim's account | Permissions for an application of their own |
| Uses | OAuth device flow (RFC 8628) | OAuth consent |
| Survives a new password | Often, until the tokens are revoked | **Yes**, until the permission is removed |

---

## Device Code Phishing

### What the Flow Is For

A television or a meeting room display can't show a comfortable login page. So it shows a short code, and the user types the code on a phone:

![The television asks the login server for a code and shows it. The user types it on their phone and logs in. The television asks again and gets the token.](../Attachments/figures/device-code-normal.svg)

The important detail: **the token goes to the device that asked for the code**, not to the one where the user logs in. The login server can't see whether both stand in the same room.

### The Attack

![The attacker asks for a code and sends it to the victim as a meeting code. The victim types it at the real login page. The attacker collects the token.](../Attachments/figures/device-code-phishing.svg)

You can follow it with a tiny login server that speaks the flow from RFC 8628. Everything runs on one machine, so no real account is involved. It is simplified: a real token request also carries a `grant_type` and a `client_id`:

```python
"""Login server with the device flow. For a lab on one machine only."""
import json, secrets, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
codes = {}                                   # device_code -> state

class Handler(BaseHTTPRequestHandler):
    def answer(self, status, data):
        self.send_response(status); self.end_headers()
        self.wfile.write(json.dumps(data, indent=1).encode() + b"\n")

    def do_POST(self):
        length = int(self.headers["Content-Length"])
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
        if self.path == "/device_authorization":
            device = secrets.token_urlsafe(24)
            user = "".join(secrets.choice("BCDFGHJKLMNPQRSTVWXZ") for _ in range(8))
            codes[device] = {"user_code": user, "user": None, "end": time.time() + 900}
            self.answer(200, {"device_code": device, "user_code": user,
                              "verification_uri": "http://127.0.0.1:8628/device",
                              "expires_in": 900, "interval": 5})
        elif self.path == "/device":          # a user who is logged in types the code
            for state in codes.values():
                if state["user_code"] == form["user_code"]:
                    state["user"] = form["user"]
            self.answer(200, {"page": "Done. You can close this window."})
        elif self.path == "/token":           # whoever holds the device_code asks here
            state = codes.get(form["device_code"])
            if not state or time.time() > state["end"]:
                self.answer(400, {"error": "expired_token"})
            elif not state["user"]:
                self.answer(400, {"error": "authorization_pending"})
            else:
                self.answer(200, {"access_token": "token-for-" + state["user"]})

HTTPServer(("127.0.0.1", 8628), Handler).serve_forever()
```

The attacker's side starts and waits:

```text
$ curl -d client_id=mail http://127.0.0.1:8628/device_authorization
{ "device_code": "cJUvHBwP14XEkSQ7...", "user_code": "BLNZNSFV", "expires_in": 900, ... }

$ curl -d device_code=cJUvHBwP14XEkSQ7... http://127.0.0.1:8628/token
{ "error": "authorization_pending" }
```

Mira types the code on the login page. In the lab, one more command plays that part. Then the same request as before answers differently:

```text
$ curl -d user_code=BLNZNSFV -d user=mira http://127.0.0.1:8628/device
{ "page": "Done. You can close this window." }

$ curl -d device_code=cJUvHBwP14XEkSQ7... http://127.0.0.1:8628/token
{ "access_token": "token-for-mira" }
```

The token belongs to Mira, who typed the code. It goes to whoever holds the `device_code`, and the server never checks that the two are the same person. That is the whole attack. RFC 8628 describes it itself in section 5.4 under the name *remote phishing*, and recommends telling users clearly that they are giving access to a **device**.

### Why It Works So Well

- **The page is real,** so passkeys and address checks don't help. Even phishing-resistant MFA is simply used on the right domain, for the wrong purpose.
- **The code looks harmless.** The lure calls it a meeting code or a ticket number.
- **The short lifetime is no longer a protection.** A code is valid for about 15 minutes. Since 2026, kits create it only when the victim opens the page. Microsoft reports that one such service, EvilTokens, compromised more than 12,000 mailboxes in over 10,000 organizations.
- **The access grows.** With a suitable token, attackers registered a device of their own and got a longer-lived login from it.

### Prevention

**Block the flow.** Most companies need it for a few room displays or for a command line tool, if at all. In Microsoft Entra ID, a Conditional Access policy with the condition *Authentication flows* → *Device code flow* does it:

1. Check the sign-in logs first, filter by authentication protocol *Device code*, and find out who really uses it.
2. Start the policy in report-only mode.
3. Block it for everyone, with narrow exceptions for single accounts and locations.

Also limit who may register new devices.

---

## Consent Phishing

"Log in with ..." lets an application work with an account without knowing the password. The user agrees once on a consent page. The attacker registers an application with a trustworthy name and asks for permission:

![A mail leads to the real consent page of the provider. The victim accepts, the attacker's application gets a token and reads mail, and a new password changes nothing.](../Attachments/figures/consent-phishing.svg)

What to look at on such a page:

| Part | Question |
|------|----------|
| Name and logo | Say nothing. The attacker chose them |
| Publisher | Verified, or marked *unverified*? Even a verified one needs the next question |
| Permissions | Does a PDF viewer need to **read and send mail**? |
| `offline_access` ("maintain access") | The application may go on working when you aren't there |

### Prevention

- Users may only agree to applications from verified publishers, and only to harmless permissions. Everything else goes to an administrator as a request.
- Go through the list of permitted applications regularly and remove what nobody uses.
- Administrators don't accept applications in passing. **Consent for the whole organization** gives access to all mailboxes at once.

---

## Detection

| Signal | Where |
|--------|-------|
| Any login with *Device code* by someone who has never used it | Sign-in logs, authentication protocol |
| Device code login, then a new device registered within minutes | Audit log |
| Device code logins from a hosting provider | Sign-in logs. The address is the one that **collects** the token |
| New permission for an application with mail or file rights | Audit log, *Consent to application* |
| An application that few people use and that has many rights | List of enterprise applications |
| Many mails read through an interface (Microsoft Graph) | Mailbox audit log |

ATT&CK: **T1528** (Steal Application Access Token), **T1566.002** (Spearphishing Link), **T1550.001** (use of the token).

### If It Happened

**A new password isn't enough.** In this order:

1. Disable the account for the moment. Access tokens that were already issued can go on working for up to an hour.
2. Revoke all sessions and refresh tokens (`Revoke-MgUserSignInSession` in Microsoft Graph PowerShell).
3. Remove devices and MFA methods that were added since then.
4. Remove the application's permission and disable the application. Look for other users who agreed to it.
5. Check mail rules and sent mail, see [[Business Email Compromise]].

---

## Testing It

- Get written permission for the exact flow, because real tokens for real accounts are created.
- Use an application registered by the client or for the test, with the **smallest** permission, for example only the user's name.
- Throw tokens away immediately, or don't collect them. "The code was entered" is enough as proof.
- Measure how many people reported it, and whether the alarm for a device code login went off.

---

## Common Mistakes

- Relying on passkeys alone. They stop fake pages, not a real page used for the wrong purpose.
- Resetting the password and closing the ticket.
- Blocking the device flow only for normal users and not for administrators.
- Leaving consent open to everyone, because "it has always been like that".

---

## Related Notes

- [[Phishing Attacks]] — fake pages, proxies, QR codes
- [[Open Redirect]] — how OAuth tokens leak through a redirect
- [[Vishing and Help Desk Attacks]] — the call that dictates the code
- [[Business Email Compromise]] — what follows in the mailbox
- [[Session Management]] — tokens and their lifetime

---

## References

- [RFC 8628: OAuth 2.0 Device Authorization Grant](https://www.rfc-editor.org/rfc/rfc8628) — the flow, section 5.4 on remote phishing
- [Microsoft: Storm-2372 conducts device code phishing campaign](https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/)
- [Microsoft: Unmasking EvilTokens](https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/) — codes created at the click, numbers
- [Microsoft Learn: Authentication flows in Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-authentication-flows)
- [Microsoft Learn: Protect against consent phishing](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/protect-against-consent-phishing)
- [MITRE ATT&CK: T1528 Steal Application Access Token](https://attack.mitre.org/techniques/T1528/)
