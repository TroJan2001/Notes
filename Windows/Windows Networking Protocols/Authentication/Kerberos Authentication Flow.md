---
title: "Kerberos Authentication Flow"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [active-directory, concept, network, protocols, windows]
---

**Kerberos** is the ticket-based protocol that Active Directory uses by default. The client proves its identity once to the domain controller, receives a ticket, and uses that ticket to obtain further tickets for each service. Passwords and hashes are never sent to the service. This note follows one logon, from Anna's sign-in to her access to a file share.

| Acronym | Stands for | Purpose |
| --- | --- | --- |
| **KDC** | Key Distribution Center | Runs on the domain controller and contains the AS and the TGS |
| **AS** | Authentication Service | Verifies the user at logon and issues the TGT |
| **TGT** | Ticket Granting Ticket | Proves the logon to the KDC when further tickets are requested |
| **TGS** | Ticket Granting Service | Issues a **service ticket** in exchange for a TGT |
| **AP** | Application (client/server) exchange | The client presents the service ticket to the service |
| **SPN** | Service Principal Name | Identifies the requested service, such as `cifs/fs01` |
| **PAC** | Privilege Attribute Certificate | Data in the ticket with the SID and group memberships of the user |
| **REQ/REP** | Request/Reply | The two messages of each exchange |

![The six Kerberos messages between a client, the domain controller and a file server, with the key that protects each ticket](../../../Attachments/figures/kerberos-ticket-exchange.svg)

| Data | Encrypted with | Can be read by |
| --- | --- | --- |
| Pre-authentication timestamp | Anna's long-term key | KDC |
| TGT | Key of the `krbtgt` account | KDC |
| Service ticket | Long-term key of the service account | The service |
| Session key `K_s` (in the AS-REP) | Anna's long-term key | Anna. A second copy is in the TGT |
| Session key `K_s2` (in the TGS-REP) | `K_s` | Anna. A second copy is in the service ticket |

### Step 1: Logon Request (AS-REQ)

**Anna → KDC (UDP/88 or TCP/88)**

```text
AS-REQ:
  cname: anna
  realm: DOMAIN.LOCAL
  pre-auth data:
    encrypted_timestamp = Enc(Timestamp, key=Anna's long-term key)
```

The long-term key depends on the encryption type:

| Encryption type | Key derived from |
| --- | --- |
| **AES-128 / AES-256** (normal today) | Password, salted with the realm and user name |
| **RC4-HMAC** (legacy) | `MD4(UTF-16LE(password))`, which is the NT hash |

With RC4 the Kerberos key *is* the NT hash, which is what makes **overpass-the-hash** possible.

The encrypted timestamp is the pre-authentication data. It proves that Anna knows the password before the KDC issues any ticket. Pre-authentication is enabled by default. For an account without it, anyone can request an AS-REP and attack it offline (**AS-REP roasting**).

---

### Step 2: TGT Response (AS-REP)

**KDC → Anna**

```text
AS-REP:
  Encrypted part (with Anna's long-term key):
    session_key = K_s
    tgt_lifetime = 10h
  Ticket Granting Ticket (TGT):
    {
      client: anna
      session_key = K_s
      validity: 10h
      PAC: SID, groups
    } encrypted with the krbtgt key
```

Anna can't decrypt the TGT, because it is encrypted with the krbtgt key. She can decrypt the other part, which gives her K_s, the session key for the next exchange with the KDC.

Windows keeps the TGT and the session key in memory, in the ticket cache managed by [[lsass.exe]].

---

### Step 3: Service Ticket Request (TGS-REQ)

**Anna → KDC**

```text
TGS-REQ:
  tgt = (TGT from step 2)
  authenticator = {
    cname: anna
    timestamp: now
  } encrypted with session_key = K_s
  service: cifs/fs01.domain.local
```

Anna presents the TGT and names the service by its SPN. The authenticator proves that she holds K_s, and its timestamp limits replay.

---

### Step 4: Service Ticket Response (TGS-REP)

**KDC → Anna**

```text
TGS-REP:
  Encrypted part (with K_s):
    session_key_2 = K_s2
    ticket_lifetime = 10h
  Service Ticket:
    {
      client: anna
      session_key_2 = K_s2
      validity: 10h
      PAC: SID, groups
    } encrypted with the key of the service account (here fs01$)
```

Anna now has a **service ticket**, which only fs01 can decrypt, and the **session key K_s2**, which she shares with fs01.

---

### Step 5: Service Access (AP-REQ)

**Anna → fs01** (TCP/445, inside SMB)

```text
AP-REQ:
  ticket = service ticket from step 4
  authenticator = {
    cname: anna
    timestamp: now
  } encrypted with K_s2
```

**The ticket opens with the file server's own key.** Inside is K_s2, which the server uses to decrypt the authenticator and check its timestamp. A valid authenticator proves that the sender holds K_s2 and didn't only copy the ticket.

---

### Step 6: Server Authentication (AP-REP, Optional)

**fs01 → Anna**

```text
AP-REP:
  {timestamp from Anna's authenticator} encrypted with K_s2
```

This message is sent only when the client requests mutual authentication. A server that couldn't decrypt the ticket doesn't have K_s2 and can't produce the reply. The "timestamp + 1" reply described in older material is Kerberos v4. Version 5 (RFC 4120) returns the client's timestamp unchanged.

---

### Step 7: Authorization

fs01 reads the PAC from the service ticket, with Anna's SID and group memberships, and builds an [[Windows Tokens|access token]] from it. Access to the share and its files is then checked against that token. Kerberos provides the authentication, and the permissions on the resource decide the authorization.

---

## RC4 Deprecation

Service tickets encrypted with RC4 are the fastest to crack in a **Kerberoasting** attack. Microsoft changed the domain controller default in 2026, under **CVE-2026-20833**:

| Update | Change |
| --- | --- |
| **January 13, 2026** | DCs start to log what still depends on RC4 (source Kdcsvc): 201, 202, 206 and 207 for tickets, 205 for a DC whose own default still allows it |
| **April 14, 2026** | When an account has no explicit encryption setting, the KDC assumes AES only. Can be rolled back |
| **July 2026** | The rollback setting is removed |

Accounts explicitly configured for RC4 still get RC4 tickets, so look for them in `msDS-SupportedEncryptionTypes`.

## Related Notes

- [[Kerberos Authentication Attacks in Active Directory]]
- [[AD Authentication Foundation]]
- [[NTLM (NT LAN Manager)]]

## References

- [RFC 4120: The Kerberos Network Authentication Service (V5)](https://www.rfc-editor.org/rfc/rfc4120.txt)
- [Microsoft Support: Kerberos KDC usage of RC4 and CVE-2026-20833 (KB5073381)](https://support.microsoft.com/en-us/kb/5073381)
