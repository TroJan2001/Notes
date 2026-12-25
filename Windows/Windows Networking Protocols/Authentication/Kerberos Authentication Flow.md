---
title: "Kerberos Authentication Flow"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [active-directory, concept, network, protocols, windows]
---

**Kerberos** is the ticket-based protocol Active Directory uses by default. The client proves its identity once to the domain controller, gets a ticket, and uses that ticket to obtain further tickets for each service. Passwords and hashes never go to the service. This note follows one logon, from Alice’s sign-in to a file share.

| Acronym     | Stands For                      | Purpose                                               |
| ----------- | ------------------------------- | ----------------------------------------------------- |
| **AS**      | Authentication Service          | Logs you in to the domain and gives you a TGT         |
| **TGT**     | Ticket Granting Ticket          | Proves you logged in — used to get more tickets       |
| **TGS**     | Ticket Granting Service         | Gives you a **Service Ticket** when you present a TGT |
| **SPN**     | Service Principal Name          | The service you want (like `cifs/server01`)           |
| **PAC**     | Privilege Attribute Certificate | Contains your SID, groups, etc. — like your badge     |
| **AP**      | Client/Server (AP) exchange     | The step where you present the ticket to the service  |
| **KDC**     | Key Distribution Center         | Lives on the Domain Controller — runs both AS + TGS   |
| **REQ/REP** | Request/Reply                   | Message types (just like SYN/ACK in TCP)              |

![The six Kerberos messages between a client, the domain controller and a file server, with the key that protects each ticket](../../../Attachments/figures/kerberos-ticket-exchange.svg)

### ✅ Step 1: AS-REQ — Alice logs into the domain

🧑 **Alice → KDC (UDP/88 or TCP/88)**

```text
AS-REQ:
  cname: alice
  realm: DOMAIN.LOCAL
  pre-auth data:
    encrypted_timestamp = Enc(Timestamp, key=Alice's long-term key)
```

The long-term key depends on the encryption type:

| Encryption type | Key derived from |
| --- | --- |
| **AES-128 / AES-256** (normal today) | Password, salted with the realm and user name |
| **RC4-HMAC** (legacy) | `MD4(UTF-16LE(password))`, which is the NT hash |

With RC4 the Kerberos key *is* the NT hash, which is what makes **overpass-the-hash** possible.

🧠 This says:

> "Hey KDC, I’m Alice. Here’s an encrypted timestamp proving I know my password."

✅ Pre-authentication is enabled → so Alice has to prove knowledge of her password-derived key before getting any ticket.

---

### ✅ Step 2: AS-REP — KDC responds with TGT

🖥️ **KDC → Alice**

```text
AS-REP:
  Encrypted part (with Alice’s password key):
    session_key = K_s
    tgt_lifetime = 10h
  Ticket Granting Ticket (TGT):
    {
      client: alice
      session_key = K_s
      validity: 10h
      PAC: SID, groups, privileges
    } encrypted with krbtgt hash
```

🧠 TGT is opaque to Alice — she can’t decrypt it, because it is encrypted with the krbtgt key. It’s just proof of who she is, issued by the DC.  
K_s is the shared secret for talking to the KDC in the next step.

✅ Alice stores the TGT and session key in memory (LSASS/kerberos cache).

---

### ✅ Step 3: TGS-REQ — Alice wants access to a service

🧑 **Alice → KDC**

```text
TGS-REQ:
  tgt = (TGT from before)
  authenticator = {
    cname: alice
    timestamp: now
  } encrypted with session_key = K_s
  service: cifs/fileserver01.domain.local
```

🧠 This says:

> "Hey KDC, I have this valid TGT. Can I get a ticket to access \fileserver01?"

The Authenticator ensures freshness and confirms Alice knows the session key (K_s).

---

### ✅ Step 4: TGS-REP — KDC issues service ticket

🖥️ **KDC → Alice**

```text
TGS-REP:
  Encrypted part (with K_s):
    session_key_2 = K_s2
    ticket_lifetime = 10h
  Service Ticket:
    {
      client: alice
      session_key_2 = K_s2
      validity: 10h
      PAC: SID, groups
    } encrypted with service account hash (e.g., fileserver01$)

```

✅ Alice now has:

- A **Service Ticket** encrypted for the file server
    
- A **Session Key (K_s2)** to talk to it
    

---

### ✅ Step 5: AP-REQ — Alice connects to the file server

🧑 **Alice → fileserver01** (TCP/445, inside SMB or RPC)

```text
AP-REQ:
  ticket = {alice, K_s2, PAC}_enc_with_fileserver_key
  authenticator = {
    cname: alice
    timestamp: now
  } encrypted with K_s2
```

🧠 This says:

> "Here’s my service ticket. I’m Alice, and I just encrypted this with the session key inside the ticket — prove it."

📁 **The file server decrypts the ticket using its own password hash**, and checks the authenticator timestamp.

---

### ✅ Step 6: AP-REP (optional) — File server proves it’s legit

📁 **fileserver01 → Alice**
```text
AP-REP:
  {Alice's timestamp} encrypted with K_s2
```

🧠 This says:

> "You’re talking to the real file server — here's your own timestamp back as proof."

Only someone holding K_s2 could encrypt it. The “timestamp + 1” reply described in older material is Kerberos v4. Version 5 (RFC 4120) returns the client’s timestamp unchanged.

---

### ✅ Step 7: Access granted

📁 File server reads Alice’s PAC (Privilege Attribute Certificate) → sees:

- User SID
    
- Group memberships (Domain Users, Domain Admins, etc.)
    
Alice gets a **security token** locally on the server and now has access to the share.

✅ Authentication is complete — authorization happens using the PAC.

---

## RC4 Is Being Switched Off

Service tickets encrypted with RC4 are the easy case for **Kerberoasting**. Microsoft changed the domain controller default in 2026, under **CVE-2026-20833**:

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
