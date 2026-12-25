---
title: "Kerberos Authentication Attacks in Active Directory"
created: 2026-03-11
updated: 2026-12-25
type: technique
tags: [active-directory, network, protocols, technique, windows]
---

## What is Kerberos?

Kerberos is a **network authentication protocol**.  
It was designed at MIT in the 1980s (Project Athena) and is now the **default authentication system in Windows Active Directory**.

Its purpose is simple:  
➡️ Allow a user or computer to prove their identity **securely** to a service over an insecure network, without sending passwords.

---

## 📌 Key Concepts

- **Trusted Third Party (KDC):**
    
    - All authentication goes through a central authority called the **Key Distribution Center (KDC)**.
        
    - In Windows, the KDC runs on **Domain Controllers**.
        
- **Tickets, not Passwords:**
    
    - Instead of sending your password or hash each time, you get a **ticket** from the KDC.
        
    - You present that ticket to services (like SMB, LDAP, MSSQL).
        
    - Services trust the ticket because it’s encrypted with a key that only the KDC and that service know.
        
- **Mutual Authentication:**
    
    - The service also proves itself back to you (so you know you’re not talking to an impostor).
        
---

## 📊 Kerberos Components

- **Client (User/Machine):** Wants to authenticate.
    
- **Service (Server):** What the client wants to access (SMB share, SQL DB, etc.).
    
- **KDC (on the DC):** Issues tickets.
    
    - **AS (Authentication Service):** Handles login.
        
    - **TGS (Ticket Granting Service):** Issues tickets for specific services.
        
- **krbtgt Account:** A special hidden account in AD whose password-derived key encrypts and signs TGTs.

## 1. 📡 Legitimate Kerberos Flow

**Actors:**

- **Client** (user workstation)
    
- **KDC (Key Distribution Center)** → runs on **Domain Controller**
    
    - **AS** (Authentication Service)
        
    - **TGS** (Ticket Granting Service)
        
- **Target Service** (e.g., SMB server, LDAP service, MSSQL)
    
**Port:** `88/tcp` and `88/udp` (Kerberos)

---

### 🧩 Step-by-Step

```text
# 🧩 Legitimate Kerberos Authentication Flow (Windows AD)

Actors:
- Client = Alice's machine
- KDC = Domain Controller (runs Kerberos AS + TGS)
- Target Service = Example: CIFS on fileserver01

Port: TCP/UDP 88 (Kerberos)

Step 1. Client → KDC (AS-REQ)
        "Hi, I’m Alice, I want to log in"
        Includes:
          - Alice's username
          - Realm (DOMAIN)
          - [If pre-auth enabled] Encrypted timestamp using Alice's password-derived key

        🧠 Pre-authentication: 
        Stops anyone from requesting crackable material for Alice without knowing her password.
        (An attacker who captures this AS-REQ on the wire can still try to crack the timestamp.)
        The KDC requires Alice to encrypt the current timestamp using her password-derived key.
        If the timestamp decrypts correctly, the user is real.

Step 2. KDC → Client (AS-REP)
        "Here’s your Ticket Granting Ticket (TGT)"
        Includes:
          - Session Key (for KDC ↔ Client communication)
          - TGT = {
              Client: Alice
              Session Key
              Validity period
              PAC (privilege info)
            } encrypted with KDC's krbtgt account key

        🔒 Only the KDC can decrypt the TGT — it uses the krbtgt account's key (AES, or the NT hash for RC4).
        🔑 The client can decrypt the session key because it was encrypted with Alice’s password-derived key.

Step 3. Client → KDC (TGS-REQ)
        "I have a TGT, now I want a ticket for CIFS/fileserver01"
        Includes:
          - TGT from Step 2
          - Authenticator = {
              Client name
              Timestamp
            } encrypted with TGT session key
          - SPN (Service Principal Name): cifs/fileserver01.DOMAIN

        🔐 Authenticator proves that the client knows the session key, and prevents replay.

Step 4. KDC → Client (TGS-REP)
        "Here’s your Service Ticket for CIFS/fileserver01"
        Includes:
          - Session Key2 (for Client ↔ Service)
          - Service Ticket = {
              Client name
              Session Key2
              Validity period
              PAC
            } encrypted with Service Account's key (e.g., fileserver01$)

        🧠 Only the service can decrypt the ticket — it’s encrypted with a key derived from the service account’s password.

Step 5. Client → Target Service (AP-REQ)
        "Here’s my Service Ticket + proof I’m alive"
        Includes:
          - Service Ticket (from Step 4)
          - Authenticator = {
              Client name
              Timestamp
            } encrypted with Session Key2

        🔐 This proves to the service that the client is fresh and not replayed.

Step 6. Target Service → Client (AP-REP, optional)
        "I’m real too — here’s your timestamp back"
        (Kerberos v4 returned timestamp + 1. Version 5 returns the client's own value.)
        - Only happens if mutual authentication is requested
        - Encrypted with Session Key2

Step 7. Target Service grants session.
        - The service uses the PAC inside the ticket to determine access control.
        - Alice now has a session as herself, authenticated via Kerberos.
```

---

### 🔍 What’s Inside

- **TGT (Ticket Granting Ticket)**
    
    - Encrypted with the **krbtgt account key** (only DC can decrypt).
        
    - Proves the client authenticated.
        
- **Service Ticket**
    
    - Encrypted with the **service account key** (e.g., CIFS/server01).
        
    - Only the target service can decrypt.
        
- **Authenticator**
    
    - Timestamp, session key — prevents replay.
        

---

## 2. ⚠️ Major Kerberos Attacks

![The steps of a Kerberos sign-in on the left and the attack that targets each one on the right](../../../Attachments/figures/kerberos-attack-points.svg)

---

### 1. 🟡 **Golden Ticket**

- Attacker steals the **krbtgt account's keys** (NT hash or AES) from a DC.
    
- Can forge their own TGTs for _any user_.
    
- Domain Controller will accept them because they decrypt correctly.
    
- Works until the krbtgt password is reset **twice**, because the account keeps its last two passwords.
    

**Flow:**

```text
Attacker → forges TGT with krbtgt hash
Attacker → uses forged TGT in TGS-REQ
KDC → issues Service Ticket (because TGT looks legit)
Attacker → authenticates anywhere as any user
```

![Golden ticket: a forged TGT is exchanged at the domain controller for a real service ticket.](../../../Attachments/figures/golden-ticket.svg)

---

### 2. 🟠 **Silver Ticket**

- Attacker steals the **hash of a service account** (like SQLSvc or machine account).
    
- Forges a Service Ticket directly (no KDC involved).
    

**Flow:**

```text
Attacker → forges Service Ticket with service account hash
Attacker → presents forged ticket to target service
Target Service → accepts (ticket decrypts correctly)
```

- Stealthier than Golden Ticket (no DC contact).

![Silver ticket: a forged service ticket goes straight to the server, with no request to the domain controller.](../../../Attachments/figures/silver-ticket.svg)


---

### 3. 🔵 **Kerberoasting**

- Attacker requests Service Tickets for SPNs (Service Principal Names).
    
- These tickets are encrypted with the **service account’s key**: the NT hash if the ticket is RC4, a PBKDF2-derived key if it is AES.
    
- Can be cracked offline to recover service account passwords.
    

**Flow:**

```text
Attacker → KDC: TGS-REQ for MSSQLSvc/server01
KDC → Attacker: TGS-REP (ticket encrypted with SQLSvc hash)
Attacker → cracks ticket offline with hashcat
           (-m 13100 RC4, -m 19600 AES128, -m 19700 AES256)
```

---

### 4. 🟣 **Overpass-the-Hash / Pass-the-Key**

- Attacker uses a **NT hash** (from LSASS) to request Kerberos TGTs directly.
    
- Instead of injecting into NTLM, they inject into Kerberos.
    

**Flow:**

```text
Attacker (with NT hash) → mimikatz sekurlsa::pth
mimikatz requests TGT using hash as key
KDC → issues TGT
Attacker → uses Kerberos normally (tickets, services)
```

---

### 5. 🔻 **Kerberos Downgrade (Kerberoast/NTLM fallback)**

- Attacker forces client/server to fall back to NTLM, which can then be captured or relayed.
    
- Or forces encryption downgrade (e.g., RC4 instead of AES).
    
- **2026 change:** Microsoft's Kerberos hardening (CVE-2026-20833) made AES the default for accounts with no `msDS-SupportedEncryptionTypes` value (April 14, 2026: `DefaultDomainSupportedEncTypes` defaults to `0x18`) and dropped the `RC4DefaultDisablementPhase` rollback in July 2026. On an updated DC you get an RC4 ticket only if the account, or an explicit `DefaultDomainSupportedEncTypes` value, still allows RC4. Expect AES tickets when Kerberoasting.
    
- **Finding what's left:** The KDC logs Event IDs 201 to 209 in the System log. Before enforcement, 201, 202, 206 and 207 warned about accounts still relying on RC4. Under enforcement, 203, 204, 208 and 209 are the errors, and 205 flags an insecure `DefaultDomainSupportedEncTypes`.
    

---

## 3. 📡 Kerberos in Wireshark

Filters:

- `kerberos` — all Kerberos traffic
    
- `kerberos.msg_type == 10` — AS-REQ only (11 AS-REP, 12 TGS-REQ, 13 TGS-REP)
    

You’ll see:

- **AS-REQ / AS-REP** → login step
    
- **TGS-REQ / TGS-REP** → service request
    
- **AP-REQ / AP-REP** → actual service authentication
    

Fields to notice:

- `kerberos.CNameString` (client username)
    
- `kerberos.SNameString` (target service)
    
- `kerberos.etype` (encryption type: 23 = RC4, 17 = AES128, 18 = AES256)
    
- `cipher` (the encrypted ticket)

---

## 4. 🛡️ Defense

- **Service accounts** — use gMSAs, whose random passwords make Kerberoasting pointless. See [[Managed Service Accounts]]
- **Encryption** — remove RC4 from `msDS-SupportedEncryptionTypes` wherever an account still has it
- **Preauthentication** — clear "Do not require Kerberos preauthentication" on every account
- **krbtgt** — rotate its password on a schedule, and reset it twice after a compromise

---

## Related Notes

- [[Kerberos Authentication Flow]]
- [[AD Authentication Foundation]]
- [[Credential Extraction & Abuse]]
- [[Managed Service Accounts]]
- [[Hashcat]]
- [[Windows Event IDs & Attack Patterns]] — events 4768, 4769 and 4771

## References

- [RFC 4120: The Kerberos Network Authentication Service (V5)](https://www.rfc-editor.org/rfc/rfc4120)
- [Microsoft: KDC usage of RC4 for service tickets (CVE-2026-20833)](https://support.microsoft.com/en-us/kb/5073381)
- [Microsoft: Active Directory accounts (KRBTGT)](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn745899%28v=ws.11%29)
