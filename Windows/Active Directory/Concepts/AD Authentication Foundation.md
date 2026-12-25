---
title: "AD Authentication Foundation"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [active-directory, concept, linux, network, protocols, windows]
---

Windows networks rely on **authentication protocols** (to prove _who you are_) and **directory services** (to check _what you can access_). These work together under **Active Directory (AD)**.

```text
Authentication & Identity
├── NTLM      challenge–response, carried inside SMB, RPC, HTTP or LDAP
├── Kerberos  ticket-based, 88/tcp and 88/udp
└── LDAP      directory queries, 389 and 636
```

---

## 🔹 NTLM (NT LAN Manager)

**Type:** Challenge–Response protocol  
**Ports Used:** Runs inside other protocols (SMB on 445/tcp, RPC, HTTP, LDAP), not standalone  
**Default:** Fallback when Kerberos can't be used, for example when you connect to an **IP address** instead of a hostname

![Opening a share by name uses Kerberos because an SPN exists for the name, opening it by IP address falls back to NTLM](../../../Attachments/figures/kerberos-or-ntlm.svg)

### 🧩 How It Works

1. **Negotiate** – Client and server agree to use NTLM.
    
    - Example: SMB packet with `Negotiate Protocol Request`.
        
2. **Challenge** – Server sends a random 8-byte value (`NTLM_CHALLENGE`).
    
3. **Authenticate** – Client computes a response from the challenge and the user’s password hash, and sends it back.
    
4. **Validation** – Server checks with the Domain Controller (if joined).
    

### 📡 Packet Example (SMB session setup)

- Server sends `NTLM_CHALLENGE` (contains nonce).
    
- Client responds with `NTLM_AUTHENTICATE` (contains username, domain, response).
    

> In Wireshark: Filter `ntlmssp` → you’ll see fields like `NTLMv2 Response` and `Target Info`.

### ⚠️ Security Issues

- Password is never sent, but the **hash is enough** to replay → **Pass-the-Hash** attack.
    
- No mutual authentication → vulnerable to MITM (e.g., `responder.py` attacks).
    
- The challenge–response can be **relayed** to another service (LDAP, AD CS web enrollment) unless signing or Extended Protection stops it. See [[NTLM Relay and Coercion]].
    
- Still present for backward compatibility, but on its way out: Windows 11 24H2 and Server 2025 no longer have NTLMv1, and NTLMv2 is deprecated.

---

## 🔹 Kerberos

**Type:** Ticket-based protocol (shared secret + symmetric crypto)  
**Port:** `88/tcp` and `88/udp`  
**Default in AD:** Yes (preferred over NTLM since Windows 2000)  
**Authority:** Domain Controller runs the **KDC (Key Distribution Center)**

### 🧩 Flow

1. **AS-REQ / AS-REP**
    
    - Client requests a **TGT (Ticket Granting Ticket)** from KDC.
        
    - The client proves its identity with a timestamp encrypted with the user’s long-term key (derived from password). The TGT itself is encrypted with the `krbtgt` key.
        
2. **TGS-REQ / TGS-REP**
    
    - Client uses TGT to request a **Service Ticket** for a specific service (e.g., CIFS, LDAP).
        
3. **AP-REQ / AP-REP**
    
    - Client presents Service Ticket to the server.
        
    - Optional: Server returns AP-REP for mutual authentication.
        

### 📡 Packet Example

- Filter `kerberos` in Wireshark.
    
- You’ll see `AS-REQ` containing client principal name (username) and realm (domain).
    
- `TGS-REP` will show an encrypted blob = the service ticket.
    

### ⚠️ Security Notes

- **Golden Ticket** – forged TGT with `krbtgt` hash = impersonate anyone.
    
- **Silver Ticket** – forged service ticket = access one service directly.
    
- Tickets cached locally (`klist` in Windows).
    

### ✅ Benefits

- Strong cryptography, replay protection (timestamps).
    
- Mutual authentication (prevents MITM).
    
- Scales better than NTLM in large environments.
    

---

## 🔹 LDAP (Lightweight Directory Access Protocol)

**Purpose:** Querying and modifying directory services (like AD DS).  
**Ports:**

- `389/tcp` → LDAP (cleartext unless signed/sealed or upgraded with StartTLS)
    
- `636/tcp` → LDAPS (over SSL/TLS)
    
- `3268/tcp` → Global Catalog queries (across domains), `3269/tcp` over TLS
    

### 🧩 Common Use Cases

- Login lookups (`bind` operation with username+password).
    
- Checking group membership.
    
- Applications binding to AD to authenticate users.
    
- Directory browsing. (Replication between DCs is a separate RPC protocol, MS-DRSR, which [[Windows AD Privilege Escalation|DCSync]] abuses.)
    

### 📡 Packet Example

- Filter `ldap` in Wireshark.
    
- Example:
    
    - `bindRequest` → client authenticates (can be simple cleartext, or SASL/NTLM, or Kerberos).
        
    - `searchRequest` → query for `(&(objectClass=user)(sAMAccountName=jdoe))`.
        
    - `searchResEntry` → returns user attributes (cn, mail, memberOf, etc.).
        

### ⚠️ Security Notes

- If only LDAP/389 is used → passwords are transmitted in **cleartext** during simple binds.
    
- **Anonymous access** is limited by default to the rootDSE (naming contexts and similar). If an admin has opened it further, it can leak directory info.
    
- Enforce **LDAPS** or **StartTLS** for simple binds. Signing doesn't protect them.
    
- **LDAP signing** is required by default in new Windows Server 2025 deployments. On older DCs, Event ID 2889 shows which clients still bind unsigned.
    

---

## 📊 Comparison Table

|Protocol|Function|Default AD Role|Risks / Abuse|
|---|---|---|---|
|**NTLM**|Challenge–response auth|Legacy / fallback|Pass-the-Hash, MITM (responder)|
|**Kerberos**|Ticket-based authentication|Default domain auth|Golden/Silver Ticket, ticket theft|
|**LDAP**|Directory queries & binds|AD queries (389/636)|Cleartext binds, anonymous queries|

---

## 🔍 Tips

- **Wireshark filters**:
    
    - `ntlmssp` → see NTLM challenge/response.
        
    - `kerberos` → see AS/TGS exchanges.
        
    - `ldap` → see queries and results.
        
- Demonstrate fallback:
    
    - Open a share by IP address (`\\10.0.0.5\share`) → watch NTLM take over in SMB authentication. Use the hostname and Kerberos comes back.
        
    - Use `ldapsearch` on Linux or `ldp.exe` on Windows to show directory queries.

---

## Related Notes

- [[NTLM (NT LAN Manager)]]
- [[Kerberos Authentication Flow]]
- [[LDAP]]
- [[Kerberos Authentication Attacks in Active Directory]]
- [[Credential Extraction & Abuse]]

## References

- [Microsoft MS-NLMP: CHALLENGE_MESSAGE](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/801a4681-8809-4be9-ab0d-61dcfe762786)
- [Microsoft: Configuring Kerberos for IP addresses](https://learn.microsoft.com/en-us/windows-server/security/kerberos/configuring-kerberos-over-ip)
- [Microsoft: LDAP signing for Active Directory](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing)
- [MSRC: Mitigating NTLM relay attacks by default](https://www.microsoft.com/en-us/msrc/blog/2024/12/mitigating-ntlm-relay-attacks-by-default)
