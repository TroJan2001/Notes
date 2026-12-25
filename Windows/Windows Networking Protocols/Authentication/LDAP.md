---
title: "LDAP"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [active-directory, concept, linux, network, protocols, windows]
---

# 🧾 What is LDAP?

**LDAP = Lightweight Directory Access Protocol**

It’s a protocol for **reading and writing directory data** — like usernames, groups, OUs, group policies, etc.

Active Directory (AD) is Microsoft's implementation of a **directory service**, and it speaks LDAP.

---

## ✅ Where is LDAP Used?

- Logging in to domain
    
- Resolving usernames / SIDs
    
- Looking up group membership
    
- GPO application
    
- Service discovery (SPNs, DCs)
    
- Tools like:
    
    - `ldapsearch`, `ADExplorer`, `BloodHound`
        
    - Custom apps using AD for user auth
        

**Not LDAP:** `net user /domain` goes to the DC over SMB (TCP 445) and the `samr` named pipe, so look for it in SAMR logs (event 4661, 5145), not in LDAP ones.
        

---

# 🔌 Protocol Basics

| Variant                   | Port        | Secure?  | Notes                            |
| ------------------------- | ----------- | -------- | -------------------------------- |
| **LDAP**                  | 389         | ❌ No     | Often upgraded to TLS (STARTTLS) |
| **LDAPS**                 | 636         | ✅ Yes    | LDAP over SSL/TLS                |
| **Global Catalog (LDAP)** | 3268 / 3269 | Optional | Used for cross-domain lookups    |

---

# 🔐 Authentication Over LDAP

LDAP supports multiple **auth methods**:

|Type|Used By|Notes|
|---|---|---|
|**Simple Bind**|Scripts, legacy apps|Sends username & password (cleartext if not over TLS)|
|**NTLM Bind**|Windows|Uses NTLM negotiation inside LDAP|
|**Kerberos Bind**|Windows|Uses SASL with Kerberos|
|**Anonymous**|Rare|Only if server allows it|

---

## ⚠️ Attacks Involving LDAP

### 1. 🕵️ Anonymous or Weak Bind

- Misconfigured servers may allow anonymous access.
    
- Can be abused to enumerate users, groups, SPNs.
    

### 2. 🔁 NTLM Relay to LDAP

- Classic use of `ntlmrelayx`:
    
    - Victim authenticates (NTLM)
        
    - Attacker relays to LDAP
        
    - Attacker sends malicious LDAP operations (add user to group, dump users)

- **The victim has to come over HTTP or WebDAV.** An SMB client asks for signing inside NTLM, and the DC then insists on signed LDAP messages, which the attacker can't produce. See [[NTLM Relay and Coercion]].


### 3. 🧨 LDAP Injection

- Custom web apps using LDAP backends may be vulnerable to injection:
    

```text
Code:    (&(uid=INPUT)(objectClass=person))
Input:   *
Result:  (&(uid=*)(objectClass=person))   → matches every user
```

- Fix: escape `* ( ) \ NUL` with the library’s LDAP filter encoder, and reject empty passwords before binding, since an empty password can produce an unauthenticated bind.

### 4. 🎣 Credential Harvesting via Misused LDAP Tools

- Fake LDAP server tricks clients into authenticating
    
- Attacker captures hashes (NTLM) or Kerberos tickets
    

---

# 🔍 Common LDAP Queries

```bash
# With ldapsearch (Linux):
ldapsearch -x -H ldap://dc01.domain.local -b "dc=domain,dc=local" "(objectClass=person)"

# With PowerShell:
Get-ADUser -Filter * -Properties *
```

Query Filters use a functional syntax:

`(&(objectClass=user)(memberOf=CN=Domain Admins,CN=Users,DC=domain,DC=local))`

---

# 🧰 Real Examples

- Dump all users:
    
    `(&(objectClass=user)(sAMAccountName=*))`
    
- Find all domain admins:
    
    `(&(objectClass=user)(memberOf=CN=Domain Admins,CN=Users,...))`
    
- Find SPNs (for kerberoasting):
    
    `(&(objectClass=user)(servicePrincipalName=*))`
    

---

# 🔐 Defense Tips

- Force LDAPS (disable plain LDAP if possible)
    
- Enforce LDAP signing (`Domain Controller: LDAP Server Signing Requirements`). New AD deployments on **Server 2025** require it by default. On Server 2022 and earlier it is optional, and an upgrade keeps a policy that was already set
    
- Enforce **LDAP channel binding** too (`LdapEnforceChannelBinding` = 2, *Always*). Signing covers plain LDAP, and channel binding is what stops an NTLM relay to LDAPS. The default is *Never* up to Server 2022, and *When supported* for new Server 2025 deployments

![Channel binding: the token belongs to the TLS session between victim and attacker, so the domain controller rejects it on another session](../../../Attachments/figures/ldap-channel-binding.svg)

- Use **Kerberos authentication** over LDAP
    
- Disable anonymous binds
    
- Monitor for unusual LDAP queries (e.g., bulk enumeration)
    
- Watch the **Directory Service** log for unsigned and cleartext binds: event **2886** (the DC allows them), **2887** (how many it allowed in 24 hours), **2888** (how many it rejected), **2889** (which client, once `16 LDAP Interface Events` is set to 2)

---

## Related Notes

- [[Kerberos Authentication Flow]]
- [[NTLM (NT LAN Manager)]]
- [[NTLM Relay and Coercion]]
- [[Enumeration & Reconnaissance]]

## References

- [Microsoft Learn: LDAP signing for AD DS](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing)
- [Microsoft Learn: LDAP channel binding for AD DS](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding)
- [OWASP: LDAP Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html)
- [JPCERT/CC: Tool Analysis Result Sheet, net user](https://jpcertcc.github.io/ToolAnalysisResultSheet/details/net-user.htm)
