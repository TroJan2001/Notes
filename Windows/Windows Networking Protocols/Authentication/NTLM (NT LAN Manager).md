---
title: "NTLM (NT LAN Manager)"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [active-directory, concept, network, protocols, windows]
---

NTLM is Microsoft’s **challenge–response authentication protocol**. Windows used it before it adopted Kerberos, and still includes it for **backward compatibility**.

It does **not use tickets** (like Kerberos) but instead relies on proving knowledge of a password hash.

---

# 📅 Current Status

| Version | Status |
| --- | --- |
| **LANMAN, NTLMv1, NTLMv2** | Microsoft declared all three deprecated in June 2024. NTLMv2 is still there and still used |
| **NTLMv1** | Gone from Windows 11 24H2 and Server 2025 |
| **NTLMv1-derived credentials** (MS-CHAPv2 single sign-on for Wi-Fi, Ethernet and VPN) | Blocked on those versions since the October 13, 2026 update, unless Credential Guard is on, where the change has no effect. Controlled by `BlockNtlmv1SSO` under `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0` (0 = audit, 1 = enforce) |
| **All network NTLM** | Microsoft plans to turn it off by default in a future Windows release, with policy to turn it back on. No date set |

NTLM is still required in workgroups and for local account logons. Microsoft’s planned replacement for local accounts is a **Local KDC**, so that they can use Kerberos too.

---

# 🔐 Legitimate NTLM Authentication Flow

**Actors:**

- **Client** (the user’s workstation or application)
    
- **Server** (the resource: SMB file server, HTTP server, SQL server, etc.)
    
- **Domain Controller (DC)** (if domain-joined; otherwise the server validates locally)
    

**Ports / Transport:**

- SMB (445/tcp or 139/tcp)
    
- RPC (135/tcp + dynamic)
    
- HTTP (80/443, WebDAV/WinRM)
    
- LDAP (389/636)
    
- Other apps (MSSQL, mail protocols, etc.)
    

NTLM is carried **inside these protocols** using the `NTLMSSP` (NTLM Security Support Provider).

---

## 🧩 Detailed Flow (NTLMv2)

![NTLM: negotiate, challenge, authenticate, and the check of the response by the domain controller](../../../Attachments/figures/ntlm-challenge-response.svg)

### 1. **Negotiate Message (from Client → Server)**

- The client starts by sending a message saying:
    
    - “I support NTLM”
        
    - Lists capabilities (e.g., NTLMv1/NTLMv2, session security options).
        

📡 Example inside SMB2 `Session Setup Request`:

`NTLMSSP_NEGOTIATE   Flags: NTLMv2, 128-bit encryption, signing`

---
### 2. **Challenge Message (from Server → Client)**

- Server responds with:
    
    - A **random 8-byte nonce** (the “challenge”)
        
    - Target information (domain name, [[NetBIOS]] name, etc.)
        

📡 Example inside SMB2 `Session Setup Response`:

`NTLMSSP_CHALLENGE   ServerChallenge: 0x9c41e07b5d2a38f6   TargetInfo: DOMAIN\SERVER`

---

### 3. **Authenticate Message (from Client → Server)**

- The client now proves it knows the user’s password hash.
    
- Steps:
    
    1. Compute **NT Hash** = `MD4(UTF-16-LE(password))`.
        
    2. Derive **NTLMv2 hash** = `HMAC-MD5(NT Hash, UPPERCASE(Username) + Domain)`. Only the username is uppercased.
        
    3. Compute the **NTLMv2 Response** = `HMAC-MD5(NTLMv2 hash, ServerChallenge + ClientData)`, where `ClientData` holds the timestamp, the client nonce and TargetInfo. The client data is sent in clear next to the HMAC.
        
    4. Send:
        
        - Username
            
        - Domain name
            
        - NTLMv2 Response blob
            

📡 Example inside SMB2 `Session Setup Request`:

`NTLMSSP_AUTHENTICATE   User: Alice   Domain: ACME   NTLMv2 Response: <16-byte HMAC + client data>`

---

### 4. **Validation (Server → DC)**

- The server itself usually doesn’t know the user’s password.
    
- So it **forwards the username + challenge + response** to the **Domain Controller** (via Netlogon RPC).
    
- The DC:
    
    1. Looks up the stored hash for the user in AD.
        
    2. Recomputes the expected response using the same math.
        
    3. If they match → authentication succeeds.
        

📡 RPC call: `NetrLogonSamLogonEx` with NTLM challenge/response.

---

### 5. **Result**

- DC returns success/failure.
    
- Server tells the client “Access granted” or “Access denied.”
    
- If granted, the client gets a session token (access token) tied to that identity.
    

---

## 📊 Summary (Message Flow)

```text
[Client] → [Server]       NTLM NEGOTIATE
[Server] → [Client]       NTLM CHALLENGE (nonce)
[Client] → [Server]       NTLM AUTHENTICATE (username + HMAC response)
[Server] → [DC]           Validate with stored hash (if domain joined)
[DC]     → [Server]       OK / Fail (if domain joined)
[Server] → [Client]       Access granted/denied
```

---

# ⚠️ NTLM Attack Flows (Detailed)

## 🔑 Attack 1: Pass-the-Hash (PtH)

Actors:

- **Attacker** (already compromised machine, has stolen NT Hash)
    
- **Target Server**
    
- **DC**
    

```text
Step 0. Attacker compromises workstation, dumps NT Hash of Alice.

Step 1. Attacker → Target Server: NTLM NEGOTIATE
         "I want to log in as Alice"

Step 2. Target Server → Attacker: NTLM CHALLENGE
         "Here’s my random nonce"

Step 3. Attacker (forges response with stolen NT Hash):
         Key      = HMAC-MD5(Alice_NT_Hash, "ALICE" + Domain)
         Response = HMAC-MD5(Key, ServerNonce + ClientData)

Step 4. Attacker → Target Server: NTLM AUTHENTICATE
         "Alice + forged response"

Step 5. Target Server → DC: Validate
Step 6. DC → Target Server: OK
Step 7. Target Server → Attacker: Access granted (as Alice)
```

![From password to NT hash to NTLMv2 key to response: an attacker with the hash starts at the second step](../../../Attachments/figures/pass-the-hash-entry-point.svg)

👉 Why it works: the hash _is_ the password equivalent. The DC doesn’t know this is forged — it just recomputes with the stored hash and sees a match.

---

## 🔄 Attack 2: NTLM Relay

Actors:

- **Victim Client** (legitimate domain user)
    
- **Attacker/MITM** (Responder/ntlmrelayx)
    
- **Target Server** (e.g., LDAP, SMB)
    
- **DC**
    
---

![NTLM relay: the attacker carries the three messages between victim and target and keeps the session](../../../Attachments/figures/ntlm-relay-flow.svg)

### Why does the Victim Authenticate?

Because Windows services **automatically try to authenticate** when connecting to a resource that looks like a file share, printer, or HTTP site using “Integrated Windows Authentication (IWA).”

The attacker tricks the victim into connecting:

- **LLMNR/NBT-NS spoofing**: Victim looks for `\\fileserver\share`, attacker answers “that’s me.”
    
- **Malicious link/email**: Victim clicks `\\ATTACKER\share`.
    
- **Rogue HTTP site**: Victim browses to site that requests NTLM auth.
    

Windows will automatically send NTLM credentials without asking the user (single sign-on).

---

### Full Relay Flow

```text
Step 1. Victim Client → Attacker: NTLM NEGOTIATE
         (Victim thinks Attacker = FILESERVER)

Step 2. Attacker → Target Server: NTLM NEGOTIATE
         (Forwards Victim’s negotiate to real server)

Step 3. Target Server → Attacker: NTLM CHALLENGE
Step 4. Attacker → Victim Client: NTLM CHALLENGE
         (Forwards challenge to Victim)

Step 5. Victim Client → Attacker: NTLM AUTHENTICATE
         "Here is my username + HMAC(TargetNonce, NT Hash)"

Step 6. Attacker → Target Server: NTLM AUTHENTICATE
         (Forwards Victim’s authenticate)

Step 7. Target Server → DC: Validate Victim’s response
Step 8. DC → Target Server: OK
Step 9. Target Server → Attacker: Access granted (as Victim)
```

👉 The **victim never knows** this happened. They were tricked into authenticating because:

- Windows will happily send NTLM when connecting to file shares, HTTP sites, etc.
    
- The attacker “posed” as that service (via spoofing or redirection).

Which victims can be relayed to which targets, how to coerce a machine, and what stops it: [[NTLM Relay and Coercion]].

---

## 3. 🪪 **Token Impersonation / Theft**

**Goal:** Borrow the identity of someone who is logged on to the same host. You need neither their password nor their hash, only a token Windows already made for them.

This isn’t Pass-the-Ticket, which reuses Kerberos tickets. It isn’t specific to NTLM either: Windows creates the same kind of token whichever protocol checked the logon.

## 🔑 What is a Logon Token?

- When you log in (via NTLM or Kerberos), LSASS (Local Security Authority Subsystem Service) creates a **logon session**.
    
- Windows then builds an **access token** for it, a kernel object describing:
    
    - Your **user SID** (identity)
        
    - Your **group memberships**
        
    - Your **privileges** (SeDebugPrivilege, etc.)
        
- Every process you start gets a copy of that token → that’s how Windows knows “this program runs as Alice, member of Domain Admins.”
    

See [[Windows Tokens]] for token types and impersonation levels.

---

## ⚠️ Step-by-Step Flow

```text
[Host where Alice is logged on]
  Step 1. Attacker already has admin or SYSTEM on this host.

  Step 2. Finds a process running as Alice and opens its token
          (OpenProcessToken). Nothing is dumped from LSASS.

  Step 3. Duplicates the token (DuplicateTokenEx).

  Step 4. Uses the copy:
          - ImpersonateLoggedOnUser: the current thread acts as Alice
          - CreateProcessWithTokenW: starts a new process as Alice

[Target Server]
  Step 5. Attacker connects to a remote service as Alice.
          Windows authenticates with the credentials cached in
          Alice's logon session.
```

- **Tools:** mimikatz `token::elevate`, `incognito.exe`.
    
- **Dumping credentials is a different attack.** `sekurlsa::msv` and `sekurlsa::logonpasswords` read **hashes** from LSASS memory. Those feed Pass-the-Hash (Attack 1), not token theft.
    
- ATT&CK **T1134.001** (theft) and **T1134.002** (create process with token).
    

---

## 4. 💥 **Brute-Force / Cracking NTLM Hashes**

**Goal:** Recover the plaintext password from an NT hash or a captured response.

| What you have | Where it comes from | hashcat | Usable for Pass-the-Hash? |
| --- | --- | --- | --- |
| **NT hash** | SAM, NTDS.dit, LSASS memory | `-m 1000` | Yes |
| **NetNTLMv1** response | Captured on the network | `-m 5500` | No |
| **NetNTLMv2** response | Captured on the network (Responder) | `-m 5600` | No, crack it or relay it |

**Flow:**

1. Attacker obtains NTLM hash (same as PtH step 1).
    
2. Loads into cracking tool (`hashcat`, `john`).
    
3. Because NTLM = **unsalted MD4(password)**:
    
    - Pre-computed rainbow tables are effective.
        
    - GPU brute force is very fast (billions of guesses/sec).
        
4. Once cracked, attacker has the **cleartext password** → can authenticate via Kerberos, RDP, VPN, etc.
    

✅ Strong passwords resist, but weak/short ones fall quickly.

---

## 5. 📉 **NTLM Downgrade Attack**

**Goal:** Force system to use NTLM instead of Kerberos.

**Flow:**

1. Normally, domain clients prefer Kerberos (port 88).
    
2. Attacker blocks Kerberos traffic (e.g., drop/DoS to KDC).
    
3. Client retries using NTLM (fallback).
    
4. Attacker now applies **Relay** or **Pass-the-Hash**.
    

✅ Downgrade = enabler for other NTLM abuses.

---

## 6. ⏳ **NTLMv1 vs NTLMv2 Weakness**

- **NTLMv1**
    
    - Challenge response uses DES on only parts of the password hash.
        
    - A rogue server can always send the same challenge, `1122334455667788`. For that value all answers can be computed in advance, so a table lookup returns the **NT hash itself**, however strong the password is. Mandiant published such tables in January 2026 and puts the cost at half a day on a $600 machine. It fails if the client uses Extended Session Security (ESS), which mixes in its own random value.
        
- **NTLMv2**
    
    - Uses HMAC-MD5 with challenge + timestamp.
        
    - Stronger, but still vulnerable to **Relay**, unless the target requires signing or channel binding.
        

**Flow (NTLMv1 attack):**

1. Capture NTLMv1 handshake with `Responder`.
    
2. Either run a wordlist with `hashcat -m 5500` to find the password, or recover the NT hash with the rainbow tables and pass it. `hashcat -m 27000` checks a list of NT hashes against the capture.
    

---
## NTLM Transports

| Transport / Protocol               | Port(s)                 | How NTLM is Embedded                     |
| ---------------------------------- | ----------------------- | ---------------------------------------- |
| **SMB / CIFS**                     | 445/tcp, 139/tcp        | Inside Session Setup PDUs via NTLMSSP    |
| **RPC / MSRPC**                    | 135/tcp + dynamic ports | In RPC bind authentication context       |
| **HTTP (IWA/WebDAV/WinRM)**        | 80, 443, 5985, 5986     | In HTTP headers using NTLMSSP            |
| **LDAP / LDAPS**                   | 389, 636                | As a SASL bind mechanism                 |
| **SMTP / IMAP / POP3 / MSSQL**     | Varies                  | Protocol-independent NTLM authentication |
| **Cross-Protocol Relay Scenarios** | Various                 | NTLM blobs relayed across protocols      |

---
## 🛡️ Defenses Against NTLM Attacks

- **Disable NTLM where possible** (`Network security: Restrict NTLM`).
    
- **Refuse NTLMv1 everywhere:** set `Network security: LAN Manager authentication level` to *Send NTLMv2 response only*. Alert on changes to the value: an intruder with local admin rights can switch it back for a few minutes and then restore it.
    
- **Enforce Kerberos** for domain authentication.
    
- **Block relays at the target:** require SMB signing, LDAP signing, and channel binding (EPA) on LDAPS and HTTPS services such as AD CS web enrollment. See [[SMB Protocol]].
    
- **Local admin isolation** (use LAPS to randomize local admin passwords).
    
- **Credential Guard / LSASS Protection** to stop hash theft.
    
- Monitor **Event ID 4624** with Logon Type 3 and authentication package `NTLM`. The *Package Name* field shows `LM`, `NTLM V1` or `NTLM V2`.
    

---

## 📡 Example in Wireshark

1. `Negotiate Protocol Request` → client offers NTLM.
    
2. `NTLMSSP_CHALLENGE` → server sends nonce.
    
3. `NTLMSSP_AUTH` → client responds with username + hashed response.
    

Filter:

`ntlmssp`

You’ll see fields like:

- `NTLMv2 Response`
    
- `Target Info`
    
- `Username`

---

## Related Notes

- [[Windows Tokens]]
- [[Kerberos Authentication Flow]]
- [[SMB Protocol]]
- [[NTLM Relay and Coercion]]
- [[Name Resolution]]
- [[Credential Extraction & Abuse]]

## References

- [Microsoft Open Specifications: MS-NLMP, NTLM v2 Authentication](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/5e550938-91d4-459f-b67d-75d70009e3f3)
- [Microsoft Learn: Deprecated features for Windows client](https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features)
- [Microsoft Support: Manage NTLMv1 changes (KB5066470)](https://support.microsoft.com/en-us/help/5066470)
- [Google Cloud / Mandiant: Net-NTLMv1 deprecation and rainbow tables](https://cloud.google.com/blog/topics/threat-intelligence/net-ntlmv1-deprecation-rainbow-tables/)
- [MITRE ATT&CK: T1134.001 Token Impersonation/Theft](https://attack.mitre.org/techniques/T1134/001/)
