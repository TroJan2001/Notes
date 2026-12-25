---
title: "Credential Extraction & Abuse"
created: 2026-03-11
updated: 2026-12-24
type: technique
tags: [active-directory, exploitation, linux, network, protocols, technique, windows]
---

These are the techniques for getting credentials out of Windows and Active Directory, and for using them once you have them. **Whether you need administrative privileges depends on the technique:**

- **Local-only tools** (e.g., Mimikatz) require code execution on the machine with SYSTEM/SeDebugPrivilege.
    
- **Remote dumping** (e.g., secretsdump.py) requires local admin rights on the host, or replication rights in the domain for DCSync.
    
- **Kerberos abuses** (e.g., roasting, brute force) usually need only a low-privileged domain account. AS-REP roasting and username enumeration don't even need that.
    
- **Pass-the-Hash / Overpass** need a stolen NTLM hash, not the plaintext password.

---

## Mimikatz

**Flow:**

1. Run locally on the target with high privileges (SYSTEM, SeDebugPrivilege).
    
2. Attaches to the **LSASS** process and extracts:
    
    - Plaintext passwords (if present).
        
    - NTLM hashes.
        
    - Kerberos tickets (TGT/TGS).
        
3. Can also **inject tickets** back into memory (Pass-the-Ticket, Golden Ticket).
    

- **Requires:**
    
    - Local execution on target.
        
    - High privileges (Administrator/SYSTEM).
        

**Example Commands:**

```bash
mimikatz # privilege::debug
mimikatz # sekurlsa::logonpasswords
mimikatz # sekurlsa::tickets
```

**Transport Stack:**  
`Local only (no network)`

---

## secretsdump.py (Impacket)

**Flow:**

1. **Authenticate remotely** with domain admin or local admin credentials.
    
2. Supports multiple dump methods:
    
    - **DRSUAPI (DCSync)**: Abuses the Directory Replication Service — requests password hashes from the DC as if you were another Domain Controller. See [[Windows AD Privilege Escalation]] for a full DCSync breakdown.
        
    - **Registry (SAM + LSA secrets)**: Starts the Remote Registry service if needed, saves the SAM and SECURITY hives to `%SYSTEMROOT%\Temp` and reads them over SMB. This gives local account hashes, cached domain logons (DCC2) and LSA secrets such as service account passwords.
        
    - **VSS (`-use-vss`)**: On a DC, copies `NTDS.dit` from a volume shadow copy instead of using replication.
        
    - It does **not** read LSASS memory. For logged-on users' credentials, you need code on the host (Mimikatz).
        
3. Hashes can be cracked offline or reused in Pass-the-Hash.
    

- **Requires:**
    
    - `Replicating Directory Changes` + `Replicating Directory Changes All` for DRSUAPI (Domain Admins have them).
        
    - Local admin rights for the SAM and LSA dump.
        

**Example Commands:**

```bash
secretsdump.py domain/admin@dc01.domain.local                      # everything a DC gives
secretsdump.py -just-dc-user krbtgt domain/admin@dc01.domain.local # DCSync one account
secretsdump.py localadmin@10.0.0.5                                 # SAM + LSA secrets
secretsdump.py -sam SAM -system SYSTEM -security SECURITY LOCAL    # offline, from saved hives
```

**Transport Stack:**  
SAM/LSA: `MSRPC (winreg, svcctl) over SMB (445/tcp)`  
DCSync: `MSRPC (DRSUAPI) over TCP (135 + dynamic)`

---

## Rubeus (GhostPack)

**Flow:**

1. Executes Kerberos-related actions:
    
    - Request or renew TGTs.
        
    - Extract tickets from memory.
        
    - Perform overpass-the-hash (NTLM → Kerberos TGT).
        
    - Inject forged tickets (Pass-the-Ticket, Golden Ticket).
        
2. Can perform **Kerberoasting** and **AS-REP Roasting** directly.
    

- **Requires:**
    
    - Domain creds (low-privilege account sufficient for roasting).
        
    - No elevation to inject a ticket into your **own** logon session. Elevation is needed to dump other users' tickets or to inject into another session (`/luid`).
        

**Example Commands:**

```bash
Rubeus.exe kerberoast
Rubeus.exe asreproast
Rubeus.exe ptt /ticket:<base64_ticket>
Rubeus.exe asktgt /user:Administrator /rc4:<NTLM_hash>
```

### tgtdeleg Trick

```bash
Rubeus.exe tgtdeleg /nowrap
```

Gets a TGT of your own account, with its session key, from a process that isn't elevated. Windows doesn't return a TGT's session key to a non-elevated process, so a dumped TGT can't be used. Rubeus works around this by **faking a Kerberos delegation request**: it asks the GSS-API for a delegated context to `HOST/DC`, which builds an AP-REQ with a forwarded TGT inside the authenticator. Rubeus then takes the service ticket's session key from the local cache, decrypts the authenticator, and extracts the TGT. Used in the [[BadSuccessor Attack]] chain and other scenarios where you need a raw TGT on a machine you already control.

**Transport Stack:**  
`Kerberos (88/tcp & udp)`

---

## Kerbrute

**Flow:**

1. Connects to the **KDC** (port 88).
    
2. Sends **AS-REQs** with different usernames:
    
    - Valid usernames → KDC responds with pre-auth required.
        
    - Invalid usernames → KDC returns `PRINCIPAL UNKNOWN`.
        
    - `userenum` causes no login failures, so it doesn't lock accounts. Failed passwords in the spray and brute-force modes **do** count toward lockout (`--safe` stops at the first locked account).
        
3. Supports password spraying and brute forcing via AS-REQ.
    

- **Requires:**
    
    - No domain admin rights.
        
    - Works with just connectivity to KDC.
        

**Example Commands:**

```bash
kerbrute userenum --dc 10.0.0.1 -d domain.local users.txt
kerbrute passwordspray --dc 10.0.0.1 -d domain.local users.txt 'Harbor-Slate-27'   # one password, many users
kerbrute bruteuser --dc 10.0.0.1 -d domain.local passwords.txt alice           # many passwords, one user
```

**Transport Stack:**  
`Kerberos (88/tcp & udp)`

---

## Kerberoasting

**Flow:**

1. Authenticated domain user requests a **TGS** for a Service Principal Name (SPN).
    
2. KDC returns the TGS encrypted with a key derived from the service account’s password (the NT hash for RC4, or an AES key).
    
3. Attacker extracts the TGS from memory or network capture.
    
4. Cracks the ticket offline to recover service account’s password.
    

- **Requires:** Any valid domain account (low privilege).
    

![Kerberoasting: find accounts with an SPN, ask for a service ticket, crack it offline](../../../Attachments/figures/kerberoasting-flow.svg)

**Example Commands:**

```bash
# With Rubeus
Rubeus.exe kerberoast /user:svc_sql /nowrap

# With Impacket
GetUserSPNs.py domain/user:password -dc-ip 10.0.0.1 -request

# Crack: mode depends on the ticket's encryption type
hashcat -m 13100 hashes.txt wordlist.txt    # RC4 (etype 23)
hashcat -m 19600 hashes.txt wordlist.txt    # AES128 (etype 17)
hashcat -m 19700 hashes.txt wordlist.txt    # AES256 (etype 18)
```

> **RC4 is no longer the default.** Since the April 2026 updates, a DC issues AES tickets for accounts with no encryption type set (CVE-2026-20833). AES hashes are far slower to crack: in a hashcat benchmark on one CPU, mode 13100 ran at about 2,135,000 guesses per second and mode 19700 at about 11,000. See [[Kerberos Authentication Attacks in Active Directory]].

**Transport Stack:**  
`Kerberos (88/tcp)`, plus LDAP (389) to find the SPNs

---

## AS-REP Roasting

**Flow:**

1. Find accounts with **“Do not require Kerberos preauthentication”** flag set.
    
2. Send AS-REQ for that user.
    
3. KDC returns an **AS-REP**, part of which is encrypted with a key derived from the user’s password.
    
4. Crack offline to recover password.
    

- **Requires:** No credentials if you already have usernames to test. A domain account lets you list the affected accounts over LDAP first.
    

![AS-REP roasting: an account without preauthentication gives crackable data to anyone who knows its name](../../../Attachments/figures/as-rep-roasting-flow.svg)

**Example Commands:**

```bash
# With Rubeus
Rubeus.exe asreproast /user:svc_scan /format:hashcat /nowrap

# With Impacket
GetNPUsers.py domain/ -usersfile users.txt -no-pass -dc-ip 10.0.0.1

# Crack (RC4)
hashcat -m 18200 hashes.txt wordlist.txt
```

**Transport Stack:**  
`Kerberos (88/tcp)`

---

## Pass-the-Hash (PtH)

**Flow:**

![From password to NT hash to NTLMv2 key to response: an attacker with the hash starts at the second step](../../../Attachments/figures/pass-the-hash-entry-point.svg)

1. Obtain an NTLM hash of a user account (e.g., via Mimikatz or secretsdump).
    
2. Use the hash in place of the password during NTLM authentication.
    
3. Supported in tools like PsExec, SMBExec, WMIExec, NetExec.
    
4. Target services (SMB, RPC, WinRM) accept the hash as if it were the password.
    

- **Requires:** Captured NTLM hash.
    

**Example Commands:**

```bash
psexec.py -hashes aad3b435b51404eeaad3b435b51404ee:9dd2db8ef66cba8134c36f68aeaa6de8 domain/Administrator@10.0.0.5
nxc smb 10.0.0.0/24 -u Administrator -H <NTLM_hash>
```

The sweep in the last line pays off where machines share a local administrator password. [[Windows LAPS]] takes that away.

**Transport Stack:**  
`SMB (445), RPC (135), WinRM (5985/5986)`

---

## Pass-the-Ticket (PtT)

**Flow:**

1. Steal a valid Kerberos ticket (TGT/TGS) from memory.
    
2. Inject the ticket into another session.
    
3. Use it to access resources until it expires.
    

- **Requires:** A valid Kerberos ticket.
    

**Example Commands:**

```bash
mimikatz # kerberos::ptt ticket.kirbi
```
**Transport Stack:**  
`Kerberos (88/tcp)`

---

## Overpass-the-Hash (a.k.a. Pass-the-Key)

**Flow:**

1. Use an NTLM hash to request a Kerberos TGT from the KDC.
    
2. Get Kerberos tickets without knowing the password.
    
3. Pivot from NTLM into full Kerberos authentication.
    

- **Requires:** NTLM hash of a domain account.
    

**Example Commands:**

```bash
mimikatz # sekurlsa::pth /user:Administrator /domain:domain.local /ntlm:<NTLM_hash>
Rubeus.exe asktgt /user:Administrator /rc4:<NTLM_hash> /domain:domain.local
Rubeus.exe asktgt /user:Administrator /aes256:<AES256_key> /domain:domain.local   # pass-the-key
```

**Transport Stack:**  
`Kerberos (88/tcp)`

---

## Silver Ticket

**Flow:**

1. Steal the **NTLM hash of a service account** (e.g., SQL service, IIS app pool, computer account).
    
2. Forge a **Service Ticket (TGS)** using that hash.
    
3. Present the fake TGS directly to the service (CIFS, HTTP, MSSQL, etc.).
    
    - No contact with the Domain Controller.
        
4. Access that specific service as any user you choose.
    

- **Requires:** Service account NTLM hash.
    
- **Impact:** Limited to one service, but stealthy since DC never sees the request.
    

**Example Commands:**

```bash
# Mimikatz example
mimikatz # kerberos::golden /user:Administrator /domain:domain.local /sid:S-1-5-21-... /target:host.domain.local /service:cifs /rc4:<service_NTLM_hash> /id:500 /ptt
```

**Transport Stack:**  
The target service's own protocol (SMB 445 for `cifs`, 1433 for MSSQL, and so on). Port 88 isn't used, because the KDC is never contacted.

---

## Golden Ticket

**Flow:**

1. Dump the **krbtgt account hash** from a Domain Controller (requires DA initially).
    
2. Forge your own **Ticket Granting Tickets (TGTs)** for _any user_ in the domain.
    
3. Since the TGT is encrypted/signed with krbtgt’s hash, the DC accepts it as valid.
    
4. Use forged TGTs to request TGS tickets for any service.
    
5. Persistence: works until the krbtgt password is changed **twice**. The account keeps its last two passwords, so one reset leaves the old key valid.
    
6. Patched DCs also check who requested the TGT (CVE-2021-42287 hardening, enforced since October 11, 2022). A forged TGT without the new *Requestor* field in its PAC is rejected, so old tools fail. Rubeus adds the field unless you pass `/oldpac`.
    

- **Requires:** krbtgt account NTLM hash (Domain Admin level compromise).
    
- **Impact:** Full domain compromise, with persistence until krbtgt is reset twice.
    

**Example Commands:**

```bash
# Mimikatz example
mimikatz # kerberos::golden /user:Administrator /domain:domain.local /sid:S-1-5-21-... /krbtgt:<krbtgt_NTLM_hash> /id:500 /ptt
```

**Transport Stack:**  
`Kerberos (88/tcp)`

---

## Potential Attack Flow

### 1. **Initial Cred Discovery**

- **Kerbrute** → enumerate valid usernames, spray passwords.
    
- **AS-REP Roasting** → if “Do not require pre-auth” is set, crackable AS-REPs.
    
- **Kerberoasting** → request service tickets with low-priv user, crack offline.
    

👉 _Goal: get a valid domain user credential or service account hash._

---

### 2. **Dumping & Extraction**

- **Mimikatz** (local execution) → dump creds/hashes/tickets from LSASS.
    
- **secretsdump.py** (remote) → extract NTDS.dit or SAM hashes if admin.
    
- **Rubeus** → pull Kerberos tickets, request new TGTs.
    

👉 _Goal: escalate from one compromised host or user → capture more creds._

---

### 3. **Credential Reuse**

- **Pass-the-Hash (PtH)** → reuse NTLM hash against SMB/RPC/WinRM.
    
- **Pass-the-Ticket (PtT)** → inject stolen Kerberos tickets.
    
- **Overpass-the-Hash** → turn NTLM hash into Kerberos TGT (pivot NTLM → Kerberos).
    

👉 _Goal: laterally move inside the network using stolen creds/tickets._

---

### 4. **Ticket Forgery (Persistence / Privilege Escalation)**

- **Silver Ticket** → forge service tickets with service account hash (stealthy, DC not contacted).
    
- **Golden Ticket** → forge TGTs with `krbtgt` hash (full domain persistence).
    

👉 _Goal: maintain long-term access and impersonate anyone until the keys are rotated._

---

## Related Notes

- [[Kerberos Authentication Attacks in Active Directory]]
- [[Windows AD Privilege Escalation]]
- [[Remote Execution & Lateral Movement]]
- [[NTLM (NT LAN Manager)]]
- [[NTLM Relay and Coercion]]
- [[Windows LAPS]]
- [[Hashcat]]

## References

- [Rubeus: README](https://github.com/GhostPack/Rubeus)
- [Kerbrute: README](https://github.com/ropnop/kerbrute)
- [Microsoft: Active Directory accounts (KRBTGT)](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn745899%28v=ws.11%29)
- [Microsoft: KDC usage of RC4 for service tickets (CVE-2026-20833)](https://support.microsoft.com/en-us/kb/5073381)
