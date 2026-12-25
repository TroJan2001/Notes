---
title: "SMB Protocol"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, linux, network, protocols, windows]
---

# 🔹 What is SMB?

- **SMB = Server Message Block**
    
- Microsoft’s network file sharing and IPC (inter-process communication) protocol.
    
- Lets clients **read/write files, access printers, or talk to named pipes** on a remote machine.
    
- Equivalent in concept to **NFS** on Unix, but much more integrated with Windows (authentication, Active Directory, RPC).
    
---

# 🔹 How SMB Works

![One file read over SMB2: NEGOTIATE, SESSION_SETUP, TREE_CONNECT, CREATE and READ, in that order](../../Attachments/figures/smb-session-setup.svg)

1. **Connection**
    
    - Client connects to the server on **TCP 445** (or legacy 139 via NetBIOS).
        
    - The client lists its dialects and the server picks the newest one it also knows. On current systems that is 3.1.1.
        
2. **Authentication**
    
    - Client authenticates with **NTLM** or **Kerberos** (in AD domains).
        
3. **Tree Connect**
    
    - Client requests access to a specific **share**:
        
        - `\\HOST\C$` (admin share for C drive)
            
        - `\\HOST\IPC$` (named pipes, RPC)
            
        - `\\HOST\SHARE` (user-defined share).
            
4. **Operations**
    
    - Once connected, client can read/write files, print, or use named pipes for RPC.
        

---

# 🔹 SMB Versions

|Version|First Windows release|Notes|
|---|---|---|
|SMB 1.0 (CIFS)|NT 4.0 / 2000 era|Very chatty, weak security. The version **EternalBlue** (MS17-010) exploits. Deprecated since 2014.|
|SMB 2.0.2|Vista SP1 / Server 2008|A rewrite with far fewer commands. Several requests fit in one message, and reads and writes can be bigger. HMAC-SHA-256 replaces MD5 for signing.|
|SMB 2.1|7 / Server 2008 R2|File leasing, large MTU.|
|SMB 3.0|8 / Server 2012|**Encryption** arrives (AES-CCM), along with multichannel and SMB Direct over RDMA. AES-CMAC takes over signing.|
|SMB 3.0.2|8.1 / Server 2012 R2|Scale-out file servers rebalance their clients, and SMB Direct gets faster.|
|SMB 3.1.1|10 / Server 2016|Adds **pre-authentication integrity** and AES-128-GCM. Compression, AES-256 and AES-GMAC signing came later to the same dialect, with Windows 11 and Server 2022.|

Signing isn't an SMB 3 feature. It exists in every version, SMB1 included. What changed over time is the algorithm, and whether it is **required**.

SMB1 isn't installed by default on Windows 11, or on Server 2019 and later. Windows 10 dropped the SMB1 server in 1709, and the client followed on Pro in 1809.

---

# 🔹 SMB Signing

Signing stops tampering and **NTLM relay** to the signed host. *Enabled* isn't enough: a relay fails only when the target **requires** it.

|System|Outbound (client)|Inbound (server)|
|---|---|---|
|Windows 11 24H2 and later: Enterprise, Pro, Education|Required|Required|
|Windows 11 24H2 Home|Not required|Not required|
|Windows Server 2025|Required|Not required|
|Domain controllers|—|Required|
|Older Windows and Windows Server (not DCs)|Not required, except to SYSVOL and NETLOGON|Not required|

So a file server on Server 2025 can still be a relay target unless inbound signing is turned on. Microsoft's pages disagree here: the hardening guide (October 2024) says inbound and outbound, while the newer signing article (August 2025) says outbound only for Server 2025, and the feature list also names only outbound. The table follows the newer page. Check the host itself:

```powershell
Get-SmbServerConfiguration | FL RequireSecuritySignature
Get-SmbClientConfiguration | FL RequireSecuritySignature
```

From the attacker side:

```bash
nmap -p445 --script smb2-security-mode <target>
```

`Message signing enabled but not required` marks a possible relay target.

---

# 🔹 SMB Shares

- **File/Printer shares** → `\\HOST\share`
    
- **Administrative shares** → hidden, end with `$` (C$, ADMIN$, IPC$).
    
- **IPC$** = _special share for Inter-Process Communication_
    
    - Hosts **named pipes** (e.g., `\pipe\samr`, `\pipe\lsarpc`)
        
    - Used by MSRPC to reach services like SAMR, LSA, Spooler.
        

---

# 🔹 SMB vs NFS

|Feature|SMB|NFS|
|---|---|---|
|Origin|Microsoft/IBM|Sun Microsystems (Unix)|
|Default Port|TCP 445 (or 139 legacy)|TCP 2049 (NFSv3 also UDP, plus rpcbind 111)|
|Auth|NTLM / Kerberos (AD integrated)|Host-based, or Kerberos (NFSv4)|
|Extra Features|Named pipes, RPC, DFS|Mostly just file access|
|Typical Use Case|Windows domains, file/print, AD|Unix/Linux servers, HPC clusters|

---

# 🔹 Security Relevance

- **SMBv1 must be disabled** (WannaCry, NotPetya).
    
- SMB authentication is a common target:
    
    - **Pass-the-Hash** (reuse NTLM hashes).
        
    - **NTLM relay attacks** (relay to another service that doesn't require signing).
        
- SMB used for **lateral movement**:
    
    - `\\TARGET\ADMIN$` access → remote file copy.
        
    - `\\TARGET\IPC$` pipes → MSRPC calls (enumerate users, policies).
        
- **Newer hardening** (Windows 11 24H2, Server 2025):
    
    - The SMB server waits 2 seconds after each failed NTLM logon, which slows password guessing.
        
    - The SMB client can block outbound NTLM.
        
    - Creating a share no longer opens the NetBIOS ports in the firewall.
        

---

## Related Notes

- [[NTLM (NT LAN Manager)]]
- [[From Shares to Pipes, SMB as a Transport for MSRPC]]
- [[NFS Protocol]]
- [[RPC]]
- [[NTLM Relay and Coercion]]

## References

- [Microsoft Learn: Control SMB signing behavior](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing)
- [Microsoft Learn: Overview of SMB signing](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing-overview)
- [Microsoft Learn: SMB feature descriptions](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-feature-descriptions)
- [Microsoft Learn: Which version of the SMB protocol are you using?](https://learn.microsoft.com/archive/blogs/josebda/windows-server-2012-r2-which-version-of-the-smb-protocol-smb-1-0-smb-2-0-smb-2-1-smb-3-0-or-smb-3-02-are-you-using)
- [Microsoft Learn: SMB security hardening](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening)
