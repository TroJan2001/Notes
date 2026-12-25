---
title: "Transport"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, network, protocols, windows]
---

## 1. [[NetBIOS]] Session Service (NetBIOS-SSN, **139/tcp**)

- **Legacy role**: Before SMB ran directly over TCP (445), it used the **NetBIOS API**.
    
    - Applications called NetBIOS functions (e.g., the `Netbios()` function in Windows).
        
    - These calls were transported via NetBIOS Session Service on TCP/139.
        
- **How it works**:
    
    - First, **name resolution** (via NBT-NS on UDP/137) finds the target host’s IP.
        
    - Then, TCP/139 establishes a **NetBIOS session**:
        
        - `Session Request` (who am I talking to?)
            
        - `Positive Session Response` (ok, let’s talk)
            
    - After session setup, SMB traffic flows inside this NetBIOS channel.
        
- **Today**:
    
    - Still present for backward compatibility (Win9x, NT, mixed networks).
        
    - Disabled in modern hardened networks (SMB directly over TCP/445 preferred; “SMB Direct” is a different feature, SMB over RDMA).
        
- **Example Wireshark view**:
    
    - Frame: `Session Request, to <20> from <00>` (NetBIOS name suffixes mark service type).
        
    - Followed by: `SMB: Negotiate Protocol Request` inside the NetBIOS session.
        

---

## 2. SMB over TCP (**445/tcp**)

![SMB over the NetBIOS session service on TCP 139 next to SMB directly on TCP 445](../../Attachments/figures/smb-139-vs-445.svg)

- **Modern standard**: Since Windows 2000, SMB can bypass NetBIOS entirely and bind directly to TCP/445.
    
- **Why 445 matters**:
    
    - Eliminates dependency on NetBIOS/UDP 137 or TCP 139.
        
    - Direct, faster transport for SMB traffic.
        
- **What runs here**:
    
    - **SMBv1** (deprecated, vulnerable to EternalBlue).
        
    - **SMBv2/v3** (current). Encryption and multichannel need SMB 3.0 or later, compression needs 3.1.1. See [[SMB Protocol]] for the versions.
        
- **Usage**:
    
    - File and printer sharing (`\\HOST\share`).
        
    - Authentication (NTLM/Kerberos exchanges inside SMB session setup).
        
    - Named Pipes (`\\HOST\IPC$` → used by MSRPC).
        
- **Packet example**:
    
    - Client → Server: `Negotiate Protocol Request` (SMB dialects: 3.1.1, 3.0.2, etc.)
        
    - Server → Client: `Negotiate Protocol Response` (chooses best dialect).
        
    - Followed by `Session Setup` (NTLM/Kerberos auth), then `Tree Connect` (`IPC$`, `C$`, `ADMIN$`, or user share). In SMBv1 captures these are named `Session Setup AndX` and `Tree Connect AndX`.
        

---

## 3. Named Pipes via IPC$ Share

- **Concept**: A **pipe** is an IPC channel that looks like a file (`\\.\pipe\mypipe`).
    
    - On a **local system**: processes use `\\.\pipe\…` for communication.
        
    - Over the network: SMB exposes them through the **IPC$ special share**.
        
- **Path example**:
    
    - Local: `\\.\pipe\samr`
        
    - Remote: `\\HOST\IPC$\pipe\samr`
        
- **What flows through**:
    
    - **MSRPC interfaces** (SAMR, LSA, Netlogon, Spooler).
        
    - Example: `\pipe\lsarpc` is used to query security policies.
        
    - Example: `\pipe\samr` lets clients query or modify domain users/groups.
        
- **Mechanics**:
    
    1. Client connects to `\\HOST\IPC$`.
        
    2. Opens `\pipe\…` object (like a file).
        
    3. Server process (e.g., `lsass.exe`) is listening on that pipe.
        
    4. SMB acts as the transport wrapper.
        
- **Security**:
    
    - Access to a pipe is controlled by **ACLs on the named pipe object**.
        
    - SMB authentication (NTLM/Kerberos) must succeed first.
        
- **Packet example** (Wireshark):
    
    - `SMB Create Request: \pipe\samr`
        
    - `MSRPC Bind: uuid=SAMR interface`
        
    - RPC queries/responses (user/group enumeration, etc.).

---

## Related Notes

- [[NetBIOS]]
- [[SMB Protocol]]
- [[From Shares to Pipes, SMB as a Transport for MSRPC]]
- [[RPC]]

## References

- [Microsoft Learn: Service overview and network port requirements for Windows](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/service-overview-and-network-port-requirements)
- [Microsoft Learn: SMB feature descriptions](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-feature-descriptions)
