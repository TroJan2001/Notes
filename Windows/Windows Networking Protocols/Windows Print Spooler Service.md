---
title: "Windows Print Spooler Service"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, network, protocols, windows]
---

## 1. Overview

- **Service Name:** Print Spooler (`spoolsv.exe`)
    
- **Purpose:** Manages print jobs in Windows by queuing, scheduling, and sending them to printers.
    
- **Concept:** Acts as a buffer so applications don’t have to wait while printers process jobs.

---

## 2. Functions

- Accepts print jobs from applications.
    
- Queues jobs in `C:\Windows\System32\spool\PRINTERS`.
    
- Manages printer drivers and settings.
    
- Handles local printers (USB, LPT) and network printers (SMB, IPP, RPC).
    
- Provides APIs for applications and administrators (pause, cancel, configure, list jobs).

---

## 3. Interfaces

### Local Interfaces

- Uses **ALPC (Advanced Local Procedure Call)** for fast, kernel-level IPC.
    
- Accepts API calls like `StartDocPrinter()`, `AddPrinter()`, etc.

### Remote Interfaces

- Exposes **MSRPC interfaces** over the named pipe `\pipe\spoolss` and over TCP (135 plus a dynamic port).
    
- The pipe is reached over SMB through the **IPC$ share**: `\\HOST\IPC$\pipe\spoolss`.
    
- Since **Windows 11 22H2** the client connects and listens over **RPC over TCP** by default. The named pipe is off unless policy turns it back on (`RpcUseNamedPipeProtocol` and `RpcProtocols` under `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC`).
    
- Remote functions:
    
    - Enumerate printers
        
    - Install/remove drivers
        
    - Submit/cancel jobs
        
    - Configure printer shares
        

---

## 4. Security Impact

- **Runs as Local System** → exploitation grants SYSTEM privileges.
    
- **Exposed remotely** → the service runs by default, but if the *Allow Print Spooler to accept client connections* policy isn’t set, it takes remote clients only once a printer has been shared or a printer connection’s queue opened. Print servers always do, and any authenticated user can then connect.
    
- **Historic vulnerabilities:**
    
    - **PrintNightmare (CVE-2021-34527):** any authenticated user can run code as SYSTEM, remotely or locally. CVSS v3.1 8.8.
        
    - **MS10-061 (CVE-2010-2729):** a crafted print request over RPC gives remote code execution. It needs a shared printer the attacker can reach, and on anything newer than Windows XP normally a login too.
        
    - **Coercion (PrinterBug):** a domain user can ask the spooler to send printer notifications to any host. The server then logs on there with its **machine account**. This is a feature, not a patched bug, and it is the usual start of an [[NTLM Relay and Coercion|NTLM relay]] against a DC.

![PrinterBug: one RPC call to the spooler makes the domain controller authenticate to a host the attacker chose](../../Attachments/figures/spooler-coercion.svg)

---

## 5. In Context of IPC

- **Locally:** Uses ALPC for communication between apps, drivers, and kernel.
    
- **Remotely:** Uses MSRPC, over SMB (IPC$ and the `spoolss` pipe) or over TCP.
    

👉 The Print Spooler is a key example of a Windows service exposed through **both ALPC (local)** and **MSRPC (remote)**.

---

## 6. Hardening

- **Disable the service** where nothing prints. Microsoft recommends this for all domain controllers and AD admin systems. The cost on a DC is that stale printer objects in AD are no longer pruned:

```powershell
Stop-Service -Name Spooler -Force
Set-Service -Name Spooler -StartupType Disabled
```

- Where local printing is still needed, set the policy **Allow Print Spooler to accept client connections** to **Disabled**, so the service stops accepting remote clients.

## Related Notes

- [[Windows AD Privilege Escalation]] — PrintNightmare in practice
- [[NTLM Relay and Coercion]]
- [[RPC]]
- [[LPC and ALPC in Windows]]
- [[From Shares to Pipes, SMB as a Transport for MSRPC]]

## References

- [Microsoft Learn: RPC connection updates for print in Windows 11](https://learn.microsoft.com/en-us/troubleshoot/windows-client/printing/windows-11-rpc-connection-updates-for-print)
- [Microsoft Security Bulletin MS10-061](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2010/ms10-061)
- [CVE Program: CVE-2021-34527](https://cveawg.mitre.org/api/cve/CVE-2021-34527)
- [Microsoft Defender for Identity: Print spooler assessment](https://learn.microsoft.com/en-us/defender-for-identity/security-assessment-print-spooler)
