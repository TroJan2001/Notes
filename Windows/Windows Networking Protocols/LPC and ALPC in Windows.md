---
title: "LPC and ALPC in Windows"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, network, protocols, windows]
---


## 1. What is LPC?

- **LPC = Local Procedure Call**.
    
- A message service in the Windows NT kernel that never leaves the machine.
    
- One process asks, another process or a kernel component answers. The caller blocks until the answer is there.
    
- Structured like RPC but **cannot leave the machine**.
    

![An LPC connection: the server opens a named port, the client connects, and both sides get a private communication port](../../Attachments/figures/lpc-port-connection.svg)

👉 Think of LPC as **RPC inside one computer**.

---

## 2. What is ALPC?

- **ALPC = Advanced Local Procedure Call**.
    
- Introduced in **Windows Vista** to replace LPC. Old LPC calls are redirected to it.
    
- Provides:
    
    - Higher performance (uses shared memory channels).
        
    - Flexible message passing (handles large/complex objects).
        
    - Security descriptors for isolation.
        
- Still **local-only** (not networked).
    

---

## 3. Where It’s Used

ALPC connects **processes** to each other, and processes to kernel components. It isn’t how a program makes a system call.

- **Subsystem and logon processes** — `csrss.exe` serves Win32 applications this way, and `lsass.exe` serves Winlogon and the kernel’s own access checking component.
    
- **Local RPC** — the documented way in. When an RPC client and server are on the same machine, the `ncalrpc` protocol sequence carries the call over ALPC. The LPC/ALPC functions themselves aren’t exposed in Win32.
    
- **Shared memory for big messages** — anything too big for a message is placed in memory that both processes can see, and the message only points to it.
    

### ALPC vs a system call

`CreateFile()` doesn’t use ALPC. The call goes through `ntdll.dll` to `NtCreateFile`, a **system call** that switches the calling thread into kernel mode. ALPC only appears when the work belongs to another process, such as asking LSASS to check a logon.

---

## 4. Comparison: LPC/ALPC vs SMB/RPC

|Feature|LPC / ALPC (Local)|SMB / MSRPC (Remote)|
|---|---|---|
|Scope|Local-only (same machine)|Remote, cross-machine|
|Transport|Kernel message passing, shared memory|TCP, SMB, HTTP, Named Pipes|
|Use Case|Process ↔ process, local system services|File sharing, AD, domain services|
|Security|Kernel ACLs on ALPC ports|NTLM / Kerberos authentication|

---

## 5. Security Relevance

- ALPC interfaces can be abused for **local privilege escalation** if insecure.
    
- Example: **CVE-2018-8440**. The Task Scheduler service mishandled an ALPC call and let any local user gain SYSTEM. CISA lists it as exploited in the wild.
    
- The kernel side has had bugs too: **MS07-066** was code execution in the Vista kernel through a missing check in ALPC.
    
- Tools: Sysinternals **WinObj** or **Process Explorer** can reveal ALPC ports.

## Related Notes

- [[RPC]]
- [[lsass.exe]]
- [[Windows Print Spooler Service]]

## References

- [Microsoft Learn (NT Debugging): LPC architecture](https://learn.microsoft.com/en-us/archive/blogs/ntdebugging/lpc-local-procedure-calls-part-1-architecture)
- [Thomas Garnier, REcon 2008: LPC & ALPC interfaces (PDF)](https://www.recon.cx/2008/a/thomas_garnier/LPC-ALPC-paper.pdf)
- [Microsoft Learn: Using Nt and Zw Versions of the Native System Services Routines](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/using-nt-and-zw-versions-of-the-native-system-services-routines)
- [CVE Program: CVE-2018-8440](https://cveawg.mitre.org/api/cve/CVE-2018-8440)
