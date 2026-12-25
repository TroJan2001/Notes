---
title: "Management & Discovery"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, network, protocols, windows]
---

# 🗂 Management & Discovery

## 1. WinRM (Windows Remote Management)

- **Ports:**
    
    - TCP 5985 (HTTP)
        
    - TCP 5986 (HTTPS with TLS)
        
- **Protocol:** WS-Management (SOAP over HTTP/S)
    
- **Purpose:** Standards-based remote administration (replacement for WMI/DCOM over RPC in many cases).
    
- **Usage Examples:**
    
    - Powershell Remoting: `Enter-PSSession -ComputerName DC01`
        
    - Fan-out administration: `Invoke-Command -ComputerName SRV01,SRV02 -ScriptBlock { hostname }`
        
- **Flow:**
    
```text
Client → SOAP/XML request (WS-Management)
       → over HTTP (5985) or HTTPS (5986)
       → received by WinRM service
       → parsed and mapped to local providers (e.g., WMI/DCOM, PowerShell)
         [Note: no RPC/DCOM on the wire; only SOAP/HTTP/S]
       → provider executes request locally
       → result mapped back into SOAP/XML
       → returned over HTTP/S to client
```
    
- **Security Notes:**
    
    - Auth can be Kerberos (default in domain) or NTLM/Basic.
        
    - Traffic on 5985 isn’t cleartext: after authentication, WinRM encrypts messages with keys from Kerberos or NTLM. The exception is **Basic**, which gives no encryption and is off by default. HTTPS still matters because it proves the server’s identity, which NTLM doesn’t.
        
    - Often abused in lateral movement (`evil-winrm` tool).
        

---

## 2. WMI (Windows Management Instrumentation)

- **Transport:** WMI uses **DCOM**, which rides on **MSRPC** (TCP 135 + a dynamic high port). Since Vista and Server 2003, Windows listens for DCOM on TCP only, so WMI doesn't run over SMB named pipes.
    
- **Purpose:** System management framework (query OS info, processes, services, etc.).
    
- **Usage Examples:**
    
    - Query processes: `Get-CimInstance Win32_Process` (or `wmic process list` on older hosts. The August and September 2026 updates removed WMIC from Windows 11 24H2 and later; WMI itself stays)
        
    - Remote execution: `Invoke-CimMethod -ComputerName Target -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine='cmd.exe /c whoami'}`. This goes over WinRM (WS-Man), not DCOM. Older hosts, over DCOM: `wmic /node:Target process call create "cmd.exe /c whoami"`
        
- **Flow:**
    
```text
Client → WMI API call (CIM query or method)
       → marshalled into COM/DCOM call
       → DCOM serializes request into MSRPC
       → RPC transport opens via Endpoint Mapper (135/tcp)
       → dynamic high TCP port assigned (49152-65535)
       → request delivered to WMI provider on target
       → provider executes (returns CIM objects)
       → CIM objects → DCOM marshals response → RPC transport → back to client
```

> [!note]
> `wmiexec.py` also opens **445**. That isn't WMI running over SMB: the command is started through WMI/DCOM (135 plus a dynamic port), and SMB is only used to read the output file back from `ADMIN$`.
    
- **Security Notes:**
    
    - Requires admin rights on the target.
        
    - Common pentest lateral move vector (`wmiexec.py`, Impacket).
        
    - Can be secured by limiting DCOM or requiring WinRM instead.
        

---

## 3. WSD / Function Discovery / PnP-X

- **Ports:**
    
    - UDP 3702 → WS-Discovery (SOAP over UDP multicast).
        
    - TCP 5357/5358 → metadata exchange with a device that was found.
        
    - Uses HTTP/SOAP envelopes for messages.
        
- **Purpose:** Service discovery in local networks (modern alternative to LLMNR/NBT).
    
    - Used for discovering printers, scanners, IoT devices, and Windows services.
        
    - Function Discovery (FDResPub) and Plug and Play Extensions (PnP-X) ride on WSD.
        
- **Flow:**
    
```text
Client → WS-Discovery Probe (SOAP/XML message)
       → over UDP multicast (3702/udp)
       → all devices on subnet receive query
Devices with matching service → respond with Hello/ProbeMatch
       → SOAP/XML response over UDP
       → response contains metadata (service type, endpoint address)
       → client uses provided IP/port to connect (usually via HTTP/SOAP)
```
    
- **Security Notes:**
    
    - Multicast → can be spoofed, enabling device impersonation.
        
    - Attackers can poison WSD discovery to fake printers/scanners.
        
    - Often disabled in hardened enterprise networks.

# 📍 Where WinRM and WMI Fit

![WMI over DCOM needs TCP 135 and a dynamic port, WinRM needs only 5985 or 5986, and both reach the same provider](../../Attachments/figures/wmi-vs-winrm-path.svg)

## 🟦 WMI (Windows Management Instrumentation)

- **What it is:**  
    A management framework that exposes **system info, processes, services, hardware data** via the CIM (Common Information Model).
    
- **How it communicates remotely:**
    
    - **DCOM over RPC**
        
        - Client binds to `RPCSS` (135/tcp) → gets a dynamic port.
            
        - RPC calls are serialized COM method calls.
            
        - WMI returns CIM objects.
            
- **Summary:**  
    WMI = **management API**  
    → implemented as **COM/DCOM objects**  
    → carried by **RPC**  
    → over **TCP**
    

---

## 🟦 WinRM (Windows Remote Management)

- **What it is:**  
    Microsoft’s **standards-based remote management** service. Implements **WS-Management** (SOAP over HTTP/S).  
    Basically: a “web service front-end” to Windows management (including WMI).
    
- **How it communicates remotely:**
    
    - **HTTP 5985** or **HTTPS 5986**
        
    - Messages are **SOAP/XML envelopes** (no RPC).
        
    - Server maps SOAP calls to local APIs (including WMI providers).
        
- **Summary:**  
    WinRM = **protocol wrapper** (WS-Man over HTTP/S)  
    → talks SOAP/XML on the wire  
    → converts into WMI/DCOM or other mgmt APIs internally
    

---

# 🔗 Putting It Together (Visual)

```text
[Management Layer]
 ├─ WMI (mgmt API)
 │   └─ implemented via COM/DCOM
 │       └─ RPC (TCP 135 + dynamic port)
 └─ WinRM (mgmt API over network)
     └─ WS-Management (SOAP/XML)
         └─ HTTP (5985) or HTTPS (5986)
             └─ internally maps to WMI and other providers
```

---

# 🧑‍💻 Attacker View

- **WMI (DCOM/RPC)**
    
    - Used in lateral movement: `wmiexec.py`, PowerShell `Get-WmiObject -ComputerName`.
        
    - Requires **TCP 135 + high ports**.
        
    - Auth via NTLM/Kerberos.
        
- **WinRM (SOAP/HTTP)**
    
    - Used by `evil-winrm`, PowerShell Remoting (`Enter-PSSession`).
        
    - Only needs **5985/5986 open** → firewall-friendly.
        
    - Auth via NTLM/Kerberos/Basic.
        

---

👉 So:

- **WMI = COM/DCOM-based, RPC transport**.
    
- **WinRM = web service, SOAP transport, but calls into WMI under the hood**.

---

## Related Notes

- [[RPC]]
- [[Remote Execution & Lateral Movement]]
- [[Name Resolution]]

## References

- [Microsoft Open Specifications: MS-DCOM Product Behavior](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dcom/acc42954-4073-4f05-b850-efd562022077)
- [Microsoft Learn: Security considerations for PowerShell Remoting using WinRM](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security)
- [Microsoft Learn: Invoke-CimMethod](https://learn.microsoft.com/en-us/powershell/module/cimcmdlets/invoke-cimmethod)
- [Microsoft Learn: WSD adapter and firewall settings](https://learn.microsoft.com/en-us/windows/win32/wsdapi/inspecting-adapter-and-firewall-settings)
