---
title: "NetBIOS"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, linux, network, protocols, windows]
---

**NetBIOS** is a legacy API and protocol suite originally designed for small networks in the 1980s. It allows applications on separate computers to communicate over a LAN (Local Area Network). Microsoft later adapted it to work over TCP/IP, even though it was originally designed for non-routable protocols like NetBEUI.

- **NetBIOS is not a protocol by itself** — it's an API used by programs, and protocols like **NetBIOS over TCP/IP (NBT)** implement the functionality.
    
- Still present in many Windows systems for backward compatibility and legacy applications.

| Term             | Description                                                                                 |
| ---------------- | ------------------------------------------------------------------------------------------- |
| **NetBIOS Name** | A 16-character name (15 characters + suffix) used to identify a device/application on a LAN |
| **Sessions**     | Persistent connections between two NetBIOS-enabled devices                                  |
| **Datagrams**    | Connectionless messages sent to multiple hosts                                              |
| **Name Service** | Resolves NetBIOS names to IP addresses (UDP 137)                                            |
## 🔧 NetBIOS Components

### 1. **Name Service (UDP 137)**

- Resolves NetBIOS names → IP addresses
    
- Works like DNS, but only for NetBIOS names
    
- Can be **broadcast-based** or use a centralized **WINS server**
#### 🧪 Example

When a computer wants to access `\\HR-SERVER`, it sends a **broadcast** like:

`"Who has HR-SERVER<20>? Tell 192.168.1.10"`

Where:

- `HR-SERVER` is the NetBIOS name
    
- `<20>` = hex code for “File Server Service”
    
- Every host on the subnet hears the request. Only the one that owns the name should answer, but nothing checks who does
    

> 🛡️ Vulnerability: This is what tools like **Responder** exploit. If the real HR-SERVER is offline or slow, an attacker can reply and receive sensitive authentication info.

---
### 2. **Datagram Service (UDP 138)**

- Used for sending **connectionless** messages
    
- Often for **broadcasting** announcements (e.g., “I am here”)
    
#### 🧪 Example

A PC announces itself on the LAN:

`"HR-SERVER is available at 192.168.1.50"`

No connection is required, just a message fired off to the local subnet.

---

### 3. **Session Service (TCP 139)**

- Establishes a **connection-oriented** session between two hosts
    
- Used for **file sharing, remote administration**, etc.
    
- Used to tunnel **SMB traffic** in legacy configurations
    

> ⚠️ TCP 139 is how SMB worked before SMB over port 445 was introduced. Still sometimes seen in segmented or older networks.

|Application or Service|Notes|
|---|---|
|**Messenger Service**|Net send messages (`net send`) used NetBIOS sessions|
|**Remote administration tools**|Like early Radmin or LANDesk over NetBIOS|
|**DOS-based chat tools**|Early tools that did chat/file transfer using `NetBIOSSend()`|
|**MS NetDDE (Dynamic Data Exchange)**|Used NetBIOS to sync spreadsheet data over the LAN|
|**LAN Manager**|Microsoft's pre-Windows NT network OS|
|**Lotus Notes (early versions)**|Some deployments used NetBIOS|

---
## 🧠 NetBIOS Name Details

- **Name length**: 16 bytes (15 characters + 1-byte suffix)
    
- **Suffix** identifies service type (e.g., <20> = File Server)

![A NetBIOS name is 16 bytes: up to 15 characters filled up with spaces, then one suffix byte that names the service](../../Attachments/figures/netbios-name-bytes.svg)

Example Suffixes:

| Suffix (Hex) | Meaning                   |
| ------------ | ------------------------- |
| 00           | Workstation Service       |
| 03           | Messenger Service         |
| 20           | File Server Service (SMB) |
| 1B           | Domain Master Browser     |
| 1C           | Domain Controllers        |
| 1D           | Master Browser            |

> 📘 Tip: You can see suffixes using `nbtstat -A <IP>` or `nbtstat -n` in Windows.
> Recon tools like **nbtscan** or `nmblookup` dump these suffixes and map out what role each machine plays in the network.

---

## 🧪 Tools & Commands

### 🔹 Windows `nbtstat` Examples

```cmd
:: Local NetBIOS names
nbtstat -n

:: Remote name table, by IP address
nbtstat -A 192.168.1.100

:: Remote name table, by name
nbtstat -a HR-SERVER
```

### 🔹 Linux/Responder Enumeration

```bash
python3 Responder.py -I eth0
```

> Captures NetBIOS name requests and poisons them (e.g., responds to “Who has HR-SERVER?” with attacker's IP)

---
## 💡 NetBIOS vs DNS

| Feature         | NetBIOS                                           | DNS                           |
| --------------- | ------------------------------------------------- | ----------------------------- |
| Name Type       | 15-char NetBIOS names                             | FQDN (e.g., host.example.com) |
| Port            | UDP 137                                           | UDP/TCP 53                    |
| Discovery Style | Broadcast or WINS (Windows Internet Name Service) | Centralized or hierarchical   |
| Routable?       | ❌ Broadcasts stay on the local subnet; ✅ WINS lookups are unicast and cross subnets | ✅ Yes |

---

## 🔐 Security Implications

- **Broadcast-based name resolution is spoofable**
    
- **Responder, [[Metasploit]], and NBNS Spoof** tools rely on this
    
- **NetBIOS over TCP/IP (NBT)** should be disabled unless required
    
- Modern systems prefer **DNS** + **SMB over TCP 445**
    
- From **Windows 11 24H2** and **Server 2025**, creating an SMB share no longer opens the NetBIOS ports (137-139) in Windows Firewall
    
- The **Computer Browser** service, the main user of the browser suffixes above, is deprecated and is removed together with SMBv1
    

---

## ✅ Recommendations

|Action|Why|
|---|---|
|Disable NBT-NS if unused|Prevent spoofing attacks|
|Use DNS for all resolution|Modern and secure|
|Monitor UDP 137/138 traffic|Detect unexpected NetBIOS use|
|Use Responder in lab|Understand internal attack surface|

---

## Related Notes

- [[Name Resolution]]
- [[SMB Protocol]]
- [[Transport]]
- [[NTLM (NT LAN Manager)]]

## References

- [Microsoft Learn: NetBIOS names reference](https://learn.microsoft.com/en-gb/previous-versions/windows/it-pro/windows-server-2003/cc779578(v=ws.10))
- [Microsoft Learn: SMB security hardening](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening)
- [Microsoft Learn: SMBv1 is not installed by default](https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/smbv1-not-installed-by-default-in-windows)
