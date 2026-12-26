---
title: "NetBIOS"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, linux, network, protocols, windows]
---

**NetBIOS** (Network Basic Input/Output System) is an API from the 1980s with which programs on a local network register names, find each other and exchange data. It defines no wire format, so it depends on a transport protocol. The first transports, such as NetBEUI, couldn't be routed. Today NetBIOS runs over TCP/IP as **NetBIOS over TCP/IP (NBT)**, which Windows still includes for old applications and devices.

| Term             | Description                                                                                 |
| ---------------- | ------------------------------------------------------------------------------------------- |
| **NetBIOS Name** | A 16-character name (15 characters + suffix) used to identify a device/application on a LAN |
| **Sessions**     | Persistent connections between two NetBIOS-enabled devices                                  |
| **Datagrams**    | Connectionless messages sent to multiple hosts                                              |
| **Name Service** | Resolves NetBIOS names to IP addresses (UDP 137)                                            |

## NetBIOS Components

### 1. Name Service (UDP 137)

- Resolves NetBIOS names to IP addresses
- Has the same role as DNS, but only for NetBIOS names
- Uses **broadcasts** or a central **WINS server**

**Example:** a computer that opens `\\HR-SERVER` broadcasts a query for `HR-SERVER<20>`, where `<20>` is the hex suffix of the File Server Service. Every host on the subnet receives the query. Only the owner of the name should answer, but nothing verifies the answer.

> Vulnerability: tools such as **Responder** exploit this. If the real HR-SERVER is offline or slow, an attacker can answer first and receive the authentication attempt of the client.

### 2. Datagram Service (UDP 138)

- Sends **connectionless** messages to one host or to a group
- Often used for **broadcast** announcements

**Example:** a computer announces itself to the subnet as `HR-SERVER`, so that it appears in the network browser list. No connection is set up and no reply is expected.

### 3. Session Service (TCP 139)

- Establishes a **connection-oriented** session between two hosts
- Carries **SMB** in legacy configurations, for file sharing and remote administration

> SMB used TCP 139 before Windows 2000 introduced SMB directly over TCP 445. Port 139 still appears in older networks.

Other software that used NetBIOS:

| Application or service | Use of NetBIOS |
| --- | --- |
| **LAN Manager** | Microsoft's network operating system before Windows NT, with SMB over NetBIOS |
| **Messenger Service** | Pop-up messages sent with `net send` |
| **Network DDE (NetDDE)** | Exchange of data between programs on different computers |
| **Lotus Notes and Domino** | NetBIOS as one of the supported network ports |

---
## NetBIOS Name Details

- **Name length**: 16 bytes (15 characters + 1-byte suffix)
- **Suffix**: identifies the service type, such as `<20>` for File Server

![A NetBIOS name is 16 bytes: up to 15 characters filled up with spaces, then one suffix byte that names the service](../../Attachments/figures/netbios-name-bytes.svg)

Common suffixes:

| Suffix (Hex) | Meaning                   |
| ------------ | ------------------------- |
| 00           | Workstation Service       |
| 03           | Messenger Service         |
| 20           | File Server Service (SMB) |
| 1B           | Domain Master Browser     |
| 1C           | Domain Controllers        |
| 1D           | Master Browser            |

On Windows, `nbtstat -n` and `nbtstat -A <IP>` show the suffixes. On Linux, `nbtscan` and `nmblookup` list them for remote hosts, which reveals the role of each machine.

---

## Tools & Commands

### Windows `nbtstat` Examples

```cmd
:: Local NetBIOS names
nbtstat -n

:: Remote name table, by IP address
nbtstat -A 192.168.1.100

:: Remote name table, by name
nbtstat -a HR-SERVER
```

### Linux

```bash
# Names and suffixes of one host
nmblookup -A 192.168.1.100

# Names of every host in a range
nbtscan 192.168.1.0/24
```

```bash
# Answers name queries with the attacker's address (poisoning)
python3 Responder.py -I eth0
```

Responder answers LLMNR, NBT-NS and mDNS queries on the subnet and affects every client on it. Use it only with permission. Its analyze mode (`-A`) listens without answering.

---
## NetBIOS vs DNS

| Feature         | NetBIOS                                           | DNS                           |
| --------------- | ------------------------------------------------- | ----------------------------- |
| Name Type       | 15-char NetBIOS names                             | FQDN (e.g., host.example.com) |
| Port            | UDP 137                                           | UDP/TCP 53                    |
| Discovery Style | Broadcast or WINS (Windows Internet Name Service) | Centralized or hierarchical   |
| Routable?       | Broadcasts stay on the local subnet; WINS lookups are unicast and cross subnets | Yes |

---

## Security Implications

- **Broadcast-based name resolution can be spoofed.** Responder and the NBNS modules of [[Metasploit]] rely on this
- **NetBIOS over TCP/IP** should be disabled unless an application requires it. Current systems use **DNS** and **SMB over TCP 445**
- From **Windows 11 24H2** and **Server 2025**, creating an SMB share no longer opens the NetBIOS ports (137-139) in Windows Firewall
- The **Computer Browser** service, the main user of the browser suffixes above, is deprecated and is removed together with SMBv1

---

## Recommendations

| Action | Reason |
| --- | --- |
| Disable NBT-NS where it isn't used | Prevents name spoofing |
| Use DNS for all name resolution | Queries go to a known server, not to the whole subnet |
| Monitor UDP 137 and 138 | Shows unexpected NetBIOS use |
| Test with Responder in analyze mode | Shows which hosts still send broadcast queries |

---

## Related Notes

- [[Name Resolution]]
- [[SMB Protocol]]
- [[Transport]]
- [[NTLM (NT LAN Manager)]]

## References

- [Microsoft Learn: NetBIOS names reference](https://learn.microsoft.com/en-gb/previous-versions/windows/it-pro/windows-server-2003/cc779578(v=ws.10))
- [HCL Domino: Planning the NetBIOS network](https://help.hcl-software.com/domino/12.0.0/admin/plan_planningthenetbiosnetwork_c.html)
- [Microsoft Learn: SMB security hardening](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening)
- [Microsoft Learn: SMBv1 is not installed by default](https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/smbv1-not-installed-by-default-in-windows)
