---
title: "RDP"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, network, protocols, windows]
---

**Remote Desktop Protocol** (RDP) gives a user a full Windows desktop over the network, on port **3389** (TCP and UDP). Microsoft developed it from T.Share, an application sharing protocol of the ITU's T.120 conferencing standards.

RDP is a common lateral movement path. It also exposes the credentials of its users, because a normal connection **sends the password to the remote host**.

## How It Works

Client and server first agree on a security protocol. The connection then carries several **virtual channels** in parallel: screen output, keyboard and mouse input, licensing data, and optional features such as the clipboard and redirected drives. Each optional feature uses its own channel and can be disabled separately.

![RDP with NLA: the two sides agree on CredSSP, set up TLS, authenticate with Kerberos or NTLM, and only then send the credentials and start the session](../../Attachments/figures/rdp-nla-connection.svg)

| Security | Server proves its identity | User is checked |
| --- | --- | --- |
| **Standard RDP Security** (oldest) | No, so a man-in-the-middle attack isn't detected | Only after the session has started |
| **TLS** | By certificate | Only after the session has started |
| **CredSSP**, also called **NLA** | By certificate, and by Kerberos when it is used | **Before** a session exists |

The certificate is self-signed by default, which is why the client shows a warning. Accepting the warning without checking the certificate removes the protection.

Members of **Administrators** and **Remote Desktop Users** may connect. Windows Home can't act as a host.

## Where Your Credentials End Up

| Mode | Sent to the host | On the host, an attacker with admin rights can | Who may connect |
| --- | --- | --- | --- |
| **Normal** | User name and password | Steal them, and reuse them even after you disconnect | Remote Desktop Users |
| **Remote Credential Guard** (`mstsc /remoteGuard`) | No password or hash. Your own computer fetches the tickets the session needs | Use your identity until you disconnect | Remote Desktop Users. Kerberos only, and no gateway or connection broker |
| **Restricted Admin** (`mstsc /restrictedAdmin`) | No password or hash | Obtain no credentials of yours. On the network, the session uses the machine account of the host | Administrators |

For support work on a machine that may be compromised, Microsoft advises Restricted Admin with [[Windows LAPS]]. The disadvantage of Restricted Admin is that the host needs no password, so **a stolen NT hash is enough to log on**.

---

## Useful Commands

Connect from Windows with saved credentials, then remove them:

```cmd
cmdkey /generic:"server-address" /user:"username" /pass:"password"
mstsc /v:server-address
cmdkey /delete:server-address
```

`cmdkey` leaves the password in Credential Manager until it is deleted, and in the shell history. See [[Passwords Usual Spots]].

Look at a target from Linux:

```bash
nmap -p3389 --script rdp-enum-encryption,rdp-ntlm-info <target>
```

`rdp-ntlm-info` returns the host name, domain and Windows build without logging in. `rdp-enum-encryption` lists the accepted security layers: if anything besides CredSSP is offered, NLA isn't enforced.

Test a credential, or log on with a hash:

```bash
rdp_check.py corp.example/anna:'PASS'@192.0.2.40          # does the logon work?
xfreerdp /v:192.0.2.40 /u:anna /pth:<NT_hash>             # only if the host allows Restricted Admin
```

Restricted Admin is controlled on the host by `DisableRestrictedAdmin` under `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`. Attackers with admin rights set it to `0` to make the second command work, so a change to this value is worth an alert.

## Attacks

- **Password guessing**: NLA doesn't prevent it, because it only moves the check to an earlier step. Use account lockout and MFA, and don't expose 3389 to the internet
- **Session hijacking** (T1563.002): an attacker with **SYSTEM** on a host can attach to another user's session, connected or disconnected, with `tscon <session ID>` and no password. The disconnected session of a domain admin is therefore a valuable target
- **Rogue `.rdp` files**: a file sent by mail connects the victim to the attacker's server and shares drives and clipboard with it. Since the **April 14, 2026** updates (CVE-2026-26151) Windows shows what a file asks for and leaves every redirection off until the user allows it
- **Service bugs**: **BlueKeep** (CVE-2019-0708) was code execution without any logon on Windows 7, Server 2008 and 2008 R2, and on XP and Server 2003, which were already out of support. NLA helps only in part: an attacker with valid credentials can still use it

## Detection

A direct connection with NLA leaves this trail on the host:

| Order | Log | Event | Meaning |
| --- | --- | --- | --- |
| 1 | RdpCoreTS | **131** | TCP connection accepted, with the client's address |
| 2 | Security | **4624**, type **3** | NLA check succeeded |
| 3 | RemoteConnectionManager | **1149** | The text says "User authentication succeeded", but only 4624 proves a successful logon |
| 4 | Security | **4624**, type **10** | Desktop session logon |
| 5 | LocalSessionManager | **21** | Session logon succeeded |
| later | LocalSessionManager | **24** / **23** | Disconnected / logged off |

With NLA, a wrong password fails in the second step. A search for type 10 alone doesn't find it. Reconnecting to a disconnected session shows **4624** type **7** and LocalSessionManager **25** instead of type 10 and 21. Also watch for `tscon.exe` started by a service or as SYSTEM.

## Hardening

- **Require NLA**, and use certificates from your own CA so that a certificate warning is meaningful
- **Never expose 3389** to the internet. Put a gateway or VPN with MFA in front of it
- **Allow RDP only from admin workstations**, and take the local Administrators group out of the right to log on through Remote Desktop where nobody needs it
- **End disconnected sessions** with a time limit, which removes the target for `tscon`
- **Protect privileged accounts** with Remote Credential Guard or Restricted Admin

## Related Notes

- [[winlogon.exe]] — each RDP session gets its own instance
- [[NTLM (NT LAN Manager)]]
- [[Remote Execution & Lateral Movement]]
- [[Windows LAPS]]

## References

- [Microsoft MS-RDPBCGR: Security-Enhanced Connection Sequence](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/49e2791f-72d0-4229-92b7-8f32c48a7206)
- [Microsoft: Remote Credential Guard](https://learn.microsoft.com/en-us/windows/security/identity-protection/remote-credential-guard)
- [Microsoft: Security warnings when opening RDP files](https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/understanding-security-warnings)
- [Microsoft TechNet Wiki: Event logs of an RDP connection with NLA](https://learn.microsoft.com/en-us/archive/technet-wiki/37854.rdp-direct-connection-with-nla-rds-session-host-event-logs)
- [Windows OS Hub: RDP connection logs, event 1149 and reconnects](https://woshub.com/rdp-connection-logs-forensics-windows/)
- [Microsoft: Understanding the Remote Desktop Protocol](https://learn.microsoft.com/en-us/troubleshoot/windows-server/remote/understanding-remote-desktop-protocol)
- [Microsoft MSRC: CVE-2019-0708](https://www.microsoft.com/en-us/msrc/blog/2019/05/prevent-a-worm-by-updating-remote-desktop-services-cve-2019-0708)
- [MITRE ATT&CK: T1563.002 RDP Hijacking](https://attack.mitre.org/techniques/T1563/002)
