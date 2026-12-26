---
title: "Local User and Group Management"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, sysadmin, windows]
---

Local accounts and groups are stored on the machine itself, in the SAM database, and apply only there. They can be managed from a console, from Settings, or from the command line.

## lusrmgr.msc

The built-in management console. Open it from Run or cmd:

```cmd
lusrmgr.msc
```

It exists on **Pro, Enterprise and Education**, not on Home. On a domain controller you can't use it for that DC's own accounts, which are managed in Active Directory.

On Home, a third-party tool, `lusrmgr.exe` by proviq, gives a similar view.

## Settings

**Settings > Accounts > Other users**, or directly:

```cmd
start ms-settings:otherusers
```

## Command Line

Available on every edition, and the only option from a remote shell:

```cmd
net user
net user <username>
net localgroup
net localgroup Administrators
```

```powershell
Get-LocalUser | Select-Object Name, Enabled, LastLogon, SID
Get-LocalGroupMember -Group Administrators
```

Add an account, put it in a group and remove it again, from an elevated prompt. The `*` makes `net user` prompt for the password, which keeps it out of the command line:

```cmd
net user labuser * /add
net localgroup "Remote Desktop Users" labuser /add
net user labuser /delete
```

## Names Change, SIDs Don't

Group names are translated on other Windows languages (`Administratoren` on a German one) and accounts can be renamed. Scripts and reports should use the SID:

| SID or RID | Name |
| --- | --- |
| `...-500` | Built-in Administrator |
| `...-501` | Guest, disabled by default |
| `...-503` | DefaultAccount, disabled by default on client editions |
| `S-1-5-32-544` | Administrators |
| `S-1-5-32-551` | Backup Operators |
| `S-1-5-32-555` | Remote Desktop Users |
| `S-1-5-32-580` | Remote Management Users |

```powershell
Get-LocalGroupMember -SID S-1-5-32-544
```

Review group membership as well as accounts. **Backup Operators** can read every file, and **Remote Management Users** can log on through WinRM without being administrators.

## Security Relevance

- **RID 500**: the built-in Administrator can be renamed or disabled but keeps this RID. For a long time it couldn't be locked out either. Since the October 2022 updates a policy can lock it for network logons, and it is on for computers set up since then. Identify it by its SID, not by its name
- **Remote use**: UAC gives local administrators a filtered token when they connect over the network, so they can't reach `C$` or `ADMIN$`, unless `LocalAccountTokenFilterPolicy` is set to 1
- **Shared passwords**: the same local administrator password on many hosts means that one stolen hash gives access to all of them. LAPS sets a different password on each host. Where it isn't needed, deny network and RDP logon to local administrators through *User Rights Assignment*. The built-in SID `S-1-5-114` covers all of them
- **What gets logged**: on the machine itself, **4720** for a new account, **4732** for a new group member and **4799** when a program lists the members of a local group. A burst of 4799 from an unusual process indicates a discovery tool

![A local administrator who connects over the network gets a filtered token and is refused.](../../Attachments/figures/local-account-over-network.svg)

![A domain account in the same group gets the full administrator token and is let in.](../../Attachments/figures/domain-account-over-network.svg)

## Related Notes

- [[compmgmt]]
- [[cmd]]
- [[Abusing Windows Privileges]]
- [[Windows Event IDs & Attack Patterns]]
- [[Windows LAPS]]

## References

- [Microsoft Support: KB5020282, lockout for the built-in local administrator](https://support.microsoft.com/help/5020282)
- [Microsoft Learn: Local Accounts](https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/local-accounts)
- [Microsoft Learn: Security identifiers](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers)
- [Microsoft Learn: Event 4799](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4799)
- [ghacks: Local User and Group Management on Windows Home devices](https://www.ghacks.net/2020/05/31/run-local-user-and-group-management-on-windows-home-devices/)
- Based on: TryHackMe, [*Windows Fundamentals 1*](https://tryhackme.com/room/windowsfundamentals1xbx)
