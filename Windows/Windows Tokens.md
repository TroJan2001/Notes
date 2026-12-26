---
title: "Windows Tokens"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, windows]
---

An **access token** is the object Windows uses to describe who a process or thread is running as. It is created at logon by [[lsass.exe]], and every process the user starts gets a copy. When code opens a file, a registry key or another process, Windows checks the token against the object's DACL.

A token contains:

| Part | Content |
| --- | --- |
| **Identity** | The SID of the user, the SIDs of the user's groups, and a **logon SID** that identifies the logon session |
| **Privileges** | System-wide rights, assigned to the account directly or through its groups |
| **Type** | Primary or impersonation token, and the impersonation level |
| **Defaults for new objects** | Owner, primary group and default DACL |

View your own with `whoami /all`.

## Token Types

- **Primary token**: defines the security context of a process. Every process has one, and its threads use it by default
- **Impersonation token**: lets a single thread run in the security context of a client. A server assigns it to the thread that handles the request, and Windows checks access for that thread as the client. The process and its other threads keep the primary token

The level of an impersonation token limits what the server can do with it. Each level adds one ability to the previous one:

| Level | Query the client's identity and privileges | Impersonate locally | Impersonate on other computers |
| --- | --- | --- | --- |
| **SecurityAnonymous** | No | No | No |
| **SecurityIdentification** | Yes | No | No |
| **SecurityImpersonation** | Yes | Yes | No |
| **SecurityDelegation** | Yes | Yes | Yes |

Potato-style attacks need a SYSTEM token at **SecurityImpersonation** or higher. An identification-level token isn't enough.

## The Access Check

Windows walks through the entries (ACEs) of the object's DACL in order and compares each one with the SIDs in the token. It stops when an entry **denies** something the caller asked for, or when all requested rights have been **allowed**. If the list ends first, access is denied.

![An access check: the first entry does not apply, the second denies write to a group in the token, and the check stops before the allow entry](../Attachments/figures/access-check-dacl.svg)

The order of the entries therefore matters. Windows tools put entries set on the object itself before inherited ones, and denials before allows within each group. So an explicit *allow* on a file beats an inherited *deny* from the parent folder.

## Commonly Abused Privileges

These privileges are useful for privilege escalation. They are grouped by the control that they bypass:

| Bypassed control | Privilege | What it allows |
| --- | --- | --- |
| **User identity** | **SeImpersonatePrivilege** | Impersonate a client after authentication |
| | **SeAssignPrimaryTokenPrivilege** | Start a process with another account's primary token |
| | **SeCreateTokenPrivilege** | Build a primary token from scratch |
| **File and object permissions** | **SeBackupPrivilege** | Read any file regardless of its ACL, and save registry hives |
| | **SeRestorePrivilege** | Write any file regardless of its ACL, and set any owner |
| | **SeTakeOwnershipPrivilege** | Become the owner of an object you have no rights on |
| **Process and system boundaries** | **SeDebugPrivilege** | Open and change the memory of any process, ignoring its DACL |
| | **SeLoadDriverPrivilege** | Load and unload device drivers, which run in the kernel |
| | **SeTcbPrivilege** | Behave as a trusted part of Windows itself |

`whoami /priv` lists them with a state. A **Disabled** privilege is present in the token but not active, and the holder can enable it. A privilege that isn't listed can't be enabled. For exploitation, see [[Abusing Windows Privileges]].

## Related Notes

- [[Abusing Windows Privileges]]
- [[Organizational Units and DACLs]]
- [[lsass.exe]]
- [[NTLM (NT LAN Manager)]]
- [[Windows Event IDs & Attack Patterns]] — logon and privilege events

## References

- [Microsoft Learn: Access Tokens](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens)
- [Microsoft Learn: How DACLs control access to an object](https://learn.microsoft.com/en-us/windows/win32/secauthz/how-dacls-control-access-to-an-object)
- [Microsoft Learn: Impersonation Levels](https://learn.microsoft.com/en-us/windows/win32/secauthz/impersonation-levels)
- [Microsoft Learn: Privilege Constants](https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants)
- Based on: TryHackMe, [*Alfred*](https://tryhackme.com/room/alfred)
