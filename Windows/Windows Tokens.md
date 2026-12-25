---
title: "Windows Tokens"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, windows]
---

An **access token** is the object Windows uses to describe who a process or thread is running as. It is created at logon by [[lsass.exe]], and every process the user starts gets a copy. When code opens a file, a registry key or another process, Windows checks the token against the object's DACL.

A token holds:

- **User SID**
- **Group SIDs**
- **Privileges** held by the user or their groups
- **Logon SID**, which identifies the logon session
- Owner, primary group, default DACL, token type and impersonation level

View your own with `whoami /all`.

## Token Types

1. **Primary token** — says who a process runs as. Every process has one
2. **Impersonation token** — lets a single thread act as another client. The thread then has both tokens

Impersonation tokens have a level, which limits what the server can do with them:

| Level | The server can |
| --- | --- |
| **SecurityAnonymous** | Neither identify nor impersonate the client |
| **SecurityIdentification** | Read the client's identity and privileges, but not act as them |
| **SecurityImpersonation** | Act as the client on the local system |
| **SecurityDelegation** | Act as the client on remote systems too |

Potato-style attacks need a SYSTEM token at **SecurityImpersonation** or higher. An identification-level token isn't enough.

## The Access Check

Windows walks through the entries (ACEs) of the object's DACL in order and compares each one with the SIDs in the token. It stops when an entry **denies** something the caller asked for, or when all requested rights have been **allowed**. If the list ends first, the answer is no.

![An access check: the first entry does not apply, the second denies write to a group in the token, and the check stops before the allow entry](../Attachments/figures/access-check-dacl.svg)

The order therefore matters. Windows tools put entries set on the object itself before inherited ones, and denials before allows within each group. So an explicit *allow* on a file beats an inherited *deny* from the folder above, which surprises many administrators.

## Privileges Worth Finding

Privileges come from the account or its groups. These are the ones commonly abused:

| Privilege | What it allows |
| --- | --- |
| **SeImpersonatePrivilege** | Impersonate a client after authentication |
| **SeAssignPrimaryTokenPrivilege** | Assign the primary token of a process |
| **SeTcbPrivilege** | Behave as a trusted part of Windows itself |
| **SeBackupPrivilege** | Read any file regardless of its ACL, and save registry hives |
| **SeRestorePrivilege** | Write any file regardless of its ACL, and set any owner |
| **SeCreateTokenPrivilege** | Create a primary token |
| **SeLoadDriverPrivilege** | Load and unload device drivers |
| **SeTakeOwnershipPrivilege** | Become the owner of an object you have no rights on |
| **SeDebugPrivilege** | Open and change the memory of any process, ignoring its DACL |

`whoami /priv` lists them with a state. **Disabled** means not switched on yet, not missing: the holder can enable it. How to use them is in [[Abusing Windows Privileges]].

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
