---
title: "Organizational Units & DACLs"
created: 2026-11-12
updated: 2026-12-25
type: concept
tags: [concept, active-directory, windows]
---

# Organizational Units & DACLs

## Organizational Units (OUs)

An OU is an **Active Directory object that holds other objects**: users, computers, groups, printers, and other OUs. OUs serve two purposes:

### 1. Organization

Group objects logically by department, location, role, or function:

```
DC=company,DC=local
├── OU=IT
│   ├── OU=Servers
│   └── OU=Helpdesk
├── OU=HR
├── OU=Finance
└── OU=Development
```

### 2. Delegation

Grant someone admin rights over just one OU, not the entire domain. For example, an IT helpdesk team might have permission to reset passwords and create user accounts in `OU=Helpdesk`, without having any access to `OU=Finance`.

This delegation is controlled by **DACLs** — the permission lists attached to every AD object.

### OUs vs Groups vs Containers

| | OU | Security group | Container |
|---|---|---|---|
| **Purpose** | Organizes objects, and is the unit for policy and delegation | Lists members to grant them access to resources, such as file shares and applications | Default location for objects, such as `CN=Users` and `CN=Computers` |
| **Group Policy can be linked** | Yes | No, but a group can filter which members a GPO applies to | No |
| **Delegation** | Recommended place to delegate rights | Receives the delegated rights | Microsoft recommends leaving the default permissions unchanged |

---

## DACLs (Discretionary Access Control Lists)

Every AD object — every user, computer, group, OU, GPO — has a **DACL** attached to it. The DACL is a list of **ACEs (Access Control Entries)**, where each ACE says:

> "This principal has this permission on this object."

Example ACEs on `OU=Staff`:

| Principal | Permission | Meaning |
|-----------|-----------|---------|
| `anna` | CreateChild | Can create new objects inside this OU |
| `Domain Admins` | GenericAll | Full control over the OU and everything in it |
| `Helpdesk` group | ResetPassword | Can reset passwords of user objects inside this OU |

### Key Permission Types

| Permission | What It Grants | Why It's Dangerous |
|-----------|---------------|-------------------|
| **CreateChild** | Create new objects inside the OU | Can create dMSA objects leading to [[BadSuccessor Attack]] (DCs without the August 2025 patch) |
| **GenericAll** | Full control: read, write, delete, create children, modify DACL | Complete control of the object |
| **WriteDACL** | Modify the permission list itself | Self-escalating — can grant yourself any other permission |
| **WriteOwner** | Change who owns the object | The owner can always read and rewrite the DACL, so ownership is one step from full control |
| **WriteProperty** | Modify specific attributes on the object | Impact depends on the attributes: some are harmless, others lead to account takeover |
| **Self** | Add/remove yourself from a group | Can add yourself to Domain Admins if the group's DACL allows it |

### Permission Inheritance

Inheritance is set **per ACE**. An ACE flagged as inheritable on a parent OU flows down to child OUs and the objects inside them, and it can be limited to one object type (for example, only users). An ACE without that flag applies to the OU object alone. This is how delegation works at scale — set permissions once on a top-level OU and they apply to everything underneath.

![An inheritable entry on OU=Staff flows through OU=Sales to the user objects, but not to a computer or to a user with inheritance switched off](../../../Attachments/figures/ou-acl-inheritance.svg)

For the same reason, one misconfigured ACE on a top-level OU can affect a large part of the domain.

### The Delegation Problem

CreateChild and similar permissions look harmless, but three properties make them dangerous:

1. Different object **types** have very different security implications. Creating a user is relatively safe. Creating a `msDS-DelegatedManagedServiceAccount` (dMSA) could lead to full domain compromise before the August 2025 patch. See [[BadSuccessor Attack]]
2. **WriteDACL is self-escalating**: once you can change the permissions, you can give yourself any other permission, then restore the original DACL
3. The object types you can create aren't always obvious from the permission name. CreateChild on an OU covers ALL child object types unless restricted to specific ones

---

## Enumerating DACLs

### From Windows (PowerShell)

```powershell
# Read the ACL on a specific OU
(Get-Acl "AD:\OU=Staff,DC=domain,DC=local").Access |
    Where-Object { $_.ActiveDirectoryRights -match 'CreateChild|GenericAll|WriteDacl|WriteOwner' }

# Dedicated scripts exist for finding BadSuccessor-exploitable permissions
# e.g., Akamai's Get-BadSuccessorOUPermissions.ps1, which needs only domain read access
# and lists each non-admin identity with the OUs it can use. It doesn't expand group membership.
```

### From Linux

**LDAP signing** is a common obstacle. Windows Server 2025 requires it by default in new AD deployments, so the DC rejects unsigned SASL binds and simple binds over plain LDAP. A plain `ldapsearch -x` on port 389 then fails with `strongerAuthRequired`. Use LDAPS (`-H ldaps://`, or `-use-ldaps` in `dacledit.py`), or tools like **nxc** and **bloodyAD** that handle signing for you.

**bloodyAD:**

```bash
# Find all objects you can write to or create children in
bloodyAD -d domain.local -u USER -p PASS --host DC-FQDN get writable --detail
```

Look for `msDS-DelegatedManagedServiceAccount: CREATE_CHILD` on an OU — that means you can create dMSA objects in that OU.

**nxc (NetExec):**

```bash
# Read DACLs on a specific OU
nxc ldap DC_IP -u USER -p PASS -d domain.local \
    -M daclread -o TARGET_DN="OU=SomeOU,DC=domain,DC=local" ACTION=read
```

See [[Enumeration & Reconnaissance]] for more AD enumeration tools.

---

## Related Notes

- [[BadSuccessor Attack]]
- [[Managed Service Accounts]]
- [[Windows LAPS]]
- [[Windows Tokens]]
- [[Windows AD Privilege Escalation]]
- [[LDAP]]
- [[Enumeration & Reconnaissance]]

## References

- [Microsoft: Delegating administration of default containers and OUs](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/delegating-administration-of-default-containers-and-ous)
- [Microsoft: Inheritance and delegation of administration](https://learn.microsoft.com/en-us/windows/win32/ad/inheritance-and-delegation-of-administration)
- [Microsoft MS-ADTS: Checking simple access](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/c55e113e-25a2-45eb-abba-bf5a9e521a8f)
- [Microsoft: LDAP signing for Active Directory](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing)
- Based on: TryHackMe, [*AD: BadSuccessor*](https://tryhackme.com/room/adbadsuccessor)

