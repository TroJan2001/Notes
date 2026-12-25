---
title: "Windows LAPS"
created: 2026-12-24
updated: 2026-12-24
type: concept
tags: [concept, active-directory, windows, credentials]
---

**Windows LAPS** (Local Administrator Password Solution) gives every computer its own random local administrator password, changes it on a schedule and stores it in Active Directory or Microsoft Entra ID. It is part of Windows since the April 11, 2023 updates.

It removes one of the oldest shortcuts in lateral movement: the same local admin password, cloned with the image, on every machine. Without LAPS, one dumped SAM hash opens the next hundred hosts. See [[Credential Extraction & Abuse|Pass-the-Hash]].

---

## How It Works

The computer does the work, not a server. A background task runs **every hour**, independent of Group Policy refresh, and it can't be rescheduled.

![Windows LAPS rotation: the computer reads the expiration time, creates a new password, encrypts it, stores it in the directory and sets it locally](../../../Attachments/figures/laps-password-rotation.svg)

The password also changes early in two cases:

- **After use** — when the managed account logs on, LAPS waits for a grace period (24 hours by default) and then resets the password and signs the account out
- **On request** — `Reset-LapsPassword` on the computer, or an expiration time in the past written to the directory

While LAPS manages an account, nobody else can change its password. The attempt fails and is logged as event **10031**.

## Legacy LAPS and Windows LAPS

| | Legacy Microsoft LAPS | Windows LAPS |
| --- | --- | --- |
| **Install** | MSI with a Group Policy extension | Built in |
| **Stored in** | AD | AD or Entra ID, one of the two |
| **Attribute** | `ms-Mcs-AdmPwd`, clear text | `msLAPS-EncryptedPassword`, or `msLAPS-Password` in clear text |
| **Encryption, history** | No | Yes, from the Server 2016 domain functional level |
| **DSRM password of DCs** | No | Yes, only with encryption |
| **Status** | Deprecated. The MSI is blocked from Windows 11 23H2 on | Current |

Both can exist in one domain. During a test, look for both sets of attributes.

## Settings That Matter

| Policy | Default | Why it matters |
| --- | --- | --- |
| `BackupDirectory` | 0, disabled | LAPS does **nothing** until this is 1 (Entra ID) or 2 (AD) |
| `PasswordAgeDays` | 30 | |
| `PasswordLength` | 14 | Up to 64 |
| `ADPasswordEncryptionEnabled` | On | Needs the 2016 functional level. Below it, a domain can only store clear text |
| `ADPasswordEncryptionPrincipal` | Domain Admins | The one group that can decrypt. Point it at a helpdesk group, or people will use Domain Admin accounts to read passwords |
| `ADEncryptedPasswordHistorySize` | 0 | Set it above 0 if you restore machines from snapshots or backups |
| `ADBackupDSRMPassword` | Off | DCs only |
| `PostAuthenticationActions` | 3 | Reset the password and sign out |

---

## Who Can Read a Password

![Reading an encrypted LAPS password takes the right to read the attribute and membership in the group that can decrypt it](../../../Attachments/figures/laps-two-locks.svg)

Encryption adds the second lock. All password attributes are also marked **confidential**, so an ordinary read permission isn't enough. The account needs the control access right as well, which **All extended rights** and **GenericAll** include. That is how an old delegation on an OU can expose every password below it.

Read and manage them from Windows:

```powershell
# One computer
Get-LapsADPassword -Identity ws14 -AsPlainText

# Who holds extended rights on an OU? Expect SYSTEM and Domain Admins only
Find-LapsADExtendedRights -Identity 'OU=Workstations,DC=corp,DC=example'
```

## In a Penetration Test

```bash
# Ask for everything your account may read
nxc ldap 192.0.2.10 -u anna -p 'PASS' -M laps
GetLAPSPassword.py corp.example/anna:'PASS' -dc-ip 192.0.2.10 -ldaps

# Log on with it
nxc smb 192.0.2.44 -u admin_support -p 'PASS' --laps administrator
```

- **Not every tool reads every attribute.** Impacket 0.13.1 asks the DC for all three, but it only prints `ms-Mcs-AdmPwd` and the decrypted `msLAPS-EncryptedPassword`. A clear text `msLAPS-Password` is skipped without a message. NetExec's module handles all three.
- **Decrypting needs a second connection.** The tool asks the DC's key distribution service for the key over RPC (135 and a dynamic port), so LDAP access alone gives you ciphertext.
- **BloodHound** shows the right as the `ReadLAPSPassword` edge.
- **No LAPS attribute on a computer** means it isn't managed. Those are the hosts where a reused local admin password is worth trying.

LAPS doesn't help against someone who already has SYSTEM on a host, and it manages one account. Other local administrators keep the password they had.

## Weak Spots

| Mistake | Result |
| --- | --- |
| `All extended rights` for a helpdesk group on a high OU | Passwords of servers readable from the helpdesk |
| Encryption off or the functional level too low | One lock instead of two |
| The same group reads workstations and servers | One phished admin opens both tiers |
| Legacy attributes left behind after migration | Old clear text passwords, valid if a machine was never migrated |
| Right to write the expiration time given too widely | Someone can push it far into the future. `PasswordExpirationProtectionEnabled` (on by default) enforces the maximum age of the policy |

## Detection

- **Client log** (`Microsoft-Windows-LAPS/Operational`) — **10018** password stored in AD, **10020** local account updated, **10031** foreign change blocked, **10041** managed account logged on, **10005** a cycle failed
- **Reads in AD** — `Set-LapsADAuditing` adds auditing for the LAPS attributes on an OU. Alert on one account reading many computers in a short time
- **Use** — a logon by the managed account from a host that isn't an admin workstation

---

## Related Notes

- [[Credential Extraction & Abuse]]
- [[Remote Execution & Lateral Movement]]
- [[Organizational Units and DACLs]]
- [[Managed Service Accounts]]

## References

- [Microsoft: Windows LAPS overview](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview)
- [Microsoft: Windows LAPS architecture](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-concepts-overview)
- [Microsoft: Windows LAPS policy settings](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-management-policy-settings)
- [Microsoft: Windows LAPS schema and rights](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-technical-reference)
