---
title: "Managed Service Accounts"
created: 2026-11-12
updated: 2026-12-24
type: concept
tags: [concept, active-directory, windows, kerberos]
---

# Managed Service Accounts

Services running on Windows — web servers, databases, scheduled tasks, monitoring agents — need accounts to run under. Using a regular user account is a security problem:

- Passwords expire and someone has to rotate them manually
- People set weak, long-lived passwords that never change
- Multiple services sharing one account means one compromise hits all of them
- Service account passwords end up in scripts, config files, or documentation

Microsoft's answer was **Managed Service Accounts (MSAs)** — accounts whose passwords are managed automatically by Active Directory, removing human error from the equation.

---

## sMSA (Standalone Managed Service Account)

**Introduced:** Windows Server 2008 R2

Windows rotates the password (240 random bytes) every 30 days by default. No human touches the password — the service keeps running seamlessly.

**How it works:** The account is tied to the server it is installed on. Windows generates and changes the password there, on the interval set by the `Maximum machine account password age` policy, the same one that controls computer accounts.

**Limitation:** One sMSA can only be bound to **one machine**. If your service runs on three servers behind a load balancer, you need three separate sMSAs — three separate identities for what's conceptually one service.

---

## gMSA (Group Managed Service Account)

**Introduced:** Windows Server 2012

Solves the multi-server problem. A single gMSA can be used across multiple machines. The DC computes the password from a key supplied by the **Key Distribution Service (KDS)**, and any authorized machine can retrieve it.

**How it works:** The DC derives the password deterministically from the KDS root key and attributes of the gMSA, so every DC reaches the same value. A member host doesn't compute anything: it contacts a DC and reads the current and previous password. Only principals named in `PrincipalsAllowedToRetrieveManagedPassword` (stored in `msDS-GroupMSAMembership`) are allowed to. The password rotates every 30 days by default, and the interval can only be set when the account is created.

![A host on the allowed list asks for the gMSA password, and the domain controller derives it from the KDS root key and returns it](../../../Attachments/figures/gmsa-password-read.svg)

**Attack to know: reading the password.** The right sits in `msDS-GroupMSAMembership`, not in the normal access list of the object. Anyone who controls a principal named there, often a computer account, can read `msDS-ManagedPassword` over an encrypted LDAP connection and turn it into the NT hash. `nxc ldap DC_IP -u USER -p PASS --gmsa` lists what your account can read.

**Limitation:** Every machine that uses the gMSA must be explicitly added to the allowed list. In large environments with hundreds of services across dozens of servers, managing this becomes complex — especially during deployments and decommissions.

**Attack to know: Golden gMSA.** The KDS root key never rotates on its own. Whoever copies it once (as a Domain Admin, or from a stolen `NTDS.dit`) can work out the password of every gMSA that depends on it, today and after any number of rotations, without touching the network again. The read itself can be audited: put a SACL on the root key objects and alert on Event ID 4662 from accounts that aren't DCs. To recover, create a new root key and move the gMSAs to it.

---

## dMSA (Delegated Managed Service Account)

**Introduced:** Windows Server 2025

The newest type. Designed to make **migrating from legacy service accounts** to managed ones easier. The old sMSA/gMSA approach requires reconfiguring every application that uses the old account. dMSA avoids this with a feature called **succession**.

### How Succession Works

A dMSA can "take over" from an existing account by inheriting its Kerberos keys:

1. Create a dMSA object in an OU
2. Set its `msDS-ManagedAccountPrecededByLink` attribute to point to the old account
3. Set `msDS-DelegatedMSAState` to indicate succession status (2 = complete)
4. The DC sees the succession link and gives the dMSA the old account's Kerberos keys when it authenticates

Applications configured to use the old account don't need to change — the request is redirected and authenticated with the dMSA, which has the access the old account had.

Authentication for a dMSA is also tied to the **device identity**: only machines mapped to it in AD can use it, and its secret stays on the DC. A gMSA password, by contrast, can be stolen from a host that uses it.

### Succession Does NOT Delete the Original

The original object stays in AD, but it stops being usable on its own. Once a migration starts, password authentication to the old account is blocked and redirected to the dMSA. When the migration is completed, the old account is **disabled** and its SPNs are removed.

BadSuccessor skips that process. It only fakes the link on the dMSA side, so the target account keeps working as normal and nobody notices.

### The Security Flaw

As released, the succession mechanism performed **no authorization check**. Anyone who could create a dMSA in an OU (just CreateChild permission) could set it to succeed **any account in the domain**, including Administrator. This is the [[BadSuccessor Attack]]. Microsoft patched it on August 12, 2025 (**CVE-2025-53779**): the KDC now requires the link to be mutual, so the attacker also needs control of the target account.

---

## The `$` Suffix Convention

In AD, **machine accounts and managed service accounts** end with `$`:

| Account | Type |
|---------|------|
| `DC01$` | Computer account |
| `SQL_gMSA$` | Group managed service account |
| `pentest_dmsa$` | Delegated managed service account |
| `WORKSTATION01$` | Domain-joined workstation |

The `$` tells you it's not a regular user account. This matters for tools — Impacket, Rubeus, and other Kerberos tools need the `$` to authenticate correctly as these account types. Regular user accounts (`tbyte`, `Administrator`) never have the suffix.

---

## Related Notes

- [[BadSuccessor Attack]]
- [[Organizational Units and DACLs]]
- [[Windows LAPS]]
- [[Kerberos Authentication Flow]]
- [[Credential Extraction & Abuse]]

## References

- [Microsoft: Service accounts in Windows Server](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-service-accounts)
- [Microsoft: Delegated Managed Service Accounts overview](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/delegated-managed-service-accounts/delegated-managed-service-accounts-overview)
- [Microsoft MS-ADTS: msDS-ManagedPassword](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/9cd2fc5e-7305-4fb8-b233-2a60bc3eec68)
- [Semperis: Introducing the Golden gMSA attack](https://www.semperis.com/blog/golden-gmsa-attack/)
- [Microsoft: Recover from a Golden gMSA attack](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/recover-from-golden-gmsa-attack)
