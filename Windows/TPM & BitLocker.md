---
title: "TPM & BitLocker"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, windows]
---

**BitLocker** encrypts Windows volumes so that data can't be read from a stolen or removed disk. The **Trusted Platform Module** (TPM) is a security chip that protects BitLocker's keys and releases them only if the boot process hasn't been tampered with. They do different jobs and work best together.

| | TPM | BitLocker |
| --- | --- | --- |
| **What it is** | Hardware or firmware security module | Windows volume encryption feature |
| **Job** | Protects keys, measures boot integrity, generates random numbers | Encrypts the OS, fixed and removable drives |
| **Needs the other?** | No | No, but without a TPM it can't verify boot integrity |

## Requirements

- **TPM 1.2 or later** for the boot integrity check. TPM 2.0 needs native UEFI mode, with Legacy and CSM turned off
- **Two partitions** — the OS drive (NTFS), and a separate unencrypted system drive (FAT32 on UEFI, NTFS on BIOS), about 350 MB
- **Edition** — Pro, Enterprise, Pro Education/SE and Education

**Device encryption** is the simpler, automatic form and exists on all editions. Older versions used it only on hardware that passed two tests (Modern Standby or HSTI, and the DMA check). Windows 11 24H2 dropped both, so expect to meet it on ordinary laptops and desktops.

## Without a TPM

BitLocker can still encrypt the OS drive, but the user has to unlock it another way:

- **Startup key** — a file on a USB drive, inserted at every boot or resume from hibernation
- **Password** — off by default and discouraged, because nothing locks out a brute-force attack

Neither option checks boot integrity.

## Unlock Methods and Recovery

![The TPM releases the volume master key only if the boot measurements match. Otherwise BitLocker asks for the recovery key.](../Attachments/figures/bitlocker-key-chain.svg)

- **TPM only** — unlocks with no user input, which is the usual default
- **TPM + PIN** or **TPM + startup key** — adds pre-boot authentication
- **Recovery key** — for when the normal unlock fails, for example because TPM validation didn't pass

## Useful Commands

Run as administrator:

```cmd
manage-bde -status
manage-bde -protectors -get C:
```

The first shows which drives are protected. The second lists the protectors on `C:` with their type and ID, so you can tell a TPM-only machine from one that needs a PIN.

## Security Notes

- BitLocker protects data **at rest**. While Windows runs, the volume is unlocked and its keys are in memory. Sleep keeps them there; hibernate and shutdown don't
- **TPM-only** machines unlock by themselves, so a skilled attacker with time and physical access can go after the keys. Microsoft's answer is TPM + PIN, which also mitigates DMA and memory-remanence attacks

## Related Notes

- [[WHfB]]

## References

- [Microsoft Learn: BitLocker overview](https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/)
- [Microsoft Learn: BitLocker countermeasures](https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/countermeasures)
- [Microsoft Learn: manage-bde-protectors](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/manage-bde-protectors)
