---
title: "LUKS"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, crypto, encryption, linux]
aliases: [LUKS]
---

Linux Unified Key Setup (LUKS) is the standard for disk encryption on Linux. It encrypts a whole block device: a partition, a USB drive, a disk image or a full system disk.

## How It Works

LUKS uses symmetric encryption only. The data is encrypted once with a random **volume key** (`aes-xts-plain64` by default). A header at the start of the device holds that key in **key slots**, each encrypted under a different passphrase or key file.

- **Several passphrases** can open the same disk, one per slot
- **Changing a passphrase** rewrites a slot, not the data
- **Losing the header** loses the data, whatever the passphrase, so back it up

![LUKS2: a passphrase and a key file each go through Argon2id and open their own slot. Both slots hold the same volume key, which decrypts the data area.](../../Attachments/figures/luks-key-slots.svg)

| | LUKS1 | LUKS2 |
|---|-------|-------|
| Default in `cryptsetup` | Older releases | Current |
| Passphrase hashing | PBKDF2 | Argon2id (memory-hard) |
| Key slots | 8 | Up to 32 |
| Offline cracking | Slow | Much slower, GPUs gain little |

## Set Up a Volume

`luksFormat` destroys what is on the target. Check the name twice.

```bash
sudo apt install cryptsetup            # dnf install cryptsetup on Fedora and RHEL
lsblk                                  # find the partition

sudo cryptsetup -y -v luksFormat /dev/sdb1
sudo cryptsetup open /dev/sdb1 fieldvault            # luksOpen is the older name
sudo cryptsetup -v status fieldvault

sudo dd if=/dev/zero of=/dev/mapper/fieldvault bs=4M status=progress   # optional
sudo mkfs.ext4 /dev/mapper/fieldvault -L "FIELD-NOTES"
sudo mkdir -p /mnt/fieldvault
sudo mount /dev/mapper/fieldvault /mnt/fieldvault
```

The `dd` step writes zeros through the encrypted mapping, so the disk itself fills with ciphertext. That hides old data and how much of the disk is in use.

Close it when done:

```bash
sudo umount /mnt/fieldvault
sudo cryptsetup close fieldvault
```

## Inspect and Back Up

```bash
sudo cryptsetup luksDump /dev/sdb1
sudo cryptsetup luksHeaderBackup /dev/sdb1 --header-backup-file luks-header.img
```

Treat the header backup like the disk: it is all an attacker needs to try passphrases offline, and it still opens with a passphrase you have since changed. A test shows it:

```text
$ cryptsetup luksRemoveKey disk.img old-pass.txt
$ cryptsetup open --test-passphrase --key-file old-pass.txt disk.img
No key available with this passphrase.
$ cryptsetup open --test-passphrase --header luks-header.img --key-file old-pass.txt disk.img
$ echo $?
0
```

So when a passphrase has leaked, removing its slot isn't enough if a copy of the header may exist. `cryptsetup reencrypt` creates a new volume key.

In `luksDump`, read the `PBKDF` lines of each slot. This is the default of cryptsetup 2.7 on a 4-core machine, where one guess costs 1 GiB of memory and about two seconds:

```text
	PBKDF:      argon2id
	Time cost:  5
	Memory:     1048576
	Threads:    4
```

A slot with much lower values, or an old `pbkdf2` slot next to it, is the one to attack.

## Open a Disk Image (Forensics, CTFs)

```bash
sudo cryptsetup open --type luks disk.img evidence
sudo mount -o ro /dev/mapper/evidence /mnt
```

To crack the passphrase, extract a hash with `luks2john` or give Hashcat the header (mode `14600` for LUKS1). LUKS2 with Argon2 needs Hashcat 7 or later (mode `34100`).

## Related Notes

- [[Symmetric Encryption]] — AES and passphrase-based keys
- [[Hashcat]] / [[John Basics]] — cracking the passphrase
- [[Password Hashing]] — PBKDF2 and Argon2

## References

- [man7.org: cryptsetup-luksFormat(8)](https://man7.org/linux/man-pages/man8/cryptsetup-luksFormat.8.html)
- [man7.org: cryptsetup-luksHeaderBackup(8)](https://man7.org/linux/man-pages/man8/cryptsetup-luksHeaderBackup.8.html)
- Based on: TryHackMe, [*Linux System Hardening*](https://tryhackme.com/room/linuxsystemhardening)
