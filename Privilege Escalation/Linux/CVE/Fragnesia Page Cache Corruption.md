---
title: "Fragnesia Page Cache Corruption (CVE-2026-46300)"
created: 2026-11-15
updated: 2026-12-24
type: technique
tags: [cve, linux, privesc, kernel, technique]
---

# Fragnesia (CVE-2026-46300)

A local privilege escalation in the Linux kernel. CVSS v3.1 7.8 High (`AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`). The CVE record has no v4 score. Disclosed May 13, 2026 by William Bowling with the V12 security team.

**Result:** unprivileged user → root, by changing `/usr/bin/su` in memory only.

**Affected:** kernels from 3.9 up to the fixed releases below, once they carry the Dirty Frag patch.

---

## Core Concepts

### Socket Buffers (skb)

When the kernel receives a network packet, it wraps it in an **sk_buff (skb)** — an envelope that holds metadata (source, destination, protocol) and **pointers to the actual data in RAM**. The data is stored in **fragments** — each fragment points to a page of RAM.

Normally, fragment pages are **private** to the network stack. Nobody else uses them. Writing to them is safe.

### splice() and Shared Fragments

`splice()` is a zero-copy system call. Instead of copying file data into a new buffer, it makes the skb's fragment point directly at the **[[Page Cache|page cache]]** — the kernel's RAM copy of the file. Now the fragment and the page cache are the **same physical memory**.

The kernel marks these fragments with a flag: **SKBFL_SHARED_FRAG** — a warning that says "this memory is shared, do NOT write to it." Any code that wants to modify the data must copy it to a private page first.

### The Bug: skb_try_coalesce() Strips the Flag

When the kernel merges two skbs for efficiency, `skb_try_coalesce()` moves fragments from one skb to another. It copies the page references but **does not copy the SKBFL_SHARED_FRAG flag**. The flag stays on the old skb (which gets discarded).

After the merge, the fragment still points at the page cache, but now has **no warning flag**. The kernel treats it as private memory.

```
Before merge:
  skb B: [fragment → page cache]  flag: SHARED = true

After merge:
  skb A: [fragment → page cache]  flag: SHARED = ??? (lost!)

  skb A thinks this is private memory. It's not.
```

![Packet B points to a page of /usr/bin/su in the page cache and is marked as shared. After the merge, packet A points to the same page without the mark, so the decryption writes into it](../../../Attachments/figures/fragnesia-flag-loss.svg)

This bug existed since **2013** (commit cef401de7be8) but was dormant for 13 years.

---

## The Dirty Frag Connection

### The Original Dirty Frag Bug (CVE-2026-43284)

`esp_input()` — the function that decrypts incoming ESP (IPsec) packets — had a fast path that decrypted **in-place** without checking if fragments were shared. If a splice'd page-cache fragment reached it, it would write decrypted data directly into the page cache.

### The Dirty Frag Patch (May 5, 2026)

The fix (commit f4c50a4034e6) did two things:
1. Made splice paths **set** SKBFL_SHARED_FRAG on page-cache fragments
2. Made `esp_input()` **check** the flag — if set, copy first, then decrypt

This fix was correct. But for the **first time ever**, a critical security decision depended on the flag being accurate.

### How the Patch Exposed Fragnesia (May 13, 2026)

The 2013 flag-stripping bug in `skb_try_coalesce()` was suddenly exploitable:

```
2013–2026:  coalesce strips the flag → nobody checks it → harmless
May 5:      esp_input() now trusts the flag for security
May 13:     Strip flag via coalesce → esp_input() sees no flag →
            decrypts in-place → page cache corrupted → root
```

**A security patch for one vulnerability activated a 13-year-old dormant bug.** Hyunwoo Kim, who found Dirty Frag, puts the effective window at roughly nine days, starting with that May 5 patch. Kernels without the Dirty Frag patch aren't safer: they are still open to Dirty Frag itself.

---

## The Exploit Chain

### Step 1: Set Up Capabilities

The attacker creates a **[[User Namespaces|user namespace]]** to get `CAP_NET_ADMIN` (needed to configure IPsec/XFRM). Any unprivileged user can do this unless the distribution restricts it.

### Step 2: Prepare the Target

Opens `/usr/bin/su` (a setuid root binary) and uses `splice()` to pipe it into a TCP socket. The skb's fragment now points at the page cache, with the SKBFL_SHARED_FRAG flag set correctly.

### Step 3: Strip the Flag

Network conditions trigger `skb_try_coalesce()`, which merges skbs and **drops the flag** from the page-cache fragment.

### Step 4: Trigger the Write

The attacker sends crafted encrypted data through an **ESP-in-TCP** connection (IPsec encapsulated in TCP). The XFRM subsystem receives it, and `esp_input()` decrypts using **AES-GCM in-place**. Since the flag is gone, it writes directly into the page cache.

AES-GCM decryption XORs the data with a keystream. The attacker picks the IV that gives the keystream byte they need, using a 256-entry lookup table, so each trigger sets **1 chosen byte**.

### Step 5: Corrupt the Binary

A small ELF stub that calls `setresuid`, `setresgid`, and `execve("/bin/sh")` is 192 bytes long. It replaces the start of the cached `/usr/bin/su` one byte at a time, and bytes that already have the right value need no trigger.

### Step 6: Get Root

```bash
# Exit the namespace
exit

# Run the corrupted binary from the host
/usr/bin/su
# Kernel loads from corrupted page cache
# setuid bit grants UID 0
# Shellcode executes → root shell
whoami   # root
```

Nothing was written to the disk, so the file there still has its original hash.

---

## More Variants of the Same Bug (CVE-2026-43503)

Fixing `skb_try_coalesce()` alone was not enough. Within two days, other helpers that move fragments were shown to lose the flag as well. One of them is `skb_segment()`, which splits large packets for GSO (Generic Segmentation Offload). V12 published a proof of concept for it on May 15, 2026.

Commit `48f6a5356a33` fixed them together, tracked as **CVE-2026-43503** (CVSS v3.1 8.8 from the kernel CNA, 7.0 from Red Hat, no v4 score):

- `__pskb_copy_fclone()`, `skb_shift()`, `skb_segment()`
- `skb_gro_receive()`, `skb_gro_receive_list()`
- `tcp_clone_payload()`

They all end in the same place, the in-place decrypt in `esp4`/`esp6`, so blocking those modules stops every variant.

---

## Detection

The exploit produces a syscall sequence that ordinary applications have no reason to create.

### Highest-Fidelity Signal

`setsockopt(TCP_ULP, "espintcp")` from a non-IPsec process. Legitimate espintcp use is almost exclusively strongSwan NAT traversal. Anything else is suspicious.

### auditd Rules

```bash
# setsockopt(fd, SOL_TCP=6, TCP_ULP=31, ...)
-a always,exit -F arch=b64 -S setsockopt -F a1=6 -F a2=31 -k fragnesia_ulp
# unshare() with the CLONE_NEWUSER bit set, alone or combined with other flags
-a always,exit -F arch=b64 -S unshare -F a0&=0x10000000 -k fragnesia_unshare
-a always,exit -F arch=b64 -S splice -F auid>=1000 -F auid!=unset -k fragnesia_splice
```

- `&=` tests a bit. The common form `a0=0x10000000` matches only `CLONE_NEWUSER` on its own and misses `unshare -Urn`, which passes `0x50000000`.
- `TCP_ULP` is also how kernel TLS is switched on, so expect hits from programs that use kTLS. auditd can't read the `"espintcp"` string argument, so check which process made the call.
- `clone()` and `clone3()` can create a user namespace too, so the `unshare` rule isn't complete.

### Falco Rule (sketch, not tested)

```yaml
- list: setuid_binaries
  items: [/usr/bin/su, /usr/bin/sudo, /usr/bin/passwd, /usr/bin/mount]

- rule: Potential Fragnesia exploit (espintcp ULP after splice)
  desc: Splice from a setuid binary, or TCP_ULP set by a process that isn't an IPsec daemon
  condition: >
    (evt.type = splice and fd.name in (setuid_binaries)) or
    (evt.type = setsockopt and evt.arg.optname = TCP_ULP and
     not proc.name in (charon, charon-systemd, pluto, swanctl))
  output: Possible page cache attack (proc=%proc.name cmd=%proc.cmdline user=%user.name file=%fd.name)
  priority: CRITICAL
  tags: [host, exploit, privilege_escalation, cve_2026_46300]
```

Check that your Falco version exposes `evt.arg.optname` for TCP-level options before relying on the second half.

### Key Syscalls

| Syscall | What to Watch | Signal Strength |
|---------|--------------|-----------------|
| `unshare(CLONE_NEWUSER \| CLONE_NEWNET)` | Unprivileged process creating both namespaces | High — first step |
| `setsockopt(TCP_ULP, "espintcp")` | Non-strongSwan process | Highest — very low false positive |
| `socket(AF_ALG, SOCK_SEQPACKET)` | Non-crypto process | Medium — also used in Copy Fail |
| `splice()` from setuid binary to TCP socket | Page-cache page entering network | High — trigger preparation |

### Blind Spots

The disk copy is clean, so any check of the on-disk file passes, and so does a normal scan after the page has been evicted. A hash taken with ordinary reads while the corrupted page is still cached does differ, see [[Page Cache]]. Don't count on that timing: detection should happen at the **syscall layer in real time**.

---

## Mitigation

### Kernel Patch

The fix (commit `f84eca581739`) makes `skb_try_coalesce()` propagate the SKBFL_SHARED_FRAG flag when transferring fragments. It and the CVE-2026-43503 fix are both in these stable releases:

`5.10.257`, `5.15.208`, `6.1.174`, `6.6.141`, `6.12.91`, `6.18.33`, `7.0.10`, and mainline `7.1`.

Distributions backport fixes under their own version numbers, so compare `uname -r` with the vendor's advisory.

### Interim: Module Denylist

Block the kernel modules the exploit depends on:

```bash
sudo sh -c 'printf "install esp4 /bin/false\ninstall esp6 /bin/false\ninstall rxrpc /bin/false\n" > /etc/modprobe.d/dirtyfrag.conf'
sudo rmmod esp4 esp6 rxrpc 2>/dev/null
sudo sh -c 'echo 3 > /proc/sys/vm/drop_caches'
```

Only `esp4` and `esp6` matter for Fragnesia. `rxrpc` is there for Dirty Frag's second bug, CVE-2026-43500. If `rmmod` reports that a module is in use, reboot.

**Warning:** This breaks legitimate IPsec (strongSwan, libreswan) and AFS. Safe for most server workloads that don't use these protocols. If you already applied the Dirty Frag modprobe denylist, you're already protected.

### Disable Unprivileged User Namespaces

```bash
sudo sysctl -w user.max_user_namespaces=0           # any distro, Red Hat's alternative that keeps IPsec
sudo sysctl -w kernel.unprivileged_userns_clone=0   # Debian kernels only, deprecated
```

Blocks the exploit's first step but breaks rootless containers, Flatpak, and some browser sandboxing. See [[User Namespaces]].

---

## Bug Class

Fragnesia is not a single bug — it's a **class**. Any kernel function that transfers fragments between skbs and fails to copy SKBFL_SHARED_FRAG is a potential variant. Six more were fixed in CVE-2026-43503 within two weeks. The ESP bug behind Dirty Frag sat unnoticed for about nine years, and Fragnesia was public about a week after its patch. Hyunwoo Kim expects more variants as long as ESP keeps its in-place decrypt path.

---

## MITRE ATT&CK

| Technique | ID | Where |
|-----------|-----|-------|
| Exploitation for Privilege Escalation | T1068 | The kernel LPE |
| Abuse Elevation Control: Setuid/Setgid | T1548.001 | execve of corrupted `/usr/bin/su` |
| Escape to Host | T1611 | Possible from inside a container. Canonical noted on May 14 that no public PoC did this yet |
| Indicator Removal | T1070 | Manual `drop_caches` after exploitation |

---

## Related Notes

- [[Page Cache]]
- [[User Namespaces]]
- [[Dirty COW (CVE-2016-5195)]]

## References

- [oss-security: Fragnesia disclosure](https://www.openwall.com/lists/oss-security/2026/05/13/3)
- [CVE record: CVE-2026-46300](https://cveawg.mitre.org/api/cve/CVE-2026-46300)
- [Linux commit 48f6a5356a33: propagate shared-frag marker](https://github.com/torvalds/linux/commit/48f6a5356a33dd78e7144ae1faef95ffc990aae0)
- [Red Hat: RHSB-2026-003 mitigation](https://access.redhat.com/security/vulnerabilities/RHSB-2026-003)
- Based on: TryHackMe, [*CVE-2026-46300: Fragnesia*](https://tryhackme.com/room/cve202646300)
