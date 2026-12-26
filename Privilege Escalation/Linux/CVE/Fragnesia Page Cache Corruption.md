---
title: "Fragnesia Page Cache Corruption (CVE-2026-46300)"
created: 2026-11-15
updated: 2026-12-25
type: technique
tags: [cve, linux, privesc, kernel, technique]
---

# Fragnesia (CVE-2026-46300)

A local privilege escalation in the Linux kernel. CVSS v3.1 7.8 High (`AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`). The CVE record has no v4 score. Disclosed May 13, 2026 by William Bowling with the V12 security team.

**Result:** unprivileged user → root, by changing `/usr/bin/su` in memory only.

**Affected:** kernels from 3.9 up to the fixed releases below, once they carry the Dirty Frag patch.

---

## How It Works

The kernel can place a page of a file into a network packet without copying it. Such a page must not be modified, so the packet carries a flag that marks it as shared. Fragnesia is a bug in the function that merges two packets: the flag is lost, and IPsec decryption then writes its output into the page. If that page belongs to `/usr/bin/su`, the attacker changes a SUID root program.

Three kernel functions are involved:

| Function | Purpose | Role in the exploit |
|------|-----------|-----------|
| `splice()` | Moves file data to a socket without copying it | Places the [[Page Cache\|page cache]] page of the file in a packet |
| `skb_try_coalesce()` | Merges two packet buffers to save memory | Loses the flag |
| `esp_input()` | Decrypts incoming IPsec (ESP) packets | Writes into the page |

### Socket Buffers and Shared Fragments

The kernel stores a packet in a `struct sk_buff`, or **skb**. The payload can be held in **fragments**, each of which is a reference to a memory page with an offset and a length. For data received from a network card, these pages belong only to the packet.

After `splice()`, the reference points to the page cache, so the packet shares its memory with every program that reads the file. The kernel records this in the flag `SKBFL_SHARED_FRAG`. Code that modifies the payload has to check the flag and, if it is set, work on a private copy.

### The Bug: skb_try_coalesce() Drops the Flag

The flag is stored per skb, not per page or fragment. When `skb_try_coalesce()` appends the fragments of packet B to packet A, it transfers the references but not the flag. Packet A then references a page cache page while its flag says that all of its pages are private.

![Packet B points to a page of /usr/bin/su in the page cache and is marked as shared. After the merge, packet A points to the same page without the flag, so the decryption writes into it](../../../Attachments/figures/fragnesia-flag-loss.svg)

The faulty code dates from 2013, commit `cef401de7be8`.

---

## Relation to Dirty Frag

The missing flag had no consequence for this attack as long as the ESP code didn't check it. That code had a separate vulnerability, **Dirty Frag** (CVE-2026-43284): `esp_input()` decrypted packets in place even when their pages belonged to a file.

| Kernel | `splice()` sets the flag | `esp_input()` checks the flag | Flag kept when packets are merged | Result |
|--|--|--|--|--|
| Before May 5, 2026 | For TCP, not for UDP | No | No | Vulnerable to Dirty Frag |
| Dirty Frag patch, May 5 (commit `f4c50a4034e6`) | Yes | Yes, copies first | **No** | Dirty Frag fixed, vulnerable to Fragnesia |
| Fragnesia patch (commit `f84eca581739`) | Yes | Yes | Yes | Fixed for this function |

The Dirty Frag patch is correct, but its new check relies on the flag being accurate. Fragnesia was published on May 13. Hyunwoo Kim, who found Dirty Frag, puts the effective window at roughly nine days, starting with the May 5 patch. Kernels without the Dirty Frag patch aren't safer: they are still open to Dirty Frag itself.

---

## The Exploit Chain

### Preparation

1. Create a [[User Namespaces|user namespace]] with its own network namespace. This gives an ordinary user `CAP_NET_ADMIN`, which is required to configure IPsec, unless the distribution restricts unprivileged namespaces.
2. Install an IPsec state with a known key.
3. Open a TCP connection and control both ends of it. ESP can be encapsulated in TCP (**ESP-in-TCP**), which is how the packets reach `esp_input()`.

### Writing One Byte

The packet references the cached page of `/usr/bin/su` the whole time. What changes is the flag, and how the kernel treats the data:

| After this action | Flag | Kernel's treatment of the page |
|-------------------|------|--------------------------------|
| `splice()` sends a part of the file through the TCP connection | Set | Shared. A change requires a private copy |
| The receiving side merges the packet with the previous one | Lost | Private to the packet |
| The socket is switched to ESP-in-TCP | Lost | Queued data is an encrypted packet and is decrypted in place, in the page cache |

The attacker still has to control the result. AES-GCM decryption XORs the data with a keystream that depends on the key and the nonce. The attacker knows the key and the current byte of the file, so they can calculate which keystream byte produces the desired value. A lookup table prepared in advance holds a nonce for each of the 256 possible keystream bytes.

### Payload

The payload is a 192-byte ELF program that sets the UID and GID to 0 and starts `/bin/sh`. Repeating the write replaces the beginning of the cached `/usr/bin/su`. Bytes that already have the right value are skipped.

### Root Shell

The modified program has to be started outside the namespace, because UID 0 inside it isn't root on the host:

```bash
exit              # leave the namespace
/usr/bin/su       # SUID root, runs the modified copy from the page cache
whoami            # root
```

## More Variants of the Same Bug (CVE-2026-43503)

`skb_try_coalesce()` wasn't the only affected function. On May 15, 2026, V12 published a proof of concept for `skb_segment()`, which splits a large packet into smaller ones for GSO (Generic Segmentation Offload) and loses the flag in the same way.

Commit `48f6a5356a33` fixed the following functions together, tracked as **CVE-2026-43503** (CVSS v3.1 8.8 from the kernel CNA, 7.0 from Red Hat, no v4 score):

- `__pskb_copy_fclone()`, `skb_shift()`, `skb_segment()`
- `skb_gro_receive()`, `skb_gro_receive_list()`
- `tcp_clone_payload()`

They all end in the same place, the in-place decrypt in `esp4`/`esp6`, so blocking those modules stops every variant.

---

## Detection

The file on disk stays unchanged, so detection has to rely on the system calls that the exploit needs. In order of signal strength:

| Exploit step | System call | Signal strength |
|---------------------|-------------|------------------|
| Switches a TCP socket to ESP | `setsockopt(TCP_ULP, "espintcp")` | Very high. Only IPsec software uses it, such as libreswan when it encapsulates ESP in TCP |
| Sends a SUID program into a socket | `splice()` with `/usr/bin/su` as the source | High. Ordinary software has no reason to do this |
| Creates its own user and network namespace | `unshare(CLONE_NEWUSER \| CLONE_NEWNET)` | Medium. Useful on servers without containers, frequent on container hosts |
| Uses the kernel's crypto interface | `socket(AF_ALG, SOCK_SEQPACKET)` | Low on its own. Copy Fail uses it as well, so one rule covers both |

### auditd Rules

```bash
# setsockopt(fd, SOL_TCP=6, TCP_ULP=31, ...)
-a always,exit -F arch=b64 -S setsockopt -F a1=6 -F a2=31 -k tcp_ulp
# unshare() with the CLONE_NEWUSER bit set, alone or combined with other flags
-a always,exit -F arch=b64 -S unshare -F a0&=0x10000000 -k new_userns
-a always,exit -F arch=b64 -S splice -F auid>=1000 -F auid!=unset -k user_splice
```

- `&=` tests a bit. The common form `a0=0x10000000` matches only `CLONE_NEWUSER` on its own and misses `unshare -Urn`, which passes `0x50000000`.
- `TCP_ULP` is also how kernel TLS is switched on, so expect hits from programs that use kTLS. auditd can't read the `"espintcp"` string argument, so check which process made the call.
- `clone()` and `clone3()` can create a user namespace too, so the `unshare` rule isn't complete.

### Falco Rule (sketch, not tested)

```yaml
- rule: SUID program used as splice source
  desc: A process splices a SUID root program, which ordinary software has no reason to do
  condition: >
    evt.type = splice and (evt.arg.fd_in endswith /usr/bin/su
    or evt.arg.fd_in endswith /usr/bin/sudo
    or evt.arg.fd_in endswith /usr/bin/passwd
    or evt.arg.fd_in endswith /usr/bin/mount)
  output: SUID program spliced (file=%evt.arg.fd_in command=%proc.cmdline parent=%proc.pname user=%user.name)
  priority: CRITICAL
  tags: [host, page_cache, T1068]
```

The rule covers any page cache attack that splices one of the listed files, so extend the list with the other SUID programs on your hosts. For a splice, `fd.name` is the destination, so the rule reads the source from `evt.arg.fd_in`.

Falco has no name for the `TCP_ULP` option, so the socket step can't be matched there. Use the auditd rule `tcp_ulp` for it.

### Blind Spots

The disk copy is clean, so any check of the on-disk file passes, and so does a normal scan after the page has been evicted. A hash taken with ordinary reads while the corrupted page is still cached does differ, see [[Page Cache]]. Don't count on that timing: detection should happen at the **syscall layer in real time**.

---

## Mitigation

### Kernel Patch

Commit `f84eca581739` makes `skb_try_coalesce()` pass on the flag together with the fragments. These stable releases contain it and the CVE-2026-43503 fix:

`5.10.257`, `5.15.208`, `6.1.174`, `6.6.141`, `6.12.91`, `6.18.33`, `7.0.10`, and mainline `7.1`.

Distributions backport fixes under their own version numbers, so compare `uname -r` with the vendor's advisory.

### Interim: Module Denylist

Until the patched kernel is running, prevent the ESP modules from loading:

```bash
sudo sh -c 'printf "install esp4 /bin/false\ninstall esp6 /bin/false\ninstall rxrpc /bin/false\n" > /etc/modprobe.d/dirtyfrag.conf'
sudo rmmod esp4 esp6 rxrpc 2>/dev/null
sudo sh -c 'echo 3 > /proc/sys/vm/drop_caches'
```

Only `esp4` and `esp6` matter for Fragnesia. `rxrpc` is there for Dirty Frag's second bug, CVE-2026-43500. If `rmmod` reports that a module is in use, reboot.

Check first whether the host needs these modules. `esp4` and `esp6` carry IPsec tunnels (strongSwan, libreswan), and `rxrpc` belongs to the AFS file system. `ip xfrm state` lists active tunnels. If the same denylist is already in place against Dirty Frag, no further change is needed.

### Disable Unprivileged User Namespaces

```bash
sudo sysctl -w user.max_user_namespaces=0           # any distro, Red Hat's alternative that keeps IPsec
sudo sysctl -w kernel.unprivileged_userns_clone=0   # Debian kernels only, deprecated
```

Without a user namespace, an ordinary user can't obtain `CAP_NET_ADMIN`, so the preparation fails. The setting also breaks rootless containers, Flatpak, and the sandbox of some browsers. See [[User Namespaces]].

---

## Bug Class

Fragnesia is one instance of a bug class: every kernel function that moves fragments between skbs has to preserve `SKBFL_SHARED_FRAG`, and each one that doesn't is a potential variant. CVE-2026-43503 fixed six more within two weeks. Hyunwoo Kim expects further variants for as long as ESP decrypts in place. The ESP bug behind Dirty Frag went unnoticed for about nine years, while Fragnesia was public about a week after its patch.

---

## MITRE ATT&CK

| Technique | ID | Where |
|-----------|-----|-------|
| Exploitation for Privilege Escalation | T1068 | Modifying the cached file through the kernel vulnerability |
| Indicator Removal | T1070 | Running `drop_caches` afterwards, which restores the clean copy |
| Abuse Elevation Control: Setuid/Setgid | T1548.001 | Running the modified `/usr/bin/su` |
| Escape to Host | T1611 | Possible from inside a container. Canonical noted on May 14 that no public PoC did this yet |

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
