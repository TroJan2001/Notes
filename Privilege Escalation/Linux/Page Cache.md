---
title: "Linux Page Cache"
created: 2026-11-15
updated: 2026-12-25
type: concept
tags: [linux, kernel, memory, concept]
---

# Linux Page Cache

The **page cache** is the part of RAM in which the kernel keeps file data it has read from disk, in pages of usually 4 KiB. Later reads are served from memory, which is much faster than the disk.

```
Disk:  /usr/bin/su  [permanent, slow]
         |
         v  (first read loads it)
RAM:   page cache   [fast, shared by everyone]
```

All processes that read or execute the file share the same cached pages, regardless of the user. When the kernel needs the memory for something else, it evicts pages, and the next read loads them from disk again.

---

## Why It Matters for Security

There is **one page cache per kernel**, and no isolation feature divides it. These all read the same copy:

- Every user and every process
- Every container on the host, because they use the host's kernel
- Every namespace, user namespaces included

![The page cache holds one copy of /usr/bin/su that every shell, container and hash tool reads. A kernel bug that changes this copy changes what everyone runs, while the disk stays clean](../../Attachments/figures/page-cache-vs-disk.svg)

Modifying a cached page therefore changes the file **for every process on the system**. In the 2026 bugs listed below, the file on disk stays clean. Normally a changed page gets a "dirty" mark, and the kernel writes marked pages back. These bugs change the bytes without setting the mark.

That makes these attacks hard to see with file integrity checks:

- **Offline or on-disk checks** see a clean file, because the disk never changed.
- **Ordinary reads** (`cat`, `sha256sum`) are served from the cache, so while the page is still there they return the corrupted bytes. A hash taken at that moment differs. After eviction or a reboot it matches again.
- **Direct I/O** bypasses the cache, so comparing the two exposes a corrupted page:

```bash
sha256sum /usr/bin/su                                              # what the system runs
dd if=/usr/bin/su iflag=direct bs=4096 status=none | sha256sum     # what is on disk
```

The two hashes should be equal. A scheduled scan is likely to miss the window, so rely on runtime detection.

---

## How Attackers Abuse It

The exploits follow the same pattern:

1. Read a security-relevant file. Any user can read `/usr/bin/su` or `/etc/passwd`, which loads it into the page cache.
2. Use a kernel vulnerability to write to the cached pages without write permission on the file.
3. Gain root through the modified content. A SUID root program such as `/usr/bin/su` then runs the attacker's code with UID 0. In `/etc/passwd`, changing the UID field of an account to 0 has the same effect.

The vulnerabilities differ in the write primitive:

| CVE | Name | Write Primitive |
|-----|------|----------------|
| CVE-2016-5195 | [[Dirty COW (CVE-2016-5195)\|Dirty COW]] | Race condition in copy-on-write |
| CVE-2022-0847 | Dirty Pipe | Pipe buffer flag manipulation |
| CVE-2026-31431 | Copy Fail | 4-byte write through `algif_aead` (crypto API) |
| CVE-2026-43284 | Dirty Frag (ESP) | 4-byte write through ESP in-place decrypt |
| CVE-2026-43500 | Dirty Frag (RxRPC) | 8-byte write through RxRPC |
| CVE-2026-46300 | [[Fragnesia Page Cache Corruption\|Fragnesia]] | 1-byte write: skb fragment flag stripping + ESP in-place decrypt |

Dirty COW needs to win a race. Copy Fail and Fragnesia are logic flaws that were published as working without one. They also differ in what the attacker needs first: the ESP variants need `CAP_NET_ADMIN` from a [[User Namespaces|user namespace]], while Copy Fail and the RxRPC variant don't need a namespace at all.

| CVE | Introduced | Fixed in Mainline | Interim Mitigation |
|-----|-----------|-------------------|--------------------|
| CVE-2026-31431 | 4.14 (`72548b093ee3`) | 7.0 (`a664bf3d603d`) | Block the `algif_aead` module |
| CVE-2026-43284 | 4.11 (`cac2661c53f3`) | 7.1 (`f4c50a4034e6`) | Block `esp4` and `esp6` |
| CVE-2026-43500 | 5.3 per the CVE record (`d0d5c0cd1e71`) | 7.1 (`aa54b1d27fe0`) | Block `rxrpc` |
| CVE-2026-46300 | 3.9 (`cef401de7be8`) | 7.1 (`f84eca581739`) | Block `esp4` and `esp6` |

Stable branches got backports, so check your distribution's advisory rather than the version number alone. CISA added Copy Fail to its Known Exploited Vulnerabilities catalog on May 1, 2026.

---

## Cleanup

The modified page isn't marked as dirty, so the kernel treats it as a clean page that can be discarded:

```bash
sudo sh -c 'echo 3 > /proc/sys/vm/drop_caches'
```

The next access reads the original file from disk. A reboot has the same effect. `drop_caches` skips pages that a running process has mapped, so end such processes first and compare the hashes again afterwards.

Until the page is dropped, every start of the program runs the attacker's code, so clean up directly after a test. After an incident, save a copy of the modified file first if it is needed as evidence.

---

## Related Notes

- [[Fragnesia Page Cache Corruption]]
- [[Dirty COW (CVE-2016-5195)]]
- [[User Namespaces]]

## References

- [Xint: Copy Fail, the page cache write and its impact](https://xint.io/blog/copy-fail-linux-distributions)
- [Qualys: Dirty Frag, using the page caches as an attack surface](https://blog.qualys.com/?p=40409)
- [V4bel: Dirty Frag write-up](https://github.com/v4bel/dirtyfrag)
- [oss-security: CVE-2026-31431 Copy Fail](https://openwall.com/lists/oss-security/2026/04/29/23)
