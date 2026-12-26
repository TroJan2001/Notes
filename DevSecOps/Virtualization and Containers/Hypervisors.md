---
title: "Hypervisors"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, containers, devsecops]
---

A hypervisor runs virtual machines. It splits one physical machine's CPU, memory and devices between guests, each with its own operating system and kernel. Hypervisors are grouped by what they run on.

![Type 1 runs directly on the hardware. Type 2 is an application on a normal operating system. KVM is a kernel module, so a full Linux system is the hypervisor](../../Attachments/figures/hypervisor-types.svg)

## Type 1 and Type 2

| | Type 1 (bare metal) | Type 2 (hosted) |
|---|---------------------|-----------------|
| Runs on | The hardware, without a general-purpose operating system underneath | An ordinary Windows, macOS or Linux system, as an application |
| Typical use | Servers and data centers with many VMs | Desktops, development and test labs |
| Management | Remote, through a web console, client or API | Local, in the application's window |
| Who controls the guests | Whoever controls the hypervisor or its management system | Whoever controls the host operating system |
| Products | Xen, Microsoft Hyper-V, VMware ESXi | Oracle VirtualBox, Parallels Desktop, VMware Workstation and Fusion |

Hyper-V and Xen run a privileged management system next to the guests (the root partition or `dom0`). It needs the same protection as the hypervisor itself.

**KVM** doesn't fit the split neatly. It is a Linux kernel feature, so guests run at the hardware level while the host is still a full Linux system. Proxmox VE and most Linux-based virtualization build on it.

## How a Guest Is Kept Inside

- **CPU** — processors with virtualization extensions (Intel VT-x, AMD-V) run guest code directly, in a separate guest mode. When the guest does something it may not do itself, the CPU stops it and hands control to the hypervisor. That handover is a **VM exit**.
- **Memory** — the guest manages its own page tables, and a second set of tables, owned by the hypervisor, maps what the guest believes is physical memory to the real pages. A guest can't name a page it wasn't given.
- **Devices** — disks and network cards are usually software. That emulation code reads data the guest controls, so a bug in it is a classic way out.

Two consequences for security: fewer emulated devices mean less to attack, and an emulator **without** hardware virtualization isn't a boundary. QEMU's security policy covers guest isolation only together with an accelerator such as KVM, and says not to rely on it otherwise.

## Names That Get Mixed Up

| Product | What it is |
|---------|------------|
| **vSphere** | VMware's suite: ESXi is the hypervisor, vCenter manages many of them |
| **Proxmox VE** | Management platform on Debian, using KVM for VMs and LXC for containers |
| **QEMU** | Emulator that provides the virtual hardware. Alone it emulates in software, with KVM it runs guests at near native speed |

## Security View

- **VM escape** — code in a guest breaking into the hypervisor, for example through a bug in an emulated device. Serious, because every other guest is behind the same wall
- **Management plane** — vCenter, ESXi and Proxmox web consoles are the more common way in. Access there means access to every VM, its disks and its snapshots
- **Snapshots and disk images** — a copied domain controller disk contains `NTDS.dit`. No escape needed

### Example: the ESXi Chain of March 2025

Broadcom's advisory VMSA-2025-0004 fixed three bugs, and Broadcom had information suggesting that all three were already being exploited. Together they show the layers an escape has to cross:

| Step | CVE | Gives |
|------|-----|-------|
| 1 | CVE-2025-22226 (out-of-bounds read in HGFS) | Leaks memory of the guest's VMX process on the host |
| 2 | CVE-2025-22224 (VMCI, CVSS v3 9.3) | Code running as that VMX process |
| 3 | CVE-2025-22225 (arbitrary write) | From the VMX process into the ESXi kernel |

The attacker needs administrator rights **inside** the guest first, which on a shared host any customer has.

### Am I in a VM?

```bash
systemd-detect-virt                 # kvm, vmware, oracle, microsoft, docker ... or none
lscpu | grep -i hypervisor          # Hypervisor vendor: KVM
grep -c -w hypervisor /proc/cpuinfo # CPU flag that hypervisors set for their guests
cat /sys/class/dmi/id/product_name  # often the product's name
```

In a container, `systemd-detect-virt` names the container first. Use `systemd-detect-virt --vm` to ask only about the machine under it.

### Hardening

- Put management interfaces in their own network, with MFA, and never on the internet.
- Patch the hosts like any other exposed system. Moving guests to another host first avoids downtime.
- Remove virtual hardware a guest doesn't use, such as floppy, USB and shared folders.
- Limit who can take snapshots and export disks, and log it.

## Related Notes

- [[Containers]] — isolation without a second kernel
- [[Credential Extraction & Abuse]] — what `NTDS.dit` gives away
- [[Kubernetes]] / [[Docker]]

## References

- [QEMU documentation: introduction](https://www.qemu.org/docs/master/system/introduction.html)
- [QEMU documentation: security](https://www.qemu.org/docs/master/system/security.html)
- [Broadcom: VMSA-2025-0004](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/25390)
- [Proxmox VE Administration Guide: introduction](https://pve.proxmox.com/pve-docs/chapter-pve-intro.html)
- Based on: TryHackMe, [*Virtualization and Containers*](https://tryhackme.com/room/virtualizationandcontainers)
