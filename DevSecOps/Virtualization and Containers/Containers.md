---
title: "Containers"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, containers, devsecops]
---

A container is a group of processes that the kernel isolates from the rest of the system and that comes packaged with its own file system. Unlike a virtual machine, it has **no kernel of its own**: every container on a host shares the host kernel.

![Virtual machines each bring their own kernel on top of a hypervisor. Containers are processes on one shared host kernel](../../Attachments/figures/vm-vs-container-layers.svg)

## How Isolation Works

| Kernel feature | What it isolates |
|----------------|------------------|
| **Namespaces** | What a process sees: PIDs, mounts, network, host name, IPC, users |
| **cgroups** | What it can use: CPU, memory, I/O, number of processes |
| **Capabilities** | Which parts of root's power it keeps |
| **seccomp**, **AppArmor / SELinux** | Which system calls and files it may touch |

A container engine such as Docker or Podman prepares an image and a configuration file, and a low-level runtime, usually `runc`, creates the process with these restrictions. The format of that file is an open standard (OCI), which is why images and runtimes from different projects work together.

### See It From the Host

There is no "container" object in the kernel, only a process with other namespaces. Compare both views of the same `sleep`:

```bash
docker run -d --rm --name n1 alpine:3 sleep 300
P=$(docker inspect -f '{{.State.Pid}}' n1)
grep NSpid /proc/$P/status
for n in pid mnt net user; do echo "$n $(readlink /proc/self/ns/$n) $(readlink /proc/$P/ns/$n)"; done
```

```
NSpid:	30567	1
pid pid:[4026531836] pid:[4026532880]
mnt mnt:[4026531832] mnt:[4026532877]
net net:[4026531833] net:[4026532881]
user user:[4026531837] user:[4026531837]
```

- **One process, two numbers.** It is PID 30567 on the host and PID 1 inside.
- **A different inode number means a different namespace.** PID, mount and network are separate here.
- **The user namespace is the same.** Docker doesn't separate it by default, so UID 0 in this container **is** UID 0 on the host, held back only by dropped capabilities, seccomp and the mount namespace. Rootless mode, `userns-remap` or `hostUsers: false` in Kubernetes change that, see [[User Namespaces]].

![A container's namespaces. The same sleep process is PID 30567 on the host and PID 1 in the container, with its own mounts and network, while the user namespace is shared by default](../../Attachments/figures/container-namespaces.svg)

## Containers or Virtual Machines

| | Container | Virtual machine |
|---|-----------|-----------------|
| Kernel | Shared with the host | Its own |
| Isolation boundary | Host kernel | [[Hypervisors\|Hypervisor]] |
| A kernel exploit inside gives | The host | The guest only |

The shared kernel is the security trade-off: containers are lightweight and portable, but a kernel bug or a loose configuration reaches the host.

When the code inside isn't trusted, put a second boundary back:

| Approach | Example | What stands between container and host kernel |
|----------|---------|----------------------------------------------|
| Containers in a lightweight VM | Kata Containers, Firecracker | A guest kernel and the hypervisor |
| Application kernel | gVisor (`runsc`) | A kernel written in Go that runs as a normal process and answers the system calls |

## What Counts as an Escape

| Way out | Needs |
|---------|-------|
| Loose configuration | `--privileged`, the Docker socket, `--pid=host`, a writable host path. By far the first thing to check, because no bug is needed |
| Kernel bug | A flaw that is reachable from inside, such as the ones in [[Page Cache]] |
| Runtime bug | A flaw in `runc` or containerd, for example CVE-2024-21626: `runc` before 1.1.12 left a handle to a host directory open, so a malicious image could start with its working directory on the host |

## Common Misunderstandings

- **"Root in the container is harmless."** By default it is the host's UID 0 with fewer capabilities. Run the process as another user.
- **"The image is small, so it is safe."** Fewer tools slow an attacker down, but the kernel is the same.
- **"It has its own IP, so it is isolated."** The network namespace is separate, but by default containers on Docker's default bridge can talk to each other.

## Related Notes

- [[Docker]] — building and running containers
- [[Linux Sandboxing & Access Control]] / [[Control Groups (cgroups)]] — the kernel features
- [[Container Capabilities]] / [[Abusing Namespaces]] — escapes

## References

- [NIST SP 800-190: Application Container Security Guide](https://csrc.nist.gov/pubs/sp/800/190/final)
- [Docker Docs: Docker Engine security](https://docs.docker.com/engine/security/)
- [gVisor: what it is and what it isn't](https://github.com/google/gvisor)
- [runc advisory GHSA-xr7r-f8xq-vfvv: CVE-2024-21626](https://github.com/opencontainers/runc/security/advisories/GHSA-xr7r-f8xq-vfvv)
- Based on: TryHackMe, [*Virtualization and Containers*](https://tryhackme.com/room/virtualizationandcontainers)
