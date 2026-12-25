---
title: "User Namespaces"
created: 2026-11-15
updated: 2026-12-24
type: concept
tags: [linux, kernel, containers, namespaces, concept]
---

# User Namespaces

A **namespace** gives a process its own isolated view of a system resource. Linux has several types:

| Namespace | Isolates |
|-----------|----------|
| PID | Process IDs — process sees its own PID tree |
| Network | Network stack — own interfaces, routes, firewall |
| Mount | Filesystem mounts |
| User | User/group IDs |
| UTS | Hostname |
| IPC | Inter-process communication |
| Cgroup | Cgroup root directory |
| Time | Boot and monotonic clocks |

The important one for exploitation: **user namespaces**.

---

## How User Namespaces Work

Since Linux 3.8, any unprivileged user can create a user namespace, unless the distribution restricts it (see below). Inside it, they're mapped to **UID 0 (root)**. This "fake root" gets real kernel capabilities — but only within the namespace.

```bash
# As regular user (uid=1000)
$ unshare --user --net --map-root-user

# Now inside the namespace
# id
uid=0(root) gid=0(root)

# This "root" can:
#   - Create network interfaces (CAP_NET_ADMIN)
#   - Configure IPsec/XFRM
#   - Set up firewall rules
#   - Bind to privileged ports
#
# This "root" CANNOT:
#   - Read /root/ on the host
#   - Kill host processes
#   - Mount host disks (with --mount it can mount tmpfs and other safe types)
#   - Modify files owned by real root
```

![The uid_map file translates UID 0 inside the namespace to UID 1000 outside. New files belong to UID 1000 on the host, and files of the real root appear as owner 65534](../../Attachments/figures/user-namespace-uid-map.svg)

The capabilities are scoped to the namespace. The kernel tracks that this UID 0 maps to the host's UID 1000, and blocks any operation that would affect the real host.

---

## Why Attackers Use Them

Many kernel subsystems require capabilities like `CAP_NET_ADMIN` to configure. Without user namespaces, only real root can do this — making exploitation pointless (you're already root).

User namespaces break that chicken-and-egg problem:

```
Without namespaces:
  Need root to set up exploit → but exploit gives root → useless

With namespaces:
  Create namespace as regular user → get CAP_NET_ADMIN →
  set up the exploit → corrupt something global (like page cache) →
  exit namespace → trigger corruption on the host → real root
```

The key insight: some resources like the **page cache** are **global** — shared across all namespaces. A process inside a namespace can corrupt them, exit the namespace, and the corruption is still there on the host.

---

## Container Implications

Containers use namespaces for isolation. **Rootless** container runtimes (rootless Docker, Podman) let unprivileged users run containers by creating user namespaces. This means:

- A process inside a rootless container has all the capabilities needed for namespace-based kernel exploits
- The page cache is shared between the container and the host
- No special container privileges (like `--privileged`) are needed
- Multi-tenant Kubernetes clusters, shared CI runners, and any host running rootless containers are exposed

This is why kernel privilege escalation CVEs that use namespaces are especially dangerous in container environments.

---

## Disabling User Namespaces

Some hardened systems disable unprivileged user namespace creation:

```bash
# Any distro (requires root)
sudo sysctl -w user.max_user_namespaces=0

# Debian kernels only, deprecated in favour of the setting above
sysctl kernel.unprivileged_userns_clone              # 1 = allowed, 0 = blocked
sudo sysctl -w kernel.unprivileged_userns_clone=0

# Ubuntu: AppArmor restriction
sysctl kernel.apparmor_restrict_unprivileged_userns  # 1 = restricted, 0 = not restricted
```

| Setting | Where It Exists | Default |
|---------|-----------------|---------|
| `user.max_user_namespaces` | Mainline kernel. A per-user limit that also applies to root | Large number, so allowed |
| `kernel.unprivileged_userns_clone` | Debian's own patch, not in mainline | Allowed since Debian 11 (kernel 5.10), blocked before |
| `kernel.apparmor_restrict_unprivileged_userns` | Ubuntu with AppArmor | Added in 23.10 but off, on by default since 24.04 |

**Ubuntu's version works differently.** An unconfined program can still create the namespace, but AppArmor denies it the capabilities inside. A program gets them only through a profile that allows `userns`. Ubuntu documents known bypasses, such as entering a permissive profile with `aa-exec`, so treat it as a smaller attack surface and not as a boundary. A quick check from a low-privileged shell:

```bash
unshare -Urn ip link set lo up && echo "namespace capabilities work"
```

This breaks rootless containers and some sandboxing (Chromium, Firefox), so it's a tradeoff. But it blocks an entire class of kernel exploits that rely on namespace capabilities.

---

## Related Notes

- [[Page Cache]]
- [[Fragnesia Page Cache Corruption]]
- [[Abusing Namespaces]] — escaping a container through shared namespaces
- [[Kubernetes Pentesting]] — `hostUsers: false` for pods

## References

- [Linux manual: user_namespaces(7)](https://man7.org/linux/man-pages/man7/user_namespaces.7.html)
- [Linux manual: namespaces(7), /proc/sys/user limits](https://man7.org/linux/man-pages/man7/namespaces.7.html)
- [Debian 11 release notes: unprivileged user namespaces](https://www.debian.org/releases/bullseye/amd64/release-notes/ch-information)
- [Ubuntu 24.04 release notes: user namespace restrictions](https://documentation.ubuntu.com/release-notes/24.04/)
