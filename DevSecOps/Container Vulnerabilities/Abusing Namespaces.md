---
title: "Abusing Namespaces"
created: 2026-03-11
updated: 2026-12-24
type: technique
tags: [containers, devsecops, exploitation, linux, technique]
---

Namespaces give a container its own view of processes, mounts, network and host name. When a container shares the **host's PID namespace**, that wall has a door in it: host processes are visible, and with enough privilege their namespaces can be entered.

Teams share the PID namespace on purpose for debugging, monitoring agents and some system tools (`docker run --pid=host`, or `hostPID: true` in Kubernetes).

## Spot It

```bash
ps aux                    # systemd or init as PID 1, and far too many processes
cat /proc/1/comm
grep CapEff /proc/self/status
```

In an isolated container, `ps aux` shows only the container's own processes and PID 1 is the container's entry point.

## Break Out with nsenter

`nsenter` runs a program inside the namespaces of another process. Target PID 1 of the host:

```bash
nsenter --target 1 --mount --uts --ipc --net /bin/bash
```

| Option | Enters |
|--------|--------|
| `--target 1` | Namespaces of PID 1, the host's init |
| `--mount` | Host file system |
| `--uts` | Host name |
| `--ipc` | Host System V IPC and POSIX message queues |
| `--net` | Host network interfaces and ports |

You now have a root shell that sees the host as its own.

![In a normal container PID 1 is its own process and nsenter changes nothing. With the host PID namespace shared, PID 1 is the init of the host and nsenter joins its namespaces](../../Attachments/figures/nsenter-host-pid.svg)

### Preconditions

- **Host PID namespace shared.** Otherwise PID 1 is the container's own process and `nsenter` puts you back where you started
- **Root with `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE` and `CAP_SYS_CHROOT`.** Docker's default set has only the last one, so in practice this needs `--privileged` or explicit `--cap-add`

| Missing capability | What `nsenter` says |
|--------------------|---------------------|
| `CAP_SYS_PTRACE` | `cannot open /proc/1/ns/ipc: Permission denied` |
| `CAP_SYS_ADMIN` | `reassociate to namespace 'ns/ipc' failed: Operation not permitted` |
| `CAP_SYS_CHROOT` | `reassociate to namespace 'ns/mnt' failed: Operation not permitted` |

Even without those, a shared PID namespace leaks command lines, and environment variables of processes running as the same user, through `/proc`.

## Mitigation

- Don't use `--pid=host` or `hostPID: true`. In Kubernetes, the `baseline` Pod Security Standard already forbids it
- For debugging, join another container's namespace instead: `docker run --pid=container:<name>`
- Remap container root to an unprivileged host user with `userns-remap`, or run rootless

## Related Notes

- [[Container Capabilities]] — reading capabilities, the cgroup escape
- [[Over-Privileged Containers]] — hardening
- [[Exposed Docker Daemon]] — another way to the host
- [[Kubernetes Pentesting]] — `hostPID` pods in a cluster

## References

- [man7.org: nsenter(1)](https://man7.org/linux/man-pages/man1/nsenter.1.html)
- [man7.org: setns(2)](https://man7.org/linux/man-pages/man2/setns.2.html)
- [Kubernetes: Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- Based on: TryHackMe, [*Container Vulnerabilities*](https://tryhackme.com/room/containervulnerabilitiesDG)
