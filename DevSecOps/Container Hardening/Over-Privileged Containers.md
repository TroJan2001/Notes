---
title: "Over-Privileged Containers"
created: 2026-03-11
updated: 2026-12-25
type: technique
tags: [containers, devsecops, hardening, linux, technique]
---

A container started with `--privileged` has almost nothing between it and the host. Anyone who compromises it can escape. This note covers why, and how to grant only the capability a workload needs.

## What --privileged Turns Off

- Grants **all** Linux capabilities
- Disables the default seccomp profile
- Disables the default AppArmor profile and the SELinux label
- Gives access to all host devices, so the host disk can simply be mounted

![Capabilities, seccomp, AppArmor or SELinux and host devices in a default container and in a privileged one.](../../Attachments/figures/privileged-container-layers.svg)

Compare on any host:

```bash
docker run --rm alpine grep -E 'CapEff|Seccomp:' /proc/self/status
# CapEff: 00000000a80425fb   Seccomp: 2
docker run --rm --privileged alpine grep -E 'CapEff|Seccomp:' /proc/self/status
# CapEff: 000001ffffffffff   Seccomp: 0
```

## Capabilities

Linux capabilities split root's power into separate units, so a process can hold the one it needs instead of all or nothing. The kernel checks the capabilities of the calling process. A process inherits them from its parent, or receives them when it executes a program with **file capabilities**, which are stored in an extended attribute of the file.

Docker keeps 14 by default: `AUDIT_WRITE`, `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `FSETID`, `KILL`, `MKNOD`, `NET_BIND_SERVICE`, `NET_RAW`, `SETFCAP`, `SETGID`, `SETPCAP`, `SETUID`, `SYS_CHROOT`.

The ones to look for when they were added on top:

| Capability | Allows | Why it matters |
| --- | --- | --- |
| `CAP_SYS_ADMIN` | Mounting file systems and a long list of other administration calls | Close to root. See [[Container Capabilities]] |
| `CAP_SYS_PTRACE` | Tracing any process | With the host's PID namespace, code can be put into host processes |
| `CAP_SYS_MODULE` | Loading kernel modules | Code in the host's kernel |
| `CAP_DAC_READ_SEARCH` | Skipping read checks on files and folders, and `open_by_handle_at` | Can read host files from inside a container |
| `CAP_NET_ADMIN` | Changing interfaces, routes and firewall rules | With the host network, the host's own settings |
| `CAP_NET_BIND_SERVICE` | Binding ports below 1024 | Harmless, and in the default set |

### Inspect

```bash
getpcaps <PID>          # a running process
getcap <file>           # a file
getcap -r / 2>/dev/null # every file with capabilities, useful for privilege escalation
capsh --print           # the current process
```

### Grant Only What Is Needed

Drop everything, then add back. A web server that binds port 80:

```bash
docker run -d --cap-drop=ALL --cap-add=NET_BIND_SERVICE -p 80:80 shopfront:3.1
```

A stricter baseline for most services:

```bash
docker run -d --user 1000:1000 --cap-drop=ALL --security-opt=no-new-privileges \
  --read-only --tmpfs /tmp --pids-limit=100 --memory=256m myservice
```

## Find Privileged Containers

```bash
docker ps -q | xargs docker inspect --format '{{.Name}} privileged={{.HostConfig.Privileged}} add={{.HostConfig.CapAdd}} pid={{.HostConfig.PidMode}}'
```

## Related Notes

- [[Container Capabilities]] — using `CAP_SYS_ADMIN` to escape
- [[Linux Sandboxing & Access Control]] — seccomp, AppArmor, capabilities compared
- [[Control Groups (cgroups)]] — resource limits
- [[Kubernetes Pentesting]] — the same settings in a pod

## References

- [Docker Docs: running containers, runtime privilege and capabilities](https://docs.docker.com/engine/containers/run/)
- [man7.org: capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [OWASP Cheat Sheet Series: Docker Security](https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html)
- [tbhaxor: Understanding Linux Capabilities](https://tbhaxor.com/understanding-linux-capabilities/)
- [Container Solutions: Linux Capabilities, Why They Exist and How They Work](https://blog.container-solutions.com/linux-capabilities-why-they-exist-and-how-they-work)
- Based on: TryHackMe, [*Container Hardening*](https://tryhackme.com/room/containerhardening)
