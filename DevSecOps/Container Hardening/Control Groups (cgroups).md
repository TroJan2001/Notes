---
title: "Control Groups (cgroups)"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, containers, devsecops, hardening]
---

Control groups (cgroups) are the kernel feature that limits and measures what a group of processes may use: CPU, memory, disk I/O and number of processes. Containers rely on them, but Docker sets **no limits by default**, so one container can starve the whole host by accident or on purpose.

A cgroup is a directory. Under `/sys/fs/cgroup`, every group has files that hold its limits and its usage, and a process belongs to the group whose `cgroup.procs` file lists it. Whatever the process starts later lands in the same group, so a limit can't be escaped by forking.

![A cgroup v2 tree. The memory, CPU and process limits are plain files in the container's directory, and hitting each one has a different effect: killed, slowed down, or fork refused](../../Attachments/figures/cgroup-limits.svg)

## Limits in Docker

| Resource | Option | Example |
|----------|--------|---------|
| CPU | `--cpus` (number of cores) | `docker run -it --cpus="1.5" api:2.3` |
| Memory | `--memory`, `-m` (`k`, `m`, `g`, at least `6m`) | `docker run -it --memory="256m" api:2.3` |
| Memory plus swap | `--memory-swap` | `docker run -it --memory="512m" --memory-swap="512m" api:2.3` |
| Processes | `--pids-limit` | `docker run -it --pids-limit=200 api:2.3` |

- With only `--memory` set, the container can use the same amount again as swap. Set `--memory-swap` to the same value to stop that
- `--pids-limit` is what stops a fork bomb

Change a running container, then check:

```bash
docker update --memory="384m" --memory-swap="384m" api
docker stats --no-stream api
docker inspect -f '{{.HostConfig.Memory}} {{.HostConfig.NanoCpus}} {{.HostConfig.PidsLimit}}' api
```

## What Happens at the Limit

Three limits, three different results. The outputs are from Docker 29 with small test containers:

| Limit | At the limit | What you see |
|-------|--------------|--------------|
| Memory | The kernel first tries to free memory, then the OOM killer ends a process | Exit code `137` (128 + 9, SIGKILL) |
| CPU | The process is paused until the next period. Nothing is killed | `nr_throttled` in `cpu.stat` grows, `docker stats` shows a flat line |
| Processes | `fork()` fails | `can't fork: Resource temporarily unavailable` |

```bash
docker run --rm --memory=64m --memory-swap=64m python:3-alpine python3 -c 'b = bytearray(200 * 1024 * 1024)'
echo $?      # 137
```

A container that restarts again and again with 137 is usually too small or leaking memory. One that is slow while the host is idle is often throttled.

## Read the Limits Directly

Inside a container or on a host without the Docker client:

| | v2 | v1 |
|---|----|----|
| Your group | `cat /proc/self/cgroup` | same |
| Memory limit | `memory.max` | `memory.limit_in_bytes` |
| CPU limit | `cpu.max`, for example `50000 100000` for half a core | `cpu.cfs_quota_us`, `cpu.cfs_period_us` |
| Process limit | `pids.max` | `pids.max` |
| OOM kills so far | `memory.events` | `memory.oom_control` |

`cpu.max` holds two numbers in microseconds: how long the group may run, and in which period. `--cpus="0.5"` sets 50000 out of 100000.

## Security View

- **cgroups are not an isolation boundary.** They limit how much, not what. A container with tight limits and `--privileged` still owns the host.
- **Without a process limit, one line takes the host down.** A fork bomb in one container uses up the PIDs of all of them. On Kubernetes, the per-pod limit is set on the kubelet (`podPidsLimit`).
- **Missing limits help cryptominers**, which take all the CPU they can get. Look into a container whose load jumps and stays high.
- **Write access to the hierarchy is dangerous on v1**, because `release_agent` runs a program on the host. See [[Container Capabilities]].

## cgroup v1 and v2

| | v1 | v2 |
|---|----|----|
| Layout | One hierarchy per controller | One unified hierarchy |
| `stat -fc %T /sys/fs/cgroup` | `tmpfs` | `cgroup2fs` |
| Default since | — | Fedora 31, Debian 11, Ubuntu 21.10 |
| `release_agent` | Yes, used in a container escape | No |

`docker info | grep -i cgroup` prints the version Docker is using.

v1 is on its way out. Docker 29 warns at startup that support will be removed by May 2029 at the latest, and since Kubernetes 1.35 the kubelet doesn't start on a v1 host unless `failCgroupV1` is set to `false`.

## Related Notes

- [[Container Capabilities]] — the cgroup v1 `release_agent` escape
- [[Docker]] — basic commands
- [[Linux Sandboxing & Access Control]] — the other isolation layers

## References

- [Docker Docs: resource constraints](https://docs.docker.com/engine/containers/resource_constraints/)
- [Docker Docs: runtime metrics and cgroup versions](https://docs.docker.com/engine/containers/runmetrics/)
- [Linux kernel: Control Group v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [Kubernetes: about cgroup v2 and the deprecation of v1](https://kubernetes.io/docs/concepts/architecture/cgroups/)
- Based on: TryHackMe, [*Container Hardening*](https://tryhackme.com/room/containerhardening)
