---
title: "Docker"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, containers, devsecops, linux]
---

Docker builds, ships and runs applications as **containers**. An **image** is the read-only template. A **container** is a running instance of it.

## Images

A `Dockerfile` defines how an image is built. `FROM` sets the base image, and each instruction that changes files adds a **layer** that contains only those changes:

```dockerfile
FROM python:3.13-alpine
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
USER 1000
EXPOSE 8000
CMD ["python", "app.py"]
```

```bash
docker build -t myapp:1.0 .
docker pull <user>/<image>        # from Docker Hub
docker images
docker history --no-trunc myapp:1.0
```

Secrets copied into a layer stay in the image even if a later step deletes them. `docker save` exports every layer, and `docker history` shows the command behind each one, so public images are worth checking on an engagement. To use a secret during the build without storing it, mount it for one step only:

```dockerfile
RUN --mount=type=secret,id=deploykey cat /run/secrets/deploykey > /dev/null
```

```bash
docker build --secret id=deploykey,src=./deploy.key -t myapp:1.0 .
```

![A key that is copied in one build step and deleted in the next is hidden in the running container but still stored in the layer below, where docker save brings it out](../../Attachments/figures/docker-layer-secret.svg)

## Containers

`docker run` creates a container from an image and starts it. Docker downloads the image only if the host has no copy. An existing copy is used even when the registry holds a newer image under the same tag, unless you add `--pull always`:

```bash
docker run -d --name web -p 8080:8000 <user>/<image>
```

| Option | Purpose |
|--------|---------|
| `-d` | Detached: run in the background |
| `-p 8080:8000` | Publish container port 8000 on host port 8080 (`host:container`) |
| `-it` | Interactive terminal |
| `--rm` | Delete the container when it exits |
| `-v /host:/container` | Mount a host path or volume |
| `-e KEY=value` | Set an environment variable |

`-p 8080:8000` listens on every host interface. Use `-p 127.0.0.1:8080:8000` to keep it local. On Docker older than 28.0.0, hosts on the same network segment could still reach a port published that way.

```bash
docker ps -a                      # running and stopped containers
docker exec -it web sh            # shell inside
docker logs web
docker inspect web                # mounts, environment, network, privileges
docker stop web && docker rm web
```

## Am I in a Container?

```bash
ls -la /.dockerenv
cat /proc/1/cgroup
grep CapEff /proc/self/status
```

## Related Notes

- [[Containers]] / [[Hypervisors]] — containers against virtual machines
- [[Docker Daemon]] — the service behind the client
- [[Over-Privileged Containers]] — running containers safely
- [[Exposed Docker Daemon]] / [[Container Capabilities]] / [[Abusing Namespaces]] — attacks
- [[Kubernetes]] — many containers, many hosts

## References

- [Docker Docs: what is Docker?](https://docs.docker.com/get-started/docker-overview/)
- [Docker Docs: port publishing](https://docs.docker.com/engine/network/port-publishing/)
- Based on: TryHackMe, [*Virtualization and Containers*](https://tryhackme.com/room/virtualizationandcontainers)
