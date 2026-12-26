---
title: "Docker Daemon"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, containers, devsecops, hardening, linux]
---

The Docker daemon (`dockerd`) is the background process that manages images, containers, networks and volumes. The `docker` client sends it requests over an API. Anyone who can reach that API has root on the host, so this note covers **remote access that doesn't expose the API**. The attack side is in [[Exposed Docker Daemon]].

By default the daemon listens only on a local Unix socket. For remote access there are two safe options.

![What each way to a remote Docker daemon asks from the caller. Plain TCP asks for nothing, TLS with tlsverify asks for a client certificate, and SSH asks for a login while the daemon opens no port](../../Attachments/figures/docker-remote-access.svg)

## Option 1: SSH and Docker Contexts

The daemon stays on its Unix socket and the client tunnels through SSH. A **context** is a saved profile that tells the client which daemon to talk to.

**Requirements:** an SSH login on the remote host, with an account that is permitted to use Docker: root, a member of the `docker` group, or the user who runs a rootless daemon.

```bash
docker context create \
  --docker host=ssh://deploy@build01.corp.example \
  --description="Build server" \
  build01

docker context ls
docker context use build01        # every docker command now runs on that host
docker context use default         # back to the local daemon
docker --context build01 ps       # or one command only
```

This is only as strong as the SSH login. Use keys, not passwords: a weak SSH password on an account with Docker access hands over the host.

## Option 2: Mutual TLS

The daemon listens on TCP port **2376** and accepts only clients whose certificate is signed by your CA. Create the CA, server and client certificates as described in the Docker documentation, then:

Server:

```bash
dockerd --tlsverify --tlscacert=ca.pem --tlscert=server-cert.pem --tlskey=server-key.pem \
  -H=0.0.0.0:2376
```

Client:

```bash
docker --tlsverify --tlscacert=ca.pem --tlscert=cert.pem --tlskey=key.pem -H=build01.corp.example:2376 info
```

- **Use your own CA for this alone.** With `--tlsverify`, the daemon accepts every client certificate signed by the CA. Point `--tlscacert` at a public or company-wide CA and every client certificate that CA issues grants root access
- **`--tlsverify=false` disables client authentication.** TLS then only encrypts the connection. Always specify `--tlsverify` explicitly: the documentation describes `--tls` alone as not checking clients, while Docker 29 did ask for a certificate in a test, so don't build on either
- **A client key grants root access to the host.** Protect and rotate it accordingly
- Limit port 2376 with a firewall as well

## Hardening the Daemon

| Setting | Effect |
|---------|--------|
| Rootless mode | Daemon and containers run as an unprivileged user |
| `"userns-remap": "default"` in `/etc/docker/daemon.json` | Root in a container maps to an unprivileged host user |
| `"no-new-privileges": true` | Containers can't gain privileges through setuid binaries |
| `"icc": false` | Containers on the default bridge can't talk to each other |

## Related Notes

- [[Exposed Docker Daemon]] — what happens when this goes wrong
- [[SSH Authentication]] — key login
- [[Over-Privileged Containers]] — hardening the containers themselves

## References

- [Docker Docs: protect the Docker daemon socket](https://docs.docker.com/engine/security/protect-access/)
- [Docker Docs: configure remote access for the daemon](https://docs.docker.com/engine/daemon/remote-access/)
- [Docker Nuggets: remote access walkthrough (video)](https://www.youtube.com/watch?v=YX2BSioWyhI)
- Based on: TryHackMe, [*Container Hardening*](https://tryhackme.com/room/containerhardening)
