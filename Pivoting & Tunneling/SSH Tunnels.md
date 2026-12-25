---
title: "SSH Tunnels"
created: 2026-03-11
updated: 2026-12-25
type: technique
tags: [linux, network, pivoting, technique]
---

SSH can carry other TCP connections inside its encrypted session. During a pentest this turns any host you can SSH to into a pivot for reaching networks you can't route to directly.

| Type | Flag | Listener Opens On | Traffic Leaves From | Use It To |
|------|------|-------------------|---------------------|-----------|
| **Local** | `-L` | Your machine | SSH server | Reach one internal service |
| **Remote** | `-R` | SSH server | Your machine | Expose a service on your side to the server's network |
| **Dynamic** | `-D` | Your machine (SOCKS) | SSH server | Reach any host and port behind the server |
| **Remote dynamic** | `-R port` | SSH server (SOCKS) | Your machine | Let the server's side browse your network |

Useful flags for any of them:

- `-N` — don't run a remote command, only forward.
- `-f` — detach once you're logged in, so the terminal is free again. Use it with `-N`.
- `-J user@jump` — reach the SSH server through a jump host.
- `-o ExitOnForwardFailure=yes` — stop if the port can't be bound, instead of only printing a warning.

# Local Port Forwarding

![Local forwarding: your machine listens on port 8081, and the bastion connects to the internal wiki on port 80.](../Attachments/figures/ssh-local-forwarding.svg)

The client listens on a local port. Each connection goes through the tunnel, and the SSH server opens the connection to the destination. The destination name is resolved from the **server's** point of view, so `localhost` there means the server itself.

```bash
ssh -L [bind_address:]local_port:destination:destination_port user@server
```

Reach an internal web server through a gateway:

```bash
ssh -L 8081:wiki.corp.example:80 user@bastion.example.com
curl http://127.0.0.1:8081/
```

Reach a service that only listens on the server's loopback, such as a database:

```bash
ssh -N -L 3306:127.0.0.1:3306 user@target
```

Without a bind address the listener follows the client's `GatewayPorts` setting, which is loopback only by default. Use `0.0.0.0:` or `-g` to let other hosts use the tunnel. Local ports below 1024 need root.

# Remote Port Forwarding

![Remote forwarding: the server listens on port 9000, and connections come back through the tunnel to port 80 on the client.](../Attachments/figures/ssh-remote-forwarding.svg)

The direction is reversed: the SSH **server** listens, and connections to that port come back through the tunnel and leave from the client. It works when the target can make outbound SSH connections but nothing can connect in to it.

```bash
ssh -R [bind_address:]remote_port:destination:destination_port user@server
```

Publish a web server running on your machine as port 9000 on the server:

```bash
ssh -R 9000:localhost:80 user@vps.example.net
```

If you give port `0`, the server picks a free port and the client prints it. If you give only a port (`ssh -R 1080 user@server`), the server side becomes a SOCKS proxy into the client's network.

### The bind address and GatewayPorts

The optional first field is the address the server **listens on**. It is not a list of clients that may connect:

```bash
ssh -R 198.51.100.73:9000:localhost:80 user@vps.example.net
```

This asks the server to open port 9000 on its own interface `198.51.100.73`. Anyone who can route to that address can connect. If the server doesn't own the address, the bind fails with `remote port forwarding failed for listen port 9000`. To limit who can connect, use a firewall rule.

Whether the server honours the request depends on `GatewayPorts` in its `sshd_config`:

| Value | Server Listens On |
|-------|-------------------|
| `no` (default) | Loopback only, whatever address the client asks for |
| `yes` | All interfaces, whatever address the client asks for |
| `clientspecified` | The address the client asks for, or loopback if it gives none |

> Some tutorials, ssh.com's included, describe `clientspecified` as choosing which IP address may connect. The OpenSSH manual describes it as the bind address, and a test against a local `sshd` agrees: a port bound to `127.0.0.2` accepted a connection from `127.0.0.7`.

# Dynamic Port Forwarding

![Dynamic forwarding: a SOCKS proxy on port 1080, and the bastion connects to each destination that a program asks for.](../Attachments/figures/ssh-dynamic-forwarding.svg)

The client opens a **SOCKS4/SOCKS5 proxy** on a local port. Each application names its own destination, and the SSH server makes the connection. One tunnel covers a whole subnet. Your `ssh` program plays two roles here: SOCKS server for your tools, SSH client for the bastion. [[SOCKS Proxies]] takes that apart step by step.

```bash
ssh -D 1080 user@bastion.example.com
```

`curl` speaks SOCKS on its own. With `socks5h` the server also resolves the name, which matters for internal DNS and avoids DNS leaks:

```bash
curl --proxy socks5h://127.0.0.1:1080 http://wiki.corp.example
```

For tools without SOCKS support, put [[Proxychains]] in front of them. It takes the line `socks5 127.0.0.1 1080` in its configuration:

```bash
proxychains4 -q curl http://192.0.2.45/
proxychains4 -q nmap -sT -Pn -p 22,80,445 192.0.2.45
```

It carries **TCP only**, so no ping, no UDP and no SYN scan. The note explains why, and why `closed` in such a scan doesn't mean much.

# Hardening

Settings in `sshd_config` that limit what a user can tunnel:

- **`AllowTcpForwarding`** — `yes` (default), `no`, `local`, or `remote`.
- **`PermitOpen`** — destinations that `-L` and `-D` may reach.
- **`PermitListen`** — addresses and ports that `-R` may bind.
- **`DisableForwarding yes`** — turns off TCP, X11, agent, and Unix socket forwarding together.

The manual warns that disabling forwarding adds little while users still have a shell, since they can run their own forwarder.

# When SSH Isn't Available

- **No SSH login, but the host may open web connections:** [[Chisel]] offers the same forwards and a SOCKS proxy over HTTP.
- **You want to scan a whole network or use tools that know no proxy:** [[Ligolo-ng]] gives you a route instead.
- **Not sure which one fits:** [[Pivoting Basics]] compares them.

## Related Notes

- [[SOCKS Proxies]] — what `-D` opens on your machine
- [[Pivoting Basics]] — when to use which kind of tunnel
- [[Proxychains]]
- [[SSH Authentication]]
- [[Shells and Listeners]]
- [[Post-Shell Actions]]

## References

- [OpenBSD manual: ssh(1)](https://man.openbsd.org/ssh.1)
- [OpenBSD manual: sshd_config(5)](https://man.openbsd.org/sshd_config.5)
- [SSH Academy: SSH tunneling examples](https://www.ssh.com/ssh/tunneling/example)
- [ITTAVERN: Visual guide to SSH tunneling and port forwarding](https://ittavern.com/visual-guide-to-ssh-tunneling-and-port-forwarding/) (diagrams)
- [Video on SSH tunneling](https://www.youtube.com/watch?v=AtuAdk4MwWw)
