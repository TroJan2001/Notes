---
title: "SOCKS Proxies"
created: 2026-12-25
updated: 2026-12-25
type: concept
tags: [concept, network, pivoting, protocol]
---

# SOCKS Proxies

A **SOCKS proxy** is a program that makes TCP connections for others. Your tool connects to the proxy, says "connect me to this address and port", and the proxy does it. After that it only copies bytes in both directions.

In a pentest it is the usual way to use a tunnel: the proxy's door is on your machine, and its exit is on a host inside the target network. This note explains the protocol and who plays which role. The tunnels that offer such a proxy are in [[SSH Tunnels]] and [[Chisel]].

---

## The Conversation

This is a real one, captured on the loopback interface while `curl` asked for the lab's file server (see [[Pivoting Basics]] for the network):

| Step | Who speaks | Bytes | Meaning |
|------|------------|-------|---------|
| 1 | Tool | `05 02 00 01` | "I speak SOCKS version 5, and I offer 2 ways to log in: none (`00`) or GSSAPI (`01`)" |
| 2 | Proxy | `05 00` | "No login needed" |
| 3 | Tool | `05 01 00 01 0a 14 1e 0f 00 50` | "Connect me (`01`) to an IPv4 address (`01`): `10.20.30.15`, port 80" |
| 4 | Proxy | `05 00 00 01 ...` | "Done" |
| 5 | Tool | `GET / HTTP/1.1 ...` | Normal traffic. The proxy no longer looks at it |

![The tool greets the proxy, names address and port, and waits. The proxy connects to the target, reports success, and from then on copies bytes both ways.](../Attachments/figures/socks-request-steps.svg)

`0a 14 1e 0f` is `10.20.30.15` in hexadecimal and `00 50` is port 80. That is the whole trick: **the target travels inside the request**, so it can be a different one every time.

- **Only one port opens on your machine,** usually 1080. You don't forward a port for each target. A hundred targets go through the same door.
- **The target can be a name.** Then the proxy looks it up on its side. In `curl` that is `socks5h://`, the `h` stands for host name.
- **A failure has a code.** `05` means connection refused, `04` host unreachable, `03` network unreachable. Many tools throw that detail away.
- **There is no encryption in SOCKS itself.** Whoever can listen between tool and proxy reads everything. With a tunnel that stretch is only your own loopback interface.

---

## SOCKS and `-D` Are Not the Same Thing

SOCKS is the **language**. `ssh -D 1080` is **one way to get a program that speaks it**. SSH calls this *dynamic port forwarding*. `R:socks` in Chisel gives you the same kind of door with another tunnel behind it.

| | Local forwarding, `ssh -L` | Dynamic forwarding, `ssh -D` |
|---|---------------------------|------------------------------|
| **Target** | Fixed when you start the tunnel | Chosen for each connection |
| **Who names the target** | You, on the command line | The tool, in the SOCKS request |
| **Local ports for 10 targets** | 10 | 1 |
| **The tool must** | Nothing special | Speak SOCKS, or run under [[Proxychains]] |

[[SSH Tunnels]] has a figure for each of the two.

---

## Who Is the Server?

The confusing part is that one program plays two roles. Take `ssh -D 1090 op@web` in the lab:

![Your tools see the ssh program as a SOCKS server. The web server sees the same program as an SSH client. The sshd there makes the real connection.](../Attachments/figures/socks-ssh-roles.svg)

| Program | Runs on | Towards your tools | Towards the web server |
|---------|---------|--------------------|------------------------|
| `ssh -D` | **Your machine** | SOCKS **server**, listens on 1090 | SSH **client** |
| `sshd` | **The web server** | Never seen | SSH **server**, and it makes the real connection to the target |

You can see both roles in the list of connections while a request runs. On your machine, one `ssh` process holds both ends. On the web server, `sshd` holds the tunnel and the new connection to the target:

```text
you$ ss -tnp
127.0.0.1:1090    127.0.0.1:44612   ssh      <- the tool, talking SOCKS
192.0.2.10:39604  192.0.2.45:22     ssh      <- the tunnel

web$ ss -tnp
192.0.2.45:22     192.0.2.10:39604  sshd     <- the same tunnel
10.20.30.5:35100  10.20.30.15:80    sshd     <- the real connection
```

So nothing speaks SOCKS on the web server, and you don't install a proxy there. With Chisel in reverse mode the split is a little different: your Chisel server opens the door on port 1080 and carries the SOCKS bytes through the tunnel, and the client on the pivot answers them. For your tools it makes no difference.

---

## Who Connects to Port 1080?

- **Tools that speak SOCKS** do it themselves: `curl --proxy socks5h://127.0.0.1:1080`, browsers, Burp Suite, many Python tools.
- **Everything else** needs [[Proxychains]] in front. It knows the port because **you** write it into its configuration file. If the tunnel listens on 1090 and the file says 1080, nothing works, because the two know nothing about each other.

---

## Limits

- **TCP connections only, in practice.** SOCKS5 also defines `UDP ASSOCIATE`, but `ssh -D` doesn't offer it. Chisel has it since version 1.13, as `udpsocks`.
- **No ping and no raw packets.** None of its requests can carry a raw packet, so a SYN scan or an ICMP echo can't be expressed in it.
- **An open door for everybody who reaches it.** If you bind the proxy to `0.0.0.0`, the whole network around you can use your tunnel. Leave it on `127.0.0.1`.

---

## Related Notes

- [[SSH Tunnels]] — `-L`, `-R` and `-D`
- [[Chisel]] — the same without SSH access
- [[Proxychains]] — for tools that don't speak SOCKS
- [[Pivoting Basics]] — when a proxy is the right shape

## References

- [RFC 1928: SOCKS Protocol Version 5](https://www.rfc-editor.org/rfc/rfc1928)
- [OpenBSD manual: ssh(1), -D and -L](https://man.openbsd.org/ssh.1)
- [curl manual: --proxy, socks5h](https://curl.se/docs/manpage.html)
