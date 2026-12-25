---
title: "Pivoting Basics"
created: 2026-12-25
updated: 2026-12-25
type: concept
tags: [concept, network, pivoting, post-exploitation]
---

# Pivoting Basics

**Pivoting** means using a host you already control to reach a network you can't reach yourself. The host in the middle is the **pivot**. It needs one foot in each network: usually two network cards, sometimes a VPN or just a firewall rule that lets it through where you are blocked.

This note explains the idea, how to find the next network, and which tool fits which situation. The tools have their own notes: [[SSH Tunnels]], [[Chisel]], [[Ligolo-ng]] and [[Proxychains]].

---

## The Problem It Solves

The examples in this folder all use the same small network, built with Linux network namespaces so that every command could be run:

| Host | Addresses | Role |
|------|-----------|------|
| **You** | `192.0.2.10` | Your testing machine |
| **web** | `192.0.2.45` and `10.20.30.5` | Compromised web server, the first pivot |
| **files** | `10.20.30.15` and `10.40.0.4` | Internal file server, the second pivot |
| **db** | `10.40.0.9` | Database admin page on port 8080 |

From your machine the file server doesn't exist. From `web` it is one hop away:

```text
you$ curl http://10.20.30.15/
curl: (7) Failed to connect to 10.20.30.15 port 80 after 0 ms: Couldn't connect to server

web$ curl http://10.20.30.15/
files intranet
```

Two things are missing. Your machine has **no route** to `10.20.30.0/24`, and even if you add one, `web` is a server and not a router: Linux drops packets that aren't addressed to it unless `net.ipv4.ip_forward` is `1`.

![Your packet for the file server has no route. The same request made by the web server arrives, because it has an interface in both networks.](../Attachments/figures/pivot-two-networks.svg)

Pivoting tools avoid both problems the same way. They don't ask the pivot to forward packets. They run an ordinary program there that **opens a new connection** and copies the bytes between the two sides. That needs no root on the pivot, and the file server sees a connection from `web`, not from you.

---

## Step 1: Find the Next Network

Run these on the pivot before you upload anything. They only read:

| Question | Linux | Windows |
|----------|-------|---------|
| Which networks is it in? | `ip -br addr` | `ipconfig /all` |
| Which networks does it know a way to? | `ip route` | `route print` |
| Whom has it talked to on the local link? | `ip neigh` | `arp -a` |
| Whom is it talking to now? | `ss -tnp` | `netstat -ano` |
| Which internal names does it use? | `cat /etc/hosts /etc/resolv.conf` | `ipconfig /displaydns` |

```text
web$ ip -br addr
lo      UNKNOWN   127.0.0.1/8
eth0    UP        192.0.2.45/24
eth1    UP        10.20.30.5/24        <- a second network
```

**Existing connections are the best hint.** A web server that holds an open connection to `10.20.30.15:3306` has already told you where the database is and that the firewall allows it.

If that isn't enough, look for live hosts from the pivot itself, with what is already installed:

```bash
# live hosts in a /24, about one second
for i in $(seq 1 254); do (ping -c1 -W1 10.20.30.$i >/dev/null && echo 10.20.30.$i up) & done; wait

# a few ports on one host, bash only
for p in 22 80 443 445 3389 8080; do
  timeout 1 bash -c "exec 3<>/dev/tcp/10.20.30.15/$p" 2>/dev/null && echo "$p open"
done
```

> **Check the scope first.** The new network belongs to the client, but it may not belong to the test. If the range isn't in the scope document, stop and ask. See [[Planning & Scoping]].

---

## Step 2: Pick the Shape

Every tool offers some of these four shapes. Choose the shape first, then the tool.

| Shape | What you get | Good for |
|-------|--------------|----------|
| **One port forward** | One local port that leads to one internal service | A single web page, database or RDP host |
| **[[SOCKS Proxies\|SOCKS proxy]]** | One local port through which programs name any destination | Many hosts, with programs that speak SOCKS or run under [[Proxychains]] |
| **Routed tunnel (TUN)** | A network interface and a route, so the internal range looks local | Scanning and any tool, without a proxy setting |
| **Relay on the pivot** | A port on the pivot that leads **back to you** | Reverse shells and file transfers from hosts that can't reach you |

![A port forward leads to one service, a SOCKS proxy lets each program choose, and a TUN interface gives the whole network a route.](../Attachments/figures/pivot-three-shapes.svg)

The last shape is the one people forget. An internal host has no way to `192.0.2.10` either, so a reverse shell from `files` has to connect to `web`, and `web` passes it on.

### Which side connects?

The second choice is the direction of the tunnel itself:

- **Reverse:** a client on the pivot connects **out** to a server on your machine. This is the normal case, because servers can usually make outgoing connections while incoming ones are filtered.
- **Forward (bind):** a server listens on the pivot and you connect **in**. Use it when the pivot has no way out, and only if a port is open for you. Anyone else who can reach that port can try it too, so set a password.

In both cases one connection is enough for traffic in both directions, and a stateful firewall only asks who started it. [[Chisel#Why the Answers Come Back|Chisel]] shows that with firewall counters.

---

## Step 3: Pick the Tool

| You have | Use | Why |
|----------|-----|-----|
| An SSH login on the pivot | [[SSH Tunnels]] | Nothing to upload, encrypted. Covers port forwards, SOCKS and relays |
| SSH and Python 3 on a Linux pivot, and you want a whole subnet | **sshuttle** | `sshuttle -r user@web 10.20.30.0/24` works like a small VPN for TCP and needs root only on your side. `--dns` sends name lookups through it too |
| Only a shell, and web traffic is allowed out | [[Chisel]] | One binary, runs over HTTP and WebSocket |
| Only a shell, and you want to scan or use many tools | [[Ligolo-ng]] | TUN interface, no proxy setting, tells closed ports from filtered ones |
| A Windows pivot with administrator rights and no uploads allowed | `netsh interface portproxy` | Built in, one TCP port at a time |
| A Linux pivot with `socat` | `socat` | Built in on some systems, one port at a time |

### Port relays without a tunnel tool

If one port is enough, the pivot may already have everything. On Linux:

```bash
# on web: anyone who can reach port 8081 lands on the file server
socat TCP-LISTEN:8081,fork,reuseaddr TCP:10.20.30.15:80

# better: only your address may use it
socat TCP-LISTEN:8081,bind=192.0.2.45,range=192.0.2.10/32,fork,reuseaddr TCP:10.20.30.15:80
```

On Windows, as administrator:

```cmd
netsh interface portproxy add v4tov4 listenaddress=192.0.2.45 listenport=8081 connectaddress=10.20.30.15 connectport=80
netsh interface portproxy show all
netsh interface portproxy delete v4tov4 listenaddress=192.0.2.45 listenport=8081
```

It forwards **TCP only**, and the Windows firewall still has to allow the listening port. The rule is a registry value, so delete it yourself when you're done.

---

## Don't Trust Every Port State

A scan through a pivot is only as honest as the tool in the middle, because the tool answers your SYN itself. The same `nmap -sT -Pn` against the same targets, run in the lab:

| Target | From the pivot itself | Ligolo-ng | Proxychains with Chisel or `ssh -D` | sshuttle |
|--------|-----------------------|-----------|-------------------------|----------|
| Port with a service | open | open | open | open |
| Port without a service | closed | closed | closed | **open** |
| Port behind a DROP rule | filtered | filtered | **closed** | **open** |
| Address without a host | host down | filtered | **closed** | **open** |

- **sshuttle** accepts every connection on your machine first and tries the target afterwards. A plain port scan through it is worthless. A plain `-L` or Chisel port forward behaves the same way for its one port.
- **SOCKS** has an answer for "it worked" and several for "it didn't", but Proxychains hands all failures to the program as a refused connection. Trust `open`, not `closed`.
- **Ligolo-ng** keeps the difference, because it only answers after the agent's own `connect()` has finished.

So confirm an interesting result with real data, such as a banner or an HTTP request, or scan from the pivot itself.

---

## Two Pivots Deep

The database network is one step further. `web` can't reach it either, only `files` can. The rule stays the same: each hop opens the next connection.

1. Set up the first tunnel, from `web` to you
2. Open a relay port on `web` that leads back to your tunnel server
3. Start a second client on `files` and point it at the relay on `web`

![The second client reaches your server through a relay port on the first pivot. After that your request travels through both pivots to the database.](../Attachments/figures/pivot-double-hop.svg)

[[Ligolo-ng#Second Pivot|Ligolo-ng]] shows this step by step. With SOCKS, [[Proxychains#Two Proxies in a Row|Proxychains]] can chain one proxy behind the other.

---

## Common Failures

| Symptom | Likely cause | Check |
|---------|--------------|-------|
| `Network is unreachable` at once | The program doesn't use the tunnel | Is there a route (TUN)? Did you start it under Proxychains (SOCKS)? |
| Every port looks closed, or every port looks open | The tool in the middle answers for the target | [[#Don't Trust Every Port State]] |
| The name doesn't resolve | Your machine asks its own DNS server | Use `socks5h`, or put the name into your `/etc/hosts` |
| A reverse shell never arrives | The internal host can't route to you | Listen on a relay port on the pivot |
| It works, then stops | An idle timeout on a firewall or proxy | Keepalive setting of the tool |
| Your listener isn't reachable from the next host | It is bound to `127.0.0.1` on the pivot | `ss -tlnp` on the pivot |

---

## Detection and Defense

What a pivot looks like from the other side:

- **A server that starts to act like a client.** `web` normally accepts connections. Now one process there holds a long outgoing connection and opens many short ones to the inside. `ss -tnp` on the host shows both ends in the same process.
- **A sweep in the neighbour table.** The ping loop above leaves more than 200 `INCOMPLETE` entries in `ip neigh` on the pivot for a short time, and the switch sees one ARP request for every address.
- **Port proxies on Windows.** `netsh interface portproxy show all`, or the registry key `HKLM\SYSTEM\CurrentControlSet\Services\PortProxy\v4tov4`. An entry there that nobody can explain is a finding.
- **The logs of the inner host name the pivot.** `files` recorded `10.20.30.5` for every request in these tests. To find the real source, an investigator has to go to `web` and look there.

In ATT&CK this is **T1090.001** (Internal Proxy) and **T1572** (Protocol Tunneling).

What stops it, strongest first:

1. **Segmentation that names pairs.** `web` may talk to `files` on port 443, and to nothing else inside. A pivot can only reach what the pivot host may reach.
2. **Default deny for outgoing traffic from servers.** A reverse tunnel needs a way out. Most servers need a handful of destinations.
3. **Few dual-homed hosts.** Every host with two networks is a door between them.
4. **Alerts on new listeners and new long-lived outgoing connections** on servers, where both are rare.

---

## Related Notes

- [[SOCKS Proxies]] — what a proxy is and who plays which role
- [[SSH Tunnels]] — local, remote and dynamic forwarding
- [[Chisel]] / [[Ligolo-ng]] / [[Proxychains]]
- [[Post-Shell Actions]] — the first questions on a new host
- [[Netfilter]] — what a real router does with a packet
- [[Security Models]] — microsegmentation

## References

- [Linux kernel: ip-sysctl, ip_forward](https://docs.kernel.org/networking/ip-sysctl.html)
- [MITRE ATT&CK: Internal Proxy (T1090.001)](https://attack.mitre.org/techniques/T1090/001/)
- [MITRE ATT&CK: Protocol Tunneling (T1572)](https://attack.mitre.org/techniques/T1572/)
- [Microsoft Learn: netsh interface portproxy](https://learn.microsoft.com/en-us/windows-server/networking/technologies/netsh/netsh-interface-portproxy)
- [Elastic: Port Forwarding Rule Addition](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/windows/command_and_control_port_forwarding_added_registry) (registry key)
- [sshuttle: Requirements](https://sshuttle.readthedocs.io/en/latest/requirements.html)
- [Linux manual: socat(1)](https://manpages.debian.org/stable/socat/socat.1.en.html)
- [CISA: Zero Trust Microsegmentation Guidance, Part One](https://www.cisa.gov/news-events/alerts/2025/07/29/cisa-releases-part-one-zero-trust-microsegmentation-guidance)
