---
title: "Proxychains"
created: 2026-12-25
updated: 2026-12-25
type: tool
tags: [tool, linux, network, pivoting]
---

# Proxychains

Proxychains makes a program use a proxy although the program knows nothing about proxies. In a pentest you put it in front of a tool to send it through a SOCKS tunnel from [[SSH Tunnels|SSH]] or [[Chisel]].

The maintained version is **proxychains-ng**. The package is `proxychains4` on Debian and Ubuntu, `proxychains-ng` elsewhere. Tested here with version 4.17.

---

## How It Works

Most Linux programs don't talk to the kernel directly. They call functions of the C library, such as `connect()` and `getaddrinfo()`. Proxychains sets the variable `LD_PRELOAD`, so the loader puts its library **in front of** the C library. When the program calls `connect()`, it lands in Proxychains:

![curl calls connect. The preloaded library catches the call, asks the SOCKS proxy for the target, and hands the finished connection back to curl.](../Attachments/figures/proxychains-preload.svg)

That one trick explains every limit of the tool:

| Works | Doesn't work | Why |
|-------|--------------|-----|
| `curl`, `ssh`, `smbclient`, Python scripts | Static binaries and Go programs | They don't call the C library's `connect()`, so there's nothing to catch |
| `nmap -sT` | `nmap -sS`, `-sU`, `-O` | Raw packets never pass through `connect()` |
| TCP | UDP, ICMP (`ping`) | SOCKS `CONNECT` is TCP, and Proxychains supports nothing else |
| Your own programs | SUID programs such as `sudo` | The loader ignores `LD_PRELOAD` paths for them. Write `sudo proxychains4 tool`, not the other way round |

A program that slips past the hook doesn't fail safely. It connects **directly**, from your own address. In the lab a small Go program did that even when it was linked dynamically, and `nmap -sS` sent its raw packets straight out of the normal network interface. So check for the status line that Proxychains prints for each connection:

```bash
proxychains4 -f lab.conf ./tool       # no "Strict chain ... OK" line = not caught
```

For those, use the tool's own proxy option, or a routed tunnel with [[Ligolo-ng]].

---

## Set It Up

The configuration is read from the first place that exists:

1. The file given with `-f`, or in `PROXYCHAINS_CONF_FILE`
2. `./proxychains.conf`
3. `~/.proxychains/proxychains.conf`
4. `/etc/proxychains.conf` (`/etc/proxychains4.conf` on Debian and Ubuntu)

One small file per engagement is safer than editing the one in `/etc`:

```ini
# lab.conf
strict_chain
proxy_dns
remote_dns_subnet 224
tcp_read_time_out 15000
tcp_connect_time_out 8000

[ProxyList]
socks5 127.0.0.1 1080
```

```bash
proxychains4 -f lab.conf curl http://10.20.30.15/
```

```text
[proxychains] Strict chain  ...  127.0.0.1:1080  ...  10.20.30.15:80  ...  OK
files intranet
```

**How does it know the port?** Only from the last line of this file. Proxychains doesn't look for a tunnel and doesn't notice when it's gone. The port has to be the one your tunnel listens on (`ss -tlnp` shows it).

`-q` hides the status lines. Leave them on while you set things up, because `OK` is your proof that the connection took the tunnel.

> The packaged file ends with `socks4 127.0.0.1 9050`, the address of Tor. If you add your line below it and forget to remove that one, a strict chain fails because the first proxy isn't there.

---

## Names

With `proxy_dns`, the program gets a made-up address from `224.x.x.x`. When it connects there, Proxychains sends the original **name** to the proxy, and the far end resolves it. Internal names work, and your DNS server never sees them:

```text
$ proxychains4 -f lab.conf curl http://files.corp.example/
[proxychains] Strict chain  ...  127.0.0.1:1080  ...  files.corp.example:80  ...  OK
```

Without `proxy_dns` the same command ended with curl's error 6, "couldn't resolve host". `curl` has the same choice built in: `socks5h://` resolves at the proxy, `socks5://` on your side.

---

## Scanning Through It

```bash
proxychains4 -q -f lab.conf nmap -sT -Pn -n -p 22,80,445 10.20.30.15
```

What happens for **one** port, step by step:

![nmap calls connect, the library sends the target to the SOCKS port, the tunnel carries it to the pivot, the pivot connects to the file server, and the result comes back the same way.](../Attachments/figures/proxychains-nmap-hops.svg)

1. `nmap` calls `connect()` for `10.20.30.15:80`, and the preloaded library catches the call
2. The library reads `127.0.0.1 1080` from the configuration, connects there and names the target in a [[SOCKS Proxies|SOCKS request]]
3. The tunnel carries the request to the pivot, encrypted
4. The pivot opens a normal connection to the file server
5. "It worked" travels back, and `nmap` prints `open`

This also answers why only a full connect scan works. Step 2 can say "connect me", and nothing else. There is no way to ask for half a handshake (`-sS`), a UDP packet or a ping. The flags follow from that:

- **`-sT`** — full TCP connections, the only kind that is caught
- **`-Pn`** — no ping first, because ping can't pass
- **`-n`** — no name lookups for each address
- **Few ports with `-p`** — a port that doesn't answer costs up to 15 seconds here (`tcp_read_time_out`)

**Don't read too much into "closed".** Proxychains reports every failure as a refused connection. In the lab a port behind a DROP rule and an address without any host both came back as `closed`, and Nmap called the missing host `up`. Only `open` is reliable. [[Pivoting Basics#Don't Trust Every Port State|Pivoting Basics]] compares the tools.

It gets worse when the **tunnel is down**. The same scan then reports every port as `closed` within a fraction of a second. Without `-q` you would see `127.0.0.1:1090  ...  timeout` for each one. So test one port that you know is open before you believe a scan with no results.

For more than a few ports, scan from the pivot itself or use [[Ligolo-ng]].

---

## Two Proxies in a Row

The name comes from this: several proxies, each reached through the one before. Suppose a second SOCKS server runs on the file server, port 1082, and only that host can see the database network:

![The chain first goes to the proxy on your machine, leaves from the web server to the second proxy on the file server, and that one connects to the database.](../Attachments/figures/proxychains-two-hops.svg)

```ini
[ProxyList]
socks5 127.0.0.1    1080
socks5 10.20.30.15  1082
```

```text
[proxychains] Strict chain  ...  127.0.0.1:1080  ...  10.20.30.15:1082  ...  10.40.0.9:8080  ...  OK
db admin
```

The order matters. The second address is reached **from** the end of the first proxy, so an internal address is right there.

| Mode | Behaviour | Use |
|------|-----------|-----|
| `strict_chain` | All proxies, in order. One dead proxy breaks the connection | Pivoting, where every hop is needed |
| `dynamic_chain` | In order, but skips dead ones | Several proxies that lead to the same place |
| `random_chain` | Random choice, `chain_len` of them | Spreading requests over many equal proxies |
| `round_robin_chain` | Takes turns, `chain_len` at a time | The same, evenly |

Only one mode may be active. If two lines are uncommented, the last one wins.

---

## Common Failures

| Symptom | Cause | Fix |
|---------|-------|-----|
| `... timeout` after the first proxy | Tunnel down, wrong port or wrong SOCKS version | `ss -tln \| grep 1080` |
| `<--socket error or timeout!` after the target | The far end couldn't connect | Test the same port from the pivot |
| No `[proxychains]` line for a connection | The program isn't caught | Use its own proxy option, or a routed tunnel |
| A tool that talks to `127.0.0.1` stops working | Loopback goes through the proxy too | `localnet 127.0.0.0/255.0.0.0` in the file |
| `nmap` as root finds everything `filtered` | Without `-sT`, root gets the raw SYN scan, which bypasses the proxy | Always write `-sT` |

---

## What the Other Side Sees

Proxychains leaves no trace on the target, since it runs on your machine only. The target and its logs see the **pivot**, with ordinary TCP connections. The traces to look for belong to the tunnel, see [[Chisel#Detection and Defense|Chisel]] and [[Pivoting Basics#Detection and Defense|Pivoting Basics]].

The same preload mechanism is also an attack technique of its own, see [[Environment Variables Exploitation]].

---

## Related Notes

- [[SOCKS Proxies]] — the protocol behind it
- [[SSH Tunnels]] / [[Chisel]] — where the SOCKS proxy comes from
- [[Ligolo-ng]] — when Proxychains isn't enough
- [[Pivoting Basics]]
- [[Nmap Basic Port Scans]] — connect scan and SYN scan

## References

- [proxychains-ng: README](https://github.com/rofl0r/proxychains-ng)
- [Linux manual: ld.so(8), LD_PRELOAD](https://man7.org/linux/man-pages/man8/ld.so.8.html)
- [RFC 1928: SOCKS Protocol Version 5](https://www.rfc-editor.org/rfc/rfc1928)
