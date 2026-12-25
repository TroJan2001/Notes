---
title: "RPC"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, network, protocols, windows]
---

# 🔹 RPC (Remote Procedure Call)

RPC = a mechanism that allows a program on one computer to execute a procedure (function) on another computer **as if it were local**.

- **Goal:** Hide the complexity of networking. A function call like `result = doSomething(x, y)` could transparently run across the network.
    
- **How:** Parameters are serialized (marshalled), sent over a transport, executed remotely, and results are returned.
    

---

## 🔹 General Concept

- **Client stub** marshals parameters into a message.
    
- **Transport** delivers the message (TCP, SMB pipe, HTTP, etc.).
    
- **Server stub** unmarshals, calls the real function, returns results.
    
- **Looks local, but is remote.**
    

---

## 🔹 RPC Transports (Common Flavors)

### 1. **SunRPC (ONC RPC)**

- Origin: Sun Microsystems (1980s).
    
- Transport: UDP/TCP, dynamic ports via `rpcbind` (port 111).
    
- Uses: NFS, mountd, lockd, ypbind.
    
- Weak security (no encryption).
    

### 2. **MSRPC (Microsoft RPC)**

- Microsoft’s implementation of **DCE/RPC**.
    
- Transports:
    
    - **TCP/135 + dynamic high ports** (`ncacn_ip_tcp`).
        
    - **SMB Named Pipes** (`ncacn_np`) like `\\HOST\IPC$\pipe\samr`.
        
    - **HTTP(S)** (`ncacn_http`), through an RPC proxy on IIS, e.g. Outlook/Exchange. “RPC over HTTP v2” is the version of this transport, not HTTP/2.
        
- Uses: Core Windows services (SAMR, LSA, Netlogon, Spooler, WMI, AD replication).
    
- Auth: NTLM or Kerberos.
    

### 3. **gRPC**

- Modern (Google, 2015).
    
- Transport: HTTP/2.
    
- Serialization: Protobuf.
    
- Uses: Cloud microservices, APIs.
    
- Security: TLS + mTLS.
    

### 4. **Others**

- **Java RMI** (port 1099, dynamic).
    
- **CORBA** (older OO-RPC).
    
- **JSON-RPC / XML-RPC** (simple HTTP-based RPCs).
    

---

## 🔹 MSRPC Endpoints

- **Endpoint = concrete network address where an RPC service listens.**
    
- Can be:
    
    - A **TCP port** (e.g. 49158/tcp).
        
    - A **Named Pipe** (e.g. `\\HOST\IPC$\pipe\samr`).
        
    - An **HTTP path** (e.g. `/rpc/rpcproxy.dll`).
        
- Services register their **UUID** (unique identifier) + endpoint with the **Endpoint Mapper (EPM)** on **port 135**.
    

### Example (SAMR)

```
UUID: 12345778-1234-abcd-ef00-0123456789ac
Bindings:
- ncacn_np: \\pipe\samr
- ncacn_ip_tcp:49158
```

👉 Client asks EPM: _“Where is SAMR?”_ → gets endpoint info → connects via chosen transport.

![RPC over TCP: a service registers its dynamic port, the client asks port 135 for it and then connects to that port](../../Attachments/figures/rpc-endpoint-mapper.svg)

The same lookup with Impacket, against a lab DC (Samba 4.19):

```python
from impacket.dcerpc.v5 import epm, drsuapi, samr

print(epm.hept_map('192.0.2.10', drsuapi.MSRPC_UUID_DRSUAPI, protocol='ncacn_ip_tcp'))
print(epm.hept_map('192.0.2.10', samr.MSRPC_UUID_SAMR, protocol='ncacn_ip_tcp'))
```

```text
ncacn_ip_tcp:192.0.2.10[49153]
ncacn_ip_tcp:192.0.2.10[49154]
```

The mapper answered without credentials here. The interfaces behind it still check who is calling.

---

## 🔹 Stack Examples

### RPC over TCP

```
TCP/135 → Endpoint Mapper → High port (e.g. 49158/tcp) → MSRPC → Service
```

### RPC over SMB (Named Pipes)

```
TCP/445 → SMB → IPC$ → \\pipe\samr → MSRPC → Service
```

### RPC over HTTP

```
TCP/443 (or 80) → HTTP(S), “RPC over HTTP v2” → RPC proxy on IIS (/rpc/rpcproxy.dll) → MSRPC → Service
```

---
## 🔹 Security / Pentest Relevance

- **Endpoint enumeration**: Use EPM to list RPC endpoints (UUIDs, transports).
    
    ```bash
    rpcdump.py <domain>/<user>:<password>@<target>
    nmap -p135 --script msrpc-enum <target>
    ```
    
- **Null sessions (legacy)**: Historically, IPC$ allowed anonymous access → enumeration.
    
- **Abuse**: Many AD attacks (SAMR user enum, LSA lookups, Netlogon vulns, Spooler coercion) use RPC over SMB pipes. DCSync is the main exception: DRSUAPI runs over TCP.
    
- **Firewalling**: Blocking high TCP ports often forces clients to use RPC over SMB instead.

## Related Notes

- [[From Shares to Pipes, SMB as a Transport for MSRPC]]
- [[LPC and ALPC in Windows]]
- [[Windows Print Spooler Service]]
- [[NFS Protocol]]

## References

- [Microsoft Learn: RPC protocol sequence constants](https://learn.microsoft.com/en-us/windows/win32/rpc/protocol-sequence-constants)
- [Microsoft Learn: Specifying endpoints](https://learn.microsoft.com/en-us/windows/win32/rpc/specifying-endpoints)
- [Microsoft Learn: Using HTTP as an RPC transport](https://learn.microsoft.com/en-us/windows/win32/rpc/using-http-as-an-rpc-transport)
- [Microsoft Open Specifications: MS-DRSR 2.1 RPC Transport](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/e6076eab-53f6-4aad-9041-888c5734b715)
