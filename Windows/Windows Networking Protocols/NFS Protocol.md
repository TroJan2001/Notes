---
title: "NFS Protocol"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, linux, network, protocols, windows]
---

# 🔹 What is NFS?

- **NFS = Network File System**
    
- Developed by **Sun Microsystems** in the 1980s.
    
- Goal: Let a client computer mount a remote directory and use it as if it were part of the local filesystem.
    

👉 In simple terms: NFS makes **remote files look like local files**.

---

# 🔹 How NFS Works

1. **Server exports a directory**
    
    - Defined in `/etc/exports` (Linux/Unix).
        
    - Example: `/srv/share 192.168.1.0/24(rw,sync)`
        
2. **Client mounts the export**
    
    - Example:
        
        `mount -t nfs server:/srv/share /mnt/share`
        
    - After this, `/mnt/share` on the client behaves like a local folder, but all data is actually on the server.
        
3. **File operations**
    
    - Client’s open/read/write syscalls are sent as **RPC requests** to the server.
        
    - The server processes them and responds back.
        

---

# 🔹 Protocols Behind NFS

NFS is built on **SunRPC (ONC RPC)**:

- **rpcbind/portmapper (TCP/UDP 111)**
    
    - First, the client asks the portmapper: “Which port is NFS running on?”
        
- **NFS service** itself (usually TCP/2049 now, but can be dynamic in older versions).
    
- Additional daemons:
    
    - `mountd` (handles mount requests)
        
    - `nlockmgr` (file locking)
        
    - `statd` (status monitoring, crash recovery)
        

---

# 🔹 NFS Versions

|Version|Year|Key Features|
|---|---|---|
|NFSv2|1989|Basic functionality, UDP only|
|NFSv3|1995|64-bit file sizes, TCP support, async writes|
|NFSv4|2000 (RFC 3010), current text 2015 (RFC 7530)|Statefulness, ACLs, Kerberos security, firewall-friendly (single port 2049, no `mountd` or portmapper)|
|NFSv4.1+|2010|Parallel NFS, better performance|

---

# 🔹 NFS vs SMB (Windows File Sharing)

|Feature|NFS|SMB|
|---|---|---|
|Origin|Unix / Sun Microsystems|Microsoft / IBM (LAN Manager)|
|Default Port|2049/tcp (via RPC)|445/tcp (direct) or 139/tcp (NetBIOS)|
|Authentication|Traditionally host-based; NFSv4 uses Kerberos|NTLM / Kerberos (AD integrated)|
|Use Case|Unix/Linux server shares, HPC clusters|Windows domains, file/print sharing|
|Transport|SunRPC (rpcbind, mountd, etc.)|Direct TCP, SMB protocol|

---

# 🔹 Example Recon Output

If you scan a Unix/Linux box:

```bash
nmap -sV -p111,2049 192.168.1.50
```

You might see:

```text
111/tcp  open  rpcbind
2049/tcp open  nfs_acl
```

Then with `showmount`, which asks `mountd` and so needs an NFSv2/v3 server:

```bash
showmount -e 192.168.1.50
```

Output:

```text
Export list for 192.168.1.50:
/srv/share 192.168.1.0/24
```

That means `/srv/share` is available to the whole subnet.

---

# 🔹 Security Relevance

By default (`sec=sys`) an NFS server believes the user and group IDs the client sends. Anyone who is root on a machine in the allowed range can create a user with the right UID and read that user’s files.

![With sec=sys the server refuses root because of root_squash, but accepts a user ID that the client made up](../../Attachments/figures/nfs-made-up-uid.svg)

- **`root_squash`** (the default) turns requests from UID 0 into UID 65534, which has no rights. It does nothing about any other ID, system accounts included.
    
- **`no_root_squash`** turns that off. Root on the client is root on the share, so an attacker can drop a SUID binary there and run it on the server or on another client. This is a classic privilege escalation path.
    
- **Exporting to a whole subnet** trusts every host in it.
    
- **Fix it** with `sec=krb5p` (Kerberos authentication, integrity and encryption), exports limited to named hosts, and `root_squash` left on.
    

---

✅ In short:

- **NFS = the Unix/Linux “SMB equivalent.”**
    
- Both provide remote file access.
    
- NFS is SunRPC-based, SMB is Microsoft/NetBIOS/TCP-based.
    
- In Windows, SMB is dominant; in Linux/Unix/HPC, NFS is.

## Related Notes

- [[SMB Protocol]]
- [[RPC]]

## References

- [RFC 7530: NFS Version 4 Protocol](https://www.rfc-editor.org/rfc/rfc7530.html)
- [exports(5) manual page](https://man7.org/linux/man-pages/man5/exports.5.html)
