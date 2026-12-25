---
title: "Inter-Process Communication (IPC)"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, fundamentals, linux, windows]
---


IPC matters because **processes cannot normally access each other's memory** (debugging interfaces such as `ptrace` are the exception).  
The operating system provides mechanisms to allow processes to **exchange data, coordinate actions, and share resources**.

Two main categories:  

- **Shared Memory** (fastest, requires synchronization)  
- **Message Passing** (kernel-mediated, safer, includes pipes, message queues, sockets)  

![A pipe passes data one way through a kernel buffer, a Unix socket passes it both ways, and shared memory maps the same page into both processes](../Attachments/figures/ipc-pipe-socket-shm.svg)

Additional IPC forms: **signals, semaphores, memory-mapped files, and higher-level frameworks (COM, D-Bus).**

---

## 1. Shared Memory

Processes map the same region of RAM into their address space.  
- Very fast (no copying).  
- Needs synchronization (mutexes, semaphores).  

**Commands (Linux System V style):**
```bash
# Create 1 MB shared memory segment
ipcmk -M 1M
# List existing shared memory segments
ipcs -m
```

```c
// Program example (C)
int shmid = shmget(IPC_PRIVATE, 1024, IPC_CREAT | 0666);
char *data = shmat(shmid, NULL, 0);
strcpy(data, "hello from process A");
```

**Full Duplex:** ✅ Yes  
**Bidirectional:** ✅ Yes (but must implement your own synchronization)
## 2. Signals (Unix/Linux)

Asynchronous notifications used for control, not data transfer.

**Example:**

```bash
# Send SIGUSR1 to process with PID 1234
kill -SIGUSR1 1234
```

Used for: ask to exit (`SIGTERM`), force kill (`SIGKILL`), pause/resume (`SIGSTOP`, `SIGCONT`), reload configs (`SIGHUP`, by convention). `SIGKILL` and `SIGSTOP` can't be caught or ignored

**Full Duplex:** ❌  
**Bidirectional:** ❌
## 3. Semaphores

Counters used to coordinate access to resources (especially shared memory).

**Commands:**

```bash
# Create a semaphore set with one semaphore
ipcmk -S 1
# List semaphores
ipcs -s
```

```c
// Program example (C)
sem_t sem;
sem_init(&sem, 0, 1);   // binary semaphore, shared between threads
sem_wait(&sem);         // lock
// critical section
sem_post(&sem);         // unlock
```

The second argument decides who shares it: `0` means threads of one process. Between processes, pass `1` and place the semaphore in shared memory, or use a named one with `sem_open()`.

**Full Duplex:** ❌  
**Bidirectional:** ❌
## 4. Memory-Mapped Files

Allows multiple processes to share data through a file mapped into memory.

```c
// Program example (C)
int fd = open("sharedfile", O_RDWR | O_CREAT, 0666);
ftruncate(fd, 4096);    // a new file is empty: touching the mapping without this raises SIGBUS
char *addr = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0); 
strcpy(addr, "shared via file mapping");
```
Use case: databases, large logs, shared caches.

## 5. Pipes

### Unnamed Pipe

- Temporary, kernel-only.
    
- Between related processes (parent-child).

**Example:**

```bash
ls | grep ".txt"
```

The shell creates a pipe: `ls` writes → kernel buffer → `grep` reads.

**Full Duplex:** ❌  
**Bidirectional:** ⚠️ One-way only (half-duplex). Full duplex needs two pipes.
### Named Pipe (FIFO)

- Persistent special file (`p` type).
    
- Can be used by unrelated processes.
    

**Example:**

```bash
mkfifo /tmp/mypipe 
echo "hello" > /tmp/mypipe    # writer 
cat < /tmp/mypipe             # reader
```

- **On Unix:**
    
    > **Full Duplex:** ❌  
    > **Bidirectional:** ❌ (You need **two FIFOs** for full duplex)
    
- **On Windows:**
    
    > **Full Duplex:** ✅ Yes  
    > **Bidirectional:** ✅ Yes (if created with `PIPE_ACCESS_DUPLEX`)
---

## 6. Message Queues

Preserve **message boundaries** (one send = one receive).  
Support metadata (type, priority).

**Commands:**

```bash
# Create queue 
ipcmk -Q 
# List queues
ipcs -q 
# Remove queue
ipcrm -q <id>
```

```c
// Program example (C)
struct { long mtype; char text[32]; } msg = { 1, "hello" };
msgsnd(qid, &msg, sizeof(msg.text), 0);
msgrcv(qid, &msg, sizeof(msg.text), 1, 0);   // 1 = only messages of type 1
```

**Full Duplex:** ⚠️ Not a two-way channel by design  
**Bidirectional:** ✅ Possible on one queue: give each direction its own `mtype`. Two queues are simpler

---
## 7. Sockets

Endpoints for communication. Work locally (UNIX sockets) or across networks (TCP/UDP).

**Types:**

- Stream (SOCK_STREAM) → connection-oriented (like TCP).
    
- Datagram (SOCK_DGRAM) → connectionless (like UDP).
    
- Raw (SOCK_RAW) → direct packets (needs root or `CAP_NET_RAW`).
    
- UNIX domain → local only, path-based (`/tmp/socket`).
    

**Examples:**

```bash
# TCP socket 
nc -lvp 4444         # terminal 1 (server) 
nc 127.0.0.1 4444    # terminal 2 (client)  
# UNIX domain socket
socat UNIX-LISTEN:/tmp/mysock -        # terminal 1
socat - UNIX-CONNECT:/tmp/mysock       # terminal 2
```

**Full Duplex:** ✅ Yes  
**Bidirectional:** ✅ Yes

---
## 8. Higher-Level IPC

### Windows

- **Mailslots** → one-way, broadcast messages.
    
- **COM/DCOM** → object-based IPC (DCOM supports remote calls).
    
- **Clipboard/DDE** → GUI data exchange.
    

### Unix/Linux

- **D-Bus** → message bus (used by NetworkManager, systemd).
    
- **TIPC** → cluster IPC, service discovery.

## Security Relevance

- **Permissions decide who can join in.** Check modes on sockets, FIFOs and shared memory: `ls -l /run /tmp`, `ss -xlp`, `ipcs -m`. A world-writable socket of a root service is an attack surface (see [[Exposed Docker Daemon]])
- **Windows named pipes** can be reached over SMB as `\\host\pipe\name`. The default ACL gives read access to Everyone and the anonymous account, so a service that needs more should set its own
- **D-Bus** services running as root answer unprivileged callers if their policy allows it: list them with `busctl list`
- **Containers** started with `--ipc=host` see the host's shared memory

## Related Notes

- [[Linux Processes]] — the processes that talk to each other
- [[Sessions and Full-Duplex Communication]] — what full duplex means
- [[Abusing Namespaces]] — IPC namespaces

## References

- [man7.org: sysvipc(7)](https://man7.org/linux/man-pages/man7/sysvipc.7.html)
- [Microsoft Learn: Named Pipe Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)
