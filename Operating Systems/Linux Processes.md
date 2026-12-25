---
title: "Linux Processes"
created: 2026-12-25
updated: 2026-12-25
type: concept
tags: [concept, fundamentals, linux, processes, forensics]
---

# Linux Processes

A program is a file. A **process** is that program running: its memory, its open files, its identity and its place in a family of other processes.

Almost every question on a Linux system ends at a process. Who opened this connection? Which account does the web server run as? Why does a shell hang under a database? This note covers what the kernel knows about each process, how to read it, and what looks wrong in a process list.

The examples ran on Ubuntu 24.04. `mira`, `tomas` and `olga` are lab accounts.

---

## What Belongs to a Process

| Property | What it is | Where to see it |
|----------|------------|-----------------|
| **PID** | Its number, unique while it lives and reused later | `ps`, `$$` in a shell |
| **PPID** | The number of its parent | `ps -o ppid` |
| **User and groups** | Whose rights it has | `Uid`, `Gid`, `Groups` in `/proc/PID/status` |
| **Capabilities** | Which parts of root's power it holds, see [[Capabilities]] | `CapEff` in `/proc/PID/status` |
| **Command line** | The arguments it was started with | `/proc/PID/cmdline` |
| **Environment** | Variables such as `PATH`, sometimes secrets | `/proc/PID/environ` |
| **Working directory** | Where relative paths begin | `/proc/PID/cwd` |
| **Open files** | Files, pipes and sockets, each with a small number | `/proc/PID/fd/` |
| **Memory map** | Program, libraries, heap and stack | `/proc/PID/maps` |

A child inherits nearly all of this from its parent. That explains many findings: a shell started by a web server has the web server's account, directory, environment and open files.

---

## How a Process Is Born and Ends

Linux has no single "run this program" step. A process first makes a **copy of itself**, and the copy then **replaces its program** with another one:

![A shell starts a command: fork makes a copy, execve loads the new program into the copy, exit ends it and wait hands the result to the parent](../Attachments/figures/process-fork-exec.svg)

You can watch it with `strace` (shortened):

```text
$ strace -f sh -c "id -u; true"
execve("/usr/bin/sh", ["sh", "-c", "id -u; true"]) = 0
vfork()                                            = 99
[pid 99] execve("/usr/bin/id", ["id", "-u"])       = 0
[pid 99] exit_group(0)
wait4(-1, [{WIFEXITED(s) && WEXITSTATUS(s) == 0}]) = 99
```

- **`fork`** (here its lighter form `vfork`) creates the child. It gets a new PID.
- **`execve`** swaps the program. The PID, the parent, the user and the open files stay:

```bash
$ bash -c 'echo before $$; exec python3 -c "import os; print(\"after\", os.getpid())"'
before 90
after 90
```

- **`exit`** ends the process with a number, 0 for success.
- **`wait`** lets the parent collect that number.

---

## States

The `STAT` column of `ps` shows what a process is doing:

| Letter | State | Meaning |
|--------|-------|---------|
| `R` | Running | On a CPU or ready for one |
| `S` | Sleeping | Waits for something, such as input. Most processes, most of the time |
| `D` | Uninterruptible sleep | Waits for a device or a network disk. Often not even `kill -9` works until that ends |
| `T` | Stopped | Paused with `Ctrl+Z` or `SIGSTOP` |
| `Z` | Zombie | Has ended, but its parent hasn't collected the result |

Small letters behind it add detail: `s` leads a session, `l` has several threads, `+` is in the foreground of a terminal.

### Zombie and Orphan

They sound alike and are opposites:

- A **zombie** is dead, and its parent is alive but never called `wait`. It uses no memory or CPU, only a line in the process table. You can't kill it. It goes away when the parent collects it or ends.
- An **orphan** is alive, and its parent has died. The kernel gives it a new parent, normally PID 1:

![A parent starts a child and ends. The child keeps running and PID 1 becomes its new parent.](../Attachments/figures/process-orphan.svg)

```text
$ bash -c 'sleep 200 & echo child $!'
child 86
$ ps -o pid,ppid,comm -C sleep
    PID    PPID COMMAND
     86       1 sleep
```

Services that detach from their starter do this on purpose. Attackers do too, because the trail back to the program that started them is gone (ATT&CK T1036.009).

---

## Whose Rights Does It Have?

A process carries four user IDs. `/proc/PID/status` shows them in this order: real, effective, saved, filesystem. For a normal process all four are equal. This one is a SUID copy of `sleep` that belongs to root, started by `mira` (UID 1000):

```text
Uid:    1000    0    0    0
```

| ID | Question it answers |
|----|---------------------|
| **Real** | Who started it? |
| **Effective** | Whose rights count when it asks the kernel for something? |
| **Saved** | Which ID may it switch back to? |
| **Filesystem** | Whose rights count for files? Follows the effective ID, practically always |

The gap between real and effective is what [[SUID & SGID Files]] are about. How the kernel uses these IDs on files is in [[Linux Permissions]].

---

## Open Files

A process doesn't work with names. It asks the kernel to open something and gets a small number, the **file descriptor**. 0 is input, 1 is output, 2 is errors, and everything else follows.

```text
$ sleep 120 > /tmp/out.txt &
$ ls -l /proc/$!/fd
0 -> /dev/pts/0          the terminal
1 -> /tmp/out.txt        redirected
2 -> /dev/pts/0
```

Two details matter for security.

**Rights are checked when the file is opened, not when it is read.** Whoever holds the number can read, whatever the permissions say. Here root opens `/etc/shadow` and then starts a shell as `mira` without closing it:

![Root opens a protected file as number 7 and starts a shell for mira. Opening the file herself fails, reading number 7 works.](../Attachments/figures/process-fd-leak.svg)

```bash
# exec 7</etc/shadow; su mira -s /bin/sh -c 'head -c 20 <&7; echo; cat /etc/shadow'
root:$y$j9T$NO9KlnKX
cat: /etc/shadow: Permission denied
```

Programs avoid that by opening files with the flag `O_CLOEXEC`, which closes them at the next `execve`.

**A deleted file lives on while it is open.** The name is gone, the content isn't. An attacker can run a program and delete its file, and an investigator can get it back:

```text
$ ls -l /proc/280/exe
/proc/280/exe -> /tmp/x2 (deleted)
$ cp /proc/280/exe /tmp/recovered          # an exact copy of the program
```

A [[Shells and Listeners|reverse shell]] shows here as well: 0, 1 and 2 all point to the same `socket:[...]`.

---

## What Others Can See

`/proc` has a directory for every PID. Not everything in it is open to everyone:

| File | Another user | Same user or root |
|------|--------------|-------------------|
| `cmdline`, `status`, `stat`, `comm` | Readable | Readable |
| `environ`, `exe`, `cwd`, `fd`, `maps`, `mem` | Permission denied | Readable |

`tomas` looks at a process of `mira`:

```text
$ cat /proc/117/cmdline       → sleep 20
$ cat /proc/117/environ       → Permission denied
$ ls -l /proc/117/exe         → Permission denied
```

So a password in the **command line** is visible to every user, and one in the **environment** to the same user and root. [[Process Snooping]] shows how that is used and how `hidepid` closes it.

A program that changed its rights at the start, such as a SUID program, is protected from its own user too.

---

## Signals

A signal is a short message to a process. The list of signals is in [[Inter-Process Communication (IPC)]]. The rules for sending them:

- **You may signal your own processes.** The real or effective ID of the sender must match the real or saved ID of the target. Root may signal everything.
- **Starting counts.** `mira` can end the SUID program from above, because its real ID is hers.
- **`SIGTERM` first.** The program can save its work. `SIGKILL` gives it no chance and leaves temporary files and locks behind.

```bash
kill 1234            # SIGTERM, please end
kill -9 1234         # SIGKILL, the kernel ends it
kill -STOP 1234      # pause: keeps memory and connections for an investigation
kill -CONT 1234      # go on
```

---

## Reading a Process List

```bash
ps -eo pid,ppid,user,lstart,args --forest     # family tree with start times
ps -o pid,ppid,ruser,euser,args -p 1234       # real and effective user
ls -l /proc/1234/exe /proc/1234/cwd           # what really runs, and where
tr '\0' '\n' < /proc/1234/environ             # its environment
ls -l /proc/1234/fd                           # files and sockets
ss -tnp                                       # connections with their process
```

What should make you look twice:

| Sign | Why |
|------|-----|
| A web server or database with a shell as its child | They normally start none. Typical of a [[Web Shells\|web shell]] or [[Command Injection]] |
| `exe` points to `(deleted)` | The file was removed after the start. Also normal right after an update, so compare the time |
| The program lies in `/tmp`, `/dev/shm` or a home directory | Installed software doesn't live there |
| A name that doesn't match `exe` | The name is only text, and the process can choose it |
| A shell without a terminal, with sockets as 0, 1 and 2 | A remote shell |

### A Name Is Not Proof

Kernel threads show up in brackets, such as `[kworker/R-sync_wq]`. Any program can call itself that:

```text
$ (exec -a "[kworker/u8:3]" /tmp/.upd 60) &

    PID    PPID USER     COMMAND
      4       2 root     [kworker/R-rcu_gp]       ← real
    131     128 mira     [kworker/u8:3] 60        ← fake
```

A real kernel thread belongs to `root`, its parent is PID 2 (`kthreadd`), and `/proc/PID/exe` can't be read, even by root, because there is no program file behind it. The fake one fails all three. ATT&CK lists this as T1036.004.

---

## When Something Doesn't Fit

| What you see | Usual reason |
|--------------|--------------|
| `kill -9` has no effect | State `D` (waits for a device) or `Z` (already dead) |
| The disk is full, but `du` finds nothing | A deleted file is still open. `ls -l /proc/*/fd 2>/dev/null \| grep deleted` as root |
| The program ends when you log out | It belonged to your session. Use `setsid`, `nohup`, `tmux` or a [[systemd]] service |
| `ps` shows only your own processes | `/proc` is mounted with `hidepid`, or you are in a container |
| Two PIDs for the same process | It runs in a PID namespace, one number inside and one outside. See [[Abusing Namespaces]] |

---

## Related Notes

- [[Linux Permissions]] — how the kernel decides what a process may touch
- [[systemd]] — the process with PID 1 and what it starts
- [[Linux Logging]] — what processes write down and what is added to it
- [[Inter-Process Communication (IPC)]] — how processes talk to each other
- [[Process Snooping]] — secrets in command lines, watching short-lived processes
- [[SUID & SGID Files]] — programs that run with their owner's rights
- [[Linux Sandboxing & Access Control]] — limits that apply on top

---

## References

- [Linux manual: proc(5)](https://man7.org/linux/man-pages/man5/proc.5.html) — the files under `/proc`
- [Linux manual: credentials(7)](https://man7.org/linux/man-pages/man7/credentials.7.html) — PIDs, sessions and the user IDs
- [Linux manual: ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html) — who may look into which process
- [Linux manual: signal(7)](https://man7.org/linux/man-pages/man7/signal.7.html) and [kill(2)](https://man7.org/linux/man-pages/man2/kill.2.html)
- [MITRE ATT&CK: T1036.004 Masquerade Task or Service](https://attack.mitre.org/techniques/T1036/004/)
- [MITRE ATT&CK: T1036.009 Break Process Trees](https://attack.mitre.org/techniques/T1036/009/)
