---
title: "systemd"
created: 2026-12-25
updated: 2026-12-25
type: concept
tags: [concept, fundamentals, linux, services, hardening, persistence]
---

# systemd

systemd is the first process on most Linux distributions. It has PID 1, starts everything else in the right order, restarts what fails, runs jobs at set times and collects the logs.

For a defender it is the place to **limit what a service can do**. For an attacker it is the place to **stay after a reboot**. Both come down to the same small text files.

How `systemctl` with SUID or sudo leads to root is in [[Systemctl]]. This note explains the system behind it. The examples ran on Ubuntu 24.04 with systemd 255 and an own service named `stockd`.

---

## Units

Everything systemd manages is a **unit**, described by a file. The ending says what kind it is:

| Ending | What it describes |
|--------|-------------------|
| `.service` | A program to run |
| `.timer` | When to start another unit |
| `.socket` | A port or socket. The service starts at the first connection |
| `.path` | A file or directory to watch |
| `.mount` | A file system to attach |
| `.target` | A group of units, such as `multi-user.target` for a normal server start |

### A Service File, Line by Line

```ini
# /etc/systemd/system/stockd.service
[Unit]
Description=Stock checker (lab)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/stockd
User=mira
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
```

| Line | Meaning |
|------|---------|
| `Wants=` | Start this other unit too. If it fails, go on |
| `Requires=` | Stricter. Together with `After=`, this unit doesn't start if the other one fails |
| `After=` | **Only the order.** It doesn't start the other unit |
| `ExecStart=` | The program, best with its full path. No shell, so `\|`, `>` and `&&` don't work here |
| `User=` | The account. **Without this line the service runs as root** |
| `Restart=` | What to do when it ends |
| `WantedBy=` | Which target starts it at boot, once it is enabled |

`Wants=` and `After=` nearly always belong together: one says *that*, the other says *when*.

### From File to Running Service

![Write the file, daemon-reload makes systemd read it, enable adds a link for the next boot, start runs it now](../Attachments/figures/systemd-file-to-service.svg)

```bash
systemd-analyze verify /etc/systemd/system/stockd.service   # typing mistakes
sudo systemctl daemon-reload                                # read changed files
sudo systemctl enable --now stockd                          # at boot, and right now
systemctl status stockd
```

**Enabled and running are two separate things.** `enable` only creates a link for the next boot. `start` only runs it until the next boot. A service can be one without the other.

`Restart=` in action, after a `kill -9` on the main process:

```text
ActiveState=activating   SubState=auto-restart
ActiveState=active       SubState=running       NRestarts=1
```

---

## Which File Wins

The same name can exist in several directories. The first one found counts:

| Order | Directory | Who writes there |
|-------|-----------|------------------|
| 1 | `/etc/systemd/system/` | The administrator |
| 2 | `/run/systemd/system/` | Created while running, gone after a reboot |
| 3 | `/usr/lib/systemd/system/` | Packages |

On top come **drop-ins**: files in a directory named after the unit with `.d` behind it. They change single lines and leave the original alone:

```bash
sudo systemctl edit stockd        # opens a drop-in
systemctl cat stockd              # the file with all its drop-ins
systemd-delta                     # everything that differs from the packages
```

This matters for an investigation. Someone who wants to change `cron.service` doesn't touch the package's file. A copy in `/etc` or a small drop-in is enough, and `dpkg -V` reports nothing:

```text
[OVERRIDDEN] /etc/systemd/system/cron.service → /usr/lib/systemd/system/cron.service
[EXTENDED]   /etc/systemd/system/stockd.service → /etc/systemd/system/stockd.service.d/hardening.conf
```

---

## Timers

A timer starts a service with the same name. Compared with [[Exploiting Crontab|cron]] it can catch up on missed runs, and the output lands in the journal:

```ini
# /etc/systemd/system/report.timer
[Timer]
OnCalendar=Mon..Fri 06:30
Persistent=true
RandomizedDelaySec=5min

[Install]
WantedBy=timers.target
```

```ini
# /etc/systemd/system/report.service
[Service]
Type=oneshot
ExecStart=/usr/local/bin/report
```

```text
$ systemd-analyze calendar "Mon..Fri 06:30"
Normalized form: Mon..Fri *-*-* 06:30:00
    Next elapse: Mon 2026-12-28 06:30:00 UTC
```

`systemctl list-timers --all` shows every timer with its next and last run. A fresh server already has several, so learn the normal ones first.

---

## Put a Service in a Cage

A service rarely needs everything its account may do. A few lines take the rest away, and the program doesn't have to change:

![A request of the service has to pass the account, the read-only file system, the empty capability set and the system call filter](../Attachments/figures/systemd-service-cage.svg)

```ini
# /etc/systemd/system/stockd.service.d/hardening.conf
[Service]
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX
SystemCallFilter=@system-service
```

| Line | What the service loses |
|------|------------------------|
| `NoNewPrivileges=yes` | Rights from SUID programs and file capabilities |
| `ProtectSystem=strict` | Writing to any normal directory. Allow single ones with `ReadWritePaths=` or `StateDirectory=` |
| `ProtectHome=yes` | The view of `/home`, `/root` and `/run/user` |
| `PrivateTmp=yes` | The shared `/tmp`. It gets one of its own |
| `PrivateDevices=yes` | Disks and other real devices |
| `CapabilityBoundingSet=` | Every [[Capabilities\|capability]], because the list is empty |
| `RestrictAddressFamilies=` | The network, here all but local sockets |
| `SystemCallFilter=` | System calls that a normal service never needs |

systemd rates the result. Lower is better:

```text
$ systemd-analyze security stockd
before:  Overall exposure level for stockd.service: 9.2 UNSAFE
after:   Overall exposure level for stockd.service: 3.4 OK
```

Seen from inside the service, `touch /etc/x` now answers `Read-only file system`, and `/home` is empty. The kernel confirms it in `/proc/PID/status`: `NoNewPrivs: 1`, `CapBnd: 0000000000000000`, `Seccomp: 2`.

- **The number is a to-do list, not a verdict.** It counts settings and doesn't know the program. Most services of a fresh installation are rated `UNSAFE`.
- **Add one line at a time** and test. A service that is too tightly locked fails with a hint in the journal, such as `status=226/NAMESPACE` or `status=31/SYS`.
- The mechanisms behind it are the ones containers use, see [[Linux Sandboxing & Access Control]].

### Secrets in Units

`Environment=` is public. Every user can read it, even without access to the service:

```text
olga$ systemctl show -p Environment stockd
Environment=DB_PASS=lab-only
```

| Way | Who can read the secret |
|-----|-------------------------|
| `Environment=` in the unit | Everyone |
| `EnvironmentFile=` with mode `600` | Root, and anyone who can read the environment of the process |
| `LoadCredential=dbpass:/etc/stockd.secret` | Root and the service. It finds the file under `$CREDENTIALS_DIRECTORY` |

---

## Staying After a Reboot

A unit file that starts a program at every boot is what persistence means, and it looks like normal administration (ATT&CK T1543.002 for services, T1053.006 for timers). Places to look:

| Place | Why |
|-------|-----|
| `/etc/systemd/system/` | New units, copies of package units, drop-ins |
| `*.timer` | A harmless service that only runs now and then |
| `~/.config/systemd/user/` | Units of a normal user, **no root needed**. With `loginctl enable-linger` they run without a login |
| `ExecStartPre=`, `ExecStartPost=`, `ExecStop=` | An extra command in a known service |
| The program behind `ExecStart=` | The unit is untouched, but the file it runs was replaced or is writable |

```bash
# Unit files changed in the last 7 days (ctime, because the normal date is easy to fake)
find /etc/systemd /run/systemd /usr/local/lib/systemd /usr/lib/systemd /home/*/.config/systemd \
     -type f -newerct "7 days ago" 2>/dev/null

# Does a package own it? "no path found" means someone added it by hand
dpkg -S /etc/systemd/system/stockd.service

# Units and programs that others can change
find /etc/systemd /usr/lib/systemd -type f -perm /022 2>/dev/null

ls /var/lib/systemd/linger        # users whose services run without a login
```

To watch for changes instead of searching afterwards, put an [[Auditing|audit rule]] on `/etc/systemd/system`.

---

## Everyday Commands

```bash
systemctl --failed                       # what is broken?
systemctl status NAME                    # state, PIDs, last log lines
journalctl -u NAME -b                    # its whole log since boot
systemctl list-unit-files --state=enabled
systemctl list-dependencies NAME
systemctl show -p FragmentPath,User,MainPID NAME
systemctl mask NAME                      # can't be started at all, not even by others
systemd-cgls                             # processes by service
```

`disable` only removes the link for the boot. Another unit can still start the service. `mask` links the name to `/dev/null`, and then nothing can:

```text
Failed to start motd-news.timer: Unit motd-news.timer is masked.
```

`mask` refuses when a file of that name already lies in `/etc/systemd/system`. Move your own file away first.

### When a Service Doesn't Start

| Message | Meaning |
|---------|---------|
| `status=203/EXEC` | The program can't be started: wrong path, no `x`, or a missing `#!` line |
| `status=217/USER` | The account in `User=` doesn't exist |
| `status=226/NAMESPACE` | A path in a setting such as `ReadWritePaths=` doesn't exist |
| `code=exited, status=1/FAILURE` | The program itself gave up. Its own message is in the journal |
| `changed on disk. Run 'systemctl daemon-reload'` | systemd still works with the old file |
| Works in a terminal, not as a service | Other account, short `PATH`, working directory `/`, no shell |

---

## Related Notes

- [[Systemctl]] — from `systemctl` rights to root
- [[Linux Logging]] — where the output of services goes
- [[Linux Processes]] — PID 1, orphans and signals
- [[Linux Permissions]] — who may change a unit or its program
- [[Exploiting Crontab]] — the older way to run jobs at set times
- [[Linux Sandboxing & Access Control]] — seccomp, namespaces and AppArmor
- [[Control Groups (cgroups)]] — how systemd groups and limits processes

---

## References

- [systemd manual: systemd.unit(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html) — dependencies and the order of directories
- [systemd manual: systemd.exec(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html) — the settings that lock a service in, exit codes, credentials
- [systemd manual: systemd.timer(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.timer.html)
- [systemd manual: systemd-analyze(1)](https://www.freedesktop.org/software/systemd/man/latest/systemd-analyze.html)
- [MITRE ATT&CK: T1543.002 Systemd Service](https://attack.mitre.org/techniques/T1543/002/)
- [MITRE ATT&CK: T1053.006 Systemd Timers](https://attack.mitre.org/techniques/T1053/006/)
