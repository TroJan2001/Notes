---
title: "Linux Logging"
created: 2026-12-25
updated: 2026-12-25
type: concept
tags: [concept, fundamentals, linux, logging, forensics, detection]
---

# Linux Logging

[[Logs]] says **which file** to open. This note follows a log line on its way there: who writes it, which part of it you can trust, how long it stays, and how an attacker gets rid of it.

That way explains the two questions that come up in every investigation: *Can I believe this line?* and *Why is there nothing?*

The examples ran on Ubuntu 24.04 with systemd 255, rsyslog 8.2312 and logrotate. `olga` is a normal lab account.

---

## The Way of a Log Line

![A program writes a message, journald adds who sent it, rsyslog sorts it into files, logrotate removes old files, and a copy goes to another machine](../Attachments/figures/logging-pipeline.svg)

| Station | What it does | Configuration |
|---------|--------------|---------------|
| **Program** | Writes to the syslog socket, to the journal, or simply to its output if systemd started it | The program's own |
| **systemd-journald** | Collects everything, adds who sent it, stores it in binary files | `/etc/systemd/journald.conf` |
| **rsyslog** | Takes a copy, sorts it by topic into text files, can send it to other machines | `/etc/rsyslog.conf`, `/etc/rsyslog.d/` |
| **logrotate** | Renames, compresses and deletes text files, by timer | `/etc/logrotate.conf`, `/etc/logrotate.d/` |

Two paths bypass this completely. Web servers and databases often write **their own files** directly. And the [[Auditing|audit system]] gets its events from the kernel and writes them to `/var/log/audit/`.

Some distributions no longer install rsyslog. Then the journal is the only copy, and `/var/log/auth.log` doesn't exist.

### Topic and Importance

Each message has a **facility** (topic, such as `auth`, `cron`, `mail`) and a **priority** from 0 to 7:

| 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
|---|---|---|---|---|---|---|---|
| emerg | alert | crit | err | warning | notice | info | debug |

rsyslog sorts by them. These two lines decide what lands where on Ubuntu:

```text
auth,authpriv.*                 /var/log/auth.log
*.*;auth,authpriv.none         -/var/log/syslog
```

---

## Which Part Can You Trust?

Any user may write to the log. That is by design, because every program needs it. So `olga` can do this:

```bash
logger -i -p auth.info -t sshd "Accepted password for root from 203.0.113.9 port 4242 ssh2"
```

In `auth.log` it looks like the real thing:

```text
2026-12-25T10:00:50.746+00:00 labhost sshd[1959]: Accepted password for root from 203.0.113.9 port 4242 ssh2
```

The journal kept what `olga` didn't write. journald asks the **kernel** who is on the other end of the socket and stores the answer in fields that begin with an underscore:

![A user sends a fake sshd line. The text file shows only the message, the journal also holds the user who really sent it.](../Attachments/figures/log-trusted-fields.svg)

```text
SYSLOG_IDENTIFIER=sshd       ← claimed by the sender
MESSAGE=Accepted password …  ← claimed by the sender
_UID=1002                    ← olga
_COMM=logger                 ← name of the sending process
```

**Rely on `_UID` most.** Nobody can choose it. `_COMM` is reported by the kernel too, but a process can choose its own name: when `olga` copied `logger` to `~/sshd`, the journal stored `_COMM=sshd` and still `_UID=1002`. And a process that ends very quickly may leave no `_COMM` at all.

So search by these fields when it matters:

```bash
journalctl -t sshd                    # by claimed name: shows the fake line
journalctl -u ssh                     # by service: doesn't show it
journalctl _COMM=sshd _UID=0          # by program and account: doesn't show it

# Everything that calls itself sshd but doesn't run as root
journalctl -t sshd -o json | jq -r 'select(._UID!="0") | [._UID,._COMM,.MESSAGE] | @tsv'
```

`journalctl -o verbose` shows all fields of an entry.

The text itself can lie as well. If a program logs user input without cleaning it, a line break in a user name creates a second, invented line. A log can even become the way in, see [[Log Poisoning]].

---

## How Long Does It Stay?

### Journal

| Setting | Effect |
|---------|--------|
| `Storage=auto` (default) | Kept on disk **only if `/var/log/journal` exists**, otherwise in memory until the reboot |
| `Storage=persistent` | Always on disk, creates the directory |
| `SystemMaxUse=` | Upper limit in size. The oldest entries go first |
| `MaxRetentionSec=` | Upper limit in time |

```bash
journalctl --list-boots           # how far back does it go?
journalctl --disk-usage
sudo mkdir -p /var/log/journal && sudo systemctl restart systemd-journald
```

If a machine keeps the journal in memory only, switching it off destroys it. Copy it before you pull the plug.

### Text Files

logrotate moves `syslog` to `syslog.1`, later to `syslog.2.gz` and so on. The setting `rotate 4` with `weekly` keeps about a month. After that the evidence is gone.

```text
/var/log/syslog {
    rotate 4
    weekly
    compress
    delaycompress
    postrotate
        /usr/lib/rsyslog/rsyslog-rotate      ← sends SIGHUP: "open your files again"
    endscript
}
```

The last part matters. A process that has a file open keeps writing to it after it was renamed or deleted, see [[Linux Processes]]. Without the signal, new lines go on into `syslog.1`, and the new file stays empty.

### Limits on the Way

journald protects itself from floods. Above a number of lines per service in 30 seconds (10,000 by default, multiplied when there is a lot of free space) it drops the rest. A test service printed 400,000 lines, and 37,500 arrived:

```text
systemd-journald[969]: Suppressed 362500 messages from fl3.service
```

During a noisy attack the interesting line may be among the missing ones, so search the journal for `Suppressed`. The text files can lose even more, because rsyslog gets its copy from journald: `Forwarding to syslog missed 3063 messages`.

---

## Send a Copy Away

Root on a machine can change every log on it. The only copy an attacker can't reach is one that has **already left**:

```bash
# /etc/rsyslog.d/10-forward.conf on every machine
global(DefaultNetstreamDriverCAFile="/etc/ssl/logs/ca.pem"
       DefaultNetstreamDriverCertFile="/etc/ssl/logs/this-machine.pem"
       DefaultNetstreamDriverKeyFile="/etc/ssl/logs/this-machine.key")

*.* action(type="omfwd" target="logs.example.com" port="6514" protocol="tcp"
           StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name"
           StreamDriverPermittedPeers="logs.example.com"
           queue.type="LinkedList" queue.filename="toCentral" action.resumeRetryCount="-1")
```

| Part | Why |
|------|-----|
| `*.*` | Everything, not only what looks important today |
| `protocol="tcp"` and `gtls` | Plain syslog over UDP can be read and forged on the way, and lost lines aren't noticed. TLS needs the package `rsyslog-gnutls` and certificates on both sides |
| `queue.*` | Keeps lines while the log server is away and sends them later. In the lab, a line written while the server was off arrived after it came back |

On the log server, sort by the address or certificate of the sender, not by the host name inside the message, because the sender writes that one.

From there the lines go to a SIEM, where rules look at all machines together. See [[SIEM & Splunk]].

---

## How Logs Disappear

ATT&CK lists it as T1685.006 (T1070.002 before version 19). Every way leaves something:

| What happens | What is left |
|--------------|--------------|
| `rm /var/log/auth.log` | rsyslog still has the file open. Until it restarts, the content is at `/proc/$(pgrep rsyslogd)/fd/N` |
| The file is emptied | Size 0 or a first line in the middle of the day. The journal still has the lines |
| Single lines are removed from the text | They differ from the journal. The file has a new inode number |
| `journalctl --rotate --vacuum-time=1s` | The journal begins later than the last boot, sequence numbers don't start where they should |
| rsyslog or journald is stopped | "Stopped" and "Started" lines, and a gap in lines that normally come every few minutes |
| `HISTFILE` is unset, the history is linked to `/dev/null` | No history for an account that was clearly used |
| Everything local is removed | The copy on the log server |

Get back a deleted log while the service still runs:

```bash
sudo ls -l /proc/$(pgrep rsyslogd)/fd | grep deleted      # 7 -> /var/log/syslog (deleted)
sudo cp /proc/$(pgrep rsyslogd)/fd/7 /root/syslog.recovered
```

Compare the text file with the journal:

```bash
sudo head -1 /var/log/auth.log                      # since when? The file starts at the last rotation
sudo grep -c 'Failed password' /var/log/auth.log
sudo journalctl -u ssh --since "2026-12-20 00:00" | grep -c 'Failed password'    # the same start
```

The journal can check itself. `journalctl --verify` finds damaged files. To notice **changes on purpose** it needs sealing: `journalctl --setup-keys` creates a pair of keys, and the one for checking belongs on another machine. Then nothing written before the last interval (15 minutes by default) can be changed unnoticed. Newer lines and a deleted file aren't covered, so sealing doesn't replace the copy on another machine.

---

## Reading the Journal

```bash
journalctl -u ssh --since "2026-12-25 09:00" --until "2026-12-25 10:00"
journalctl -b -1 -p err              # errors of the boot before this one
journalctl -f                        # follow live
journalctl -k                        # kernel messages
journalctl _UID=1002                 # everything one account sent
journalctl -D /mnt/image/var/log/journal    # the journal of a disk image
```

`journalctl -o json` writes one entry per line for scripts. Without root or the group `adm` or `systemd-journal`, a user only sees their own entries.

### Common Problems

| Problem | Reason |
|---------|--------|
| Times differ by some hours | The journal stores UTC and shows local time. Use `--utc` when you compare machines |
| Nothing before the last boot | The journal is in memory only |
| The service writes nothing | It writes its own file, or its output is held back in a buffer (Python: `python3 -u`) |
| logrotate skips a file: `parent directory has insecure permissions` | The directory can be written by a group other than root. Name the account with `su user group` |
| Disk full because of one log | No rotation for it. An application needs its own file in `/etc/logrotate.d/` |

---

## Checklist

- [ ] The journal is on disk, and size and time fit what you need for an investigation
- [ ] All machines send a copy to a log server, encrypted, and ordinary administrators can't delete there
- [ ] All clocks are synchronized
- [ ] An alarm when a machine **stops** sending
- [ ] No passwords or tokens in the logs
- [ ] Tested once: create an event and find it on the log server

---

## Related Notes

- [[Logs]] — the most important files on Linux and Windows
- [[Auditing]] — events from the kernel, such as every change to a file
- [[Logging and Alerting Failures]] — what goes wrong in web applications
- [[Log Poisoning]] — when the log itself becomes the attack
- [[systemd]] — services, whose output lands in the journal
- [[Linux Processes]] — why deleted files can be read back
- [[SIEM & Splunk]] — bringing the logs of all machines together
- [[Incident Response]] — preserving evidence

---

## References

- [systemd manual: journald.conf(5)](https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html) — storage, limits, sealing
- [systemd manual: systemd.journal-fields(7)](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html) — which fields are trusted
- [systemd manual: journalctl(1)](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html)
- [Linux manual: logrotate(8)](https://man7.org/linux/man-pages/man8/logrotate.8.html)
- [rsyslog: Setting up a TLS client](https://docs.rsyslog.com/doc/tutorials/tls_cert_client.html) and [omfwd](https://docs.rsyslog.com/doc/configuration/modules/omfwd.html)
- [RFC 5424: The Syslog Protocol](https://www.rfc-editor.org/rfc/rfc5424) — facilities and priorities
- [NIST SP 800-92: Guide to Computer Security Log Management](https://nvlpubs.nist.gov/nistpubs/legacy/SP/nistspecialpublication800-92.Pdf)
- [MITRE ATT&CK: T1685.006 Clear Linux or Mac System Logs](https://attack.mitre.org/techniques/T1685/006/)
