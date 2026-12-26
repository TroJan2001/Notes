---
title: "Post-Shell Actions"
created: 2026-03-11
updated: 2026-12-25
type: technique
tags: [technique, exploitation, shells, post-exploitation]
---

# Post-Shell Actions

Actions after gaining a shell on a host: establish the context, search for credentials, maintain access where the engagement allows it, and clean up.

---

## First: Where Am I?

Collect this information before you change anything on the host. It determines the next steps and belongs at the start of your notes.

| Question | Linux | Windows |
|----------|-------|---------|
| Who am I, and with which rights? | `id`, `sudo -l` | `whoami /all` |
| Which machine is this? | `hostname`, `uname -a`, `cat /etc/os-release` | `hostname`, `systeminfo` |
| Which networks does it reach? | `ip a`, `ip route`, `ss -tlnp` | `ipconfig /all`, `netstat -ano` |
| What runs here, and who is logged in? | `ps aux`, `w` | `tasklist /svc`, `query user` |

- **A second network interface** often gives access to another network, see [[Post-Shell Actions#Upgrading Access|Upgrading Access]].
- **Ports that listen only on `127.0.0.1`** belong to services that aren't visible from outside, often databases and admin panels.
- **A container?** A `/.dockerenv` file, a hostname of random hex characters (Docker uses the container ID unless told otherwise) or almost no processes in `ps` point to one. Files and users you find then belong to the container, not to the host.
- **Write down the time** of each action and each file you create. The client's security team needs it to correlate alerts, and you need it for the cleanup.

---

## Linux: Credential Hunting

### SSH keys

```bash
find / \( -name "id_rsa" -o -name "id_ed25519" -o -name "id_ecdsa" \) 2>/dev/null
find / -name "authorized_keys" 2>/dev/null
ls -la /home/*/.ssh/
```

A private key without a passphrase can be used directly. The files `known_hosts` and `config` in the same directory show which hosts it may open, although Debian and Ubuntu store the names in `known_hosts` as hashes. Copy the key to your machine and log in with it:

```bash
chmod 600 id_rsa
ssh -i id_rsa user@target
```

### Readable password files

```bash
cat /etc/shadow          # hashes — needs root or misconfigured permissions
cat /etc/passwd          # check for password hashes in field 2 (old systems)
```

Check whether you can write to them as well. Then you can add a user with root rights or replace a password hash, see [[Weak File Permissions]].

### Credentials in files

```bash
grep -ri "password" /home/ 2>/dev/null
grep -ri "password" /var/www/ 2>/dev/null
grep -ri "password" /opt/ 2>/dev/null
find / -name "*.conf" -exec grep -l "pass" {} \; 2>/dev/null
cat /var/www/html/wp-config.php     # WordPress DB creds
cat /var/www/html/.env              # Laravel/Node app secrets
```

### History files

```bash
cat /home/*/.bash_history
cat /root/.bash_history
cat /home/*/.mysql_history
```

---

## Windows: Credential Hunting

### Registry passwords

```cmd
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
reg query "HKCU\Software\SimonTatham\PuTTY\Sessions" /s
reg query "HKLM\SOFTWARE\RealVNC" /s
```

- **Winlogon** holds `DefaultPassword` in clear text when automatic logon was set up by hand.
- **PuTTY** doesn't save SSH passwords, but a saved session can contain a proxy password and shows host names and key files.
- **VNC:** if the value isn't clear text already, it is encrypted with DES and a key that is the same in every installation. Public tools decrypt it.

### Service credentials in files

```cmd
type "C:\Program Files\FileZilla Server\FileZilla Server.xml"
type "C:\xampp\FileZilla Server\FileZilla Server.xml"
type C:\Windows\Panther\Unattend.xml
type C:\Windows\Panther\Unattended.xml
```

- **Answer files** (`Unattend.xml`) set the local administrator's password during an automated installation. The value is stored in clear text or as Base64, which is an encoding and not encryption.
- **FileZilla Server** 0.9 keeps its accounts in this XML file. Releases before 0.9.54 store the password as plain MD5, later 0.9 releases as salted SHA-512. Some setups hold it in clear text. Try a recovered password on the Windows accounts too.

### Saved credentials

```cmd
cmdkey /list
runas /savecred /user:admin cmd.exe
```

---

## Creating a Persistent Account

A shell obtained through an exploit can end at any time. A separate account provides a stable login, but it requires administrator or root rights and changes the client's system. Therefore:

- Create one only if the rules of engagement allow it
- Use a strong, unique password, because others could abuse the account
- Record the account name and the time, and remove the account at the end
- Expect detection: Windows logs event **4720** for every new account

### Linux

```bash
useradd -m -s /bin/bash newuser
echo 'newuser:Harbor-Slate-27' | chpasswd
usermod -aG sudo newuser        # wheel on RHEL and Fedora
```

### Windows

```cmd
net user newuser Harbor-Slate-27 /add
net localgroup administrators newuser /add
```

Then log in through a remote access service of the host: SSH (22), WinRM (5985, 5986) or RDP (3389). Because the account is a **local** administrator, Windows filters its rights in WinRM and SMB sessions unless `LocalAccountTokenFilterPolicy` is set to 1. RDP isn't affected.

---

## What the Defender Sees

Everything on this page falls under *Unsecured Credentials* (T1552) and *Create Account* (T1136) in MITRE ATT&CK, and each action leaves traces:

| Action | Trace |
|--------|-------|
| `find /` and `grep -r` over the whole disk | Thousands of file reads by a web server or service account within seconds, and "Permission denied" for the folders it may not open |
| Reading private keys, `.bash_history`, `/etc/shadow` | Access by a process that doesn't normally read these files. Alerts on it are reliable, because legitimate access is rare |
| `reg query` for `password` and Winlogon | Registry reads by a process that isn't part of Windows or the application |
| A new account | Windows event 4720, on Linux an entry from `useradd` in the authentication log |

**What to recommend:** no passwords in files and registry values, a passphrase on every private key, least privilege for service accounts, and an audit that looks for forgotten secrets before an attacker does.

---

## Upgrading Access

| Current Access | Next Step |
|---------------|-----------|
| Web shell (www-data) | Reverse shell → find privesc vector |
| Low-privilege shell | Hunt credentials, check sudo -l, SUID binaries |
| Local admin / root | Dump hashes, create accounts, [[Pivoting Basics\|pivot]] to other hosts |
| SSH keys found | Direct SSH login — more stable than a reverse shell |

---

## Clean Up and Hand Over

At the end of the engagement, return the host to its original state and give the client a list of all changes. Prepare for this at the start:

```bash
touch /dev/shm/.start          # first command after landing: a time mark
```

At the end, list all files created or changed since then:

```bash
find / /tmp /dev/shm /home -xdev -cnewer /dev/shm/.start -type f 2>/dev/null
```

Use `-cnewer`, not `-newer`: `wget` sets the modification time to the date the file had on the server, so `-newer` misses downloaded tools. `/tmp` and `/dev/shm` are often file systems of their own, so they are named separately. On a busy machine, filter with `-user` for each account you used, and delete `.start` last.

Check each of these on every host you accessed:

| What | Look with |
|------|-----------|
| Files and tools you uploaded | The `find` above, your own list |
| Accounts and group memberships | `getent passwd`, `net user`, `net localgroup administrators` |
| SSH keys | `authorized_keys` of every account you used |
| Jobs and services | `crontab -l`, `systemctl list-timers`, `schtasks /query` |
| Running shells and tunnels | `ss -tnp`, `netstat -ano` |
| Settings you changed | Your notes. Restore the original value, not the default |

- **Don't delete logs or history.** The client needs them to check its detection. Clearing them is an attack technique of its own (T1685.005 on Windows, T1685.006 on Linux).
- **What you can't remove goes into the report**, with path and checksum, so that a later discovery isn't mistaken for a new incident.
- **Passwords and hashes you found** are client data. Store them encrypted, redact them in the report and delete them at the agreed time.

---

## Related Notes

- [[File Transfers]] — bringing tools in and results out
- [[Pivoting Basics]] — using this host to reach the next network
- [[Shells and Listeners]] — getting and stabilising a shell
- [[Web Shells]] — upgrading web shell to reverse shell
- [[Meterpreter]] — automated credential harvesting (hashdump, kiwi)
- [[History, Config and SSH Files]] — more Linux credential locations
- [[Passwords Usual Spots]] — more Windows credential locations

## References

- [MITRE ATT&CK: Unsecured Credentials (T1552)](https://attack.mitre.org/techniques/T1552/)
- [MITRE ATT&CK: Create Account (T1136)](https://attack.mitre.org/techniques/T1136/)
- [MITRE ATT&CK: Clear Linux or Mac System Logs (T1685.006)](https://attack.mitre.org/techniques/T1685/006/)
- [Microsoft Support: User Account Control and remote restrictions](https://support.microsoft.com/help/951016)
- Based on: TryHackMe, [*What the Shell?*](https://tryhackme.com/room/introtoshells)
