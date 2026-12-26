---
title: "History, Config and SSH Files"
created: 2026-03-11
updated: 2026-12-25
type: reference
tags: [enumeration, linux, privesc, reference]
---

Passwords and keys left in readable files are often the shortest path to root. Check these places before trying any exploit.

# History Files

Commands typed with a password in them (`mysql -u root -pSECRET`), or a password typed at the wrong prompt, stay in the history file:

```bash
cat ~/.*history | less
ls -la /home/*/.*history 2>/dev/null
grep -iE 'pass|pwd|token|mysql|ssh ' /home/*/.*history 2>/dev/null
```

Besides `.bash_history`, look for `.zsh_history`, `.mysql_history`, `.psql_history`, `.python_history`, and `.viminfo`.

# Config Files

Applications that connect to a service without user interaction need the password in a recoverable form, often in a configuration file. Start with a broad search and review each match in context:

```bash
grep -rniE '(password|passwd|secret|api_?key)\s*[=:]' /etc /opt /var/www /home 2>/dev/null | head -50
find / \( -name '*.conf' -o -name '*.cnf' -o -name '.env' -o -name '*.bak' \) -readable -type f 2>/dev/null
```

Some configuration files contain only the path of a separate credentials file, which a search for `password` misses:

| Setting | Used in | Content of the referenced file |
|---------|---------|-----------|
| `credentials=` | CIFS mounts, for example in `/etc/fstab` | User name and password for the share |
| `EnvironmentFile=` | systemd unit files | Environment variables of the service, often including secrets |
| `auth-user-pass` | OpenVPN profiles (`*.ovpn`) | User name and password, one per line |

```bash
grep -rnE 'credentials=|EnvironmentFile=|auth-user-pass' /etc /home /opt 2>/dev/null
```

Test each password against the other local accounts, including root, because passwords are often reused.

# SSH Keys

Private keys are meant to be readable by their owner only. Backups of them often aren't:

```bash
ls -la /.ssh /root/.ssh /home/*/.ssh 2>/dev/null
grep -rlE -- '-----BEGIN (OPENSSH|RSA|EC|DSA) PRIVATE KEY-----' /home /opt /etc /var/backups 2>/dev/null
```

The directory of the key and the comment in the matching `.pub` file usually show which account it belongs to. `ssh` ignores a private key with an open mode such as `0644`, so copy it to your own machine and set the mode to `600` before you connect:

```bash
chmod 600 root_key
ssh -i root_key root@TARGET_IP
```

Against an old server, a current client may refuse the RSA/SHA-1 signature algorithm, which OpenSSH disabled by default in version 8.8. Allow it for that one connection:

```bash
ssh -i root_key -oPubkeyAcceptedAlgorithms=+ssh-rsa -oHostKeyAlgorithms=+ssh-rsa root@TARGET_IP
```

Clients older than 8.5 call the first option `PubkeyAcceptedKeyTypes`.

If the key has a passphrase, crack it with [[SSH2John]].

## Related Notes

- [[SSH Authentication]]
- [[Weak File Permissions]]
- [[Post-Shell Actions]]

## References

- [OpenSSH 8.8 release notes: RSA/SHA-1 disabled](https://www.openssh.org/txt/release-8.8)
- [MITRE ATT&CK: Unsecured Credentials (T1552)](https://attack.mitre.org/techniques/T1552/)
- Based on: TryHackMe, [*Linux PrivEsc*](https://tryhackme.com/room/linuxprivesc)
