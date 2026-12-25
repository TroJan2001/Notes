---
title: "History, Config and SSH Files"
created: 2026-03-11
updated: 2026-12-24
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

Config files either hold credentials or point to the file that does. For example, an OpenVPN profile can name a second file:

```bash
grep -i 'auth-user-pass' /home/*/*.ovpn /etc/openvpn/* 2>/dev/null
```

Search wider:

```bash
grep -rniE '(password|passwd|secret|api_?key)\s*[=:]' /etc /opt /var/www /home 2>/dev/null | head -50
find / \( -name '*.conf' -o -name '*.cnf' -o -name '.env' -o -name '*.bak' \) -readable -type f 2>/dev/null
```

Try every password you find against other accounts, root included. People reuse them.

# SSH Keys

Private keys are meant to be readable by their owner only. Backups of them often aren't:

```bash
ls -la /.ssh /root/.ssh /home/*/.ssh 2>/dev/null
grep -rlE -- '-----BEGIN (OPENSSH|RSA|EC|DSA) PRIVATE KEY-----' /home /opt /etc /var/backups 2>/dev/null
```

Copy the key to your machine and restrict its mode. `ssh` refuses a key that others can read:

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
