---
title: "SSH Authentication"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, crypto, encryption, linux]
---

SSH accepts several login methods. The two that matter most are **passwords** and **public keys**. With keys, the server stores your public key and the client proves it holds the private one, so no secret crosses the network.

![SSH public key login: the client offers a key, the server finds it in authorized_keys, the client signs the session ID and user name, and the server checks the signature.](../../Attachments/figures/ssh-publickey-login.svg)

The signed data contains the session identifier, which comes from the key exchange of this one connection. A server you log in to can't reuse the signature elsewhere. With a **password**, the server receives the password itself, so a fake or compromised server learns it.

## Generate a Key Pair

```bash
ssh-keygen -t ed25519 -C "comment"
ssh-keygen -t rsa -b 4096          # for old servers without Ed25519
```

| File | What it is |
|------|------------|
| `~/.ssh/id_ed25519` | Private key. Never leaves your machine |
| `~/.ssh/id_ed25519.pub` | Public key. Goes on servers |
| `~/.ssh/authorized_keys` | On the server: public keys allowed to log in as this user |
| `~/.ssh/known_hosts` | On the client: host keys already seen |

Set a passphrase when `ssh-keygen` asks for one. It encrypts the private key, so a stolen copy can't be used until the passphrase is cracked (see [[SSH2John]]).

## Set Up Key Login

```bash
ssh-copy-id -i ~/.ssh/id_ed25519.pub user@host
```

By hand, on the target, after uploading the public key:

```bash
mkdir -p ~/.ssh && chmod 700 ~/.ssh
cat id_ed25519.pub >> ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys
```

Then connect with the private key:

```bash
chmod 600 id_ed25519
ssh -i id_ed25519 user@host
```

Permissions are checked on both ends:

- The **client** ignores a private key others can read (`UNPROTECTED PRIVATE KEY FILE`)
- The **server** ignores `authorized_keys` when the file, `~/.ssh` or the home directory is writable by others (`StrictModes`, on by default)

## Server Defaults Worth Knowing

| `sshd_config` option | OpenSSH default | Effect |
|----------------------|-----------------|--------|
| `PubkeyAuthentication` | `yes` | Key login is available |
| `PasswordAuthentication` | `yes` | Passwords can be guessed |
| `PermitRootLogin` | `prohibit-password` | Root can log in with a key, not a password |

Distributions change these. `sudo sshd -T` prints what is really in effect.

## Using Keys on an Engagement

- **Stable shell access**: if you have a shell as a user, or a flaw that writes to their home directory, add your public key to `authorized_keys` and connect over SSH. The session has a full terminal, so `sudo`, editors, Ctrl+C and tab completion work. Check the account's shell in `/etc/passwd` first: a login with `/usr/sbin/nologin`, the usual setting for `www-data`, is closed immediately
- **Persistence**: an added key keeps working after a password change, so attackers use it as a backdoor. If you add one during a test, record it, remove it at the end and mention it in the report
- **Lateral movement**: look for private keys in `~/.ssh`, backups, repositories and world-readable home directories, then check `known_hosts` and shell history for where they work

## Hardening

- Turn off `PasswordAuthentication` once keys are in place
- Avoid agent forwarding (`-A`) to hosts you don't trust: root there can use your agent to sign while you are connected. `ssh -J jumphost target` needs no forwarding
- Limit a key in `authorized_keys` with `restrict`, `from="10.0.0.0/8"` or `command="..."`
- Watch `authorized_keys` files for changes

## Related Notes

- [[SSH2John]] — cracking a key passphrase
- [[RSA - Asymmetric Encryption]] — the maths behind RSA keys
- [[Hydra]] — guessing passwords when keys aren't enforced

## References

- [OpenBSD manual: sshd_config(5)](https://man.openbsd.org/sshd_config)
- [RFC 4252: SSH Authentication Protocol, section 7](https://www.rfc-editor.org/rfc/rfc4252)
- Based on: TryHackMe, [*Encryption - Crypto 101*](https://tryhackme.com/room/encryptioncrypto101)
