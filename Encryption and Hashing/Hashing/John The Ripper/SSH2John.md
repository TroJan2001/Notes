---
title: "SSH2John"
created: 2026-03-11
updated: 2026-12-25
type: tool
tags: [tool, cracking, hashing, ssh]
---

# SSH2John

Converts a passphrase-protected SSH private key (`id_rsa`, `id_ed25519` and so on, old PEM or new OpenSSH format) into a hash format John can crack. If you find a private key but it's encrypted with a passphrase, this is how you recover it.

---

## Look at the Key First

Two questions decide how you go on: is the key encrypted at all, and how slow is one guess?

```bash
ssh-keygen -y -P '' -f id_ed25519      # prints the public key if there is no passphrase
```

An encrypted key answers `incorrect passphrase supplied to decrypt private key`. An unencrypted one can be used straight away, so skip to step 3.

The first lines of the file tell you the format:

| First lines | Format | How the passphrase becomes a key | Guessing |
|-------------|--------|----------------------------------|----------|
| `BEGIN RSA PRIVATE KEY` and `Proc-Type: 4,ENCRYPTED` | Old PEM | MD5 | Fast |
| `BEGIN OPENSSH PRIVATE KEY` | OpenSSH | bcrypt, repeated by a rounds value | Slow |

The difference is large. Trying ten wrong passphrases with `ssh-keygen` itself took 0.05 seconds on an old PEM key and 1.8 seconds on an Ed25519 key made by OpenSSH 9.6, which sets 24 rounds. The key type (RSA or Ed25519) doesn't matter here, only the file format.

---

## Workflow

### 1. Convert the key to a crackable hash

```bash
ssh2john id_rsa > ssh_hash.txt
```

If `ssh2john` isn't in your PATH, find it:

```bash
find / -name "ssh2john*" 2>/dev/null
```

Common locations:
- `/usr/share/john/ssh2john.py` (Kali)
- `run/ssh2john.py` in a John jumbo source build

Run with Python if needed:

```bash
python3 /usr/share/john/ssh2john.py id_rsa > ssh_hash.txt
```

If it answers `has no password!`, the key isn't encrypted: skip to step 3.

The output is one line: the file name, then `$sshng$` followed by a number for the key derivation and cipher, the salt, the encrypted private part and, for bcrypt, the rounds. The line holds everything needed to test guesses, so treat it as carefully as the key file itself.

### 2. Crack the passphrase

```bash
john --wordlist=/usr/share/wordlists/rockyou.txt ssh_hash.txt
```

For an OpenSSH-format key start with a short, targeted list: words from the user's other passwords, the host name, the key comment. At the speed measured above, all 14 million lines of `rockyou.txt` would keep one CPU core busy for about a month.

### 3. Use the key

```bash
chmod 600 id_rsa
ssh -i id_rsa user@target
# Enter the cracked passphrase when prompted
```

`ssh-keygen -y -f id_rsa` prints the public key, and its comment often names the user or host it belongs to.

---

## Common Mistakes

- **Converting the `.pub` file.** The public key holds nothing to crack
- **A copied key that lost its last newline or line breaks.** The error is `error in libcrypto` or `invalid format`, not a wrong passphrase
- **Using John core.** Only the jumbo edition has the converter and the SSH format (see [[John Basics]])

## Defence

- Set a long passphrase and raise the cost: `ssh-keygen -p -o -a 100 -f ~/.ssh/id_ed25519`. The same command turns an old PEM key into the OpenSSH format
- A passphrase only buys time. Replace the key pair and clean `authorized_keys` once a private key has leaked
- Keep keys on a hardware token where you can, so there is no file to copy

---

## Related Notes

- [[John Basics]] — cracking commands
- [[GPG2John]] — same concept for GPG keys
- [[Password Protected Zip & RAR Files]] — same concept for archives
- [[SSH Authentication]] — how SSH keys work

## References

- [John the Ripper jumbo: ssh2john.py](https://github.com/openwall/john/blob/bleeding-jumbo/run/ssh2john.py)
- [OpenSSH: private key format, PROTOCOL.key](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.key)
- Based on: TryHackMe, [*John the Ripper: The Basics*](https://tryhackme.com/room/johntheripperbasics)
