---
title: "md5sum"
created: 2026-03-11
updated: 2026-12-24
type: tool
tags: [tool, hashing, integrity]
---

# md5sum

Computes or verifies MD5 checksums for file integrity. Used to confirm a file hasn't been modified — compare the hash before and after transfer, or against a known-good value from a source you trust. A checksum published next to the file only catches accidents: whoever can swap the file can swap the checksum too, which is why projects sign them.

---

## Generate a Hash

```bash
md5sum file.txt
```

Output: `c956bbc92f4f10ead4aae1e07937a74b  file.txt`

## Hash Multiple Files

```bash
md5sum notes.txt table.csv > checksums.md5
find . -type f -exec md5sum {} + > /tmp/tree.md5     # a whole folder
```

## Verify Against a Checksum File

The checksum file format is `<hash>  <filename>` (two spaces). `-c` reads each line and reports OK or FAILED. Here one byte in `table.csv` changed after the list was made:

```text
$ md5sum -c checksums.md5
notes.txt: OK
table.csv: FAILED
md5sum: WARNING: 1 computed checksum did NOT match
$ echo $?
1
```

Scripts should test the exit code (`0` only when every file matches), not the text.

---

## Flags

| Flag | Purpose |
|------|---------|
| `-c` | Check hashes from a file |
| `-b` | Binary mode, a no-op on Linux apart from the `*` before the file name |
| `--ignore-missing` | Skip files listed but not present, useful with a release's full checksum list |
| `--quiet` | Only show failures during check |
| `--status` | Exit code only, no output |
| `--tag` | BSD style output: `MD5 (file.txt) = c956...` |

---

## Traps

**The newline.** `echo` adds one, and the hash is a different one. This is the usual reason a hash "doesn't match" in a CTF or when testing [[IDOR]] identifiers:

```bash
echo -n admin | md5sum     # 21232f297a57a5a743894a0e4a801fc3
echo admin | md5sum        # 456b7016a916a4b178dd72b947c152b7
```

**The empty hash.** `d41d8cd98f00b204e9800998ecf8427e` is MD5 of nothing. If you see it, the download failed or the variable was empty.

**A leading backslash.** `\d41d8cd9...  we\nird` means the file name itself contains a newline or backslash, which `md5sum` escapes.

---

## What MD5 Still Proves

| Question | MD5 |
|----------|-----|
| Did the file change by accident? | Yes, reliable |
| Is this the exact sample from the malware report? | Usual lookup key, but use SHA-256 too |
| Did an attacker leave this file alone? | No |
| Is this signature or certificate genuine? | No |

Two different attacks matter here. A **collision** means the attacker builds two files with the same hash. RFC 6151 cites this as taking about a minute on a 2006 laptop. A **second preimage** means matching a file somebody else made, and no practical way to do that is known. So nobody can match an existing installer, but a vendor or insider could prepare a harmless and a harmful file in advance.

## SHA Equivalents

Same syntax, stronger algorithms:

| Command | Algorithm | Output Length |
|---------|-----------|-------------|
| `md5sum` | MD5 | 32 hex chars |
| `sha1sum` | SHA-1 | 40 hex chars |
| `sha256sum` | SHA-256 | 64 hex chars |
| `sha512sum` | SHA-512 | 128 hex chars |

For verifying downloads, prefer `sha256sum`. Speed is no reason to stay with MD5: on a server CPU with SHA instructions, `openssl speed` measured SHA-256 at 1.4 GB/s and MD5 at 0.65 GB/s.

---

## Related Notes

- [[Password Hashing]] — MD5 for passwords (don't)
- [[HMAC]] — integrity that an attacker can't recompute
- [[Hashcat]] / [[John Basics]] — cracking MD5 hashes

## References

- [GNU Coreutils manual: md5sum invocation](https://www.gnu.org/software/coreutils/manual/html_node/md5sum-invocation.html)
- [RFC 6151: Updated Security Considerations for MD5](https://www.rfc-editor.org/rfc/rfc6151)
