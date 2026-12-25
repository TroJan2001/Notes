---
title: "cmd"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, sysadmin, windows]
---

**cmd** is the Windows command interpreter. It reads a command, runs it or starts the program with that name, and prints the output. `cmd /c <command>` runs one command and exits, and `cmd /k` leaves the shell open.

## Useful Commands

| Command | Shows |
| --- | --- |
| `hostname` | Computer name |
| `whoami` | Current user. `/priv` lists privileges, `/groups` lists groups, `/all` shows both |
| `ipconfig` | IP configuration. `/all` adds DNS, DHCP and MAC addresses |
| `netstat` | Active TCP connections |
| `systeminfo` | OS version, build, domain and installed hotfixes |
| `tasklist /svc` | Running processes and the services inside them |
| `cls` | Nothing: it clears the screen |

`netstat` with no options hides listening ports. This is the form worth remembering, since it adds listeners (`-a`), skips name lookups (`-n`) and gives the process ID (`-o`):

```cmd
netstat -ano
```

## The net Command

`net` manages network resources and accounts through sub-commands:

```cmd
net user
net localgroup
net use
net share
net session
```

## Joining Commands

| Operator | Meaning |
| --- | --- |
| `a & b` | Run `b` after `a`, whatever happened |
| `a && b` | Run `b` only if `a` succeeded |
| `a \|\| b` | Run `b` only if `a` failed |
| `a \| b` | Send the output of `a` to `b` |
| `a > f`, `a >> f` | Write to a file, or append to it |
| `^` | Escape the next character, as in `echo a ^& b` |

The first three are why an unfiltered `&` in a web form that reaches `cmd /c` becomes command injection, see [[Command Injection]]. Attackers also use the caret as noise: `cmd /c w^h^o^a^m^i` runs `whoami`, but the plain word isn't in that command line, so a rule that looks for it there finds nothing (ATT&CK **T1027.010**). The process that starts is still `whoami.exe`, which makes the process name the better thing to match.

## Getting Help

Most commands take `/?`:

```cmd
ipconfig /?
```

`net` has its own help syntax for the full text:

```cmd
net help
net help user
```

A longer command list is at [SS64](https://ss64.com/nt/).

## Security Relevance

- **AutoRun** — unless it is started with `/d`, cmd runs whatever is stored in the `AutoRun` value of `Software\Microsoft\Command Processor`, under HKLM and HKCU. Users can write to their own hive, so this is a small persistence spot. A value here that nobody can explain is a finding:

```cmd
reg query "HKCU\Software\Microsoft\Command Processor" /v AutoRun
```

- **Parent process** — a cmd.exe below `explorer.exe` is a user at work. Below `w3wp.exe`, `winword.exe` or `services.exe` it needs an explanation. Event 4688 records both names, see [[Windows Event IDs & Attack Patterns]]
- **History** — cmd keeps the commands of the open window only (`doskey /history`). PowerShell writes them to a file, see [[Passwords Usual Spots]]

## Related Notes

- [[Windows Shells]] — cmd and PowerShell as remote shells
- [[Local User and Group Management]]
- [[resmon]]
- [[Windows Tokens]]

## References

- [Microsoft Learn: cmd](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd)
- [Microsoft Learn: netstat](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netstat)
- [Microsoft Learn: whoami](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/whoami)
- [MITRE ATT&CK: T1027.010 Command Obfuscation](https://attack.mitre.org/techniques/T1027/010/)
- [Microsoft Learn: doskey](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/doskey)
- Based on: TryHackMe, [*Windows Fundamentals 2*](https://tryhackme.com/room/windowsfundamentals2x0x)
