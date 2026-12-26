---
title: "cmd"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, sysadmin, windows]
---

**cmd** is the Windows command interpreter. It reads a command, runs it or starts the program with that name, and prints the output. `cmd /c <command>` runs one command and exits, and `cmd /k` leaves the shell open.

## Useful Commands

| Command | Purpose |
| --- | --- |
| `whoami` | Current user. `/priv` lists privileges, `/groups` lists groups, `/all` shows both and the user's SID |
| `systeminfo` | OS version, build, domain and installed hotfixes |
| `hostname` | Computer name |
| `tasklist /svc` | Running processes and the services inside them |
| `netstat` | Active TCP connections |
| `ipconfig` | IP configuration. `/all` adds DNS, DHCP and MAC addresses |
| `cls` | Clear the screen |

Without options, `netstat` doesn't list listening ports. Add `-a` for listeners, `-n` to skip name lookups and `-o` for the process ID:

```cmd
netstat -ano
```

## The net Command

The sub-commands of `net` cover accounts, shares and connections:

```cmd
:: Local accounts and groups
net user
net localgroup

:: Shares on this computer, and the sessions connected to them (net session needs elevation)
net share
net session

:: Connections from this computer to remote shares
net use
```

## Joining Commands

| Operator | Meaning |
| --- | --- |
| `a & b` | Run `b` after `a`, whether or not it succeeded |
| `a && b` | Run `b` only if `a` succeeded |
| `a \|\| b` | Run `b` only if `a` failed |
| `a \| b` | Send the output of `a` to `b` |
| `a > f`, `a >> f` | Write to a file, or append to it |
| `^` | Escape the next character, as in `echo a ^& b` |

Because of the first four operators, unfiltered web input that reaches `cmd /c` leads to command injection. See [[Command Injection]]. The caret is also used for obfuscation: `cmd /c w^h^o^a^m^i` runs `whoami`, but the command line doesn't contain the plain word, so a rule that searches for it doesn't match (ATT&CK **T1027.010**). The process that starts is still `whoami.exe`, so match on the process name.

## Getting Help

`/?` prints the options of a command:

```cmd
ipconfig /?
```

For `net` sub-commands, `/?` prints only the syntax. `net help` also explains each option:

```cmd
net help
net help user
```

A longer command list is at [SS64](https://ss64.com/nt/).

## Security Relevance

- **AutoRun**: unless it is started with `/d`, cmd runs whatever is stored in the `AutoRun` value of `Software\Microsoft\Command Processor`, under HKLM and HKCU. Users can write to their own hive, so the value can be used for persistence. Investigate any value that has no known purpose:

```cmd
reg query "HKCU\Software\Microsoft\Command Processor" /v AutoRun
```

- **Parent process**: a cmd.exe below `explorer.exe` was normally opened by the user. Below `w3wp.exe`, `winword.exe` or `services.exe` it should be investigated. Event 4688 records both names, see [[Windows Event IDs & Attack Patterns]]
- **History**: cmd keeps the commands of the open window only (`doskey /history`). PowerShell writes them to a file, see [[Passwords Usual Spots]]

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
