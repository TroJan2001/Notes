---
title: "msconfig"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, sysadmin, windows]
---

**msconfig** (System Configuration) controls what Windows loads at startup. Its purpose is troubleshooting: turn things off, reboot, and see whether the problem goes away. It isn't a startup manager for everyday use.

| Tab | Use |
| --- | --- |
| **General** | Choose the startup type, below |
| **Boot** | Boot options for each installed Windows |
| **Services** | Turn services on or off one by one, or all at once |
| **Startup** | Opens Task Manager, where startup programs are switched on and off on current Windows |
| **Tools** | Launches other tools and shows each one's path, including [[compmgmt]], [[msinfo32]], [[resmon]], [[regedit]] and [[cmd]] |

## Startup Types

- **Normal** — everything loads. This is the default
- **Diagnostic** — basic devices and services only. It also turns off Microsoft services such as networking and event logging, so don't use it when you need those
- **Selective** — you choose whether system services and startup items load

![What each startup type loads: Normal loads everything, Selective what you choose, Diagnostic only basic devices and services.](../../Attachments/figures/msconfig-startup-types.svg)

To find a faulty service, use **Services > Disable all**, restart, and turn services back on until the problem returns. Go back to **Normal** startup when you finish.

## Worked Example

A workstation hangs for a minute after every logon, and 16 third-party services are installed (the **Services** tab has a box that hides Microsoft's own).

Testing them one at a time can cost 16 restarts. Cutting the list in half each time costs five: one with all 16 disabled, to confirm that a service is to blame at all, then four more with 8, 4, 2 and 1 suspects left. The half that hangs is always the one to split next. Write down what you disable, because returning to **Normal** startup afterwards is part of the job.

## Security Relevance

- **Safe Boot** — the **Boot** tab can make the next start a safe mode start, with a small set of drivers and services. Ransomware uses the same setting because an EDR sensor may not start there (ATT&CK **T1688**). From a shell it is a change to the boot configuration, so alert on `bcdedit` with `safeboot`:

```cmd
bcdedit /enum {current}
bcdedit /deletevalue {current} safeboot
```

  The first shows the current entry, where a `safeboot` line means the next start is in safe mode. The second removes it

- **Not an autostart audit** — msconfig doesn't list every place a program can start from. Services, scheduled tasks and the keys described in [[smss.exe]] and [[winlogon.exe]] need their own check. Sysinternals **Autoruns** covers them in one view

You need administrator rights to use it.

## Related Notes

- [[compmgmt]]
- [[msinfo32]]
- [[resmon]]

## References

- [Microsoft Learn: How to use the System Configuration utility to troubleshoot configuration errors](https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/system-configuration-utility-troubleshoot-configuration-errors)
- [MITRE ATT&CK: T1688 Safe Mode Boot](https://attack.mitre.org/techniques/T1688/)
- [Microsoft Support: How to perform a clean boot in Windows](https://support.microsoft.com/en-us/windows/experience/startup-boot/how-to-perform-a-clean-boot-in-windows)
- [Microsoft Learn: Autoruns](https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns)
- Based on: TryHackMe, [*Windows Fundamentals 2*](https://tryhackme.com/room/windowsfundamentals2x0x)
