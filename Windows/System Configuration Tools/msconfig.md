---
title: "msconfig"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, sysadmin, windows]
---

**msconfig** (System Configuration) is a troubleshooting tool for startup problems. It disables part of what Windows loads, so that you can restart and check whether the problem remains. It requires administrator rights. To disable a startup program permanently, use Task Manager.

| Tab | Purpose |
| --- | --- |
| **General** | Select the startup type |
| **Boot** | Boot options for each installed Windows, such as Safe boot |
| **Services** | Turn services on or off one by one, or all at once |
| **Startup** | Opens Task Manager, where startup programs are switched on and off on current Windows |
| **Tools** | Launches other tools and shows each one's path, including [[compmgmt]], [[msinfo32]], [[resmon]], [[regedit]] and [[cmd]] |

## Startup Types

- **Normal**: everything loads. This is the default
- **Diagnostic**: basic devices and services only. It also turns off Microsoft services such as networking and event logging, so don't use it when they are needed
- **Selective**: you choose whether system services and startup items load

![What each startup type loads: Normal loads everything, Selective what you choose, Diagnostic only basic devices and services.](../../Attachments/figures/msconfig-startup-types.svg)

To find a faulty service, use **Services > Disable all**, restart, and turn services back on until the problem returns. Go back to **Normal** startup when you finish.

## Worked Example

A workstation hangs for a minute after every logon, and 16 third-party services are installed (the **Services** tab has a box that hides Microsoft's own).

Testing them one at a time can take 16 restarts. Halving the list each time takes five:

1. Hide the Microsoft services, disable the other 16 and restart. If the delay is gone, one of these services causes it.
2. Enable half of the suspects and restart. If the delay returns, the cause is in that half, otherwise in the other half.
3. Repeat with the remaining suspects. After four rounds of 8, 4, 2 and 1, one service is left.
4. Return to **Normal** startup and fix, update or remove the faulty service.

Record what you disable at each step.

## Security Relevance

- **Safe Boot**: the **Boot** tab can make the next start a safe mode start, with a small set of drivers and services. Ransomware uses the same setting because an EDR sensor may not start there (ATT&CK **T1688**). From a shell it is a change to the boot configuration, so alert on `bcdedit` with `safeboot`:

```cmd
bcdedit /enum {current}
bcdedit /deletevalue {current} safeboot
```

  The first shows the current entry, where a `safeboot` line means the next start is in safe mode. The second removes it

- **Not an autostart audit**: msconfig doesn't list every place a program can start from. Services, scheduled tasks and the keys described in [[smss.exe]] and [[winlogon.exe]] need their own check. Sysinternals **Autoruns** covers them in one view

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
