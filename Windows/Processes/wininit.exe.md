---
title: "wininit.exe"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, processes, windows]
---

**wininit.exe**, the **Windows Initialization Process**, sets up Session 0, the session where services run. It starts the processes the rest of the system depends on:

- **[[services.exe]]** — the Service Control Manager
- **[[lsass.exe]]** — the Local Security Authority
- **lsaiso.exe** — the isolated LSA process, present only when **Credential Guard** is running

Expect Credential Guard on domain-joined machines with Windows 11 22H2 or later (Enterprise, Education) or Windows Server 2025. Microsoft turns it on there by default if the hardware qualifies, but not on domain controllers. Where it runs, NTLM hashes and Kerberos TGTs are kept out of lsass.exe memory. Seeing lsaiso.exe in a process list is a hint only: Microsoft advises against using it as the check. Ask Windows instead:

```powershell
(Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard).SecurityServicesRunning
```

A `1` in the output means Credential Guard is running, and `0` means it isn't.

### What it writes to the log

wininit.exe is the source to filter on in the **System** log when you check how well a host protects its credentials:

| Event ID | Meaning |
| --- | --- |
| **12** | lsass.exe started as a protected process (LSA protection) |
| **13** | Credential Guard started |
| **15** | Credential Guard is configured, but the secure kernel isn't running, so it stays off |
| **16** | Credential Guard failed to start. The event holds the error code |

### If it stops or is replaced

- **It is a critical process** — ending wininit.exe crashes Windows with bug check `0xEF` (CRITICAL_PROCESS_DIED)
- **It can be swapped** — the first program of Session 0 comes from `S0InitialCommand` under `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager`, and wininit.exe is only the default. A write to that value deserves an alert

### Normal State

| Field | Expected |
| --- | --- |
| **Image Path** | `%SystemRoot%\System32\wininit.exe` |
| **Parent Process** | None shown. The [[smss.exe]] copy that started it is gone by then |
| **Number of Instances** | One |
| **User Account** | Local System |
| **Start Time** | Within seconds of boot |

![wininit.exe in the start-up tree: started in session 0, it starts lsass.exe and services.exe.](../../Attachments/figures/boot-tree-wininit.svg)

### What is unusual?

- A parent process that is still running
- An image path outside `C:\Windows\System32`
- A name that is almost right
- More than one instance
- An account other than SYSTEM

## Related Notes

- [[services.exe]]
- [[lsass.exe]]
- [[Credential Extraction & Abuse]]

## References

- [Microsoft Learn: Credential Guard overview](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/)
- [Microsoft Learn: Configure Credential Guard](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/configure)
- [Microsoft Learn: Bug check 0xEF CRITICAL_PROCESS_DIED](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0xef--critical-process-died)
- [Sigma: Session Manager autorun keys](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_asep_reg_keys_modification_session_manager.yml)
- [Microsoft Press Store: Troubleshooting Windows Startup and Shutdown Problems](https://www.microsoftpressstore.com/articles/article.aspx?p=2201310)
- [SANS DFIR: Hunt Evil poster (Lee, Pilkington)](https://share.ialab.dsu.edu/CAE_Workshops/2019/Incident%20Response/Supplementary%20Material/SANS_Poster_2018_Hunt_Evil_FINAL.pdf)
- Based on: TryHackMe, [*Core Windows Processes*](https://tryhackme.com/room/btwindowsinternals)
