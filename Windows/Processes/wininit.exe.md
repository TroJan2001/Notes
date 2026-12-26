---
title: "wininit.exe"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, processes, windows]
---

**wininit.exe**, the **Windows Initialization Process**, sets up Session 0, the session reserved for services and system processes. It starts processes on which the rest of the system depends:

| Child process | Function | Present |
| --- | --- | --- |
| [[lsass.exe]] | Authenticates users and issues access tokens | Always |
| `lsaiso.exe` | Isolates credential secrets from lsass.exe | Only when **Credential Guard** is running |
| [[services.exe]] | Starts and controls Windows services | Always |

### Baseline and Anomalies

| Attribute | Expected | Investigate if |
| --- | --- | --- |
| **Parent** | None shown. The [[smss.exe]] copy that started it has exited | A running parent is listed |
| **Image path** | `%SystemRoot%\System32\wininit.exe` | Another folder, or a look-alike name |
| **Account** | Local System | Any other account |
| **Session and instances** | One, in Session 0 | There is a second instance, or one in a user session |
| **Start time** | Within seconds of boot | It started later |

![wininit.exe in the start-up tree: started in session 0, it starts lsass.exe and services.exe.](../../Attachments/figures/boot-tree-wininit.svg)

### Credential Guard

Expect Credential Guard on domain-joined machines with Windows 11 22H2 or later (Enterprise, Education) or Windows Server 2025. Microsoft turns it on there by default if the hardware qualifies, but not on domain controllers. Where it runs, NTLM hashes and Kerberos TGTs are kept out of lsass.exe memory. The presence of lsaiso.exe is only an indication, and Microsoft advises against relying on it. Query the status instead:

```powershell
(Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard).SecurityServicesRunning
```

A `1` in the output means Credential Guard is running, and `0` means it isn't.

### Event Log Entries

In the **System** log, filter on the source Wininit to check the credential protection of a host:

| Event ID | Meaning |
| --- | --- |
| **12** | lsass.exe started as a protected process (LSA protection) |
| **13** | Credential Guard started |
| **15** | Credential Guard is configured, but the secure kernel isn't running, so it doesn't start |
| **16** | Credential Guard failed to start. The event holds the error code |

### Termination and Replacement

- **Critical process**: ending wininit.exe stops Windows with bug check `0xEF` (CRITICAL_PROCESS_DIED)
- **Replaceable through the registry**: the initial program of Session 0 is read from `S0InitialCommand` under `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager`, and wininit.exe is the default. Alert on changes to that value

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
