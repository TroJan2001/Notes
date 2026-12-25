---
title: "Windows Firewall"
created: 2026-03-11
updated: 2026-12-24
type: concept
tags: [concept, windows]
---

**Windows Firewall** is the host firewall built into every Windows edition. It filters traffic in both directions by address, port, protocol and program, and it is on by default.

## Defaults

- **Inbound** — blocked, unless it answers a request the host made or matches an allow rule
- **Outbound** — allowed, unless it matches a block rule

### Which rule wins

You can't put the rules in an order, unlike on most network firewalls. Windows decides like this:

1. An explicit **block** rule that matches wins, whatever else matches
2. Then an **allow** rule, and among several the more specific one (a single address before a range)
3. If nothing matches, the **default action** applies: block inbound, allow outbound

![Decision path of an inbound connection in Windows Firewall: a matching block rule stops it, then a matching allow rule lets it in, and with no match the default action blocks it](../Attachments/figures/windows-firewall-rule-precedence.svg)

The practical result: you can't make an exception to a block rule by adding a narrower allow rule. Narrow the block rule itself. The one way over a block is an allow rule set to *override block rules*, and it works only for traffic that IPsec has authenticated.

## Profiles

Each network gets one profile, and rules can apply to one or more of them.

| Profile | When it applies |
| --- | --- |
| **Domain** | A domain controller is reachable. Can't be set by hand |
| **Private** | Set by an administrator for trusted networks |
| **Public** | Default for unidentified networks. The strictest |

## Where Rules Come From

- **Local rules** — added by an administrator, or by an installer
- **Group Policy or MDM** — merged with the local ones by default. With *local policy merge* turned off for a profile, only the central rules count
- **The notification prompt** — the first time a program listens and no rule fits, Windows asks. An administrator who cancels creates **block** rules. A standard user gets block rules whatever they click. Since a block beats an allow, "I added an allow rule and it still doesn't work" often ends at a forgotten one

## Useful Commands

Open the console:

```cmd
wf.msc
```

Check state and rules from PowerShell:

```powershell
Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction
Get-NetConnectionProfile
Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow | Select-Object DisplayName, Profile
```

Same check from cmd, which also works on older hosts:

```cmd
netsh advfirewall show allprofiles
```

Test a rule from the other side, because a rule that looks right can still belong to the wrong profile. Open a port for one subnet only, then connect from a host in it:

```powershell
New-NetFirewallRule -DisplayName "Lab web 8080" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 8080 -RemoteAddress 192.0.2.0/24 -Profile Domain
Test-NetConnection -ComputerName <host> -Port 8080
```

## Logging

The firewall can write every dropped and allowed connection to a text file, but **both are off by default**, for each profile:

```powershell
Set-NetFirewallProfile -Profile Domain,Private,Public -LogBlocked True -LogAllowed True -LogMaxSizeKilobytes 20480
```

The file is `%windir%\System32\LogFiles\Firewall\pfirewall.log`. The default limit of 4,096 KB fills quickly, and Microsoft suggests at least 20 MB.

Changes to the rules go to the event log `Microsoft-Windows-Windows Firewall With Advanced Security/Firewall`:

| What happened | Windows 10 | Windows 11 |
| --- | --- | --- |
| Rule added | 2004 | 2071, 2097 |
| Rule deleted | 2006 | 2052 |
| All rules deleted | 2033 | 2059 |
| Setting changed | 2002, 2003 | 2082, 2083 |

A detection written for 2004 only is blind on Windows 11.

## Security Relevance

- **Reverse shells** — outbound traffic is open by default, which is why a reverse shell usually connects where a bind shell fails. Blocking outbound by default is worth considering on high-security hosts
- **Lateral movement** — SMB, RPC and WinRM between workstations are rarely needed. An inbound rule that allows them only from management hosts stops much of it
- **Tampering** — an administrator can turn a profile off or add a rule. ATT&CK **T1686.003**, Windows Host Firewall. Look for `netsh advfirewall set allprofiles state off`, `Set-NetFirewallProfile -Enabled False`, and new allow rules for programs in `\Temp\` or `\Users\Public\`
- **From a shell** — `netsh advfirewall show currentprofile` shows the active profile and its default actions before you choose a listener

## Related Notes

- [[SMB Protocol]]
- [[RPC]]
- [[Windows Event IDs & Attack Patterns]]

## References

- [Microsoft Learn: Windows Firewall overview](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/)
- [Microsoft Learn: Windows Firewall rules](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/rules)
- [Microsoft Learn: Manage Windows Firewall with the command line](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/configure-with-command-line)
- [Microsoft Learn: Configure Windows Firewall logging](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/configure-logging)
- [Microsoft Learn: Set-NetFirewallProfile](https://learn.microsoft.com/en-us/powershell/module/netsecurity/set-netfirewallprofile)
- [Microsoft Learn: New-NetFirewallRule](https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule)
- [Sigma: Windows Firewall rules (event IDs for Windows 10 and 11)](https://github.com/SigmaHQ/sigma/tree/master/rules/windows/builtin/firewall_as)
- [MITRE ATT&CK: T1686.003 Windows Host Firewall](https://attack.mitre.org/techniques/T1686/003/)
