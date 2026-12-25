---
title: "Remote Execution & Lateral Movement"
created: 2026-03-11
updated: 2026-12-24
type: technique
tags: [active-directory, exploitation, linux, network, protocols, technique, windows]
---

Remote execution on Windows means using a built-in management interface (SMB services, WMI, Task Scheduler, DCOM, WinRM) to start a process on another host. All of the techniques below **require administrative credentials** on the target host by default.

- This can be either a **local Administrator** account or a **domain account** that is a member of the target’s **Administrators group**.
    
- Without admin rights, service creation, WMI process creation and scheduled tasks will fail. WinRM is admin-only by default too, but an administrator can open it to other users, so test it with every account you get.
    
- **UAC remote restrictions** — a local account in Administrators gets a **filtered token** over the network, so remote admin access fails even with the right password. Domain accounts in Administrators aren't filtered, and neither is the built-in Administrator account by default. `LocalAccountTokenFilterPolicy = 1` turns the filtering off for local accounts.

## Comparison

| Tool | Leaves on target | Runs as | Ports |
| --- | --- | --- | --- |
| **PsExec (Sysinternals)** | `PSEXESVC.exe` in `C:\Windows`, service, named pipes | Your account, or SYSTEM with `-s` | 445 |
| **Impacket psexec** | Random 8-letter `.exe`, service with a random name, `RemCom_*` pipes | SYSTEM | 445 |
| **Impacket smbexec** | A new service, `.bat` file and output file for every command | SYSTEM | 445 |
| **Impacket wmiexec** | Output file in `ADMIN$` | The account you log in with | 135 + dynamic, 445 for output |
| **winexe** | `winexesvc.exe`, service, `ahexec` pipes | The account you log in with, or SYSTEM with `--system` | 445 |
| **Impacket atexec** | Scheduled task, output file in `ADMIN$\Temp` | SYSTEM | 445 |

## PsExec / Impacket-psexec

**Flow:**

1. Authenticate to target via **SMB (445)** with admin creds or hash.
    
2. Upload service binary (`PSEXESVC.exe`) to **ADMIN$ share**. Impacket uploads RemComSvc under a random name instead.
    
3. Use **RPC → Service Control Manager (svcctl)** to create/start the service.
    
4. Service launches and opens a **named pipe** (`\pipe\PSEXESVC`, plus one each for stdin, stdout and stderr). Impacket's pipes start with `RemCom_`.
    
5. Attacker sends commands and receives output via named pipe.
    
6. Cleanup: remove service and files.
    
![PsExec style execution: copy a binary to ADMIN$, start it as a service, talk to it over named pipes, clean up](../../../Attachments/figures/psexec-service-flow.svg)

- Requires an account with **local administrator privileges** on the target host.
    
    - This can be either:
        
        - A **local admin account**, or
            
        - A **domain account** that is part of the target’s **Administrators group**.
            
- PsExec needs rights to:
    
    - Write to `ADMIN$`
        
    - Create and start services (i.e., **SC_MANAGER_CREATE_SERVICE**, **SERVICE_START**)  
- Without such permissions, PsExec will fail to operate.

**Example Commands:**

```bash
# Sysinternals PsExec
psexec.exe \\10.0.0.5 -u Administrator -p 'Harbor-Slate-27' cmd.exe

# Impacket-psexec (Pass-the-Hash example)
psexec.py -hashes :9dd2db8ef66cba8134c36f68aeaa6de8 domain.local/Administrator@10.0.0.5
```

**Transport Stack:**  
`SMB (445) → RPC (svcctl) → Named Pipes`

---

## SMBExec / Impacket-smbexec

**Flow:**

1. **Authenticate to target via SMB (445)**
    
    - Requires **local administrator privileges** (same as PsExec).
        
    - Can be a **local admin** account or a **domain account** in the target’s Administrators group.
        
    - Why admin? Because SMBExec still needs rights to create and control services remotely.
        
2. **Service creation via RPC → SCM**
    
    - Connects to the **Service Control Manager (svcctl RPC interface)** over SMB.
        
    - Creates a temporary service.
        
    - Instead of pointing the service to a helper binary (like PsExec), it points it to a **command line that runs `cmd.exe` with redirection**.
        
    
    Example (simplified):
    
    `cmd.exe /Q /c echo whoami ^> \\%COMPUTERNAME%\C$\__output 2^>^&1 > %SYSTEMROOT%\<random>.bat & cmd.exe /Q /c %SYSTEMROOT%\<random>.bat & del %SYSTEMROOT%\<random>.bat`
    
3. **Command execution**
    
    - SCM starts the service.
        
    - The service writes your command to a temporary `.bat` file in `%SYSTEMROOT%`, runs it, and deletes it.
        
    - SCM reports an error because `cmd.exe` never answers as a service. The command has already run by then, but Windows kills anything long-running.
        
    - Output (stdout + stderr) is redirected into a temporary file on the share given by `-share` (`C$` by default).
        
4. **Output retrieval via SMB**
    
    - The attacker’s client reads `\\Target\C$\__output_<random>` over SMB. With `-mode SERVER`, the target sends the output to an SMB server on the attacker's machine instead (needs root for port 445).
        
    - Reads the file contents (e.g., `nt authority\system`).
        
    - Deletes the file afterwards.
        
5. **Cleanup**
    
    - The service is deleted after each command and created again for the next one, which leaves a trail of service-creation events.
        
    - Temporary output file is deleted from the share.

**Example Commands:**

```bash
# Impacket-smbexec with password
smbexec.py domain.local/Administrator:'Harbor-Slate-27'@10.0.0.5

# Impacket-smbexec with NTLM hash
smbexec.py -hashes :9dd2db8ef66cba8134c36f68aeaa6de8 domain.local/Administrator@10.0.0.5
```

**Transport Stack:**  
`SMB (445) → RPC (svcctl) → SMB (output file)`

---

## WMIExec / Impacket-wmiexec

**Flow:**

1. **Authenticate**
    
    - Needs **admin creds** (local or domain admin).
        
    - DCOM carries the WMI call. SMB is a separate connection, used only to read output files (`-nooutput` skips it).
        
2. **Connect to WMI**
    
    - Uses **DCOM/RPC (135 + dynamic ports)** to reach the WMI service (`WMIPrvSE.exe`) on the target.
        
    - This gives remote access to Windows Management Instrumentation (system management API).
        
3. **Run command**
    
    - Calls the WMI class `Win32_Process.Create`.
        
    - That makes the target machine launch a new process (e.g. `cmd.exe /c whoami`).
        
4. **Redirect output**
    
    - The command’s stdout/stderr is redirected into a temporary file in the `ADMIN$` share.
        
    - Example: `C:\Windows\__1766563200.12` (`__` plus a Unix timestamp).
        
5. **Retrieve output**
    
    - Attacker’s tool goes back over **SMB** to read the file.
        
    - Deletes the temporary file afterward.
        

**Example Commands:**

```bash
# Impacket-wmiexec with password
wmiexec.py domain.local/Administrator:'Harbor-Slate-27'@10.0.0.5

# Impacket-wmiexec with NTLM hash
wmiexec.py -hashes :9dd2db8ef66cba8134c36f68aeaa6de8 domain.local/Administrator@10.0.0.5
```

![wmiexec: WMI over DCOM starts the command, and the output file is fetched over SMB](../../../Attachments/figures/wmiexec-flow.svg)

**Transport Stack:** `DCOM/RPC (135 + dynamic) → WMI → SMB (445, output file)`

---

## winexe

**winexe behaves like PsExec but is tailored for Linux users**, functioning similarly to Impacket’s psexec.

**Flow:**

1. **Authenticate**
    
    - Run from Linux against a Windows target.
        
    - Requires **admin creds** (local or domain) because it needs to create/manage services remotely.
        
2. **Service creation**
    
    - Connects to the **Service Control Manager (SCM)** over **RPC (svcctl)**.
        
    - Uploads `winexesvc.exe` and creates a service named `winexesvc` for it.
        
3. **Execution**
    
    - The service impersonates the user connected to its pipe and starts the command with that token, so it runs as **the account you authenticated with**. `--system` runs it as SYSTEM, and `--runas` as another user (its password goes over the network in cleartext).
        
4. **Output**
    
    - stdin, stdout and stderr travel over **named pipes** (`\pipe\ahexec_*`), like PsExec.
        
5. **Cleanup**
    
    - The service stays installed unless you pass `--uninstall`.
        

---

**Example Commands:**

```bash
# Run from Linux against Windows target
winexe -U 'Administrator%Harbor-Slate-27' //10.0.0.5 "cmd.exe /c whoami"

# With domain account
winexe -U 'DOMAIN/Administrator%Harbor-Slate-27' //10.0.0.5 "powershell -c hostname"
```

**Transport Stack:**  
`SMB (445) → RPC (svcctl) → Named Pipes`

---

## Scheduled Task / atexec / DCOMExec

**Flow:**

1. **Authenticate**
    
    - Needs **admin creds** (local or domain).
        
    - Connects to the Task Scheduler service over its RPC named pipe (`\pipe\atsvc`) on **SMB (445)**.
        
2. **Create scheduled task**
    
    - Defines a temporary task with the attacker’s command, e.g.:
        
        `cmd.exe /C whoami > %windir%\Temp\<random>.tmp 2>&1`
        
3. **Run the task**
    
    - Task Scheduler service starts the process as SYSTEM, because the task is registered with the SYSTEM SID (`S-1-5-18`). Only an admin may register such a task.
        
4. **Output**
    
    - Command output is redirected into a temporary file under `ADMIN$`.
        
    - Attacker retrieves that file over SMB.
        
5. **Cleanup**
    
    - Temporary task is deleted.
        
    - Output file is removed.
        

**DCOMExec** is a separate technique that doesn't touch the Task Scheduler. It activates a COM object that can start programs (`MMC20.Application`, `ShellWindows` or `ShellBrowserWindow`, chosen with `-object`) over **DCOM (135 + dynamic ports)**, and reads the output back from `ADMIN$` over SMB like wmiexec.

**Example Commands:**

```bash
# Impacket-atexec (scheduled task method)
atexec.py domain.local/Administrator:'Harbor-Slate-27'@10.0.0.5 "whoami"

# Impacket-dcomexec (COM object over DCOM)
dcomexec.py -object MMC20 domain.local/Administrator:'Harbor-Slate-27'@10.0.0.5 "ipconfig"
```

**Transport Stack:**  
atexec: `SMB (445) → RPC (atsvc) → SMB (output file)`  
dcomexec: `DCOM (135 + dynamic) → SMB (445, output file)`

---

## WinRM / evil-winrm / PowerShell Remoting

**Flow:**

1. **Connect**
    
    - Attacker connects to **WinRM service**:
        
        - Port **5985/tcp** (HTTP). The PowerShell traffic is still encrypted at message level after a Kerberos or NTLM logon
            
        - Port **5986/tcp** (HTTPS, adds TLS)
            
2. **Authenticate**
    
    - Can use:
        
        - **Kerberos** (with domain creds/tickets)
            
        - **NTLM** (with password or hash)
            
        - Or a **certificate** (if configured).
            
3. **Execute commands**
    
    - Uses **WS-Management (WS-Man)** protocol, which wraps commands in **SOAP XML messages**.
        
    - Can run a single command or start an interactive **PowerShell Remoting** session.
        
4. **Output**
    
    - Responses are packaged back in SOAP messages and sent over the same HTTP(S) channel.
        
5. **Session**
    
    - Feels very much like a native PowerShell session — attacker can upload scripts, run modules, etc.
        

**Example Commands:**

```bash
# evil-winrm (interactive shell)
evil-winrm -i 10.0.0.5 -u Administrator -p 'Harbor-Slate-27'

# Using NTLM hash
evil-winrm -i 10.0.0.5 -u Administrator -H '9dd2db8ef66cba8134c36f68aeaa6de8'

# Native PowerShell remoting (Windows host)
Enter-PSSession -ComputerName 10.0.0.5 -Credential (Get-Credential)
```

**Transport Stack:**  
`HTTP(S) → WinRM (WS-Man SOAP) → PowerShell Remoting`

---

## Detection & Mitigation

- **New services** — alert on services created remotely, above all ones with random names, a `cmd.exe` or `%COMSPEC%` command line, or `PSEXESVC` / `winexesvc`
- **Files on admin shares** — writes to `ADMIN$` and `C$` that match the outputs above (`__output_*`, `__<timestamp>`, `Temp\*.tmp`)
- **Local admin reuse** — leave `LocalAccountTokenFilterPolicy` at 0 and give every host its own local admin password with [[Windows LAPS]], so one hash doesn't open the next machine
- **Limit reachability** — allow 135, 445 and 5985/5986 between hosts only from admin workstations

---

## Related Notes

- [[Credential Extraction & Abuse]]
- [[Enumeration & Reconnaissance]]
- [[AD Attack Techniques Summary]]
- [[NTLM (NT LAN Manager)]]
- [[SMB Protocol]]

## References

- [Impacket: example scripts](https://github.com/fortra/impacket/tree/master/examples)
- [Microsoft Sysinternals: PsExec](https://learn.microsoft.com/en-us/sysinternals/downloads/psexec)
- [Microsoft: UAC and remote restrictions](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/user-account-control-and-remote-restriction)
- [Microsoft: Security considerations for PowerShell Remoting using WinRM](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security?view=powershell-7.6)
