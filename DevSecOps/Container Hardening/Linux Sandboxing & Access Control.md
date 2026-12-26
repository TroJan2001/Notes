---
title: "Linux Sandboxing & Access Control"
created: 2026-03-11
updated: 2026-12-25
type: concept
tags: [concept, containers, devsecops, hardening, linux]
---

## 1. Access Control Models

### **1.1 Discretionary Access Control (DAC)**

- **Who sets rules:** Resource owner (user)
    
- **Who enforces rules:** Kernel (system), following user-defined permissions
    
- **Root/admin power:** Root can override all rules
    
- **Example:**
    
    `-rw-r--r--  alice file.txt`
    
    - Owner `alice` gives their own account read/write, and everyone else read
        
    - Kernel enforces these permissions
        
- **Notes:** Flexible but risky; a compromised user can abuse their permissions.
    
---

### **1.2 Mandatory Access Control (MAC)**

- **Who sets rules:** Admin/root defines policies
    
- **Who enforces rules:** Kernel/system **mandatory enforcement**
    
- **Root/admin power:** Can define/change policies, but cannot bypass them at runtime unless the policy is disabled
    
- **Examples:**
    
    - **SELinux:** Labels every object; policies specify which domains can access which files
        
    - **AppArmor:** Uses filesystem paths to allow/deny access
        
- **Key difference from DAC:** Rules are **mandatory**, not discretionary. While the policy is enforced, disallowed actions are blocked for root too.
    

**SELinux example:**

- Policy: `httpd_t cannot read shadow_t`
    
- Web server running as root tries to read `/etc/shadow` → blocked by kernel
    

**AppArmor example:**

- Policy allows `/var/www/html/index.html` but denies `/var/www/html/secret.html`
    

**Strengths:** Reduces accidental privilege escalation, process containment.

**Limitation:** An unconfined root can **eventually bypass by editing policies or disabling enforcement**. Kernel lockdown mode with Secure Boot narrows this by keeping even root from modifying the running kernel. Enforcement outside the guest, in a hypervisor, goes further.

---

### **1.3 Role-Based & Attribute-Based Access Control (RBAC / ABAC)**

- **Who sets rules:** Admin
    
- **Who enforces rules:** The system that holds the resource: usually an application, database or cloud platform, sometimes the kernel (SELinux has roles too)
    
- **Example RBAC:** Database roles
    
    - `DBAdmin` → full access
        
    - `Developer` → read-only
        
- **Example ABAC:**
    
    - Finance employees can access `/finance-reports` **only from office network**
        

**Takeaway:** Admin defines roles/attributes, system enforces access.

---

### **1.4 Lattice-Based Access Control (LBAC)**

- **Who sets rules:** Admin defines security levels (Confidential < Secret < Top Secret)
    
- **Who enforces rules:** Kernel/system
    
- **Example:** A Secret clearance user cannot read Top Secret files
    

---

### **1.5 Summary Table: Who Defines & Who Enforces**

|Model|Who Defines Rules|Who Enforces Rules|Root/Admin Ability|
|---|---|---|---|
|DAC|Resource owner|Kernel follows user rules|Full override|
|MAC|Admin/root|Kernel mandatory enforcement|Can change policy, cannot bypass enforcement without modification|
|RBAC/ABAC|Admin|Application, platform or kernel|Defines roles/attributes|
|LBAC|Admin|System/kernel|Defines security levels|

---

## 2. seccomp — Syscall Filtering Sandbox

![A call to open passes seccomp first, then the owner and mode check with capabilities, then AppArmor or SELinux. Any of them can refuse it](../../Attachments/figures/syscall-check-order.svg)

- **Definition:** a kernel feature that restricts the system calls of a process. A small filter program (BPF) is installed for the process, and the kernel runs it on every system call to allow or refuse the call
    
- **Scope:** Process-level syscall restriction
    
- **Who sets rules:** Admin or program itself
    
- **Who enforces rules:** Kernel enforces **per-process filters**
    

**Key points:**

- **What it filters:** the number of the system call and its arguments. The filter can't follow a pointer, so it sees that a program calls `open`, but not which path it asks for.
    
- **Benefit:** the process can only reach kernel code behind the calls it is allowed to make, which reduces the attack surface of the kernel. If `keyctl` has a bug that raises privileges, a container whose filter blocks `keyctl` can't use it. Docker's default profile does block it.
    
- **Cost:** a strict filter requires a complete list of the calls the program makes. If a required call is blocked, the program fails, so a default profile is the usual starting point.
    
- **One layer only:** the kernel documentation says that filtering system calls isn't a sandbox by itself, and expects it to be combined with other hardening, such as an LSM.
    
- **Inheritance:** child processes run under the same filter. To install one, a process needs `no_new_privs` or `CAP_SYS_ADMIN`.
    
- **Example:** Docker's default profile is an allowlist. It leaves out about 44 of the more than 300 system calls, among them `mount`, `unshare` and `kexec_load`. Some come back with a capability: a container started with `--cap-add SYS_ADMIN` may use `unshare`. `ptrace` is allowed again on kernels from 4.8, because before that it could be used to bypass seccomp.
    
- **Limitation:** No file/path awareness. The tightest filters are written into the program itself, but a filter can also be applied from outside without changing it: Docker (`--security-opt seccomp=profile.json`) and systemd (`SystemCallFilter=`) both do.

---

## 3. AppArmor — MAC with Path-Based Policies

- **Definition:** LSM (Linux Security Module) framework for Mandatory Access Control
    
- **Scope:** Files, paths, capabilities, network access
    
- **Who sets rules:** Admin/root
    
- **Who enforces rules:** Kernel
    
- **Example:**
    
    - Allow `/etc/passwd`, deny `/etc/shadow`
        
    - Limit network access or capabilities of a process
        
- **Strengths:** Simpler than SELinux, easier to write for paths, good for process confinement
    
- **Limitation:** Less fine-grained than SELinux; cannot distinguish files by labels or context
    

---

## 4. Capabilities — Fine-Grained Privilege Control

- **Definition:** the privileges of root divided into separate units. A process can hold individual capabilities without running as root, and can **permanently drop** those it doesn't need
    
- **Example capabilities:** `CAP_NET_RAW`, `CAP_DAC_OVERRIDE`
    
- **Who sets rules:** Process itself can drop its capabilities; admin/root can define which capabilities to assign
    
- **Who enforces rules:** Kernel
    
- **Use case:** Reduce damage if a privileged process is compromised
    
- **Limitation:** the capabilities differ widely in scope, and some of them, such as `CAP_SYS_ADMIN`, are close to full root privileges
    

**In practice:**

- A process that runs as root but has dropped `CAP_NET_RAW` can't open raw sockets. Without `CAP_DAC_OVERRIDE` it is subject to the normal file permission checks.
    
- Some capabilities are very broad. `CAP_SYS_ADMIN` alone covers mounting, swap, the host name and much more, and capabilities(7) says it could be called "the new root".
    
- Check **which** capabilities remain, not how many. `CAP_SYS_MODULE`, for example, allows loading a kernel module, which gives full control of the kernel.
    

---

## 5. Comparison Table: seccomp vs AppArmor vs Capabilities

|Feature|Scope|Granularity|Enforcement|Root Bypass Potential|
|---|---|---|---|---|
|seccomp|Syscalls per process|Low-level, syscall-based|Kernel|Cannot bypass while filter is active; must restart/change process|
|AppArmor|Files, paths, process network/capabilities|Medium, path-based|Kernel/MAC|Root can edit policy, disable enforcement|
|Capabilities|Privileges of process|Coarse-grained|Kernel|Dropped from the bounding set, a capability can't be regained; broad ones that remain can defeat the restriction|

---

## 6. Check What Is Active

```bash
grep -E 'Seccomp|CapEff|NoNewPrivs' /proc/self/status   # Seccomp: 0 off, 1 strict, 2 filter
cat /proc/self/attr/current                             # AppArmor profile or SELinux label
sudo aa-status                                          # AppArmor profiles and their mode
getenforce                                              # SELinux: Enforcing, Permissive, Disabled
docker run --rm --security-opt seccomp=unconfined --security-opt apparmor=unconfined myimage   # testing only
```

---

## 7. Takeaways

1. **Root vs System Enforcement**
    
    - In DAC: root can do anything
        
    - In MAC/AppArmor/SELinux: root can define policy but kernel enforces it
        
    - Enforcement outside root's reach (kernel lockdown, hypervisor) required to **fully restrict root**
        
2. **Defense-in-depth:** Combine multiple layers
    
    - DAC for classic Unix permissions
        
    - MAC (SELinux/AppArmor) for mandatory enforcement
        
    - seccomp to reduce syscall attack surface
        
    - Capabilities to reduce root-equivalent privileges in a process
        
3. **Use case summary**
    
    - **Docker:** Uses AppArmor + seccomp + capabilities for container isolation
        
    - **SELinux:** More granular, enterprise-level confinement
        
    - **AppArmor:** Easier path-based confinement
        
    - **seccomp:** Very fine syscall filtering, minimal overhead
        
    - **Capabilities:** Reduce damage if privileged process is compromised
        

---

## Related Notes

- [[Over-Privileged Containers]] — capabilities in practice
- [[Container Capabilities]] — what goes wrong without these layers
- [[Control Groups (cgroups)]] — resource limits

## References

- [StackExchange: Docker — When to use AppArmor vs seccomp vs cap-drop](https://security.stackexchange.com/questions/196881/docker-when-to-use-apparmor-vs-seccomp-vs-cap-drop?ref=conradk.com)
- [Conradk.com — Process Security in Linux](https://www.conradk.com/process-security-linux/)
- [Docker Docs: seccomp security profiles](https://docs.docker.com/engine/security/seccomp/)
- [Docker Docs: AppArmor security profiles](https://docs.docker.com/engine/security/apparmor/)
- [Linux kernel documentation: Seccomp BPF](https://docs.kernel.org/userspace-api/seccomp_filter.html)
- [man7.org: capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [man7.org: kernel_lockdown(7)](https://man7.org/linux/man-pages/man7/kernel_lockdown.7.html)
