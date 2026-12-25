---
title: "Cloud Networking"
created: 2026-11-17
updated: 2026-12-24
type: concept
tags: [cloud, networking, concept]
---

Two pentest questions: **what's exposed to the internet?** and **what can we reach once inside?**

## Building Blocks

**Virtual Network (VPC)** — customer's private network inside the provider. Own IP range, isolated from other customers.

**Subnets:**
- **Public** — has a route to the internet via an Internet Gateway (IGW). Resources can be reached from outside.
- **Private** — no direct route to an IGW. Nothing outside can start a connection in, but instances can still go out through a NAT device. A subnet with no route out of the VPC at all is an **isolated** subnet.

## Two Firewall Layers

| | Security Groups | Network ACLs (NACLs) |
|---|----------------|---------------------|
| Level | Per network interface (instance) | Per-subnet |
| Stateful? | Yes (response auto-allowed) | No (both directions explicit) |
| Rules | Allow only (implicit deny) | Allow AND deny |
| In practice | Main control | Coarser safety net, often left at the default, which allows all traffic |

![A request passes the network ACL and the security group. The security group lets the answer out by itself, the network ACL needs an outbound rule for the client's port](../Attachments/figures/vpc-sg-vs-nacl.svg)

- **NACL rules are numbered.** AWS reads them from the lowest number up, and the first match decides. A deny with a higher number than a matching allow does nothing.
- **A NACL needs a rule for the answers.** Clients use ephemeral ports, so an outbound rule for `1024-65535` is common.
- **A NACL can't block everything.** Traffic to the instance metadata service and to the VPC's DNS isn't filtered. To protect metadata, change the instance's metadata options, see [[Cloud Compute & Metadata]].

## Exposed Ports — Most Common Misconfiguration

Security group rule allowing `0.0.0.0/0` (entire internet) on a port that should be restricted:

| Service | Port | Risk |
|---------|------|------|
| SSH | 22 | Should only accept specific IPs |
| MySQL | 3306 | Database internet-facing |
| PostgreSQL | 5432 | Database internet-facing |
| MongoDB | 27017 | Historically no-auth defaults + public = mass breaches |
| RDP | 3389 | Added during migration, never removed |
| Admin panels | 8080/9000 | Internal tools reachable without VPN |

Found with ordinary `nmap` scans. The cloud doesn't change the tooling — it changes how easy it is to introduce the mistake.

## Lateral Movement

Once inside a VPC, how flat the network is depends on the provider's defaults and what the team left open:

| Provider | Default inside the network |
|----------|----------------------------|
| AWS | The VPC's default security group allows all traffic between members of that same group, and the default NACL allows everything. An instance in a different group is reachable only if a rule allows it |
| Azure | Every NSG carries `AllowVNetInBound`: all ports open inside the virtual network until a higher priority rule denies it |
| Google Cloud | The `default` network ships with `default-allow-internal`; a network you create has no such rule unless you add it |

In practice teams reuse one security group or allow the whole VPC range, so the result is often close to flat.

A compromised front-end web server often reaches:
- Internal databases and caches
- Other application servers
- Internal admin panels
- Instance Metadata Service

Post-foothold: **"what else in this VPC can I reach?"** — check security group membership and rules first, then scan.

## Provider Mapping

| Concept | AWS | Azure | Google Cloud |
|---------|-----|-------|-------------|
| Virtual network | VPC | VNet | VPC |
| Internet access | Internet Gateway / NAT Gateway | Public IP / NAT Gateway | External IP / Cloud NAT |
| Instance firewall | Security Group | NSG | Firewall Rule |
| Subnet firewall | NACL | NSG (subnet scope) | No separate layer: VPC firewall rules are enforced per instance and target it by network tag or service account |

## Related Notes

- [[Cloud Compute & Metadata]] — what you find after lateral movement
- [[Cloud IAM]] — permissions after pivoting
- [[Cloud Service Models]] — shared responsibility for network config

## References

- [Amazon VPC User Guide: default security group](https://docs.aws.amazon.com/vpc/latest/userguide/default-security-group.html)
- [Amazon VPC User Guide: network ACLs](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html)
- [Amazon VPC User Guide: subnet types](https://docs.aws.amazon.com/vpc/latest/userguide/configure-subnets.html)
- [Microsoft Learn: network security groups and default rules](https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview)
- [Google Cloud: VPC firewall rules](https://docs.cloud.google.com/firewall/docs/firewalls)
