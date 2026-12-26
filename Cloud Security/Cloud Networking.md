---
title: "Cloud Networking"
created: 2026-11-17
updated: 2026-12-25
type: concept
tags: [cloud, networking, concept]
---

Cloud networks are defined in software: routes, firewall rules and public addresses determine which systems can be reached, and each of them can be changed by an API call. An assessment covers two questions: which services are exposed to the internet, and which systems can be reached from a compromised instance.

## Building Blocks

A **virtual network** (VPC in AWS) is an isolated network with a private address range that belongs to one customer. It is divided into **subnets**. The routing table of a subnet determines its type:

| Subnet | Route to the internet | Inbound connections from the internet |
|--------|-----------------------|---------------------------------------|
| **Public** | Through an Internet Gateway (IGW) | Possible, if the instance has a public address and the firewall rules allow it |
| **Private** | Outbound only, through a NAT device | Not possible |
| **Isolated** | None | Not possible |

A private subnet with a NAT device doesn't prevent a compromised instance from opening a connection to an attacker.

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

## Exposed Ports

A security group rule with the source `0.0.0.0/0` (`::/0` for IPv6) allows connections from the entire internet. This is intended for a public web server on port 443, but rarely for these services:

| Port | Service | Risk |
|------|---------|------|
| 22 | SSH | Password guessing and exploitation of the service. Restrict it to known addresses or a VPN |
| 3389 | RDP | Same as SSH. Often opened temporarily and never closed |
| 3306, 5432 | MySQL, PostgreSQL | Direct access to the login of a database that only the application should reach |
| 27017 | MongoDB | Older versions accepted remote connections without authentication, which exposed thousands of databases |
| 8080, 9000 | Admin panels, build servers | Internal tools, often with weak or default credentials |

An external `nmap` scan finds these ports. With read access to the account, query the rules directly. This also shows open rules that an external scan misses, for example because the instance is stopped:

```bash
aws ec2 describe-security-groups --filters Name=ip-permission.cidr,Values=0.0.0.0/0 \
  --query "SecurityGroups[].[GroupId,GroupName,IpPermissions[?contains(IpRanges[].CidrIp,'0.0.0.0/0')].[IpProtocol,FromPort,ToPort]]"
```

The `--query` expression reduces the output to the rules that are open to everyone. For IPv6, filter on `ip-permission.ipv6-cidr` with `::/0` and check `Ipv6Ranges[].CidrIpv6`.

## Lateral Movement

The systems that a compromised instance can reach depend on the provider's defaults and on the customer's own rules:

| Provider | Default inside the network |
|----------|----------------------------|
| AWS | The VPC's default security group allows all traffic between members of that same group, and the default NACL allows everything. An instance in a different group is reachable only if a rule allows it |
| Azure | Every NSG carries `AllowVNetInBound`: all ports open inside the virtual network until a higher priority rule denies it |
| Google Cloud | The `default` network ships with `default-allow-internal`; a network you create has no such rule unless you add it |

In practice, the network is often flat even where the default is strict, because one security group is used for all servers or a rule allows the whole VPC range.

From a compromised web server, enumerate in this order:

1. **Local information:** application configuration, environment variables and current connections (`ss -tnp`) show databases and internal services without any scan traffic
2. **Metadata service:** credentials of the instance role, see [[Cloud Compute & Metadata]]
3. **Security groups:** membership and rules, if the role may read them
4. **Internal services:** databases, caches such as Redis, other application servers, and admin panels without a public address
5. **Port scan** of the remaining ranges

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
- Based on: TryHackMe, [*Cloud Security Fundamentals*](https://tryhackme.com/room/cloudsecurityfundamentals)
