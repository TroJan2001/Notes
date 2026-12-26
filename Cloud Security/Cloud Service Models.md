---
title: "Cloud Service Models"
created: 2026-11-17
updated: 2026-12-25
type: concept
tags: [cloud, models, concept]
---

Cloud computing provides servers, storage, networks and applications on demand, usually billed by use, from a provider such as AWS, Azure or Google Cloud. The service model defines **which layers the provider operates and which the customer has to secure**. A security assessment concentrates on the customer's layers.

## Service Models

From the most customer responsibility to the least:

| Model | Provided | Customer responsibility | Examples |
|---|--------------|---------------------|----------|
| **IaaS**, Infrastructure as a Service | Virtual machines, disks and networks | Operating system and its patches, firewall rules, runtime, application, data, access | AWS EC2, Azure VMs, Google Compute Engine |
| **PaaS**, Platform as a Service | A managed runtime or database. The provider handles servers, patching and scaling | Application code, data, access and network rules | AWS RDS and Elastic Beanstalk, Azure SQL and App Service, Google Cloud SQL and App Engine |
| **SaaS**, Software as a Service | A complete application, operated by the provider | Accounts and permissions, sharing settings, data | Microsoft 365, Google Workspace, Salesforce (Amazon WorkMail closes on March 31, 2027) |

The model determines the focus of a test:

- **IaaS:** the full stack, including missing operating system patches, exposed services and default credentials
- **PaaS:** application vulnerabilities, database access rules, exposed secrets in the configuration
- **SaaS:** accounts without MFA, files shared with anyone who has the link, third-party apps with broad permissions

## Deployment Models

The deployment model describes who shares the infrastructure. It is independent of the service model:

| Model | Used by | Relevance for a test |
|-------|-------------|--------------------------|
| **Public** | Many customers, separated by the hypervisor and virtual networks | The provider's penetration testing policy applies |
| **Private** | One organisation, on its own premises or hosted | The hypervisor and the management interface can be in scope |
| **Community** | Several organisations with the same requirements, for example public authorities or hospitals | Authorization from more than one owner may be required |
| **Hybrid** | One organisation that combines a public cloud with its own network, connected by VPN or a private link | The connection allows lateral movement in both directions |

## The Shared Responsibility Model

The **shared responsibility model** assigns each layer to the provider, the customer or both:

![Grid of layers against IaaS, PaaS and SaaS. Data, identities and settings stay with the customer in all three, the rest moves to the provider step by step](../Attachments/figures/cloud-shared-responsibility.svg)

| Layer | IaaS | PaaS | SaaS |
|-------|------|------|------|
| Physical datacenter | Provider | Provider | Provider |
| Hardware & hypervisor | Provider | Provider | Provider |
| Network config | **Customer** | Shared | Provider |
| Operating system | **Customer** | Provider | Provider |
| Runtime & middleware | **Customer** | Provider | Provider |
| Application | **Customer** | Shared: your code, the provider's platform | Shared: the provider's code, your settings |
| Configuration and settings | **Customer** | **Customer** | **Customer** |
| Data | **Customer** | **Customer** | **Customer** |
| Identities & access | **Customer** | **Customer** | **Customer** |

- **Always the customer's:** data, identities and access, configuration, and the endpoints that connect to the service
- **Always the provider's:** buildings, hardware and hypervisor

A managed service therefore doesn't remove the most common sources of findings: a publicly readable bucket, an over-permissive IAM policy, or an account without MFA is a customer configuration error in every model.

## Related Notes

- [[Cloud IAM]] — policies, roles, the over-permissive wildcard pattern
- [[Cloud Storage Security]] — public buckets, enumeration
- [[Cloud Networking]] — VPCs, security groups, lateral movement
- [[Cloud Compute & Metadata]] — IMDS, SSRF-to-credentials chain

## References

- [Microsoft Learn: shared responsibility in the cloud](https://learn.microsoft.com/en-us/azure/security/fundamentals/shared-responsibility)
- [AWS: Amazon WorkMail end of support notice](https://aws.amazon.com/workmail/)
- Based on: TryHackMe, [*Cloud Security Fundamentals*](https://tryhackme.com/room/cloudsecurityfundamentals)
