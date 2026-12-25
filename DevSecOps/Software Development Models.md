---
title: "Software Development Models"
created: 2026-11-17
updated: 2026-12-24
type: concept
tags: [devsecops, sdlc, concept]
---

The evolution from rigid hierarchies to collaborative, automated development.

## Waterfall (1970s)

- Linear, hierarchical project management
- Rigid roles: sysadmins, devs, QA — each isolated
- Problems: blame games, backlogged bugs, communication gaps, friction
- Not scalable when release frequency and customer expectations grew

## Agile (early 2000s)

- Agile Manifesto — four values:
  - Individuals and interactions over processes and tools
  - Working software over comprehensive documentation
  - Customer collaboration over contract negotiation
  - Responding to change over following a plan
- Self-organizing teams, client focus, flexibility
- Still missing: teams remained **siloed** (dev, ops, QA working in isolation)

## DevOps (2008)

Grew out of a conversation between Andrew Clay Shafer and Patrick Debois at the Agile 2008 conference about Agile's gap between development and operations. The name spread with the first **DevOpsDays**, organised by Debois in Ghent, Belgium, in 2009.

- Drives **cultural change** through integration and automation
- Cross-integration: dev + ops + QA all share visibility and tools
- Changes are small, reversible, visible to all teams
- Philosophy: **building trust** between developers and other teams

### Key DevOps Tools & Processes

| Concept | What it does |
|---------|-------------|
| **CI/CD** | Frequent code merging + automated testing on every push. Detects bugs early, reliable rollbacks |
| **Infrastructure as Code (IaC)** | Provision infrastructure through code (Terraform, OpenTofu, CloudFormation; Vagrant for local VMs). Reusable, consistent |
| **Configuration Management** | Keep servers in a defined state (Ansible, Puppet, Chef) |
| **Orchestration** | Automate workflows — resource planning, health checks, fast responses |
| **Monitoring** | Collect performance/stability data. Faster recovery, root-cause analysis |
| **Microservices** | Break app into small independent services. Flexible scaling, reduced complexity |

### Two Deployment Approaches

- **Declarative** — describe the end state, and the tool works out the steps and corrects drift (Terraform, Kubernetes manifests)
- **Imperative/procedural** — list the steps to run in order (shell scripts, `kubectl create`)

Whether a person has to approve the change is a separate choice. A pipeline can deploy on its own (**continuous deployment**) or wait at a manual gate (**continuous delivery**), whichever style the code uses.

## Why It Matters for Security

The pipeline holds the keys to production: source code, cloud credentials, signing keys and deployment rights. Check who can change pipeline definitions, which secrets a pull request build can read, and whether runners are shared between projects. See [[DevSecOps Fundamentals]].

## Related Notes

- [[DevSecOps Fundamentals]] — adding security to DevOps

## References

- [Manifesto for Agile Software Development](https://agilemanifesto.org/)
- [DevOpsDays: about](https://devopsdays.org/about)
- [DevOps.com: the origins of DevOps](https://devops.com/the-origins-ofdevops-whats-in-a-name/)
- [Kubernetes: declarative and imperative object management](https://kubernetes.io/docs/concepts/overview/working-with-objects/object-management/)
- Based on: TryHackMe, [*Introduction to DevSecOps*](https://tryhackme.com/room/introductiontodevsecops)
