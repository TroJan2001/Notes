---
title: "Software Development Models"
created: 2026-11-17
updated: 2026-12-25
type: concept
tags: [devsecops, sdlc, concept]
---

A software development model defines how work is divided, who is responsible for each part and when results are checked. It therefore also decides when security testing happens. The three models below differ mainly in how quickly a team gets feedback on a change.

| | Waterfall | Agile | DevOps |
|---|-----------|-------|--------|
| Common since | 1970s | Early 2000s | About 2008 |
| Unit of work | Phases: requirements, design, code, test, operation | Short iterations with a usable result | Small changes, each ready to deploy |
| Feedback | At the end | After every iteration | After every push, and from production |
| Operated by | A separate operations team | Still a separate operations team | The team that wrote it, together with operations |

## Waterfall (1970s)

The project runs through fixed phases, and each phase is completed and approved before the next one starts. The work is divided between separate groups: developers write the code, QA tests it and system administrators install it. The model suits projects with stable requirements, such as a control system with a fixed specification.

- **Late feedback.** A bug found in the test phase returns to developers who have moved on to other work, so it ends up in a backlog
- **Handovers between groups.** Information is lost, and responsibility for a failure is disputed
- **Slow releases.** The model doesn't scale when customers expect a new version every few weeks

## Agile (early 2000s)

Agile teams organise their own work in iterations of a few weeks and show a usable result to the customer after each one. The *Manifesto for Agile Software Development* (2001) names four values:

- Individuals and interactions over processes and tools
- Working software over comprehensive documentation
- Customer collaboration over contract negotiation
- Responding to change over following a plan

Agile shortened the path from an idea to finished **code**, not the path from code to production. Operations, and often QA, stayed separate departments with conflicting goals: development is measured by the changes it delivers, operations by stability.

## DevOps (2008)

DevOps grew out of a conversation between Andrew Clay Shafer and Patrick Debois at the Agile 2008 conference about Agile's gap between development and operations. The name spread with the first **DevOpsDays**, organised by Debois in Ghent, Belgium, in 2009.

DevOps closes that gap by giving development, QA and operations shared responsibility for a service, from the first commit to production. Two principles support it:

- **Small, reversible changes.** A small release is easy to review. If it causes a failure, the cause is quick to find and the change is quick to undo.
- **Shared visibility.** Development, QA and operations use the same tools and see the same data, from planned changes to production metrics.

### Key Practices and Tools

In the order in which a change passes through them:

| Practice | Purpose | Example tools | What to check in a security test |
|----------|---------|---------------|----------------------------------|
| **Continuous integration (CI)** | Builds and tests every push to the shared repository, so conflicts and bugs are found within hours | GitHub Actions, GitLab CI/CD, Jenkins | Which secrets a build of an untrusted pull request can read |
| **Infrastructure as code (IaC)** | Creates servers and networks from versioned files, so test and production are built the same way | Terraform, OpenTofu, CloudFormation. Vagrant for local VMs | Credentials in the code and in Terraform state files |
| **Configuration management** | Keeps software and settings on existing servers in a defined state and corrects manual changes | Ansible, Puppet, Chef | The control server, which can change every managed host |
| **Continuous delivery or deployment (CD)** | Releases the tested build and can return to the previous one | Argo CD, GitLab CI/CD, Jenkins | Who can start a deployment, and with which rights it runs |
| **Orchestration** | Decides where workloads run, checks their health and replaces failed ones | [[Kubernetes]] | Access to the control plane |
| **Monitoring** | Collects metrics and logs to detect failures and find their cause | Prometheus, Grafana | Dashboards without a login, secrets in logs |

**Microservices** are often listed with these practices, but they are an architecture, not a process. The application is split into small services that are deployed and scaled separately. Each service is simpler, while the system as a whole becomes more complex: calls that used to stay inside one program now cross the network and need authentication.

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
