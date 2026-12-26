---
title: "DevSecOps Fundamentals"
created: 2026-11-17
updated: 2026-12-25
type: concept
tags: [devsecops, security, concept]
---

DevSecOps integrates security into every stage of the DevOps lifecycle. Development, operations and security share responsibility for it, security checks run in the same pipeline as the other tests, and a finding is handled like a failed test.

## Shifting Left

**Shifting left** means moving security checks towards the start of the development process, where a flaw is cheaper to fix.

| | Review before the release | Check during development |
|---|---------------------------|--------------------------|
| When a flaw is found | Days before the release, or after it | In the editor, at the commit or in the pull request |
| Cost of a fix | High: other code already depends on the flaw | Low: a few lines, and the author still knows the code |
| Effect on the release | Delay, rollback, or a release with a known flaw | None in most cases |
| Coverage | What the reviewer has time for | Every change |

For example, a pre-release review finds SQL queries built from user input in a shared helper function that a dozen features already use. A scanner in the pull request that introduced the function would have reported the same flaw as a comment on one line.

Automation makes this more important. Infrastructure is provisioned in minutes and teams release many times a week, so a manual review before each release either blocks delivery or is skipped, and the next version ships before the last findings are fixed.

Shifting left doesn't replace later testing. Some flaws exist only in the running system, so the checks in the test and run stages remain necessary.

## Security in the Pipeline

What "automate security" means at each stage:

![Checks along the pipeline with one example finding each, from a secret scan before the commit to a pentest in production](../Attachments/figures/devsecops-pipeline-checks.svg)

| Stage | Check | Finds | Example tools |
|-------|-------|-------|---------------|
| Before commit | Secret scanning | Keys and passwords in code | Gitleaks, TruffleHog |
| Build | **SAST** (static analysis) | Flaws in your own code | Semgrep, CodeQL |
| Build | **SCA** (dependency analysis) | Known vulnerabilities in third-party packages | Dependency-Check, Trivy |
| Build | IaC and container image scanning | Misconfigured cloud, Kubernetes and Docker files | Checkov, Trivy |
| Test | **DAST** (dynamic analysis) | Flaws visible in the running app | OWASP ZAP |
| Run | Monitoring, patching, pentests | What automation missed | — |

Scanners miss business logic and access control flaws, so they add to manual testing and don't replace it.

Automated checks also help with compliance: they cover every change in the same way, and the stored results show an auditor which rules were active at a given time.

## Common Obstacles

| Obstacle | Symptom | Remedy |
|----------|---------|--------|
| **Too many false positives** | Developers ignore the scanner output | Start with a few high-confidence rules, let only those fail the build, and add more once they are accepted |
| **The same approval for every change** | Teams work around the process, even for harmless changes | Strict gates only where the risk is high, and a sandbox for experiments |
| **No shared view of the risk** | Disputes about blame, and no agreed priorities | One dashboard for all teams, sorted by the criticality of the service |
| **Security as a separate silo** | Every security question waits for a small group of specialists | Developers own the findings in their code. The security team provides rules, runbooks and reviews of the difficult cases |

## Working Practices

- **Make findings actionable.** Each one should give the file, the line, the reason and a suggested fix. A runbook for common cases, such as an outdated package, lets developers resolve them without a ticket.
- **Give developers direct access to the security tools**, not only to exported reports.
- **Prioritise by service criticality.** A flaw in the login service comes before forty findings in an internal tool.
- **Take each team's priorities into account.** Operations is measured by availability, development by delivery dates and security by exposure. A request that states its effect on all three ("this patch needs no restart") is more likely to be scheduled.

## Related Notes

- [[Software Development Models]] — Waterfall → Agile → DevOps evolution
- [[Over-Privileged Containers]] / [[Kubernetes]] — hardening what the pipeline deploys

## References

- [OWASP DevSecOps Guideline](https://owasp.org/www-project-devsecops-guideline/)
- [NIST SP 800-218: Secure Software Development Framework](https://csrc.nist.gov/pubs/sp/800/218/final)
- Based on: TryHackMe, [*Introduction to DevSecOps*](https://tryhackme.com/room/introductiontodevsecops)
