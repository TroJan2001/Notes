---
title: "Risk Management"
created: 2026-11-09
updated: 2026-12-25
type: concept
tags: [concept, security, risk, fundamentals]
---

Risk management is the process of identifying, assessing and treating risks to an organization's systems and data. In security testing it determines the order in which findings are fixed, based on the likelihood and the business impact of each one.

## Core Definitions

| Term | Definition | Example: an unpatched mail server |
|------|------------|-----------------------------------|
| **Vulnerability** | A weakness in a system, process or control | The missing patch |
| **Threat** | Any event or actor that can cause harm, deliberately or not | A group that scans the internet for this version. Human error and a fire in the server room are threats as well |
| **Risk** | The combination of the likelihood of a harmful event and its impact | Probable compromise, with a week without email |

Two formulas are in use:

- `Risk = Vulnerability × Threat` is a conceptual model. It shows that both factors have to be present: a weakness without a threat, or a threat without a weakness to use, creates no risk
- `Risk = Likelihood × Impact` is used to rate findings. It follows the NIST definition, in which risk is a function of the impact of an event and the likelihood that it occurs

## Context Changes Risk

The severity in a scanner report describes the vulnerability, not the environment. Three factors of the environment raise or lower the resulting risk:

| Factor | Raises the risk | Lowers the risk |
|--------|-----------------|-----------------|
| **Exposure** | Reachable from the internet | Reachable only by a few administrators |
| **Asset value** | Customer data, payments, critical operations | Test system with artificial data |
| **Existing controls** | None | Authentication, WAF, network segmentation |

![A three by three matrix places the same SQL injection at 9 on a payment portal and at 1 on an isolated test server](../Attachments/figures/risk-same-bug-two-places.svg)

## Risk Management Cycle

Risk management is a continuous process, because systems, threats and business requirements change:

1. **Identify:** inventory the systems and data, their owners and dependencies, then the vulnerabilities and threats that affect them
2. **Assess:** rate the likelihood and impact of each risk, and rank the risks by the result
3. **Respond:** select one of the four responses below, and assign an owner and a due date
4. **Monitor:** verify that the controls still work, and reassess when systems or threats change

The full cycle is often repeated once a year. A new system, a major change or an incident requires an earlier reassessment.

## Risk Responses

| Response | Action | Suitable when | Example |
|----------|--------|---------------|---------|
| **Mitigate** | Reduce the likelihood or the impact | A control exists at a reasonable cost | Install the patch, add MFA, segment the network |
| **Avoid** | Stop the activity that causes the risk | The activity is worth less than its risk | Decommission an old customer portal, stop collecting birth dates |
| **Transfer / Share** | Move part of the financial loss or the work to a third party | The remaining loss is too high to carry alone, or a specialist handles it better | Cyber insurance, a payment provider that processes the card data. Accountability to customers stays with the organization |
| **Accept** | Take no further action, as a documented decision | The risk is low, or treating it costs more than the possible loss | An industrial controller that can't be patched and runs in an isolated network |

**Acceptance has to be documented**, with a reason, an owner and a review date. A finding without a recorded decision is unmanaged, not accepted.

The risk that remains after the response is the **residual risk**. It has to be approved by someone with the authority to accept it.

## Related

- [[Security Principles]]
- [[Security Models]]
- [[Incident Response]]

## References
- [NIST CSRC Glossary: risk response](https://csrc.nist.gov/glossary/term/risk_response)
- [NIST CSRC Glossary: risk](https://csrc.nist.gov/glossary/term/risk)
- Based on: TryHackMe, [*Dive Into Pentesting*](https://tryhackme.com/room/diveintopentesting)
