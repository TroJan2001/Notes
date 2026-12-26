---
title: "OWASP LLM Top 10"
created: 2026-11-17
updated: 2026-12-25
type: concept
tags: [llm, owasp, concept]
---

The OWASP LLM Top 10 is the standard framework for classifying LLM vulnerabilities in pentest reports. The current edition is **2026**, released on August 4, 2026. Always cite the year with the ID, because most numbers changed between editions.

## Categories

| 2026 ID | Name | What it covers | 2025 ID | MITRE ATLAS |
|----|------|---------------|---------|-------------|
| **LLM01** | Prompt Injection | Direct and indirect injection — overriding model instructions via user input or pre-positioned data | LLM01 | AML.T0051 |
| **LLM02** | Sensitive Information Disclosure | Model leaking PII, credentials, or internal data in responses, tool calls, logs or embeddings | LLM02 | AML.T0085 |
| **LLM03** | Excessive Agency | LLM agents with too much functionality, permission or autonomy, performing unintended actions | LLM06 | AML.T0053 |
| **LLM04** | Supply Chain | Compromised models, adapters, datasets and conversion pipelines, vulnerable third-party components | LLM03 | AML.T0010 |
| **LLM05** | Data and Model Poisoning | Manipulating training, fine-tuning or embedding data to alter model behavior | LLM04 | AML.T0020 |
| **LLM06** | Unbounded Consumption | Uncontrolled inference: denial of service, runaway cost, model cloning | LLM10 | AML.T0029, AML.T0034 |
| **LLM07** | Misinformation | Model generating false but convincing information that a person or agent acts on | LLM09 | — |
| **LLM08** | Hidden Context Exposure | Internal context reaching the user, above all the system prompt, but also tool definitions and internal documents (was System Prompt Leakage) | LLM07 | AML.T0085.003 |
| **LLM09** | Vector and Embedding Weaknesses | Attacks on RAG pipelines and embedding stores: poisoning, inversion, cross-tenant leakage | LLM08 | AML.T0070 |
| **LLM10** | Improper Output Handling | Downstream systems trusting LLM output without sanitization (XSS, SSRF, injection via LLM) | LLM05 | — |

The ATLAS column is the closest technique by definition, checked against ATLAS 2026.12. OWASP's own Appendix A maps each entry to ATLAS **tactics** only. ATLAS now ships monthly and moves IDs: `AML.T0056` (Extract LLM System Prompt) became `AML.T0085.003` in October 2026, and `AML.T0057` (LLM Data Leakage) moved under `AML.T0085` in the same release. Write the ATLAS version in the report too.

Findings about agents themselves (memory, tool registries, agent-to-agent channels) belong to a separate list, see [[OWASP Top 10 for Agentic Applications]].

## Excessive Agency in Practice

Excessive Agency rose from sixth to third place in 2026. It largely determines how much damage the other entries can cause. OWASP names three root causes: too much **functionality**, too many **permissions**, too much **autonomy**. Check each of them for every tool the model can call.

![A mail assistant as built and as needed, compared by functionality, permissions and autonomy](../../Attachments/figures/excessive-agency-three-causes.svg)

## Reporting Template

For each LLM finding, document:
- **OWASP category** (e.g., LLM01:2026, LLM08:2026) and the ATLAS technique
- **Technique used** (e.g., roleplay-framed system prompt extraction)
- **What was extracted or redirected** (e.g., internal server name, API key)
- **Business impact** if exploited in production
- **Remediation** guidance (link to OWASP website for category-specific fixes)

## Key Relationships

- System prompt extraction (LLM08) → knowledge of rules and tools → more precise prompt injection (LLM01)
- Prompt injection (LLM01) + excessive agency (LLM03) → unintended real-world actions
- Improper output handling (LLM10) → LLM output used unsanitized → XSS, SQLi via LLM

## Related Notes

- [[OWASP Top 10 for Agentic Applications]] — the companion list for agents
- [[LLM Prompt Injection]] — LLM01 techniques
- [[System Prompt Extraction]] — LLM08 techniques
- [[LLM Jailbreaking]] — bypassing safety training
- [[LLM Scanning Tools]] — automated testing against these categories

## References

- [OWASP Top 10 for LLM Applications 2026](https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/tree/main/2026)
- [OWASP: Appendix A, framework mappings](https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/blob/main/2026/final/Appendix_A_Related_Framework_Mappings.md)
- [MITRE ATLAS data: changelog](https://github.com/mitre-atlas/atlas-data/blob/main/CHANGELOG.md)
