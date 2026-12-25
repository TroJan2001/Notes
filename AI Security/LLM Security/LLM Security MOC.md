---
title: "LLM Security MOC"
created: 2026-11-17
updated: 2026-12-24
type: moc
tags: [llm, moc]
---

# LLM Security

Attacking and defending LLM *applications*. Part of [[AI Security MOC]]; companion to [[ML Security MOC]]
(security of ML systems — adversarial ML, drift, poisoning, unlearning — from CSCE 704).

## Reconnaissance
- [[LLM Reconnaissance]] — default ports, fingerprinting, Ollama/MLflow APIs, Shodan dorks, CVEs

## Attack Techniques
- [[System Prompt Extraction]] — direct request, roleplay framing, error induction, creative formats
- [[LLM Prompt Injection]] — direct vs indirect injection, why it works, CVE-2023-29374 (injection → RCE)
- [[LLM Jailbreaking]] — RLHF bypass, DAN/persona, encoding/obfuscation, Crescendo multi-turn

## Tools
- [[LLM Scanning Tools]] — garak, PyRIT, promptfoo, Burp Suite for LLM endpoints

## Classification
- [[OWASP LLM Top 10]] — 2026 framework for reporting LLM findings
- [[OWASP Top 10 for Agentic Applications]] — ASI01 to ASI10: tools, memory, identity and agents that act, with tests and mitigations
