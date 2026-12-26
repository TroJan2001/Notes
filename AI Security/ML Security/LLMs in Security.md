---
title: "LLMs in Security"
created: 2026-11-25
updated: 2026-12-25
type: concept
tags: [ml-security, llm, code-security, offensive-ai, concept]
credit: "CSCE 704 (Dr. Marcus Botacin, Texas A&M) — my synthesis"
---

## Overview

LLMs affect security in several roles: they write code, repair bugs, explain malware, generate it, and
drive attacks. One property explains most of the results below: **LLMs predict likely text, they don't verify it.**
They reproduce statistical patterns, so they are unreliable at multi-step reasoning and also reproduce insecure code. For attacking LLM
*applications* instead, see [[LLM Security MOC]].

## Insecure code generation

- Human-in-the-loop AI code was **not** measurably less secure in a user study (58 people writing C, critical bugs at most
  10% above the control group). Humans wrote 63% of the bugs, 36% came in with suggestions. Don't read it as "people catch the
  bad suggestions": when an accepted suggestion had a bug, it often stayed in, even if the user edited the code around it. On **autopilot** (no human edits), ~**40%** of
  raw security-relevant suggestions contained CWEs.
- **CWEs per LoC** (with a non-inferiority margin) is the right normalised metric — more code shouldn't
  mean "more bugs" by construction. It measures *potential* vulnerabilities, not confirmed exploitability.
- **Trusted Computing Base (TCB):** placement matters. AI code in a kernel or crypto module can undermine
  the whole system; fine for peripheral tasks, dangerous in the TCB.

## Bug repair, reverse engineering

- Repair works best when the fix consists of a **few lines close to the bug**. Results get worse when the model has to write
  a lot of new code or needs context from distant parts of the program.
- LLMs fill a gap between fuzzers, which show that a bug exists but not where, and static analysers, which locate bugs but
  don't repair them.
- In the zero-shot study the tested models together repaired every synthetic and hand-made case, but only 8 of the 12 real
  project bugs, and some of those patches were implausible. The study allowed changes in one place of one file only, so it
  says nothing about bugs that span several files.
- For reverse engineering they summarise disassembly, map APIs and describe behaviour, which saves time.
  The results stay on the surface: they don't rebuild control flow or infer timing.
  In *Pop Quiz!* Codex answered 53% of 136,260 questions about programs correctly, so check every answer against the code.

## Malware generation and jailbreaks

- **Divide-and-conquer / "malware building-blocks":** ask for one small function at a time and assemble them yourself.
  In GPThreats-3 the first reason was **ability**: GPT-3 could not write a whole sample from a general request, but it
  could write each part. Ten blocks were working malware after 67 seconds, and combining variants of the blocks gave
  4,820 working samples. Between 4 and 55 antivirus engines detected them.
- The same split also gets around **guardrails**, because no single request looks harmful. **Jailbreaking** tries to break
  the guardrails outright instead. See [[LLM Jailbreaking]].
- **Attack-as-a-Service (AaaS):** classic exploit kits ship the same payload; LLM-backed services generate
  a **new variant** per request. Signatures lose most of their value against such server-side polymorphism, and
  models have to be retrained faster than the attacker changes. See [[Concept Drift and Evolution]].

## LLM-driven attack agents

In an attack agent, the LLM **orchestrates** the attack instead of only writing exploits. A representative agent (AutoAttacker) has
four modules: **Summarizer** (track state), **Planner** (choose next step), **Navigator** (run/select
commands), **Experience Manager** (store & reuse past successes = **RAG** long-term memory). Such an
agent plans, executes and learns across a full post-breach workflow. That helps small red teams, and it is a
risk of its own if the agent is compromised.

![The AutoAttacker loop: summarizer, planner, experience manager, navigator, target, and back](../../Attachments/figures/llm-attack-agent-loop.svg)

## How It Relates

- [[ML Data Poisoning and Backdoors]] — TrojanPuzzle poisons code-suggestion models
- [[LLM Security MOC]] — attacking LLM applications (prompt injection, jailbreaking, recon)

## References
- CSCE 704 — Asleep at the Keyboard; Lost at C; Examining Zero-Shot Vulnerability Repair; Pop Quiz!; TrojanPuzzle; GPThreats-3; AutoAttacker
- [Lost at C: A User Study on the Security Implications of Large Language Model Code Assistants (arXiv)](https://arxiv.org/abs/2208.09727)
- [Examining Zero-Shot Vulnerability Repair with Large Language Models (arXiv)](https://arxiv.org/abs/2112.02125)
- [Pop Quiz! Can a Large Language Model Help With Reverse Engineering? (arXiv)](https://arxiv.org/abs/2202.01142)
- [TrojanPuzzle: Covertly Poisoning Code-Suggestion Models (arXiv)](https://arxiv.org/abs/2301.02344)
- [Botacin: GPThreats-3: Is Automatic Malware Generation a Threat?](https://marcusbotacin.github.io/files/marcus_gpt_malware.pdf)
- [Xu et al.: AutoAttacker (arXiv, 2024)](https://arxiv.org/abs/2403.01038)
- [Pearce et al.: Asleep at the Keyboard? (IEEE S&P 2022)](https://arxiv.org/abs/2108.09293)

---
*Based on my own notes from **CSCE 704 — Data Analytics for Cybersecurity** (Dr. Marcus Botacin, Texas A&M University). The synthesis and wording are mine; the paper selection and course framing are his.*
