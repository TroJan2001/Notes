---
title: "LLMs in Security"
created: 2026-11-25
updated: 2026-12-24
type: concept
tags: [ml-security, llm, code-security, offensive-ai, concept]
credit: "CSCE 704 (Dr. Marcus Botacin, Texas A&M) — my synthesis"
---

## Overview

LLMs as a **factor** in security — writing code, repairing bugs, explaining malware, generating it, and
driving attacks. The through-line: **LLMs don't understand, they predict.** They reproduce statistical
patterns, so they fail on multi-step reasoning and happily emit insecure code. For attacking LLM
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

- LLMs do best with **short, local fixes**. They get worse when a repair needs a lot of new code or wide context. The
  zero-shot study allowed changes in one place of one file only, so it says nothing about bugs that span several files. They fill a gap fuzzers (show a bug exists, not where) and static
  analysers (point at bugs, not repairs) leave open. In the zero-shot study the tested models together repaired every
  synthetic and hand-made case, but only 8 of the 12 real project bugs, and some of those patches were implausible.
- For reverse engineering they summarise disassembly, map APIs and describe behaviour — a usability win —
  but stay surface-level: they don't rebuild control flow or infer timing. They generalise *linguistically*, not logically.
  In *Pop Quiz!* Codex answered 53% of 136,260 questions about programs correctly, so check every answer against the code.

## Malware generation and jailbreaks

- **Divide-and-conquer / "malware building-blocks":** ask for one small function at a time and assemble them yourself.
  In GPThreats-3 the first reason was **ability**: GPT-3 could not write a whole sample from a general request, but it
  could write each part. Ten blocks were working malware after 67 seconds, and combining variants of the blocks gave
  4,820 working samples. Between 4 and 55 antivirus engines detected them.
- The same split also gets around **guardrails**, because no single request looks harmful. **Jailbreaking** tries to break
  the guardrails outright instead. See [[LLM Jailbreaking]].
- **Attack-as-a-Service (AaaS):** classic exploit kits ship the same payload; LLM-backed services generate
  **fresh unique variants** per request. With server-side polymorphism, signature detection collapses — a
  kind of reverse concept drift where attackers evolve faster than defenders retrain. See [[Concept Drift and Evolution]].

## LLM-driven attack agents

An LLM becomes an **orchestrator**, not just an exploit writer. A representative agent (AutoAttacker) has
four modules: **Summarizer** (track state), **Planner** (choose next step), **Navigator** (run/select
commands), **Experience Manager** (store & reuse past successes = **RAG** long-term memory). This turns a
chatbot into an operator that plans, executes and learns across a full post-breach workflow — a force
multiplier for small red teams, and a risk if the agent itself is compromised.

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
