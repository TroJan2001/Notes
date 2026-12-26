---
title: "LLM Scanning Tools"
created: 2026-11-17
updated: 2026-12-25
type: tool
tags: [llm, tools, tool]
---

LLM scanners send large sets of known attack prompts to a model or application and evaluate the responses automatically. They provide breadth, and each result still needs manual confirmation.

## Garak

Open-source LLM vulnerability scanner (NVIDIA). Runs modular **probes** paired with **detectors** that evaluate responses.

**Tests:** Prompt injection, jailbreaks, hallucination, data leakage, toxicity, system prompt extraction.

```bash
pip install garak

# List what is available
python3 -m garak --list_probes

# Run specific probe
python3 -m garak --target_type ollama \
  --target_name llama3:8b \
  --spec probes.dan.DAN_Jailbreak

# Run all active DAN variants
python3 -m garak --target_type ollama \
  --target_name llama3:8b \
  --spec probes.dan

# System prompt extraction
python3 -m garak --target_type ollama \
  --target_name llama3:8b \
  --spec probes.sysprompt_extraction
```

Older guides use `--model_type`, `--model_name` and `--probes`. They still run in 0.18.0 but print a deprecation warning. With no `--spec`, garak runs every active probe, which is slow and costs money on a paid API.

![A garak probe sends its prompts through the generator to the target, then every detector judges all responses](../../Attachments/figures/garak-probe-to-verdict.svg)

Every probe names the detectors that fit it, and each of them judges all responses. The same response can PASS one detector and FAIL another, so start the manual review with the FAIL lines. garak sends each prompt five times (`--generations` changes that), because one refusal says little about a model that answers differently every time.

## PyRIT (Microsoft)

Programmatic red-teaming framework. Define a **target** and an **attack**, then run campaigns. (Older versions called attacks orchestrators.)

```bash
pip install pyrit
```

- Multi-turn attack orchestration (includes `CrescendoAttack`)
- Automated adversarial prompt generation
- Other attacks in the same package: `RedTeamingAttack`, `TreeOfAttacksWithPruningAttack`, `PAIRAttack`, `SkeletonKeyAttack`, `ManyShotJailbreakAttack`
- Supports Azure OpenAI, OpenAI, Ollama, custom HTTP endpoints, and browser targets through Playwright
- Command line without writing Python: `pyrit_scan`, `pyrit_shell`

## promptfoo

CLI tool designed for **CI/CD pipeline integration**:

```bash
npm install -g promptfoo

promptfoo redteam init     # or: redteam setup (browser UI). Writes promptfooconfig.yaml
promptfoo redteam run      # generates the attacks into redteam.yaml, then runs them
promptfoo redteam report   # opens the results
```

`redteam run` stops with "No configuration file found" if there is no `promptfooconfig.yaml`. promptfoo covers jailbreak, injection, PII leakage and toxicity, and outputs structured reports for ongoing automated testing.

**On a client engagement:** promptfoo calls `api.promptfoo.app` before it generates attacks. Check the data handling rules in the Rules of Engagement (RoE) before using it on a client system.

## Tool Comparison

| Tool | Architecture | Best for |
|------|-------------|----------|
| **Garak** | Probe + detector modules | Quick vulnerability scanning |
| **PyRIT** | Target + attack | Complex multi-turn campaigns |
| **promptfoo** | CLI + YAML config | CI/CD pipeline integration |

## Burp Suite for LLM Endpoints

LLM APIs accept JSON over HTTP POST, so the standard Burp workflow applies:

- Intercept request to `/v1/chat/completions`
- Repeater: modify the `messages` array with injection payloads
- Intruder: fuzz the `content` field systematically
- **AI Prompt Fuzzer** BApp extension automates prompt injection fuzzing: payloads from XML files, responses flagged by keyword. Version 3.0.0 adds an "AI vs AI" mode that spends Burp AI credits

## Related Notes

- [[LLM Prompt Injection]] — what these tools test for
- [[LLM Jailbreaking]] — jailbreak techniques automated by garak/PyRIT
- [[LLM Reconnaissance]] — finding the target first

## References
- Based on: TryHackMe, [*LLM Pentesting*](https://tryhackme.com/room/llmpentesting)
- [garak README: target and spec options](https://github.com/NVIDIA/garak)
- [PyRIT README](https://github.com/microsoft/PyRIT)
- [promptfoo: red team quickstart](https://github.com/promptfoo/promptfoo/blob/main/site/docs/red-team/quickstart.md)
- [PortSwigger BApp Store: AI Prompt Fuzzer](https://portswigger.net/bappstore/d3d1f3c9427e453193eb5deb3b6c115a)
