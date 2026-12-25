---
title: "Defending ML Models"
created: 2026-11-25
updated: 2026-12-24
type: concept
tags: [ml-security, adversarial-ml, defense, concept]
credit: "CSCE 704 (Dr. Marcus Botacin, Texas A&M) — my synthesis"
---

## Overview

Two complementary answers to [[Adversarial ML Evasion]]: harden the model **before** deployment, and make
the detection surface **unpredictable during** deployment. Best used together — robustness at the model
level, unpredictability at the system level.

## Adversarial training

Retrain on inputs that have been deliberately modified to evade — in-place instruction replacement,
displacement with control-flow changes, byte injection into non-executed regions. The objective mixes
clean and adversarial examples with a weighting parameter, teaching the model to classify the manipulated
versions correctly.

- More consistent than prediction-time fixes (e.g. byte masking), which are costly, hurt accuracy on clean files, or get bypassed by adaptive attackers.
- **Result:** Lucas et al. brought the strongest effect against one attack, which worked 9 times out of 10 before the training and 1 time out of 20 after it. Adding more ordinary samples (data augmentation) was not enough.
- **Limits:** generating strong samples is expensive; gains taper after early rounds; it ages under [[Concept Drift and Evolution]] (train on old attacks, fail on new); and it can overfit to specific adversarial patterns. Practical only if refreshed periodically.

## Moving Target Defense (MTD)

Deploy several detectors and **switch between them** at runtime. Since adversarial samples tend to overfit
one model's behaviour, rotation breaks them — and specifically defeats **transferability**, the core of
black-box attacks. Often framed as a decision problem (pick the model by past performance/resistance),
sometimes with reinforcement learning. Rotation also disrupts both soft-label and hard-label probing.

- **Cost:** training and maintaining multiple models plus a switching policy.
- **Limit:** Rashid and Such (2023) attacked several of these defenses for Android and Windows malware. Samples still got through often, both by transfer and by repeated queries, and the answers gave away which defense was running and how it was set up. Rotation buys time, it is not a barrier.

![A sample tuned against model A is flagged by model B after the switcher has rotated](../../Attachments/figures/moving-target-defense-rotation.svg)

## Choosing

- **One static model that must stay robust over time** → adversarial training (lower complexity).
- **Can run and rotate several strong models** → MTD (more complex, stronger against transfer attacks).

A lightweight extra: zeroing non-executable bytes before classification blunts byte-injection with little
accuracy cost — but monitor the trade-off.

## How It Relates

- [[Adversarial ML Evasion]] — the attacks these answer
- [[ML Data Poisoning and Backdoors]] — a different threat (training-time, not inference-time)

## References
- CSCE 704 — Adversarial Training for Raw-Binary Malware Classifiers; Moving Target Defense against Adversarial ML
- [Lucas et al.: Adversarial Training for Raw-Binary Malware Classifiers (USENIX Security 2023)](https://www.usenix.org/conference/usenixsecurity23/presentation/lucas)
- [Moving Target Defense against Adversarial Machine Learning (ACM)](https://dl.acm.org/doi/10.1145/3474370.3485662)
- [Rashid, Such: Effectiveness of Moving Target Defenses in ML-based Malware Detection (arXiv, 2023)](https://arxiv.org/abs/2302.00537)

---
*Based on my own notes from **CSCE 704 — Data Analytics for Cybersecurity** (Dr. Marcus Botacin, Texas A&M University). The synthesis and wording are mine; the paper selection and course framing are his.*
