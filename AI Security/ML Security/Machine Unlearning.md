---
title: "Machine Unlearning"
created: 2026-11-25
updated: 2026-12-24
type: concept
tags: [ml-security, unlearning, privacy, concept]
credit: "CSCE 704 (Dr. Marcus Botacin, Texas A&M) — my synthesis"
---

## Overview

Once you discover poisoned or backdoored data in a model's training history (see
[[ML Data Poisoning and Backdoors]]), or a user invokes GDPR's "right to be forgotten", you need to
**remove a datapoint's influence** from the model. On paper, just delete the bad data — in practice, hard.

## Why it's hard

Training is a **lossy compression**: many datapoints shape the same weights, and each datapoint touches
many parts of the model. Removing one can unintentionally unlearn others. The only *perfect* fix is to
retrain from scratch, which is too slow for real systems.

## SISA (Sharding, Isolation, Slicing, Aggregation)

Change *how* you train so unlearning becomes surgical:

- **Shard** the data into disjoint parts; train a separate model per shard.
- **Slice** each shard's training into steps, saving **checkpoints** along the way.
- To forget a datapoint: load the checkpoint saved before its slice, then train that slice **and every later slice**
  of **that** shard again. The later ones were built on top of it, so they carry its influence too. The other shards
  stay untouched. **Aggregate** the shard models at inference, by default with a majority vote.
- The position matters: a point in the last slice is cheap to forget, a point in the first slice costs the whole shard.
  Data that is likely to be withdrawn belongs in the late slices.

![A record in shard 2, slice 3 is removed: load the checkpoint after slice 2, train slices 3 and 4 again, keep the rest](../../Attachments/figures/sisa-forgetting-one-record.svg)

Big speedups on simpler tasks (4.63x on Purchase, 2.45x on SVHN against retraining from scratch) with small accuracy loss. On complex tasks (ImageNet, 1.36x) splitting too far
causes underfitting, so accuracy can drop. Still, it's a realistic path to targeted removal without a full
restart — useful to "purify" a model after a poisoned update, once the suspect samples are identified
(via drift detectors, anomaly scores, or latent-space triggers).

## Takeaway

Unlearning is a **second line of defense**, not a replacement for tight control of training data, labels,
provenance and update pipelines. Preventing a backdoor is far easier than removing one.

## How It Relates

- [[ML Data Poisoning and Backdoors]] — the problem unlearning cleans up
- [[Concept Drift and Evolution]] — both involve deciding which training data no longer belongs

## References
- CSCE 704 — Machine Unlearning (SISA)
- [Bourtoule et al.: Machine Unlearning (IEEE S&P 2021)](https://arxiv.org/abs/1912.03817)

---
*Based on my own notes from **CSCE 704 — Data Analytics for Cybersecurity** (Dr. Marcus Botacin, Texas A&M University). The synthesis and wording are mine; the paper selection and course framing are his.*
