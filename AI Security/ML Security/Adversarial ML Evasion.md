---
title: "Adversarial ML Evasion"
created: 2026-11-25
updated: 2026-12-24
type: concept
tags: [ml-security, adversarial-ml, malware-detection, evasion, concept]
credit: "CSCE 704 (Dr. Marcus Botacin, Texas A&M) — my synthesis"
---

## Overview

Treat malware detection as adversarial: change the **input** just enough to cross the decision boundary
while the program still runs. Two constraints define the whole field — the edit must be
**functionality-preserving**, and the detector only sees what its **representation** exposes.

## Representation decides the attack surface

- **Raw-byte models** (MalConv) learn from the file's bytes. Powerful, but sensitive to layout: padding or new sections can shift the prediction without touching execution.
- **Feature-based models** read PE headers, imports, strings, section sizes. More stable to byte noise, but easy to mimic and **blind to embedded payloads** (so droppers walk through). They can also learn meaningless correlations: the detector in *Shallow Security* that reads the PE structure flagged every UPX-packed file as malware.

The Windows loader ignores some PE header fields, such as version numbers and the checksum, and data appended to the file doesn't stop it from running. Evasion lives in that gap.

One proposed hardening forces **non-negative network weights** so benign-looking bytes can't cancel
malicious signal. It changes what the network can learn, not the data it learns from, so a biased training set stays a problem.

![Three edits that keep the behaviour move a detected sample across the decision boundary](../../Attachments/figures/evasion-across-the-decision-boundary.svg)

## Functionality-preserving edits

- **Byte-distribution shaping** — inject benign bytes/sections to shift the file's statistical profile toward goodware.
- **Layout manipulation** — move real code into less-inspected areas (resources), or change header fields the OS ignores.
- **Packing** — compress/encrypt the executable; it looks different statically and normally runs the same, though some samples break, so test each one. A model that saw a packer mostly on malware can end up flagging the *packer*, not the malware.
- **Encoding** — XOR or Base64 the payload to hide `MZ`/`PE` headers, API names and strings.
- **Mimicry + dead imports / dead code** — add declared-but-unused libraries or never-executed code so import-frequency / TF-IDF features are drowned in benign signal.
- **Droppers** — benign-looking carrier delivers the real payload; feature extractors don't see the embedded content.

## Black-box, query-efficient evasion

Without model internals, framing is an **optimization under a query budget** (real detectors log/limit attempts):

- **Hard labels** (just "malicious"/"benign") make it harder — no gradient of closeness. **Soft labels** (confidence scores) help: Demetrio et al. reached similar evasion rates with smaller payloads.
- **Learned generators (GANs):** a generator proposes variants, a discriminator judges them. In MalGAN that discriminator is itself the **surrogate**: it learns to imitate the target from the labels the target returns, and the generator only adds features, so nothing the program needs is removed.
- **Transferability:** samples that fool the surrogate can also fool detectors the attacker never queried. In the same study, payloads tuned against one model lowered the average number of VirusTotal engines that detected a sample from 46.6 to 34.5. Random payloads got it to 40.8.

## Takeaway

Evasion succeeds when **appearance changes without behaviour changing**. Defenses in [[Defending ML Models]]
raise the *cost* of that, they don't eliminate it.

## How It Relates

- [[Defending ML Models]] — adversarial training and Moving Target Defense answer these attacks
- [[Security ML Evaluation Pitfalls]] — a threat model must anticipate these edits
- [[Concept Drift and Evolution]] — evasion tactics themselves drift over time

## References
- CSCE 704 — Shallow Security; No Need to Teach New Tricks (XOR); Functionality-Preserving Black-Box Optimization; Mal-LSGAN
- [Shallow Security: On the Creation of Adversarial Variants to Evade Machine Learning-Based Malware Detectors (author's copy)](https://marcusbotacin.github.io/files/roots_shallow.pdf)
- [No Need to Teach New Tricks to Old Malware: Winning an Evasion Challenge with XOR-based Adversarial Samples (author's copy)](https://marcusbotacin.github.io/files/roots_mlsec20.pdf)
- [Functionality-Preserving Black-Box Optimization of Adversarial Windows Malware (arXiv)](https://arxiv.org/abs/2003.13526)
- [Hu and Tan: Generating Adversarial Malware Examples for Black-Box Attacks Based on GAN (MalGAN, arXiv)](https://arxiv.org/abs/1702.05983)
- [Mal-LSGAN: An Effective Adversarial Malware Example Generation Model (IEEE)](https://ieeexplore.ieee.org/document/9685442)

---
*Based on my own notes from **CSCE 704 — Data Analytics for Cybersecurity** (Dr. Marcus Botacin, Texas A&M University). The synthesis and wording are mine; the paper selection and course framing are his.*
