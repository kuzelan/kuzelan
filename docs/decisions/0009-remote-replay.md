---
title: Decision 0009 · Offer an optional AWS proof worker
type: decision
status: accepted
tags: [formal-verification, operations, security]
milestones: [M2.7]
---

# Decision 0009 · Offer an optional AWS proof worker

**20 December 2026** · [M2.7](../milestones/M2.7.md) · [Operating guide](../verification/aws.md) · [Threat model](../security/THREAT-MODEL.md)

## Question

How can a researcher without a suitable workstation replay the classic BCM2711 proofs and inspect the evidence? Which additional assumptions does this introduce?

## Options

| Method | Reproduction and cost | Trust and maintenance |
| --- | --- | --- |
| Local replay | No provider account. Needs substantial memory, disk and time. | Researcher controls the host and observes the original files. |
| Manually provisioned machine | Rent compute as needed. The operator must manage installation, transfer and teardown. | Harder to repeat expiry and cleanup checks. An external controller can drift from the runner. |
| Optional worker in this repository | One launch after account setup. Paid, London only. | Version the worker, input list, controller, failure tests and reader together. Maintain a second execution profile and review provider changes. |

## Decision and consequences

Keep local reproduction available. Include the optional controller as reviewed source. A paid run needs the owner's explicit approval. Routine CI uses synthetic records only. Account configuration, spending history, logs and evidence remain private. Review the exact checkout before using a privileged member role.

The remote host runs Isabelle on Linux x86-64. The proof target is still classic single-core ARM64 C. This says nothing about booting seL4 on EC2. The two profiles share proof inputs and obligations but use different thread and heap settings. Record the profile for every result. A successful run validates only the configuration exercised.

Trust extends to the operator, cloud control plane, VM, installed packages, Docker and transfer path. The [offline checks](../verification/aws.md#review-and-recovery) can detect a mixed or inconsistent record. A dishonest host can fabricate an internally consistent one. Repeat on an independently trusted host when that assumption is unsuitable. Revisit this choice if maintenance, privilege requirements or costs outweigh its value to independent researchers.
