---
title: Decision 0006 · Study component placement alongside service contracts
type: decision
status: superseded
tags: [architecture, research, isolation, formal-verification]
milestones: [M3, M4, M5, M10, M11, M12, M13, M14, M15]
---

# Decision 0006 · Study component placement alongside service contracts

**20 December 2026** · **Superseded by [Decision 0007](0007-roadmap.md)** · [Study design](../research/placement.md) · [Evidence matrix](../verification/placement.md)

This historical decision uses the [previous milestone numbers](../research/milestone-history.md#research-roadmap-and-placement-proposals). Follow the [current roadmap](../ROADMAP.md) for new work.

## Question

How early can we investigate communication across kernel instances when proofs of some underlying mechanisms are incomplete?

## Decision

Begin with two independent activities at M3. Inspect installed authority on the single-task baseline. In parallel, model the communication needed if each component had its own single-vCPU VM. Keep the [inspection prerequisite](0003-verification-architecture.md#conditions-for-m3) before implementing IPC and the [classic fallback](0004-classic-comparison.md#when-to-change-direction) if essential rights cannot be observed.

Use explicit assumptions for unanswered questions. For example, a model can assume that a relay binds each input port to the correct principal. Challenge that assumption by swapping ports. If the relay violates the condition, the model result remains conditional and cannot justify the installed binding. Never add a proof bypass to make an experiment pass.

## Options and costs

| Approach | Benefit | Cost |
| --- | --- | --- |
| Delay all placement work until M8 | One implementation to maintain initially | Earlier contracts may quietly depend on local endpoints, shared memory or a single clock. |
| Require a separate kernel for each component from the start | Makes the transport boundary explicit | Forces every study to trust a host and relay before their effects can be measured. |
| Study VM channels and shared-core domains in parallel | Exposes assumptions early and preserves a simpler comparison | Requires a common workload, two sets of instrumentation and separate evidence for each layout. |

## Consequences

Choose the parallel approach. M8 uses the converter to decide whether to pursue a physical multikernel experiment. M9 tests that decision on hardware if justified. A single-kernel outcome remains valid. Model distributed workers or dynamic reassignment when a question needs them. No placement, transport or hardware is selected for deployment.

Revisit this plan if a required observation is impossible, a simpler design meets the same criteria or new upstream evidence changes the trust assumptions. Apply the [replay policy](../verification/README.md#kernel-replay-policy) before relying on a changed kernel result.
