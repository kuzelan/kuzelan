---
title: Decision 0015 · Use v3 as the startup baseline from M3.3
type: decision
status: accepted
tags: [architecture, formal-verification, isolation, sel4]
milestones: [M3, M4, M5]
---

# Decision 0015 · Use v3 as the startup baseline from M3.3

21 December 2026 · [Milestone](../milestones/M3.md) · [Verification](../verification/M3-single.md) · [Threat model](../security/THREAT-MODEL.md)

## Decision

Adopt the [v3 contract](../../experiments/m3-permissions/contract-v3.json) and its one-thread handover for M3.3–M3.5. This replaces the baseline choice in [Decision 0014](0014-single-handover.md). Preserve v2’s contract, two-thread image, proofs and counterexamples for comparison. The original v1 rejection remains a regression check.

From M3.6, [Decision 0016](0016-platform-authority.md) keeps this handover and changes the accepted kernel image. Carry both permission contracts forward. Earlier loader and proof digests remain historical.

## Why

The [v2 proof](../verification/M3-scheduling.md) establishes when setup stays eligible and outranks a child. Every scheduler change could require a new argument. The [v3 proof](../verification/M3-single.md#m32p--proof-and-limits) removes that choice. Delaying the only user thread delays both setup and entry. M3.3 needs an observable change to one permission. Neither the permission nor the observation requires a second user thread.

The trade-off is a critical return path. We check the new instruction page, the reply guard, the stack, cleared registers and all three bindings. We still rely on accurate kernel operations, address translation and exception return. Progress, physical erasure and general isolation remain separate questions.

## Consequences

- Build v3 directly with the release SDK. Share packaging, ABI decoding and verifier infrastructure. Keep the plan, contract, observations and proof target distinct for each guest. Run `./kuzelan m3 all` for acceptance and `./kuzelan m3 compare` to reproduce v2 independently.
- [M3.3](../verification/M3-grant.md) detected extra send in the task’s slot 1 under the unchanged contract, restored the pinned image and replayed its proof. A changed hash alone cannot identify a grant. [M3.4](../verification/M3-reproduction.md) independently reproduced the result. [M3.5](../verification/M3-enforcement.md) exercised separately identified test programs after the v3 handover. Changed images need their own evidence.
- Start [M4](../milestones/M4.md) from v3 in each VM. Recheck every new transport and authority path. For [M5](../milestones/M5.md) and later configurations, establish safe entry and failure under arbitrary scheduling delays for every new set of principals. Multiple users need a fresh argument. No v3 theorem transfers automatically. Document and justify any exception under the [assumption rule](../verification/README.md#assumption-rule) before accepting dependent claims.

A failed comparison calls the historical reproduction into question. Investigate shared code or tool failures against v3 too. A v2 pass cannot replace missing v3 evidence.
