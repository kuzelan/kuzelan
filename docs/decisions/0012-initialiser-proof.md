---
title: Decision 0012 · Verify the single-task initialiser before changing permissions
type: decision
status: accepted
tags: [architecture, capabilities, formal-verification, sel4]
milestones: [M3]
---

# Decision 0012 · Verify the single-task initialiser before changing permissions

21 December 2026 · [Milestone](../milestones/M3.md) · [Verification](../verification/M3-initialiser.md) · [Threat model](../security/THREAT-MODEL.md)

[Decision 0015](0015-v3-baseline.md) retains this v2 proof for comparison. V3 is the baseline from M3.3.

## Question

[Decision 0011](0011-release-baseline.md) removes the monitor and gives setup control during construction. Two good snapshots leave questions about what can happen in between, on a returned error and after setup stops. Could the child ever execute while setup still controls the boot table?

## Decision

Add M3.2f–i before M3.3. Keep the exact v2 guest. Derive a mathematical state transition system from the supported kernel operations. Prove the concrete embedded plan meets the hand-written policy. Check the compiled [Rust initialiser](../../experiments/m3-permissions/setup.rs), including its assembly, by exhaustive abstract execution of its actual instruction page. Prove continued retirement by induction in the closed one-task model. Require independent review, negative controls, the original debug rejection and fresh release observation.

The original proof depends on uninterrupted setup eligibility through self-suspension. [Decision 0013](0013-scheduling.md) requires a separate derivation of that property for the release guest. If that premise becomes untenable, stop using this handover. Revisit how the child is released or add an independently justified barrier before extending the design. Do not infer progress or fault recovery from a safety proof.

## Alternatives and cost

- A trace alone samples one schedule and successful replies. It remains a useful independent check of the kernel model.
- Verifying a second Rust loop would leave the raw loads, volatile IPC writes and inline assembly in the running image unchecked. Checking the compiled artifact covers those instructions and ties the result to this build. It leaves Rust source semantics and compiler correctness open.
- A general kernel refinement proof would require a matching configuration and a much larger proof effort. Keep those obligations explicit. The [reference replay](../verification/M2.7.md) cannot discharge them.

The small A64 checker, model and data conversion are trusted verification tools requiring review. The result expires on a changed image, contract, machine semantics, loader, scheduler or trust boundary. A second task, a fault endpoint or a channel capable of transferring authority requires a new retirement argument.
