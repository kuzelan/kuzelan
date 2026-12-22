---
title: Decision 0013 · Prove eligibility before changing the release guest
type: decision
status: accepted
tags: [architecture, formal-verification, isolation, sel4]
milestones: [M3]
---

# Decision 0013 · Prove eligibility before changing the release guest

21 December 2026 · [Milestone](../milestones/M3.md) · [Evidence](../verification/M3-scheduling.md) · [Threat model](../security/THREAT-MODEL.md)

[Decision 0014](0014-single-handover.md) preserves this result and adds a single-thread handover. [Decision 0015](0015-v3-baseline.md) adopts v3 and retains this scheduling proof for comparison only.

## Problem

[Decision 0012](0012-initialiser-proof.md) allowed the construction proof to use continuous setup eligibility. Its counterexample showed a runnable child and reachable boot table together if setup lost the CPU after Resume. The observations established what happened on one run. The project’s [assumption rule](../verification/README.md#assumption-rule) requires resolving that dependency before M3.3.

## Alternatives

- **Detach first.** The final setup table contains only a self-thread capability. It cannot invoke Resume on the child. Leaving a child control capability changes the contract and creates another retirement obligation.
- **Reuse setup's thread.** A single transfer of control could remove the race between two threads. It would change the task identity, boot code and scheduling context. A design must check the instruction pointer, registers, IPC buffer, priority, partial updates and failure paths. The pinned [Configure implementation](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/object/tcb.c#L1726-L1795) installs multiple capabilities in order. It provides no general transactional handover guarantee. This alternative is untested.
- **Combine calls or extend the kernel.** The pinned [invocation decoder](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/object/objecttype.c#L717-L726) rejects invoking a thread capability in the first phase of a combined MCS invocation. A new kernel operation would need its own verification and maintenance.
- **Derive the scheduling property.** The fixed plan and single active scheduling domain allow a smaller proof about the exact v2 handover. This preserves the inspected image and the upstream kernel, at the cost of a configuration-specific scheduler model.

## Decision

Keep v2. Require M3.2j–m to show how the pinned scheduler replenishes the setup budget and selects between the two users, prove the handover across arbitrary modelled interleavings and check the correspondence independently. Keep the earlier conditional proof and its counterexample runnable. A passing snapshot or a priority comparison alone cannot close the gate.

This decision retains dependence on the pinned MCS rules. Reopen the gate for a different scheduling policy, runnable peer, time source, release path, domain, processor count, fault model or privilege distribution. If a supported execution can remove setup before retirement, redesign the handover before relying on it. A deployment that must tolerate a failing timer or unexpected setup faults needs a stronger design.
