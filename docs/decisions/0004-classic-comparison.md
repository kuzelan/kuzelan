---
title: Decision 0004 · Retain classic seL4 as the assurance reference
type: decision
status: accepted
tags: [architecture, formal-verification, sel4, isolation]
milestones: [M2.6, M3]
---

# Decision 0004 · Retain classic seL4 as the assurance reference

**19 December 2026** · [Criteria](../milestones/M2.6.md) · [Measurements](../verification/M2.6.md) · [Previous decision](0003-verification-architecture.md)

## Decision

Keep Microkit for the next synthetic permissions experiment. Maintain the classic boot and Pi 4B kernel build as a comparison. Neither image qualifies for tenant workloads. Do not make the project wait for a forecast or start maintaining two service implementations.

Classic removes a real obstacle to using existing AArch64 kernel proofs. We can build a listed classic profile from a kernel revision in the upstream verification manifest today. Both running experiments still use QEMU virt and debug output. Switching the scheduler alone therefore adds **no demonstrated theorem about either running image**. The [proof comparison](../verification/M2.6.md#what-verification-changes) explains the remaining work.

## Cost of switching

- **Authority.** The explicit [nine-object input](../../experiments/m2.6-classic-boot/spec.c) requests one child-visible notification capability. M2 has additional monitor, VSpace and reply relationships in its [builder report](../verification/M2.5.md). Both paths depend on their initialisers. Suspension leaves powerful loader capabilities in memory. Audit all routes to resume, modify or delegate them.
- **Time and failure.** Classic uses priorities and time slices. A runnable higher-priority thread can starve a lower-priority one. MCS budgets and scheduling-context donation cannot be assumed. Design fault handling, priorities, resource limits, reply-capability lifetime, cancellation and denial-of-service tests again. The minimal child has no fault monitor.
- **Integration.** We now own the object layout, linker script, syscall interface and source build. The Pi uses a different page-table root. It also needs a boot chain, device policy and observation independent of debug printing. A matching kernel alone cannot supply those.
- **Maintenance.** Microkit packages the loader, initialiser, monitor, library and board support. Classic exposes more policy for inspection and requires version checks across seven source archives. Revisit maintained Rust bindings before extending either boot ABI.

## When to change direction

In [M3](../milestones/M3.md), before implementing IPC, require independent observation of the actual [permissions and privileged state](../architecture/capabilities.md) on the one-task baseline. Require detection of an extra right. If Microkit blocks that inspection, try the same check on classic. The later [M3.5 enforcement requirement](../milestones/M3.md#demonstrate-permission-enforcement) applies to whichever path is selected. A C specification or a second reading of generator output cannot substitute for inspection. Block isolation claims if either chosen route leaves required authority unknown.

If a matching AArch64 kernel proof becomes a prerequisite for the next deployment experiment, prioritise the classic board path. First match the proof inputs and replay the relevant proofs, then establish boot and initialisation evidence, binary trust, domain separation and independent runtime inspection. Reassess MCS when applicable results are published for the selected revision, platform, fastpath and security properties. A date alone changes none of these conditions.
