---
title: Decision 0010 · Include permissions in component contracts
type: decision
status: accepted
tags: [architecture, capabilities, isolation, sel4]
milestones: [M3, M4, M5, M6]
---

# Decision 0010 · Include permissions in component contracts

21 December 2026 · [M3](../milestones/M3.md) · [Evidence](../verification/M3.md) · [Threat model](../security/THREAT-MODEL.md)

## Decision

A component contract states **what the component guarantees** and **what authority it requires**. Include the success and failure behaviour, assumptions, resources, permitted operations, prohibited access and who can change the permissions. Separate application requirements from the additional authority of the runtime and platform. Treat those dependencies as part of the review even when the application never uses them.

[Decision 0016](0016-platform-authority.md) applies this distinction to direct processor instructions. A missing user-accessible VSpace slot alone cannot establish that cache maintenance is unavailable.

For example, a thumbnail converter could require read access to one input and one reply route. A second document mapped into its memory violates the contract even if every thumbnail is correct. A component author declares the need. The operator reviews it and binds logical objects to concrete ones for each placement. A request for authority never authorises itself.

Use a hand-written [M3.1 graph](../../experiments/m3-permissions/contract.json) for the first experiment. Review it separately from generated configuration and from observations. Deriving policy from either would silently accept a shared mistake. An incomplete observation blocks acceptance. Keep this small JSON vocabulary local until [reuse](../milestones/M6.md) tests what is portable.

## How to observe the first two rights

| Option | Evidence and cost |
| --- | --- |
| SDK report or embedded capDL | Useful for the intended construction. Neither measures installation. Decode embedded capDL separately during full M3.2. |
| [seL4 debug calls](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/api/syscall.c#L98-L154) | CapIdentify returns a type. Snapshot invokes the kernel's debug dump. Both require guest activity and trust the diagnostic path. They could help cross-check a separate build. |
| [Official Rust support](https://docs.sel4.systems/projects/rust/) | Includes user API bindings and a Microkit runtime. These are candidates for later guest adapters. They do not provide an independent host observation before guest entry. Recheck target, ABI, versions, unsafe code and licensing before adopting them. |
| [QEMU debugging](https://www.qemu.org/docs/master/system/gdb.html) | Selected for feasibility. Stop before task execution and read physical RAM without changing guest code. Trust the emulator, debugger, symbol layout and decoder. Revalidate each image and kernel. |

Use Python's standard library and the existing SDK and emulator. No new guest library or third-party code is bundled. The host has full control, so keep the debugger on an inherited local socket pair and use synthetic data only. An observer compromised along with the builder could report a false match.

## When to revisit

The [M3.2 inspection](../verification/M3.md#inspection-result) extends the first probe. Decode the pinned archive directly to identify the requested child objects. Walk kernel memory separately to find actual capabilities, bindings, aliases and residual setup authority. A generated report omits part of this state. Running a second initialiser would change the target. The cost of reading both binary formats is a new layout review whenever the inputs change.

Keep the policy fixed when reporting the negative result. [Decision 0011](0011-release-baseline.md) addresses the binding, cache operations, writable aliases and debug exposure in a separate one-task system. A single stop leaves changes over time unresolved. If essential paths cannot be inspected, repeat the investigation on [classic seL4](0004-classic-comparison.md#when-to-change-direction). Preserve the [pre-IPC conditions](0003-verification-architecture.md#conditions-for-m3). The [M3.5 trials](../verification/M3-enforcement.md) tested whether real operations follow installed authority, including an intentional excess grant. Repeat the binding, inspection and relevant enforcement tests for each new image, including release builds and both [VM](../milestones/M4.md) and [shared-core](../milestones/M5.md) placements.
