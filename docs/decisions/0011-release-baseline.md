---
title: Decision 0011 · Retire setup before the single task starts
type: decision
status: accepted
tags: [architecture, capabilities, isolation, sel4]
milestones: [M3]
---

# Decision 0011 · Retire setup before the single task starts

21 December 2026 · [Milestone](../milestones/M3.md) · [Release evidence](../verification/M3-release.md) · [Threat model](../security/THREAT-MODEL.md)

[Decision 0012](0012-initialiser-proof.md) adds the conditional initialiser proof. [Decision 0015](0015-v3-baseline.md) retains this v2 result for comparison and selects v3 for M3.3.

## Question

How can we obtain a clean baseline for the M3.3 permission change? The [original inspection](../verification/M3.md#inspection-result) shows that a correctly installed configuration can still violate a component's contract. Retain that rejection and the [v1 contract](../../experiments/m3-permissions/contract.json) as a regression. Require an independently reproduced pass for a separate, minimal one-task system before the first deliberate grant.

## Options

- **Use the stock release configuration.** The [release profile](../verification/M2.5.md) disables kernel diagnostics. The [builder](https://github.com/seL4/microkit/blob/b2558a900c036bded0b7c54437fcebbdff96f937/tool/microkit/src/capdl/builder.rs#L706-L710) still adds an invocable VSpace capability. It also [binds the notification and adds a reply](https://github.com/seL4/microkit/blob/b2558a900c036bded0b7c54437fcebbdff96f937/tool/microkit/src/capdl/builder.rs#L829-L860). The [packager](https://github.com/seL4/microkit/blob/b2558a900c036bded0b7c54437fcebbdff96f937/tool/microkit/src/capdl/packaging.rs#L20-L62) embeds frames and omits object names in release mode. Switching the profile alone leaves several questions unresolved.
- **Change the builder and initialiser.** Separate frame allocation and [temporary mappings](https://github.com/seL4/rust-sel4/blob/c819c27b076130cba9821c4555f23773e4b0bffd/crates/sel4-capdl-initializer/src/initialize.rs#L564-L601) could avoid aliases. This would still require retiring the initialiser's own writable executable mappings and restricting residual capabilities. Rebuilding and maintaining both upstream components would add dependencies to a one-task experiment.
- **Use a small static initialiser for this experiment.** Keep the pinned SDK loader, seL4 release kernel and Microkit task runtime. Replace the initial user payload with a single-purpose setup program, its actual invocation table and task pages. This makes the boot operations inspectable at the cost of owning the ABI, layout and startup code. No SDK source fork is needed. Use the existing [classic alternative](0004-classic-comparison.md) if essential state cannot be observed.

## Decision and consequences

Use static setup only for this synthetic release baseline. Apply [Decision 0010](0010-permission-contract.md) with [contract v2](../../experiments/m3-permissions/contract-v2.json). Rust init changes a private marker and returns. The linked [runtime](https://github.com/seL4/microkit/blob/b2558a900c036bded0b7c54437fcebbdff96f937/libmicrokit/src/main.c#L156-L170) then waits directly on input slot 1. The [notification receive path](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/api/syscall.c#L469-L510) permits an unbound object and handles replies only on the endpoint path. Omit the binding and reply capability. The task needs its internal VSpace binding to run. It needs no invocable VSpace slot, cache control, console, service channel or fault recovery.

Omit the stock monitor and its task control capability. There is no in-guest fault handler. A faulty child can stop without recovery. The host must check the expected notification wait and fail on a fault, timeout or unrelated idle state. Revisit this choice before adding any fault recovery, endpoint, device or client.

The [setup program](../../experiments/m3-permissions/setup.rs) changes its own page protections and unmaps the task frames before mapping them into the child. This transfers the existing pages without a second copy or a shared mapping at handoff. Setup replaces its active capability table with a table holding only its own thread capability and suspends itself. The old table retains powerful capabilities. The observer traces the old table from the boot stop and verifies no path to it from either user root. A future system with another privileged holder must repeat that analysis.

Trust the boot chain, kernel, ABI and host observer. The initial kernel mapping of setup is writable and executable. The v2 restriction starts at task entry. A single clean image does not establish security throughout boot, on stock Microkit systems, in a fault handler or after future communication. Revisit maintained bindings and upstream configuration options before extending this narrow setup. Keep [M3.3–M3.5](../milestones/M3.md#acceptance-criteria) separate from this result.
