---
title: Decision 0014 · Reuse the boot thread for the component
type: decision
status: accepted
tags: [architecture, formal-verification, isolation, sel4]
milestones: [M3]
---

# Decision 0014 · Reuse the boot thread for the component

21 December 2026 · [Milestone](../milestones/M3.md) · [Evidence](../verification/M3-single.md) · [Threat model](../security/THREAT-MODEL.md)

## Question

Can an arbitrary scheduling delay between two instructions let the component run while setup can still change its permissions? [Decision 0013](0013-scheduling.md) resolved this for v2 by proving which thread wins. We also want a construction that removes the choice entirely.

## Decision

The original decision retained v2 for M3.3. [Decision 0015](0015-v3-baseline.md) supersedes that choice and promotes v3. Keep v2 for comparison only.

The [v3 contract](../../experiments/m3-permissions/contract-v3.json), guest and proof are separate from v2. Keep the same unmodified SDK release kernel, one vCPU and one task. Allow only one user thread throughout.

This was the original M3.2n–q configuration. [Decision 0016](0016-platform-authority.md) supersedes the kernel choice for current v3 runs while preserving the handover and historical evidence.

The privileged thread prepares private component memory and a receive-only table. It invokes Configure on itself. The kernel replaces the thread’s capability table, address space and IPC buffer. The same numerical return address now selects a different physical instruction page. A small trusted assembly routine checks success, replaces the stack, clears integer state and branches to the runtime. The runtime and Rust task become the untrusted principal at that branch. Setup has no separate thread to wake.

## Alternatives and consequences

- A priority adjustment retains the need to prove eligibility. Waiting for a signal would still start a child and require a sender with a safe release protocol.
- A new atomic kernel operation would change the binary and add a kernel verification obligation. The [ordered writes](../verification/M3-single.md#m32n--feasibility) fit this target.
- Reusing a thread makes the return address, inherited state, instruction fetch and error paths critical. Keep the landing sequence small, reject unknown instructions and inspect both address spaces. The boot table and old frames still occupy memory. There is no erasure or reclamation claim.

The safety claim survives indefinite delay. It gives no bound on time to start. A second user thread, a fault handler, a new grant, a changed ABI or a different return path requires fresh analysis. Keep the [v2 counterexamples](../verification/M3-scheduling.md#assumption-review) and the two results separate. Revisit the choice for multiple components.
