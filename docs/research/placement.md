---
title: How to compare execution layouts
type: research
status: active
tags: [research, architecture, capabilities, isolation, sel4]
milestones: [M3, M4, M5, M6, M7, M8, M9, M10, M11, M12, M13, M14, M15]
---

# How to compare execution layouts

[Roadmap](../ROADMAP.md) · [Evidence matrix](../verification/placement.md) · [Threat model](../security/THREAT-MODEL.md)

**Hypothesis.** Moving a service between execution environments preserves its observable contract if each environment supplies the required identity, communication, memory and scheduling guarantees. A counterexample could be a reply that reaches a new caller after a worker restarts.

Use this method within the relevant milestone. In [M4](../milestones/M4.md) and [M5](../milestones/M5.md), for example, keep the callers and policy fixed while moving the service from a separate VM to a shared core. [M6](../milestones/M6.md) changes the workload while keeping each layout fixed. Retain the simplest layout that meets the stated requirements.

## Common experiment

Start with the [v3 handover](../decisions/0015-v3-baseline.md) and [platform policy](../decisions/0016-platform-authority.md). Check effective processor state for each user and context switch. For every later layout, inventory the principals that can run while authority changes. Re-establish safe entry under arbitrary scheduling delays at boot, restart and reassignment. Record which proof obligations change with a new peer, core or device. Use [v2](../verification/M3-scheduling.md) for comparison only.

Write the expected policy independently of the configuration generator and the transport. Record the caller, authorised object, invocation, return route, message and queue bounds, execution budget and who can change each binding. Use synthetic data. Keep workload, policy and total resource budget fixed where possible. Record unavoidable differences, including the cost of extra kernels and relays.

Use the [M1 table](../milestones/M1.md#contract) as an oracle for the data operation. For each communicating layout, reproduce A0 → 11, B0 → 22, and A2 → Missing. Require Denied when A claims B, both with B0 present and with B0 absent. Swap the sender bindings. For a broker, run the [M7 misbinding control](../milestones/M7.md#misbinding-control) and require the independent check to name the wrong connection. Restore the policy and repeat. Distinguish preventing a disclosure from detecting one after delivery.

Model each invocation as pending, completed or cancelled. Record the authenticated origin and a generation that distinguishes restarts. A reply can consume only its own live route, once. Cancellation retires that route. Check both orderings when completion races cancellation. A finite identifier may be reused only when old traffic cannot be mistaken for new traffic. Test exhaustion and wraparound.

Separate **safety** from **progress**. A wrong reply is forbidden even under loss. State delivery and scheduling assumptions for successful completion. Under sustained loss, require bounded queues, explicit failure or timeout and recovery after the fault clears. Give the independent reviewer event traces, limits, commands and a failing example. [Classify](../verification/README.md#how-to-classify-a-claim) model, implementation and observed system separately.

## Comparing results

For each placement keep a versioned record using the [verification template](../templates/verification.md). Include the platform, dependency revisions, policy, proof assumptions, independent observations, failure controls and paths still open. Compare latency, throughput, recovery, resource use and privileged code under the same workload. List differences that prevent a fair comparison. Update the [matrix](../verification/placement.md#updating-the-matrix) even when an experiment refutes the hypothesis.
