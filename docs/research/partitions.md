---
title: One kernel or several
type: research
status: proposed
tags: [architecture, isolation, sel4, research]
milestones: [K0, M3, M4, M5, M9, M10, M11, M12]
---

# One kernel or several

## Hypothesis

Separating components across kernel instances might limit the consequences of a fault in a privileged component. New shared boot or communication mechanisms could instead increase the authority we must trust.

Compare the [M4 single-vCPU VMs](../milestones/M4.md) with [M5 protection domains on one core](../milestones/M5.md) under the [same policy](placement.md). A host bridge that can redirect both channels is a common point of failure. Record that dependency in the [evidence matrix](../verification/placement.md). The table below compares the shared-kernel design with the proposed physical partition (M12).

| Boundary | Baseline | Alternative to investigate |
| --- | --- | --- |
| CPU and memory | seL4 protection domains with explicit mappings and a named scheduling policy | Disjoint cores and RAM, including who sets up, resets and reassigns partitions |
| Devices | Driver domains with audited MMIO, DMA and interrupt access | Dedicated device ownership, verified routing and a justified IOMMU or absence of DMA paths |
| Communication | Badged endpoints and tightly bounded grants | Explicit transport across instances with bounded queues, validated messages and a recovery protocol |
| Common failure | Kernel configuration, initialiser and privileged components | Firmware, privileged partition manager, shared devices, caches and memory fabric |

First map each design to [published seL4 configurations](https://docs.sel4.systems/projects/sel4/verified-configurations.html). Compare existing seL4 tooling and component frameworks before designing another loader. A replay for one instance does not establish the composition.

## What would change the decision?

Identify a privileged component whose failure could affect both services and specify the effect a second kernel should prevent. Apply the [M3 authority checks](../milestones/M3.md) to the shared-kernel configuration. Demonstrate a permitted document conversion, a denied cross-document read and detection of an extra mapping. Fault the converter and observe whether an independent service continues within a stated resource budget. Repeat with the selected privileged component.

If that hypothesis justifies a second configuration, repeat the same checks under the same workload and resource limits. Measure throughput, latency, recovery time, memory and privileged code in both configurations. Record unmeasured timing and denial-of-service risks. Stop if a required restriction cannot be inspected or enforced.

[M10](../milestones/M10.md) uses the [M9 converter](../milestones/M9.md) to decide whether a physical comparison is justified before selecting hardware. Retaining one kernel is a valid outcome. Establish the [M11 single-core board baseline](../milestones/M11.md) before a physical comparison. If justified, [M12](../milestones/M12.md) repeats both fault cases on the board with independent kernels and checks the M10 prediction. Leave physical isolation open until measured there. See the [threat model](../security/THREAT-MODEL.md) for the remaining assumptions.
