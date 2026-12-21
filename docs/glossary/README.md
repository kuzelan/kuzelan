---
title: Kuzelan glossary
type: glossary
status: active
tags:
  - documentation
  - architecture
milestones: []
---

# Kuzelan glossary

| Term | Meaning in this project |
| --- | --- |
| Caller | The principal established by trusted context. The tenant claim in the [request](../milestones/M1.md) can disagree with it. |
| Capability | Authority to invoke or access a specific resource. See the [proposed distribution](../architecture/capabilities.md). |
| Grant | Permission checked by the data service for a specific operation. M1 binds a read to a tenant and key. |
| Protection domain | A component with its own access rights and memory boundary in the [proposed system](../architecture/kernel.md). |
| Placement | Which machines, cores, kernels and protection domains run a component. Use the [same service policy](../research/placement.md) to compare layouts. |
| Virtual CPU (vCPU) | A processor presented to a virtual machine. One vCPU alone establishes no exclusive ownership of a physical core. |
| Multikernel | Independent kernel instances, with explicit communication and resource ownership between them. [M12](../milestones/M12.md) investigates one per physical core. |
| Symmetric multiprocessing (SMP) | One kernel manages multiple processors. [M13](../milestones/M13.md) compares a shared-memory design with workers communicating by message. |
| Guest | Developer code run with a restricted set of [imports and reply rights](../architecture/guest-runtime.md). |
| Witness | A concrete example showing a specified outcome is reachable. The [M1 proof](../verification/M1.md) includes a successful read while the other row changes. |
| Negative control | A deliberate violation that must be detected for the intended reason. See the [row swap](../experiments/wrong-row.md). |
| Trusted dependency | A component whose failure could invalidate a claim. The [threat model](../security/THREAT-MODEL.md) identifies which ones remain. |
