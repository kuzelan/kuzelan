---
title: Decision 0016 · Check processor authority alongside capabilities
type: decision
status: accepted
tags: [architecture, capabilities, isolation, sel4]
milestones: [M3, M4, M5]
---

# Decision 0016 · Check processor authority alongside capabilities

21 December 2026 · [M3.6–M3.9](../milestones/M3.md#acceptance-criteria) · [Evidence](../verification/M3-review.md) · [Threat model](../security/THREAT-MODEL.md)

## Decision

Keep the [v3 handover](0015-v3-baseline.md) and its [component policy](../../experiments/m3-permissions/contract-v3.json). Require a second, independently pinned [platform policy](../../experiments/m3-permissions/platform-v3.json). For this single-user QEMU experiment deny direct cache maintenance, cache type reads and access to the physical counter, frequency and physical timer. Inspect the effective registers and try each named operation before accepting this configuration.

A receive-only task in the original guest could change the guest’s physical timer compare register without invoking a capability. The component has no need for this access. Accepting it as an assumption would conflict with [Decision 0010](0010-permission-contract.md). Keep the original SDK kernel as a rejected control for the new policy. Earlier results about installed slots, mappings, handover and signals retain their narrower scope.

**Scope correction · 22 December 2026.** The earlier platform file said `unlisted: deny`. [Additional observations](../verification/M3-review.md#unlisted-operations) contradicted that statement. The platform gate covers seven register values and 13 named denials. Unlisted operations are unassessed by the gate. No permission or denial follows from omission. Missing required evidence still blocks acceptance. The separate component contract continues to deny unlisted rights, bindings and mappings.

## Alternatives and cost

- **Reconfigure upstream seL4 from source.** Prefer this for a new platform. The pinned [AArch64 header](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/include/arch/arm/armv/armv8-a/64/armv/vcpu.h#L149-L160) defines the disabled cache mask as empty inside an OR expression. A source build needs review of that case, the [timer settings](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/drivers/timer/config.cmake#L31-L72), toolchain and new ELF layout. No such build or upstream fix is claimed here.
- **Change registers from the host during observation.** Rejected. A guest that depends on the observer to remove a permission would measure the intervention.
- **Restrict the generated boot image locally.** Selected for this experiment only. The [builder](../../experiments/m3-permissions/cpu_profile.py) checks the entire original loader, clears just the export bits in six immediate operands in the kernel boot section and checks the resulting kernel payload and loader separately. The guest boots with these settings. The observer only reads them. This preserves the instruction addresses and same task, with an explicit cost of trusting a binary transformation tied to one build.

## Limits and reuse

The resulting kernel differs from the SDK binary. Its original configuration header describes the input. There is no general source or binary correspondence proof. Do not publish generated images. See the [third-party inventory](../../THIRD_PARTY.md).

The kernel can program other values on virtual CPU context changes. This guest creates no seL4 VCPU object, has one user thread and never switches to a virtual guest managed by seL4. The host still controls QEMU. The readings and trials establish the named operations at the observed points only. They leave microarchitectural effects, other instruction classes and timing channels open.

Require a [platform decision before implementing M4](../milestones/M4.md#platform-prerequisite). Carry the permission requirements into [M4](../milestones/M4.md) and [M5](../milestones/M5.md). Never copy these offsets onto another binary. Reassess context switches, fault handling and shared state. A new image, peer, transport, CPU, driver or execution layout needs its own decision and evidence.
