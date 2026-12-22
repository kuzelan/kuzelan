---
title: Decision 0003 · Keep the local experiment separate from kernel assurance
type: decision
status: accepted
tags: [architecture, formal-verification, sel4, isolation]
milestones: [M2.5, M3, M4, M5, M11, M15]
---

# Decision 0003 · Keep the local experiment separate from kernel assurance

**19 December 2026** · [Review](../milestones/M2.5.md) · [Evidence](../verification/M2.5.md) · [Threat model](../security/THREAT-MODEL.md)

## Decision

Retain Microkit 2.4.0 on single-core QEMU for a **local, synthetic M3 experiment**. Start by checking whether the actual permissions can be observed independently. Do this before building the read protocol. Keep the verified read independent of the transport. Do not promote the M2 debug image, the live console or an SDK release build to a verified tenant boundary.

For kernel assurance, use a single-core **classic seL4 AArch64 configuration on Raspberry Pi 4B** as the first reference to evaluate. Classic here means the scheduler without MCS, the mixed-criticality extensions. This is a comparison target, with no board acquisition or port authorised. Deployment remains undecided.

Two findings drive this split. All 29 single-core release profiles inspected enable the MCS fastpath, an optimised kernel path for IPC that is outside the [17.0.0 proof scope](https://docs.sel4.systems/releases/sel4/17.0.0). Changing the task priority also produced a different boot image with the **same complete console transcript** in the [local experiment](../verification/M2.5.md#image-substitution). A successful read or a familiar transcript cannot establish the permissions or identity of the loaded image.

## Choices and costs

| Path | What it buys | What it leaves to us | Decision |
| --- | --- | --- | --- |
| Current Microkit debug | Working board, static system description, protected calls and observable failures | Debug interfaces, trusted host, MCS, builder, initialiser and monitor. A client can make direct syscalls regardless of wrapper restrictions. | Keep for diagnosis with synthetic inputs only. |
| Microkit release | Eliminates the kernel printing path and debug build | Same scheduler and fastpath issue. Loss of the M2 signal requires an independent observation method. | Use as a comparison for M3. Never carry a debug result over without retesting. |
| Classic seL4 with a capDL initialiser | A route to a listed kernel profile, explicit initial object graph and control over authority | Own the loader integration, static policy mapping, residual authority checks, ABI and reply lifecycle. Rework budgets, priorities and blocking assumptions. | Preferred fallback if the experiment cannot establish the required authority or the chosen assurance target requires classic seL4. |
| Custom imperative root task | Direct control over object creation | New privileged code, ordering and failure paths, untyped memory management and an additional proof obligation | Avoid until a specific missing capability justifies it. |

The options overlap. [Microkit already embeds a capDL specification](https://github.com/seL4/microkit/blob/2.4.0/docs/manual.md#L2030-L2048). The choice concerns who generates it, how it is realised and which kernel API the runtime needs. Overriding the packaged kernel with a classic binary would break those assumptions. The [manual](https://github.com/seL4/microkit/blob/2.4.0/docs/manual.md#L536-L548) cautions against configuration changes under the builder. A migration requires a new boot record and fresh permission and failure tests.

Evaluate the [official Rust bindings](https://docs.sel4.systems/projects/rust/) for the M4 and M5 adapters before extending the hand-written boot ABI. Check the pinned target, SDK compatibility, unsafe surface, build inputs and licences. The same ecosystem supports root tasks and Microkit domains. Keep IPC decoding, reply handling and grant resolution outside the pure policy. [LionsOS](https://lionsos.org/) composes components using Microkit. Defer its drivers and services until [M11](../milestones/M11.md) has an I/O requirement. Neither option supplies a kernel proof. This decision selected no new runtime dependency or distribution licence. [Decision 0008](0008-licensing.md) later set the terms for Kuzelan source.

## Target comparison

Rank platforms by the evidence for the required property, then by migration cost. Recheck the [official matrix](https://docs.sel4.systems/projects/sel4/verified-configurations.html) and exact proof revisions before selecting hardware.

| Target | Relevant evidence | Decision and missing work |
| --- | --- | --- |
| QEMU virt-8.2, Cortex-A53 EL2, GICv2 | Repeatable M2 runs. This AArch64 machine is absent from the listed platforms. | Local tests only. QEMU and the host control all state. |
| [Pi 4B, BCM2711](https://docs.sel4.systems/Hardware/Rpi4) | Listed AArch64 platform. [Classic profile](https://github.com/seL4/seL4/blob/17.0.0/configs/AARCH64_bcm2711_verified.cmake) and [shared settings](https://github.com/seL4/seL4/blob/17.0.0/configs/include/AARCH64_verified_include.cmake) give an EL2, one-core comparison with fastpath and no printing. AArch64 lists C correctness, access control and information flow under their assumptions. | Keeps the ISA. Match a proof manifest, actual configuration and preprocessed C. Check firmware, device tree, boot state, DMA and drivers. No AArch64 binary theorem assumed. The SDK's Pi profiles still use MCS. |
| AArch32 classic, e.g. [i.MX6](https://github.com/seL4/seL4/blob/17.0.0/configs/ARM_verified.cmake) on Sabre Lite | Strongest listed breadth here, including binary correctness for covered kernel C functions and a model-level initialiser result. | Revisit if kernel binary correspondence is mandatory. A 32-bit port changes word sizes, badges, ABI and toolchain. User binaries still need separate evidence. |
| RV64 MCS [hifive profile](https://github.com/seL4/seL4/blob/17.0.0/configs/RISCV64_MCS_verified.cmake) | Upstream C functional correctness result. Exact board, disabled fastpath and FPU settings need matching. | Reassess if MCS is essential. No automatic access-control or information-flow claim for this profile. Replacing the ISA also changes the live syscall ABI. |
| x64 PC99 | Matrix lists C correctness without fastpath or VT-x. | No automatic match to a provider VM or the two security theorems. |

The earlier hosting comparison treated AWS as a feasibility question. [K0](../milestones/K0.md) prioritises operator-owned hardware. The study used [EC2 c7g.medium](https://docs.aws.amazon.com/ec2/latest/instancetypes/co.html) as a paper comparison because it has one Graviton3 vCPU and 2 GiB. It is a Nitro VM. The [Graviton UEFI boot path](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ami-boot.html), [ENA networking and NVMe storage](https://docs.aws.amazon.com/ec2/latest/instancetypes/ec2-nitro-instances.html) differ from the raw QEMU loader with no NIC or disk. EL2 access, interrupt controller, platform discovery, timer, guest support and boot evidence require target-specific answers. Trust in the provider, firmware, hypervisor and update operators remains. No native support, verified AWS platform or successful boot established. Emulation inside a hosted OS would add that OS to the trusted base. This historical comparison creates no cloud prerequisite. [M11](../milestones/M11.md) now covers physical boot and I/O. [M15](../milestones/M15.md) checks a named deployment. See the [proposal mapping](../research/milestone-history.md).

## What we can remove

- Omit the live yield loop, debug syscalls, benchmarking and guest console from a candidate used for assurance. Build release-like images with diagnostics disabled. Observe synthetic results through a separately trusted test observer. If the check requires re-enabling debug, label the conclusion debug-only.
- Keep a single CPU and a static layout. Leave out device mappings, bus masters, application IRQs, storage and network drivers in M3. Before adding devices, establish DMA confinement and interrupt delivery separately. Do not assume a CPU memory proof covers devices.
- Keep grant issuance and store ownership inside the trusted service for the synthetic fixture. Account for all ways to change the binding. Treat the privileged initialiser, fault monitor and any observer as trusted until they can be removed, shown inert or justified individually.
- Removing MCS is a runtime and scheduler migration. Disabling the fastpath alone leaves the AArch64 MCS proof gap. Changing to the classic kernel still leaves firmware, boot, initialisation, compiler and service obligations.

## Conditions for M3

[Decision 0011](0011-release-baseline.md) records the separate M3.2a–e release baseline and preserves the original debug rejection. [Decision 0012](0012-initialiser-proof.md) adds the conditional M3.2f–i initialiser proof. [Decision 0013](0013-scheduling.md) adds the scheduling proof. [Decision 0014](0014-single-handover.md) adds the single-thread handover. [Decision 0015](0015-v3-baseline.md) selects it for M3.3 onwards. V2 is retained for comparison.

The [M3 acceptance review](../verification/M3-review.md) also requires explicit processor permissions, complete boot and debug fault evidence, successful execution histories and independent replay before IPC. The local [boot restriction](0016-platform-authority.md) changes the kernel binary and carries no upstream proof.

1. **Before IPC**, define the allowed graph independently of generated XML. Test whether a trusted observer can recover actual capabilities and mappings on the exact image. Start with the single M2 task. A debugger snapshot with a revision-matched decoder is one candidate. Demonstrate coverage, account for the observer's privileges and reject incomplete state. If this fails, stop the permissions claim and assess the classic path before investing further.
2. **Before accepting M3**, detect an extra right on a disposable one-task image and reproduce the clean state. Apply the [inspection criteria](../milestones/M3.md#acceptance-criteria). [M3.3](../verification/M3-grant.md) recorded the v3 result. [M3.5](../verification/M3-enforcement.md) added independent observation of live permitted and denied operations before IPC. If only a diagnostic build is observable, limit every result to it. Unchecked permissions block completion.
3. **When adding clients**, repeat the [binding and authority checks](../architecture/capabilities.md) including raw client behaviour and a deliberate extra right. Check the [M4 relay](../milestones/M4.md) and preserve the four original local service checks as [M5.1–M5.4](../milestones/M5.md#acceptance-criteria).
4. **Before a stronger assurance claim**, select a matching upstream proof configuration, remove ambient diagnostics and live-only code, minimise or constrain remaining authority and reproduce the [evidence chain](../verification/M2.5.md#evidence-required-for-a-deployment). Change the recommendation if matching MCS proofs, a better initialisation theorem, a changed threat model or actual target evidence warrants it. Never discard a requirement to obtain a green result.
